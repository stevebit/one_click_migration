"""Named-account authentication, brute-force lockout, idle timeout, password policy, sessions, CSRF, RBAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

import psycopg
from fastapi import Depends, HTTPException, Request, status

from app.config import get_settings
from app.core.audit import write_staging_audit
from app.core.secrets import get_secret_provider
from app.db.session import staging_conn

VALID_ROLES = frozenset({"clinic_uploader", "clinic_clinician", "northstar_operator"})
# Roles authorized to view decrypted patient PHI in validation UIs (non-clinical roles receive masked/403).
PHI_VIEW_ROLES = frozenset({"clinic_clinician"})
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
SESSION_COOKIE_NAME = "migration_session"
CSRF_COOKIE_NAME = "migration_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"

_RATE_LOCK = threading.Lock()
_FAILED_LOGIN_WINDOWS: dict[str, deque[float]] = {}


class AccountLockedError(RuntimeError):
    """Raised when an account or caller exceeds failed login attempts and is temporarily locked out."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("account_locked")
        self.retry_after_seconds = max(1, int(retry_after_seconds))


class PasswordPolicyError(ValueError):
    """Raised when a password violates the minimum complexity policy."""


def reset_login_rate_limiter() -> None:
    with _RATE_LOCK:
        _FAILED_LOGIN_WINDOWS.clear()


def _record_rate_limit_failure(key: str, window_seconds: int) -> int:
    now = time.monotonic()
    with _RATE_LOCK:
        dq = _FAILED_LOGIN_WINDOWS.setdefault(key, deque())
        cutoff = now - max(1, window_seconds)
        while dq and dq[0] < cutoff:
            dq.popleft()
        dq.append(now)
        return len(dq)


def _is_rate_limited(key: str, max_attempts: int, window_seconds: int) -> bool:
    now = time.monotonic()
    with _RATE_LOCK:
        dq = _FAILED_LOGIN_WINDOWS.get(key)
        if not dq:
            return False
        cutoff = now - max(1, window_seconds)
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq) >= max_attempts


def _clear_rate_limit(key: str) -> None:
    with _RATE_LOCK:
        _FAILED_LOGIN_WINDOWS.pop(key, None)


def validate_password_policy(password: str) -> None:
    """Enforce minimum staff password complexity (length + upper + lower + digit + symbol)."""
    settings = get_settings()
    if not password or len(password) < settings.min_password_length:
        raise PasswordPolicyError(f"password_too_short:min_{settings.min_password_length}")
    if not re.search(r"[A-Z]", password):
        raise PasswordPolicyError("password_requires_uppercase")
    if not re.search(r"[a-z]", password):
        raise PasswordPolicyError("password_requires_lowercase")
    if not re.search(r"[0-9]", password):
        raise PasswordPolicyError("password_requires_digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        raise PasswordPolicyError("password_requires_symbol")


@dataclass(frozen=True)
class AuthenticatedUser:
    id: UUID
    clinic_id: UUID | None
    email: str
    full_name: str
    role: str
    session_id: str | None = None
    csrf_token: str | None = None


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${base64.b64encode(salt).decode('ascii')}${base64.b64encode(dk).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_b64, dk_b64 = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _get_auth_signing_key() -> bytes:
    """Retrieve auth signing secret via KeyVaultSecretProvider (LocalEnv in local, Azure KV outside local)."""
    key = get_secret_provider().get_auth_secret_key().strip()
    if not key:
        raise RuntimeError("auth_secret_key_empty")
    return key.encode("utf-8")


def create_access_token(
    user: AuthenticatedUser,
    ttl_seconds: int = 28800,
    *,
    jti: str | None = None,
    session_backed: bool = False,
) -> str:
    payload = {
        "sub": str(user.id),
        "clinic_id": str(user.clinic_id) if user.clinic_id else None,
        "role": user.role,
        "jti": jti or str(uuid.uuid4()),
        "sb": bool(session_backed),
        "exp": int(time.time()) + ttl_seconds,
    }
    body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode("utf-8")).decode("ascii")
    sig = hmac.new(_get_auth_signing_key(), body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def decode_access_token(token: str, *, allow_expired: bool = False) -> dict:
    try:
        body, sig = token.split(".", 1)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_token") from exc
    expected = hmac.new(_get_auth_signing_key(), body.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_token")
    payload = json.loads(base64.urlsafe_b64decode(body.encode("ascii")).decode("utf-8"))
    if not allow_expired and int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="token_expired")
    return payload


def create_session(
    conn: psycopg.Connection,
    user: AuthenticatedUser,
    *,
    ttl_seconds: int = 28800,
) -> tuple[str, str, str]:
    """Create a server-side revocable session + CSRF token in public.migration_sessions."""
    session_id = str(uuid.uuid4())
    csrf_token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_sessions (id, user_id, csrf_token, last_activity_at, expires_at)
            VALUES (%s, %s, %s, CURRENT_TIMESTAMP, %s)
            """,
            (session_id, str(user.id), csrf_token, expires_at),
        )
    token = create_access_token(user, ttl_seconds=ttl_seconds, jti=session_id, session_backed=True)
    return token, csrf_token, session_id


def revoke_session(conn: psycopg.Connection, token: str) -> str | None:
    """Revoke a session server-side so any subsequent replay of its cookie or Bearer token is rejected."""
    try:
        payload = decode_access_token(token, allow_expired=True)
    except HTTPException:
        return None
    jti = payload.get("jti")
    user_id = payload.get("sub")
    if not jti:
        return None
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE public.migration_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE id = %s RETURNING id",
            (str(jti),),
        )
        updated = cur.fetchone()
        if not updated and user_id:
            cur.execute(
                """
                INSERT INTO public.migration_sessions (id, user_id, csrf_token, expires_at, revoked_at)
                VALUES (%s, %s, %s, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                ON CONFLICT (id) DO UPDATE SET revoked_at = CURRENT_TIMESTAMP
                """,
                (str(jti), str(user_id), "revoked"),
            )
    return str(jti)


def _lookup_session(conn: psycopg.Connection, payload: dict, *, touch_activity: bool = True) -> dict | None:
    jti = payload.get("jti")
    if not jti:
        if payload.get("sb"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="session_revoked")
        return None
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, user_id, csrf_token, last_activity_at, expires_at, revoked_at
            FROM public.migration_sessions
            WHERE id = %s
            """,
            (str(jti),),
        )
        row = cur.fetchone()
    if row is None:
        if payload.get("sb"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="session_revoked")
        return None
    if row["revoked_at"] is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="session_revoked")
    now = datetime.now(timezone.utc)
    if row["expires_at"] < now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="session_expired")

    settings = get_settings()
    last_act = row.get("last_activity_at")
    if last_act is not None and (now - last_act).total_seconds() > settings.session_idle_timeout_seconds:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE public.migration_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE id = %s",
                (str(jti),),
            )
        conn.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="session_idle_timeout")

    if touch_activity:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE public.migration_sessions SET last_activity_at = CURRENT_TIMESTAMP WHERE id = %s",
                (str(jti),),
            )
    return dict(row)


def extract_request_token(request: Request) -> tuple[str | None, str | None]:
    """Return (token, auth_source) where auth_source is 'bearer', 'cookie', or None."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        tok = auth_header[7:].strip()
        if tok:
            return tok, "bearer"
    cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_tok:
        return cookie_tok, "cookie"
    return None, None


def verify_csrf_for_cookie_request(request: Request, session_row: dict | None) -> None:
    """Enforce CSRF token verification on state-changing requests authenticated via session cookie."""
    if request.method.upper() not in STATE_CHANGING_METHODS:
        return
    submitted = (request.headers.get(CSRF_HEADER_NAME) or "").strip()
    expected = (session_row or {}).get("csrf_token") or ""
    if not submitted or not expected or not hmac.compare_digest(submitted, expected):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="csrf_token_invalid")


def authenticate_user(
    conn: psycopg.Connection,
    email: str,
    password: str,
    *,
    client_ip: str | None = None,
    audit_failures: bool = True,
) -> AuthenticatedUser | None:
    """Authenticate a named staff user with brute-force lockout and PHI-free failed-login auditing."""
    settings = get_settings()
    norm_email = email.strip().lower()
    rate_key = f"login:{hashlib.sha256((norm_email + '|' + (client_ip or '')).encode('utf-8')).hexdigest()[:24]}"

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, clinic_id, email, full_name, role, password_hash, active,
                   failed_login_attempts, locked_until
            FROM public.migration_users
            WHERE lower(email) = %s
            """,
            (norm_email,),
        )
        row = cur.fetchone()

    now = datetime.now(timezone.utc)

    # Check DB lockout first if user exists
    if row and row.get("locked_until") is not None and row["locked_until"] > now:
        remaining = int((row["locked_until"] - now).total_seconds()) + 1
        if audit_failures:
            write_staging_audit(
                conn,
                clinic_id=row["clinic_id"],
                job_id=None,
                event_type="user_login_failed",
                action="login_locked",
                resource_type="migration_user",
                resource_id=str(row["id"]),
                actor_id=row["id"],
                actor_role=row["role"],
                severity="warning",
                details={
                    "auth_failure_reason": "account_locked",
                    "failed_attempts": int(row.get("failed_login_attempts") or 0),
                    "lockout_seconds": remaining,
                },
            )
        raise AccountLockedError(remaining)

    # Defense-in-depth in-memory sliding-window rate limit (also covers unknown accounts)
    if _is_rate_limited(rate_key, settings.max_failed_login_attempts, settings.login_lockout_seconds):
        if audit_failures:
            write_staging_audit(
                conn,
                clinic_id=row["clinic_id"] if row else None,
                job_id=None,
                event_type="user_login_failed",
                action="login_rate_limited",
                resource_type="migration_user",
                resource_id=str(row["id"]) if row else "unknown_account",
                actor_id=row["id"] if row else None,
                actor_role=row["role"] if row else None,
                severity="warning",
                details={
                    "auth_failure_reason": "rate_limited",
                    "lockout_seconds": settings.login_lockout_seconds,
                },
            )
        raise AccountLockedError(settings.login_lockout_seconds)

    if not row:
        attempts = _record_rate_limit_failure(rate_key, settings.login_lockout_seconds)
        if audit_failures:
            write_staging_audit(
                conn,
                clinic_id=None,
                job_id=None,
                event_type="user_login_failed",
                action="login_failed",
                resource_type="migration_user",
                resource_id="unknown_account",
                severity="warning",
                details={
                    "auth_failure_reason": "unknown_account",
                    "failed_attempts": attempts,
                },
            )
        return None

    if not row["active"]:
        if audit_failures:
            write_staging_audit(
                conn,
                clinic_id=row["clinic_id"],
                job_id=None,
                event_type="user_login_failed",
                action="login_failed",
                resource_type="migration_user",
                resource_id=str(row["id"]),
                actor_id=row["id"],
                actor_role=row["role"],
                severity="warning",
                details={"auth_failure_reason": "user_inactive"},
            )
        return None

    if not verify_password(password, row["password_hash"]):
        _record_rate_limit_failure(rate_key, settings.login_lockout_seconds)
        new_attempts = int(row.get("failed_login_attempts") or 0) + 1
        lock_until = (
            now + timedelta(seconds=settings.login_lockout_seconds)
            if new_attempts >= settings.max_failed_login_attempts
            else None
        )
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE public.migration_users
                SET failed_login_attempts = %s, locked_until = %s
                WHERE id = %s
                """,
                (new_attempts, lock_until, str(row["id"])),
            )
        if audit_failures:
            write_staging_audit(
                conn,
                clinic_id=row["clinic_id"],
                job_id=None,
                event_type="user_login_failed",
                action="login_failed",
                resource_type="migration_user",
                resource_id=str(row["id"]),
                actor_id=row["id"],
                actor_role=row["role"],
                severity="warning",
                details={
                    "auth_failure_reason": "account_locked" if lock_until else "invalid_credentials",
                    "failed_attempts": new_attempts,
                    "lockout_seconds": settings.login_lockout_seconds if lock_until else 0,
                },
            )
        return None

    # Successful authentication: reset lockout counters
    _clear_rate_limit(rate_key)
    if (row.get("failed_login_attempts") or 0) > 0 or row.get("locked_until") is not None:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE public.migration_users
                SET failed_login_attempts = 0, locked_until = NULL
                WHERE id = %s
                """,
                (str(row["id"]),),
            )

    return AuthenticatedUser(
        id=row["id"],
        clinic_id=row["clinic_id"],
        email=row["email"],
        full_name=row["full_name"],
        role=row["role"],
    )


def load_user_by_id(
    conn: psycopg.Connection,
    user_id: str,
    *,
    session_id: str | None = None,
    csrf_token: str | None = None,
) -> AuthenticatedUser | None:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, clinic_id, email, full_name, role, active
            FROM public.migration_users
            WHERE id = %s
            """,
            (user_id,),
        )
        row = cur.fetchone()
    if not row or not row["active"]:
        return None
    return AuthenticatedUser(
        id=row["id"],
        clinic_id=row["clinic_id"],
        email=row["email"],
        full_name=row["full_name"],
        role=row["role"],
        session_id=session_id,
        csrf_token=csrf_token,
    )


def get_current_user(request: Request) -> AuthenticatedUser:
    token, auth_source = extract_request_token(request)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="auth_required")
    payload = decode_access_token(token)
    with staging_conn() as conn:
        session_row = _lookup_session(conn, payload, touch_activity=True)
        user = load_user_by_id(
            conn,
            payload["sub"],
            session_id=str(session_row["id"]) if session_row else payload.get("jti"),
            csrf_token=session_row["csrf_token"] if session_row else None,
        )
        conn.commit()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="user_inactive")
    if auth_source == "cookie":
        verify_csrf_for_cookie_request(request, session_row)
    return user


def get_optional_user(request: Request) -> AuthenticatedUser | None:
    token, _ = extract_request_token(request)
    if not token:
        return None
    try:
        payload = decode_access_token(token)
        with staging_conn() as conn:
            session_row = _lookup_session(conn, payload, touch_activity=True)
            user = load_user_by_id(
                conn,
                payload["sub"],
                session_id=str(session_row["id"]) if session_row else payload.get("jti"),
                csrf_token=session_row["csrf_token"] if session_row else None,
            )
            conn.commit()
            return user
    except HTTPException:
        return None


def require_roles(*roles: str):
    allowed = set(roles)

    def _checker(user: AuthenticatedUser = Depends(get_current_user)) -> AuthenticatedUser:
        if user.role not in allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden_role")
        return user

    return _checker


def enforce_clinic_scope(user: AuthenticatedUser, clinic_id: UUID | str, *, allow_operator: bool = True) -> None:
    """Every query and action is strictly scoped to one clinic."""
    target = UUID(str(clinic_id))
    if user.role == "northstar_operator" and allow_operator:
        return
    if user.clinic_id is None or user.clinic_id != target:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="cross_clinic_forbidden")


def can_view_decrypted_phi(user: AuthenticatedUser) -> bool:
    """Return True only for clinical roles authorized to view decrypted patient PHI."""
    return user.role in PHI_VIEW_ROLES


def enforce_clinician_signoff_authority(user: AuthenticatedUser, clinic_id: UUID | str) -> None:
    """BUILD_SPEC 4.2: Only a named user with clinic_clinician role for THAT clinic can sign.
    Northstar staff cannot sign for a clinic."""
    if user.role != "clinic_clinician":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="clinician_role_required")
    enforce_clinic_scope(user, clinic_id, allow_operator=False)


def create_clinic_and_user(
    conn: psycopg.Connection,
    *,
    clinic_slug: str,
    clinic_name: str,
    enclave_identifier: str,
    user_email: str,
    user_full_name: str,
    role: str,
    password: str,
) -> tuple[UUID, UUID]:
    if role not in VALID_ROLES:
        raise ValueError(f"Invalid role: {role}")
    validate_password_policy(password)
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_clinics (slug, name, enclave_identifier)
            VALUES (%s, %s, %s)
            ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name
            RETURNING id
            """,
            (clinic_slug, clinic_name, enclave_identifier),
        )
        clinic_id = cur.fetchone()["id"]
        cur.execute(
            """
            INSERT INTO public.migration_users (clinic_id, email, full_name, role, password_hash)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name
            RETURNING id
            """,
            (
                None if role == "northstar_operator" else clinic_id,
                user_email,
                user_full_name,
                role,
                hash_password(password),
            ),
        )
        user_id = cur.fetchone()["id"]
    return clinic_id, user_id
