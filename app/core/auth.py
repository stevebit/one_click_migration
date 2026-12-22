"""Named-account authentication, RBAC, and strict clinic scoping."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from typing import Iterable
from uuid import UUID

import psycopg
from fastapi import Depends, HTTPException, Request, status

from app.config import get_settings
from app.db.session import staging_conn

VALID_ROLES = frozenset({"clinic_uploader", "clinic_clinician", "northstar_operator"})


@dataclass(frozen=True)
class AuthenticatedUser:
    id: UUID
    clinic_id: UUID | None
    email: str
    full_name: str
    role: str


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


def create_access_token(user: AuthenticatedUser, ttl_seconds: int = 28800) -> str:
    settings = get_settings()
    payload = {
        "sub": str(user.id),
        "clinic_id": str(user.clinic_id) if user.clinic_id else None,
        "role": user.role,
        "exp": int(time.time()) + ttl_seconds,
    }
    body = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode("utf-8")).decode("ascii")
    sig = hmac.new(settings.auth_secret_key.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def decode_access_token(token: str) -> dict:
    settings = get_settings()
    try:
        body, sig = token.split(".", 1)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_token") from exc
    expected = hmac.new(settings.auth_secret_key.encode("utf-8"), body.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_token")
    payload = json.loads(base64.urlsafe_b64decode(body.encode("ascii")).decode("utf-8"))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="token_expired")
    return payload


def authenticate_user(conn: psycopg.Connection, email: str, password: str) -> AuthenticatedUser | None:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, clinic_id, email, full_name, role, password_hash, active
            FROM public.migration_users
            WHERE lower(email) = lower(%s)
            """,
            (email,),
        )
        row = cur.fetchone()
    if not row or not row["active"]:
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    return AuthenticatedUser(
        id=row["id"],
        clinic_id=row["clinic_id"],
        email=row["email"],
        full_name=row["full_name"],
        role=row["role"],
    )


def load_user_by_id(conn: psycopg.Connection, user_id: str) -> AuthenticatedUser | None:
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
    )


def get_current_user(request: Request) -> AuthenticatedUser:
    token: str | None = None
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
    elif request.cookies.get("migration_session"):
        token = request.cookies.get("migration_session")
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="auth_required")
    payload = decode_access_token(token)
    with staging_conn() as conn:
        user = load_user_by_id(conn, payload["sub"])
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="user_inactive")
    return user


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
