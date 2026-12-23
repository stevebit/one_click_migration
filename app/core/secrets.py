"""Per-clinic secret provider interface (Azure Key Vault for non-local, local env fallback for local)."""

from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import hmac
import os
import re
import secrets as py_secrets
import threading
import time
from abc import ABC, abstractmethod
from functools import lru_cache
from typing import Any, Iterator, Protocol
from uuid import UUID

from app.config import get_settings

_AZURE_SECRET_CREATION_LOCKS_GUARD = threading.Lock()
_AZURE_SECRET_CREATION_LOCKS: dict[tuple[str, str], threading.Lock] = {}


def _get_process_secret_creation_lock(vault_url: str, secret_name: str) -> threading.Lock:
    key = (vault_url, secret_name)
    with _AZURE_SECRET_CREATION_LOCKS_GUARD:
        lock = _AZURE_SECRET_CREATION_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _AZURE_SECRET_CREATION_LOCKS[key] = lock
        return lock


def _secret_advisory_lock_key(vault_url: str, secret_name: str) -> int:
    digest = hashlib.sha256(f"northstar:kv_secret_create:{vault_url}:{secret_name}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


@contextmanager
def _secret_creation_lock(vault_url: str, secret_name: str, *, conn: Any | None = None) -> Iterator[None]:
    """Serialize per-job Key Vault secret creation across threads and processes.

    Always holds a process-local lock keyed by (vault_url, secret_name), and also acquires a
    PostgreSQL session advisory lock on the staging DB when available (falling back cleanly to
    process-local locking if no DB is configured/reachable).
    """
    proc_lock = _get_process_secret_creation_lock(vault_url, secret_name)
    with proc_lock:
        lock_key = _secret_advisory_lock_key(vault_url, secret_name)
        db_cm = None
        db_conn = conn
        advisory_acquired = False
        try:
            if db_conn is None:
                try:
                    from app.db.session import staging_conn

                    db_cm = staging_conn()
                    db_conn = db_cm.__enter__()
                except Exception:
                    db_cm = None
                    db_conn = None
            if db_conn is not None:
                try:
                    with db_conn.cursor() as cur:
                        cur.execute("SELECT pg_advisory_lock(%s)", (lock_key,))
                    advisory_acquired = True
                except Exception:
                    advisory_acquired = False
            yield
        finally:
            if advisory_acquired and db_conn is not None:
                try:
                    with db_conn.cursor() as cur:
                        cur.execute("SELECT pg_advisory_unlock(%s)", (lock_key,))
                except Exception:
                    pass
            if db_cm is not None:
                try:
                    db_cm.__exit__(None, None, None)
                except Exception:
                    pass


class SecretProviderError(RuntimeError):
    """Raised when a required secret cannot be retrieved (fail-closed)."""


class _KeyVaultSecretLike(Protocol):
    value: str | None


class _KeyVaultClientLike(Protocol):
    def get_secret(self, name: str) -> _KeyVaultSecretLike: ...


def _sanitize_slug_for_kv(slug: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", slug.strip().lower()).strip("-")


def _sanitize_slug_for_env(slug: str) -> str:
    return re.sub(r"[^A-Z0-9_]+", "_", slug.strip().upper()).strip("_")


def staging_key_scope_name(clinic_slug: str | None, *, job_id: UUID | str | None = None) -> str:
    """Return canonical non-sensitive staging key scope label (per-job when job_id is set)."""
    slug = (clinic_slug or "default").strip() or "default"
    if job_id is not None and str(job_id).strip():
        return f"staging:{slug}:job:{str(job_id).strip()}"
    return f"staging:{slug}"


def staging_secret_names(job_id: UUID | str | None = None) -> tuple[str, str]:
    """Return logical (field_encryption_key, blind_index_key) secret names, scoped per job when job_id is set."""
    if job_id is not None and str(job_id).strip():
        job_kv = _sanitize_slug_for_kv(str(job_id))
        if not job_kv:
            raise SecretProviderError("invalid_job_id_for_staging_key")
        return (
            f"staging-job-{job_kv}-field-encryption-key",
            f"staging-job-{job_kv}-blind-index-key",
        )
    return ("staging-field-encryption-key", "staging-blind-index-key")


def _is_secret_not_found_error(exc: Exception) -> bool:
    """Return True only when an exception unambiguously confirms a Key Vault secret does not exist."""
    if isinstance(exc, KeyError):
        return True
    if getattr(exc, "status_code", None) == 404:
        return True
    return type(exc).__name__ in {"ResourceNotFoundError", "SecretNotFoundError"}


def _derive_domain_separated_key(base_key: str, *, domain: str, scope: str | None = None) -> str:
    """Derive a deterministic 32-byte base64 key cryptographically separate from base_key."""
    seed = hashlib.sha256(base_key.encode("utf-8")).digest()
    msg = f"northstar:migration:{domain}:{(scope or 'default').strip().lower()}".encode("utf-8")
    derived = hmac.new(seed, msg, hashlib.sha256).digest()
    return base64.b64encode(derived).decode("ascii")


class KeyVaultSecretProvider(ABC):
    """Abstract secret provider supporting clinic-scoped enclave keys and per-job staging keys."""

    @abstractmethod
    def get_secret(self, name: str, *, clinic_slug: str | None = None) -> str:
        """Retrieve a required secret by logical name. Must fail-closed if missing."""

    def get_clinic_encryption_keys(self, clinic_slug: str | None = None) -> tuple[str, str]:
        """Return enclave (field_encryption_key, blind_index_key) scoped to the clinic."""
        enc = self.get_secret("field-encryption-key", clinic_slug=clinic_slug)
        blind = self.get_secret("blind-index-key", clinic_slug=clinic_slug)
        return enc, blind

    def get_staging_encryption_keys(
        self,
        clinic_slug: str | None = None,
        *,
        job_id: UUID | str | None = None,
        create_if_missing: bool = True,
    ) -> tuple[str, str]:
        """Return staging-scoped (staging_field_encryption_key, staging_blind_index_key).

        When job_id is supplied, resolves a dedicated per-job staging key so purging one job's
        key in Stage 6 never impacts concurrent or other jobs for the same clinic, and never
        touches live enclave clinic keys.
        """
        enc_name, blind_name = staging_secret_names(job_id)
        enc = self.get_secret(enc_name, clinic_slug=clinic_slug)
        try:
            blind = self.get_secret(blind_name, clinic_slug=clinic_slug)
        except SecretProviderError:
            scope = f"{clinic_slug or 'default'}:{job_id}" if job_id else clinic_slug
            domain = "staging-job-blind:v1" if job_id else "staging-blind:v1"
            blind = _derive_domain_separated_key(enc, domain=domain, scope=scope)
        return enc, blind

    def invalidate_staging_keys(
        self, clinic_slug: str | None = None, *, job_id: UUID | str | None = None
    ) -> None:
        """Invalidate cached staging-scoped keys only, leaving enclave and other job keys untouched."""
        enc_name, blind_name = staging_secret_names(job_id)
        self.invalidate(enc_name, clinic_slug=clinic_slug)
        self.invalidate(blind_name, clinic_slug=clinic_slug)

    def delete_and_purge_staging_key(
        self, clinic_slug: str | None = None, *, job_id: UUID | str | None = None
    ) -> dict[str, Any]:
        """Request deletion and permanent purge of a per-job staging key. Must be overridden."""
        raise SecretProviderError("staging_key_purge_not_supported")

    def verify_staging_key_purged(
        self,
        clinic_slug: str | None = None,
        *,
        job_id: UUID | str | None = None,
        max_attempts: int = 5,
        poll_interval_seconds: float = 0.05,
    ) -> tuple[bool, str | None]:
        """Poll/confirm that a per-job staging key is completely gone (not active or soft-deleted)."""
        return (False, "staging_key_purge_verification_not_supported")

    def get_auth_secret_key(self) -> str:
        return self.get_secret("auth-secret-key")

    def get_enclave_database_url(self, clinic_slug: str | None = None) -> str:
        return self.get_secret("enclave-database-url", clinic_slug=clinic_slug)

    def get_enclave_storage_connection_string(self, clinic_slug: str | None = None) -> str:
        return self.get_secret("enclave-storage-connection-string", clinic_slug=clinic_slug)

    def get_enclave_container(self, clinic_slug: str | None = None) -> str:
        return self.get_secret("enclave-container", clinic_slug=clinic_slug)

    def invalidate(self, name: str | None = None, *, clinic_slug: str | None = None) -> None:
        """Invalidate cached secret(s) (e.g. after key rotation or Stage 6 purge)."""
        return None


class LocalEnvSecretProvider(KeyVaultSecretProvider):
    """Local development secret provider backed by environment / Settings.

    Strictly forbidden outside APP_ENV=local (fail-closed). Manages per-job staging keys
    in-memory so purging Job A's staging key renders Job A permanently undecryptable
    while leaving Job B (same clinic) and live enclave keys completely intact.
    """

    def __init__(self) -> None:
        settings = get_settings()
        if settings.app_env != "local":
            raise SecretProviderError("LocalEnvSecretProvider is forbidden outside APP_ENV=local.")
        self._settings = settings
        self._lock = threading.Lock()
        self._active_job_keys: dict[tuple[str, str], tuple[str, str]] = {}
        self._purged_job_keys: set[tuple[str, str]] = set()

    @staticmethod
    def _job_cache_id(clinic_slug: str | None, job_id: UUID | str) -> tuple[str, str]:
        return ((clinic_slug or "default").strip().lower(), str(job_id).strip().lower())

    def get_secret(self, name: str, *, clinic_slug: str | None = None) -> str:
        settings = get_settings()
        if settings.app_env != "local":
            raise SecretProviderError("LocalEnvSecretProvider is forbidden outside APP_ENV=local.")
        env_key = name.strip().upper().replace("-", "_")
        if clinic_slug:
            clinic_env = f"CLINIC_{_sanitize_slug_for_env(clinic_slug)}_{env_key}"
            val = os.environ.get(clinic_env)
            if val:
                return val

        direct = os.environ.get(env_key)
        if direct:
            return direct

        fallback_map = {
            "FIELD_ENCRYPTION_KEY": settings.field_encryption_key,
            "BLIND_INDEX_KEY": settings.blind_index_key,
            "STAGING_FIELD_ENCRYPTION_KEY": settings.staging_field_encryption_key,
            "STAGING_BLIND_INDEX_KEY": settings.staging_blind_index_key,
            "AUTH_SECRET_KEY": settings.auth_secret_key,
            "ENCLAVE_DATABASE_URL": settings.enclave_database_url,
            "ENCLAVE_STORAGE_CONNECTION_STRING": settings.azure_storage_connection_string,
            "ENCLAVE_CONTAINER": settings.enclave_container,
            "STAGING_DATABASE_URL": settings.staging_database_url,
        }
        val = fallback_map.get(env_key)
        if not val:
            raise SecretProviderError(f"Missing local secret: {name}")
        return val

    def get_staging_encryption_keys(
        self,
        clinic_slug: str | None = None,
        *,
        job_id: UUID | str | None = None,
        create_if_missing: bool = True,
    ) -> tuple[str, str]:
        """Return a local staging-scoped key pair guaranteed distinct from the enclave clinic key.

        When job_id is set, returns a per-job key pair tracked independently from all other
        jobs in the same clinic. Once purged via delete_and_purge_staging_key(), any further
        lookup for that job_id fails closed with SecretProviderError.
        """
        settings = get_settings()
        if settings.app_env != "local":
            raise SecretProviderError("LocalEnvSecretProvider is forbidden outside APP_ENV=local.")

        job_id_str = str(job_id).strip() if job_id is not None and str(job_id).strip() else None
        if job_id_str:
            cache_id = self._job_cache_id(clinic_slug, job_id_str)
            with self._lock:
                if cache_id in self._purged_job_keys:
                    raise SecretProviderError(f"staging_job_key_purged:{cache_id[0]}:{cache_id[1]}")
                cached = self._active_job_keys.get(cache_id)
                if cached is not None:
                    return cached
                if not create_if_missing:
                    raise SecretProviderError(f"staging_job_key_not_found:{cache_id[0]}:{cache_id[1]}")

        return self._derive_local_staging_keys(
            clinic_slug=clinic_slug,
            job_id_str=job_id_str,
            cache_if_job=True,
        )

    def derive_staging_encryption_keys_readonly(
        self,
        clinic_slug: str | None = None,
        *,
        job_id: UUID | str,
    ) -> tuple[str, str]:
        """Deterministically derive a non-purged local per-job key without mutating in-memory state.

        Needed when a separate local process (e.g. web reading rows written by worker, or after
        process restart) opens a job in read_only=True mode. Still fails closed if the job was
        purged in this process.
        """
        settings = get_settings()
        if settings.app_env != "local":
            raise SecretProviderError("LocalEnvSecretProvider is forbidden outside APP_ENV=local.")
        job_id_str = str(job_id).strip()
        if not job_id_str:
            raise SecretProviderError("job_id_required_for_staging_key")
        cache_id = self._job_cache_id(clinic_slug, job_id_str)
        with self._lock:
            if cache_id in self._purged_job_keys:
                raise SecretProviderError(f"staging_job_key_purged:{cache_id[0]}:{cache_id[1]}")
            cached = self._active_job_keys.get(cache_id)
            if cached is not None:
                return cached
        return self._derive_local_staging_keys(
            clinic_slug=clinic_slug,
            job_id_str=job_id_str,
            cache_if_job=False,
        )

    def _derive_local_staging_keys(
        self,
        *,
        clinic_slug: str | None,
        job_id_str: str | None,
        cache_if_job: bool,
    ) -> tuple[str, str]:
        enclave_enc, enclave_blind = self.get_clinic_encryption_keys(clinic_slug=clinic_slug)
        try:
            staging_enc = self.get_secret("staging-field-encryption-key", clinic_slug=clinic_slug)
        except SecretProviderError:
            staging_enc = _derive_domain_separated_key(
                enclave_enc, domain="staging-enc:v1", scope=clinic_slug
            )
        if staging_enc.strip() == enclave_enc.strip():
            raise SecretProviderError("staging_and_enclave_encryption_keys_must_be_distinct")

        try:
            staging_blind = self.get_secret("staging-blind-index-key", clinic_slug=clinic_slug)
        except SecretProviderError:
            staging_blind = _derive_domain_separated_key(
                enclave_blind, domain="staging-blind:v1", scope=clinic_slug
            )
        if staging_blind.strip() == enclave_blind.strip():
            raise SecretProviderError("staging_and_enclave_blind_keys_must_be_distinct")

        if job_id_str:
            enc_name, blind_name = staging_secret_names(job_id_str)
            try:
                job_enc = self.get_secret(enc_name, clinic_slug=clinic_slug)
            except SecretProviderError:
                job_enc = _derive_domain_separated_key(
                    staging_enc,
                    domain="staging-job-enc:v1",
                    scope=f"{clinic_slug or 'default'}:{job_id_str}",
                )
            try:
                job_blind = self.get_secret(blind_name, clinic_slug=clinic_slug)
            except SecretProviderError:
                job_blind = _derive_domain_separated_key(
                    staging_blind,
                    domain="staging-job-blind:v1",
                    scope=f"{clinic_slug or 'default'}:{job_id_str}",
                )
            if job_enc.strip() == enclave_enc.strip():
                raise SecretProviderError("staging_and_enclave_encryption_keys_must_be_distinct")
            if job_blind.strip() == enclave_blind.strip():
                raise SecretProviderError("staging_and_enclave_blind_keys_must_be_distinct")
            if cache_if_job:
                cache_id = self._job_cache_id(clinic_slug, job_id_str)
                with self._lock:
                    if cache_id in self._purged_job_keys:
                        raise SecretProviderError(f"staging_job_key_purged:{cache_id[0]}:{cache_id[1]}")
                    self._active_job_keys[cache_id] = (job_enc, job_blind)
            return job_enc, job_blind

        return staging_enc, staging_blind

    def invalidate_staging_keys(
        self, clinic_slug: str | None = None, *, job_id: UUID | str | None = None
    ) -> None:
        if job_id is not None and str(job_id).strip():
            cache_id = self._job_cache_id(clinic_slug, job_id)
            with self._lock:
                self._active_job_keys.pop(cache_id, None)

    def delete_and_purge_staging_key(
        self, clinic_slug: str | None = None, *, job_id: UUID | str | None = None
    ) -> dict[str, Any]:
        """Permanently purge a single job's local staging key without affecting any other job."""
        if job_id is None or not str(job_id).strip():
            raise SecretProviderError("job_id_required_for_staging_key_purge")
        job_id_str = str(job_id).strip()
        cache_id = self._job_cache_id(clinic_slug, job_id_str)
        with self._lock:
            self._active_job_keys.pop(cache_id, None)
            self._purged_job_keys.add(cache_id)
        enc_name, blind_name = staging_secret_names(job_id_str)
        return {
            "requested": True,
            "backend": "local_env",
            "secret_names": [enc_name, blind_name],
        }

    def verify_staging_key_purged(
        self,
        clinic_slug: str | None = None,
        *,
        job_id: UUID | str | None = None,
        max_attempts: int = 5,
        poll_interval_seconds: float = 0.05,
    ) -> tuple[bool, str | None]:
        """Confirm that the local per-job staging key is purged and no longer retrievable."""
        if job_id is None or not str(job_id).strip():
            return (False, "job_id_required_for_staging_key_purge")
        job_id_str = str(job_id).strip()
        cache_id = self._job_cache_id(clinic_slug, job_id_str)
        attempts = max(1, int(max_attempts))
        for attempt in range(attempts):
            with self._lock:
                marked_purged = cache_id in self._purged_job_keys and cache_id not in self._active_job_keys
            if marked_purged:
                try:
                    self.get_staging_encryption_keys(clinic_slug=clinic_slug, job_id=job_id_str)
                    return (False, "staging_key_still_accessible")
                except SecretProviderError:
                    return (True, None)
            if attempt < attempts - 1 and poll_interval_seconds > 0:
                time.sleep(poll_interval_seconds)
        return (False, "staging_key_not_purged")


DEFAULT_PLATFORM_VAULT_SLUG = "platform"


class AzureKeyVaultSecretProvider(KeyVaultSecretProvider):
    """Azure Key Vault secret provider with per-clinic vault URL or secret-prefix scoping.

    Fails closed if the vault URL is non-HTTPS, credentials/SDK are missing, or a secret is absent.
    When only ``vault_url_template`` is configured (no shared ``vault_url``), global/platform
    secrets such as ``auth-secret-key`` (``clinic_slug=None``) resolve against the template using
    ``platform_slug`` (default ``"platform"``).
    """

    def __init__(
        self,
        *,
        vault_url: str | None = None,
        vault_url_template: str | None = None,
        platform_slug: str | None = DEFAULT_PLATFORM_VAULT_SLUG,
        client: _KeyVaultClientLike | None = None,
        client_factory: Any | None = None,
        cache_ttl_seconds: int = 300,
    ) -> None:
        self._vault_url = (vault_url or "").strip()
        self._vault_url_template = (vault_url_template or "").strip()
        self._platform_slug = _sanitize_slug_for_kv(platform_slug) if platform_slug else ""
        if not client and not self._vault_url and not self._vault_url_template:
            raise SecretProviderError("Azure Key Vault requires vault_url or vault_url_template.")
        if self._vault_url:
            self._validate_vault_url(self._vault_url)
        if self._vault_url_template:
            if not self._vault_url_template.lower().startswith("https://"):
                raise SecretProviderError("Azure Key Vault vault_url_template must use https://.")
            if ".vault.azure." not in self._vault_url_template.lower():
                raise SecretProviderError(
                    "Azure Key Vault vault_url_template must target a *.vault.azure.* host."
                )

        self._injected_client = client
        self._client_factory = client_factory
        self._clients_by_url: dict[str, _KeyVaultClientLike] = {}
        self._cache: dict[tuple[str, str], tuple[str, float]] = {}
        self._cache_ttl = max(0, int(cache_ttl_seconds))
        self._lock = threading.Lock()
        self._purged_secrets: set[tuple[str, str]] = set()

    @staticmethod
    def _validate_vault_url(url: str) -> None:
        low = url.lower()
        if not low.startswith("https://"):
            raise SecretProviderError(f"Azure Key Vault URL must use https:// (got invalid scheme).")
        if ".vault.azure." not in low:
            raise SecretProviderError("Azure Key Vault URL must target a *.vault.azure.* host.")

    def _format_vault_url_template(self, slug_kv: str) -> str:
        try:
            url = self._vault_url_template.format(clinic_slug=slug_kv)
        except (KeyError, ValueError, IndexError) as exc:
            raise SecretProviderError(
                "Invalid Azure Key Vault vault_url_template; expected '{clinic_slug}' placeholder."
            ) from exc
        self._validate_vault_url(url)
        return url

    def _resolve_vault_and_secret_name(self, name: str, clinic_slug: str | None) -> tuple[str, str]:
        clean_name = re.sub(r"[^a-zA-Z0-9-]+", "-", name.strip()).strip("-")
        if not clean_name:
            raise SecretProviderError("Secret name must not be empty.")

        if clinic_slug and self._vault_url_template:
            slug_kv = _sanitize_slug_for_kv(clinic_slug)
            if not slug_kv:
                raise SecretProviderError("Invalid clinic_slug for Key Vault URL template.")
            return self._format_vault_url_template(slug_kv), clean_name

        if self._vault_url:
            secret_name = f"clinic-{_sanitize_slug_for_kv(clinic_slug)}-{clean_name}" if clinic_slug else clean_name
            return self._vault_url, secret_name

        if self._vault_url_template:
            if "{clinic_slug}" in self._vault_url_template and not self._platform_slug:
                raise SecretProviderError(
                    "Cannot resolve global Azure Key Vault secret without AZURE_KEY_VAULT_URL "
                    "or a non-empty AZURE_KEY_VAULT_PLATFORM_SLUG for AZURE_KEY_VAULT_URL_TEMPLATE."
                )
            return self._format_vault_url_template(self._platform_slug), clean_name

        if self._injected_client is not None:
            secret_name = f"clinic-{_sanitize_slug_for_kv(clinic_slug)}-{clean_name}" if clinic_slug else clean_name
            return "injected://keyvault", secret_name

        raise SecretProviderError("Cannot resolve Azure Key Vault URL without clinic_slug or default vault_url.")

    def _get_client(self, vault_url: str) -> _KeyVaultClientLike:
        if self._injected_client is not None:
            return self._injected_client
        if vault_url in self._clients_by_url:
            return self._clients_by_url[vault_url]
        if self._client_factory is not None:
            c = self._client_factory(vault_url)
            self._clients_by_url[vault_url] = c
            return c
        try:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.secrets import SecretClient
        except ImportError as exc:
            raise SecretProviderError(
                "Azure Key Vault SDK not installed (install optional extra 'azure': azure-keyvault-secrets, azure-identity)."
            ) from exc
        c = SecretClient(vault_url=vault_url, credential=DefaultAzureCredential())
        self._clients_by_url[vault_url] = c
        return c

    def get_secret(self, name: str, *, clinic_slug: str | None = None) -> str:
        vault_url, secret_name = self._resolve_vault_and_secret_name(name, clinic_slug)
        cache_key = (vault_url, secret_name)
        now = time.monotonic()
        if self._cache_ttl > 0:
            with self._lock:
                cached = self._cache.get(cache_key)
            if cached is not None and now < cached[1]:
                return cached[0]

        client = self._get_client(vault_url)
        try:
            secret = client.get_secret(secret_name)
        except Exception as exc:
            raise SecretProviderError(f"Key Vault secret retrieval failed for '{secret_name}': {type(exc).__name__}") from exc

        val = (getattr(secret, "value", None) or "").strip()
        if not val:
            raise SecretProviderError(f"Key Vault secret '{secret_name}' is empty.")

        if self._cache_ttl > 0:
            with self._lock:
                self._cache[cache_key] = (val, time.monotonic() + self._cache_ttl)
        return val

    def _get_or_create_job_secret(
        self,
        logical_name: str,
        *,
        clinic_slug: str | None = None,
        create_if_missing: bool = True,
        conn: Any | None = None,
    ) -> str:
        """Retrieve a per-job Key Vault secret; create it on confirmed 404 unless soft-deleted/purged.

        Serializes check-then-create across threads and processes (process-local lock + PostgreSQL
        advisory lock when available) so concurrent creators never overwrite each other.
        """
        vault_url, secret_name = self._resolve_vault_and_secret_name(logical_name, clinic_slug)
        cache_key = (vault_url, secret_name)
        now = time.monotonic()
        with self._lock:
            if cache_key in self._purged_secrets:
                raise SecretProviderError(f"staging_job_key_purged:{secret_name}")
            if self._cache_ttl > 0:
                cached = self._cache.get(cache_key)
                if cached is not None and now < cached[1]:
                    return cached[0]

        client = self._get_client(vault_url)

        def _check_not_soft_deleted() -> None:
            get_deleted = getattr(client, "get_deleted_secret", None)
            if callable(get_deleted):
                try:
                    get_deleted(secret_name)
                except Exception as del_exc:
                    if not _is_secret_not_found_error(del_exc):
                        raise SecretProviderError(
                            f"Key Vault deleted-secret check failed for '{secret_name}': {type(del_exc).__name__}"
                        ) from del_exc
                else:
                    raise SecretProviderError(f"staging_job_key_soft_deleted:{secret_name}")

        try:
            secret = client.get_secret(secret_name)
        except Exception as exc:
            if not _is_secret_not_found_error(exc):
                raise SecretProviderError(
                    f"Key Vault secret retrieval failed for '{secret_name}': {type(exc).__name__}"
                ) from exc

            if not create_if_missing:
                _check_not_soft_deleted()
                raise SecretProviderError(f"staging_job_key_not_found:{secret_name}") from exc

            with _secret_creation_lock(vault_url, secret_name, conn=conn):
                with self._lock:
                    if cache_key in self._purged_secrets:
                        raise SecretProviderError(f"staging_job_key_purged:{secret_name}")
                    if self._cache_ttl > 0:
                        cached = self._cache.get(cache_key)
                        if cached is not None and time.monotonic() < cached[1]:
                            return cached[0]

                # Re-check existence after acquiring lock so concurrent threads/processes converge on one key.
                try:
                    secret = client.get_secret(secret_name)
                except Exception as retry_exc:
                    if not _is_secret_not_found_error(retry_exc):
                        raise SecretProviderError(
                            f"Key Vault secret retrieval failed for '{secret_name}': {type(retry_exc).__name__}"
                        ) from retry_exc

                    _check_not_soft_deleted()

                    set_secret = getattr(client, "set_secret", None)
                    if not callable(set_secret):
                        raise SecretProviderError("key_vault_client_missing_set_secret") from retry_exc

                    new_key_material = base64.b64encode(py_secrets.token_bytes(32)).decode("ascii")
                    try:
                        set_secret(secret_name, new_key_material)
                    except Exception as set_exc:
                        raise SecretProviderError(
                            f"Key Vault secret creation failed for '{secret_name}': {type(set_exc).__name__}"
                        ) from set_exc

                    try:
                        secret = client.get_secret(secret_name)
                    except Exception as read_exc:
                        raise SecretProviderError(
                            f"Key Vault secret re-read failed for '{secret_name}': {type(read_exc).__name__}"
                        ) from read_exc

        val = (getattr(secret, "value", None) or "").strip()
        if not val:
            raise SecretProviderError(f"Key Vault secret '{secret_name}' is empty.")

        if self._cache_ttl > 0:
            with self._lock:
                self._cache[cache_key] = (val, time.monotonic() + self._cache_ttl)
        return val

    def get_staging_encryption_keys(
        self,
        clinic_slug: str | None = None,
        *,
        job_id: UUID | str | None = None,
        create_if_missing: bool = True,
    ) -> tuple[str, str]:
        """Return staging-scoped keys in Azure Key Vault, auto-creating per-job keys on confirmed 404.

        When job_id is None, preserves existing clinic-level staging secret lookup.
        When job_id is set, stores both per-job field-encryption and blind-index secrets so Stage 6
        delete_and_purge_staging_key and verify_staging_key_purged cover every created secret.
        """
        job_id_str = str(job_id).strip() if job_id is not None and str(job_id).strip() else None
        if not job_id_str:
            return super().get_staging_encryption_keys(clinic_slug=clinic_slug, job_id=None)

        enc_name, blind_name = staging_secret_names(job_id_str)
        enc = self._get_or_create_job_secret(
            enc_name, clinic_slug=clinic_slug, create_if_missing=create_if_missing
        )
        blind = self._get_or_create_job_secret(
            blind_name, clinic_slug=clinic_slug, create_if_missing=create_if_missing
        )

        # Fail closed if the per-job staging key matches the clinic's live enclave key.
        try:
            enclave_enc = self.get_secret("field-encryption-key", clinic_slug=clinic_slug)
        except SecretProviderError:
            enclave_enc = None
        if enclave_enc is not None and hmac.compare_digest(enc.strip(), enclave_enc.strip()):
            raise SecretProviderError("staging_and_enclave_encryption_keys_must_be_distinct")

        try:
            enclave_blind = self.get_secret("blind-index-key", clinic_slug=clinic_slug)
        except SecretProviderError:
            enclave_blind = None
        if enclave_blind is not None and hmac.compare_digest(blind.strip(), enclave_blind.strip()):
            raise SecretProviderError("staging_and_enclave_blind_keys_must_be_distinct")

        return enc, blind

    def invalidate(self, name: str | None = None, *, clinic_slug: str | None = None) -> None:
        if name is None:
            with self._lock:
                self._cache.clear()
            return
        vault_url, secret_name = self._resolve_vault_and_secret_name(name, clinic_slug)
        with self._lock:
            self._cache.pop((vault_url, secret_name), None)

    def delete_and_purge_staging_key(
        self, clinic_slug: str | None = None, *, job_id: UUID | str | None = None
    ) -> dict[str, Any]:
        """Request soft-delete + permanent purge of a per-job staging key in Azure Key Vault.

        Strictly targets only the job-scoped secret names so concurrent or other jobs for
        the same clinic and live enclave clinic keys are never impacted.
        """
        if job_id is None or not str(job_id).strip():
            raise SecretProviderError("job_id_required_for_staging_key_purge")
        job_id_str = str(job_id).strip()
        enc_name, blind_name = staging_secret_names(job_id_str)
        self.invalidate_staging_keys(clinic_slug=clinic_slug, job_id=job_id_str)

        purged_secret_names: list[str] = []
        for logical_name in (enc_name, blind_name):
            vault_url, secret_name = self._resolve_vault_and_secret_name(logical_name, clinic_slug)
            client = self._get_client(vault_url)

            begin_delete = getattr(client, "begin_delete_secret", None)
            if not callable(begin_delete):
                raise SecretProviderError("key_vault_client_missing_begin_delete_secret")
            try:
                poller = begin_delete(secret_name)
                if hasattr(poller, "wait") and callable(poller.wait):
                    poller.wait()
                elif hasattr(poller, "result") and callable(poller.result):
                    poller.result()
            except Exception as exc:
                if not _is_secret_not_found_error(exc):
                    raise SecretProviderError(
                        f"key_vault_delete_failed:{type(exc).__name__}"
                    ) from exc

            purge_fn = getattr(client, "purge_deleted_secret", None)
            if not callable(purge_fn):
                raise SecretProviderError("key_vault_client_missing_purge_deleted_secret")
            try:
                purge_fn(secret_name)
            except Exception as exc:
                if not _is_secret_not_found_error(exc):
                    raise SecretProviderError(
                        f"key_vault_purge_failed:{type(exc).__name__}"
                    ) from exc
            purged_secret_names.append(secret_name)
            with self._lock:
                self._purged_secrets.add((vault_url, secret_name))

        return {
            "requested": True,
            "backend": "azure_key_vault",
            "secret_names": purged_secret_names,
        }

    def verify_staging_key_purged(
        self,
        clinic_slug: str | None = None,
        *,
        job_id: UUID | str | None = None,
        max_attempts: int = 5,
        poll_interval_seconds: float = 0.05,
    ) -> tuple[bool, str | None]:
        """Poll Azure Key Vault to verify the per-job staging key is neither active nor soft-deleted.

        Fails closed on any non-404 error or if the secret remains retrievable/recoverable after
        all polling attempts.
        """
        if job_id is None or not str(job_id).strip():
            return (False, "job_id_required_for_staging_key_purge")
        job_id_str = str(job_id).strip()
        enc_name, blind_name = staging_secret_names(job_id_str)
        self.invalidate_staging_keys(clinic_slug=clinic_slug, job_id=job_id_str)

        attempts = max(1, int(max_attempts))
        last_reason: str | None = None
        for attempt in range(attempts):
            pending_reason: str | None = None
            for logical_name in (enc_name, blind_name):
                vault_url, secret_name = self._resolve_vault_and_secret_name(logical_name, clinic_slug)
                client = self._get_client(vault_url)

                # 1. Confirm secret is no longer active
                try:
                    client.get_secret(secret_name)
                    pending_reason = "key_still_active"
                    break
                except Exception as exc:
                    if not _is_secret_not_found_error(exc):
                        return (False, f"key_purge_verification_error:{type(exc).__name__}")

                # 2. Confirm secret is no longer recoverable in soft-delete state
                get_deleted = getattr(client, "get_deleted_secret", None)
                if callable(get_deleted):
                    try:
                        get_deleted(secret_name)
                        pending_reason = "key_still_recoverable_in_soft_delete"
                        break
                    except Exception as exc:
                        if not _is_secret_not_found_error(exc):
                            return (False, f"key_purge_verification_error:{type(exc).__name__}")

            if pending_reason is None:
                return (True, None)
            last_reason = pending_reason
            if attempt < attempts - 1 and poll_interval_seconds > 0:
                time.sleep(poll_interval_seconds)

        return (False, last_reason or "key_purge_unverified")


@lru_cache(maxsize=1)
def get_secret_provider() -> KeyVaultSecretProvider:
    settings = get_settings()
    if settings.secret_provider_backend == "azure_key_vault":
        return AzureKeyVaultSecretProvider(
            vault_url=settings.azure_key_vault_url or None,
            vault_url_template=settings.azure_key_vault_url_template or None,
            platform_slug=settings.azure_key_vault_platform_slug,
        )
    if settings.app_env != "local":
        raise SecretProviderError("Refusing to use local_env secret provider outside APP_ENV=local.")
    return LocalEnvSecretProvider()


def reset_secret_provider_cache() -> None:
    get_secret_provider.cache_clear()
