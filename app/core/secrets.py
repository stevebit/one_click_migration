"""Per-clinic secret provider interface (Azure Key Vault for non-local, local env fallback for local)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import time
from abc import ABC, abstractmethod
from functools import lru_cache
from typing import Any, Protocol

from app.config import get_settings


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


def _derive_domain_separated_key(base_key: str, *, domain: str, scope: str | None = None) -> str:
    """Derive a deterministic 32-byte base64 key cryptographically separate from base_key."""
    seed = hashlib.sha256(base_key.encode("utf-8")).digest()
    msg = f"northstar:migration:{domain}:{(scope or 'default').strip().lower()}".encode("utf-8")
    derived = hmac.new(seed, msg, hashlib.sha256).digest()
    return base64.b64encode(derived).decode("ascii")


class KeyVaultSecretProvider(ABC):
    """Abstract secret provider supporting clinic-scoped Key Vault secrets."""

    @abstractmethod
    def get_secret(self, name: str, *, clinic_slug: str | None = None) -> str:
        """Retrieve a required secret by logical name. Must fail-closed if missing."""

    def get_clinic_encryption_keys(self, clinic_slug: str | None = None) -> tuple[str, str]:
        """Return enclave (field_encryption_key, blind_index_key) scoped to the clinic."""
        enc = self.get_secret("field-encryption-key", clinic_slug=clinic_slug)
        blind = self.get_secret("blind-index-key", clinic_slug=clinic_slug)
        return enc, blind

    def get_staging_encryption_keys(
        self, clinic_slug: str | None = None, *, job_id: str | None = None
    ) -> tuple[str, str]:
        """Return staging-scoped (staging_field_encryption_key, staging_blind_index_key).

        Strictly separate from the clinic's live enclave key so Stage 6 cryptographic erasure of
        the staging key never affects live enclave data.
        """
        enc = self.get_secret("staging-field-encryption-key", clinic_slug=clinic_slug)
        try:
            blind = self.get_secret("staging-blind-index-key", clinic_slug=clinic_slug)
        except SecretProviderError:
            blind = _derive_domain_separated_key(enc, domain="staging-blind:v1", scope=clinic_slug)
        if job_id:
            # Optional job-level subkey derivation when explicitly requested
            enc = _derive_domain_separated_key(enc, domain="staging-job-enc:v1", scope=f"{clinic_slug or 'default'}:{job_id}")
        return enc, blind

    def invalidate_staging_keys(self, clinic_slug: str | None = None) -> None:
        """Invalidate cached staging-scoped keys only, leaving enclave clinic keys untouched."""
        self.invalidate("staging-field-encryption-key", clinic_slug=clinic_slug)
        self.invalidate("staging-blind-index-key", clinic_slug=clinic_slug)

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

    Strictly forbidden outside APP_ENV=local (fail-closed).
    """

    def __init__(self) -> None:
        settings = get_settings()
        if settings.app_env != "local":
            raise SecretProviderError("LocalEnvSecretProvider is forbidden outside APP_ENV=local.")
        self._settings = settings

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
        self, clinic_slug: str | None = None, *, job_id: str | None = None
    ) -> tuple[str, str]:
        """Return a local staging-scoped key pair guaranteed distinct from the enclave clinic key.

        Uses STAGING_FIELD_ENCRYPTION_KEY / CLINIC_<SLUG>_STAGING_FIELD_ENCRYPTION_KEY when set,
        otherwise derives a domain-separated local staging key so local dev works out of the box.
        """
        settings = get_settings()
        if settings.app_env != "local":
            raise SecretProviderError("LocalEnvSecretProvider is forbidden outside APP_ENV=local.")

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

        if job_id:
            staging_enc = _derive_domain_separated_key(
                staging_enc, domain="staging-job-enc:v1", scope=f"{clinic_slug or 'default'}:{job_id}"
            )
        return staging_enc, staging_blind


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
        if self._cache_ttl > 0 and cache_key in self._cache:
            val, exp = self._cache[cache_key]
            if now < exp:
                return val

        client = self._get_client(vault_url)
        try:
            secret = client.get_secret(secret_name)
        except Exception as exc:
            raise SecretProviderError(f"Key Vault secret retrieval failed for '{secret_name}': {type(exc).__name__}") from exc

        val = (getattr(secret, "value", None) or "").strip()
        if not val:
            raise SecretProviderError(f"Key Vault secret '{secret_name}' is empty.")

        if self._cache_ttl > 0:
            self._cache[cache_key] = (val, now + self._cache_ttl)
        return val

    def invalidate(self, name: str | None = None, *, clinic_slug: str | None = None) -> None:
        if name is None:
            self._cache.clear()
            return
        vault_url, secret_name = self._resolve_vault_and_secret_name(name, clinic_slug)
        self._cache.pop((vault_url, secret_name), None)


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
