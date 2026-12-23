"""Application configuration with fail-closed checks for non-local environments."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

LOCAL_DEFAULT_ENC_KEY = "bG9jYWxfZGV2X2ZpZWxkX2VuY3J5cHRpb25fa2V5XzM="
LOCAL_DEFAULT_BLIND_KEY = "bG9jYWxfZGV2X2JsaW5kX2luZGV4X2tleV8zMl9ieXQ="
LOCAL_DEFAULT_AUTH_SECRET = "local-dev-auth-secret-change-in-prod"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: Literal["local", "staging", "production"] = Field(default="local", alias="APP_ENV")
    staging_database_url: str = Field(
        default="postgresql://migration_user:migration_local_password@localhost:5433/migration_staging",
        alias="STAGING_DATABASE_URL",
    )
    enclave_database_url: str = Field(
        default="postgresql://enclave_user:enclave_local_password@localhost:5434/clinic_enclave",
        alias="ENCLAVE_DATABASE_URL",
    )
    azure_storage_connection_string: str = Field(
        default=(
            "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;"
            "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;"
            "BlobEndpoint=http://localhost:10000/devstoreaccount1;"
        ),
        alias="AZURE_STORAGE_CONNECTION_STRING",
    )
    storage_backend: Literal["azure", "local_fs"] = Field(default="azure", alias="STORAGE_BACKEND")
    local_storage_dir: str = Field(default="/tmp/one_click_migration_blobs", alias="LOCAL_STORAGE_DIR")
    scratch_dir: str = Field(default="/tmp/one_click_migration_scratch", alias="SCRATCH_DIR")
    staging_container: str = Field(default="migration-staging", alias="STAGING_CONTAINER")
    enclave_container: str = Field(default="clinic-enclave", alias="ENCLAVE_CONTAINER")

    # Auth hardening settings
    max_failed_login_attempts: int = Field(default=5, alias="MAX_FAILED_LOGIN_ATTEMPTS")
    login_lockout_seconds: int = Field(default=900, alias="LOGIN_LOCKOUT_SECONDS")
    session_idle_timeout_seconds: int = Field(default=1800, alias="SESSION_IDLE_TIMEOUT_SECONDS")
    min_password_length: int = Field(default=12, alias="MIN_PASSWORD_LENGTH")

    field_encryption_key: str = Field(default=LOCAL_DEFAULT_ENC_KEY, alias="FIELD_ENCRYPTION_KEY")
    blind_index_key: str = Field(default=LOCAL_DEFAULT_BLIND_KEY, alias="BLIND_INDEX_KEY")
    staging_field_encryption_key: str = Field(default="", alias="STAGING_FIELD_ENCRYPTION_KEY")
    staging_blind_index_key: str = Field(default="", alias="STAGING_BLIND_INDEX_KEY")
    auth_secret_key: str = Field(default=LOCAL_DEFAULT_AUTH_SECRET, alias="AUTH_SECRET_KEY")

    malware_scanner_backend: Literal["stub_local", "clamav", "defender"] = Field(
        default="stub_local", alias="MALWARE_SCANNER_BACKEND"
    )
    clamav_host: str = Field(default="clamav", alias="CLAMAV_HOST")
    clamav_port: int = Field(default=3310, alias="CLAMAV_PORT")
    clamav_timeout_seconds: float = Field(default=120.0, alias="CLAMAV_TIMEOUT_SECONDS")

    secret_provider_backend: Literal["local_env", "azure_key_vault"] = Field(
        default="local_env", alias="SECRET_PROVIDER_BACKEND"
    )
    azure_key_vault_url: str = Field(default="", alias="AZURE_KEY_VAULT_URL")
    azure_key_vault_url_template: str = Field(default="", alias="AZURE_KEY_VAULT_URL_TEMPLATE")
    azure_key_vault_platform_slug: str = Field(
        default="platform", alias="AZURE_KEY_VAULT_PLATFORM_SLUG"
    )

    # Zip / attachment safety limits
    max_upload_bytes: int = Field(default=5 * 1024 * 1024 * 1024, alias="MAX_UPLOAD_BYTES")
    max_zip_entries: int = Field(default=50_000, alias="MAX_ZIP_ENTRIES")
    max_zip_ratio: float = Field(default=100.0, alias="MAX_ZIP_RATIO")
    max_zip_nesting_depth: int = Field(default=3, alias="MAX_ZIP_NESTING_DEPTH")
    max_extracted_bytes: int = Field(default=10 * 1024 * 1024 * 1024, alias="MAX_EXTRACTED_BYTES")
    max_single_attachment_bytes: int = Field(
        default=100 * 1024 * 1024, alias="MAX_SINGLE_ATTACHMENT_BYTES"
    )
    cutover_batch_size: int = Field(default=50, alias="CUTOVER_BATCH_SIZE")
    auto_accept_window_days: int = Field(default=14, alias="AUTO_ACCEPT_WINDOW_DAYS")

    # Path to official OntarioMD XSDs
    schemas_dir: Path = Field(
        default_factory=lambda: Path(__file__).resolve().parent.parent / "schemas" / "ontariomd"
    )

    @model_validator(mode="after")
    def enforce_fail_closed_outside_local(self) -> "Settings":
        """BUILD_SPEC Section 8: refuse to start outside local mode with stub scanner or local keys."""
        if (
            self.staging_field_encryption_key
            and self.staging_field_encryption_key.strip() == self.field_encryption_key.strip()
        ):
            raise ValueError(
                "STAGING_FIELD_ENCRYPTION_KEY must be distinct from FIELD_ENCRYPTION_KEY."
            )
        if (
            self.staging_blind_index_key
            and self.staging_blind_index_key.strip() == self.blind_index_key.strip()
        ):
            raise ValueError(
                "STAGING_BLIND_INDEX_KEY must be distinct from BLIND_INDEX_KEY."
            )
        if self.app_env != "local":
            if self.malware_scanner_backend == "stub_local":
                raise ValueError(
                    "Refusing to start outside local mode with stub_local malware scanner."
                )
            if self.storage_backend == "local_fs":
                raise ValueError(
                    "Refusing to start outside local mode with local_fs storage backend."
                )
            if self.secret_provider_backend == "local_env":
                if self.field_encryption_key == LOCAL_DEFAULT_ENC_KEY:
                    raise ValueError(
                        "Refusing to start outside local mode with local_env secret provider and default local FIELD_ENCRYPTION_KEY."
                    )
                if self.blind_index_key == LOCAL_DEFAULT_BLIND_KEY:
                    raise ValueError(
                        "Refusing to start outside local mode with local_env secret provider and default local BLIND_INDEX_KEY."
                    )
                if self.auth_secret_key == LOCAL_DEFAULT_AUTH_SECRET:
                    raise ValueError(
                        "Refusing to start outside local mode with local_env secret provider and default local AUTH_SECRET_KEY."
                    )
                raise ValueError(
                    "Refusing to start outside local mode with local_env secret provider; configure azure_key_vault."
                )

            if self.secret_provider_backend == "azure_key_vault":
                kv_url = self.azure_key_vault_url.strip()
                kv_tpl = self.azure_key_vault_url_template.strip()
                if not kv_url and not kv_tpl:
                    raise ValueError(
                        "Refusing to start outside local mode without an https:// AZURE_KEY_VAULT_URL or AZURE_KEY_VAULT_URL_TEMPLATE."
                    )
                if kv_url and (
                    not kv_url.lower().startswith("https://")
                    or ".vault.azure." not in kv_url.lower()
                ):
                    raise ValueError(
                        "Refusing to start outside local mode with invalid AZURE_KEY_VAULT_URL (must be https://*.vault.azure.*)."
                    )
                if kv_tpl and (
                    not kv_tpl.lower().startswith("https://")
                    or ".vault.azure." not in kv_tpl.lower()
                ):
                    raise ValueError(
                        "Refusing to start outside local mode with invalid AZURE_KEY_VAULT_URL_TEMPLATE (must be https://*.vault.azure.*)."
                    )
                if kv_tpl and not kv_url and "{clinic_slug}" in kv_tpl and not self.azure_key_vault_platform_slug.strip():
                    raise ValueError(
                        "Refusing to start outside local mode with AZURE_KEY_VAULT_URL_TEMPLATE and empty AZURE_KEY_VAULT_PLATFORM_SLUG without AZURE_KEY_VAULT_URL."
                    )
                # Note: encryption/blind-index/auth secrets are loaded from Azure Key Vault at runtime,
                # so plaintext env-var keys are intentionally NOT required in azure_key_vault mode.
            if "devstoreaccount1" in self.azure_storage_connection_string:
                raise ValueError(
                    "Refusing to start outside local mode with Azurite default credentials."
                )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
    try:
        from app.core.secrets import reset_secret_provider_cache

        reset_secret_provider_cache()
    except Exception:
        pass
