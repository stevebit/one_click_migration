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
    staging_container: str = Field(default="migration-staging", alias="STAGING_CONTAINER")
    enclave_container: str = Field(default="clinic-enclave", alias="ENCLAVE_CONTAINER")

    field_encryption_key: str = Field(default=LOCAL_DEFAULT_ENC_KEY, alias="FIELD_ENCRYPTION_KEY")
    blind_index_key: str = Field(default=LOCAL_DEFAULT_BLIND_KEY, alias="BLIND_INDEX_KEY")
    auth_secret_key: str = Field(default=LOCAL_DEFAULT_AUTH_SECRET, alias="AUTH_SECRET_KEY")

    malware_scanner_backend: Literal["stub_local", "clamav", "defender"] = Field(
        default="stub_local", alias="MALWARE_SCANNER_BACKEND"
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

    # Path to official OntarioMD XSDs
    schemas_dir: Path = Field(
        default_factory=lambda: Path(__file__).resolve().parent.parent / "schemas" / "ontariomd"
    )

    @model_validator(mode="after")
    def enforce_fail_closed_outside_local(self) -> "Settings":
        """BUILD_SPEC Section 8: refuse to start outside local mode with stub scanner or local keys."""
        if self.app_env != "local":
            if self.malware_scanner_backend == "stub_local":
                raise ValueError(
                    "Refusing to start outside local mode with stub_local malware scanner."
                )
            if self.storage_backend == "local_fs":
                raise ValueError(
                    "Refusing to start outside local mode with local_fs storage backend."
                )
            if self.field_encryption_key == LOCAL_DEFAULT_ENC_KEY:
                raise ValueError(
                    "Refusing to start outside local mode with default local FIELD_ENCRYPTION_KEY."
                )
            if self.blind_index_key == LOCAL_DEFAULT_BLIND_KEY:
                raise ValueError(
                    "Refusing to start outside local mode with default local BLIND_INDEX_KEY."
                )
            if self.auth_secret_key == LOCAL_DEFAULT_AUTH_SECRET:
                raise ValueError(
                    "Refusing to start outside local mode with default local AUTH_SECRET_KEY."
                )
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
