"""Unit tests covering the 13 local-build hardening, routing, auth, secret, and schema items."""

from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.config import reset_settings_cache
from app.core.audit import ALLOWED_DETAIL_KEYS, sanitize_audit_details
from app.core.auth import (
    AuthenticatedUser,
    PasswordPolicyError,
    create_access_token,
    decode_access_token,
    validate_password_policy,
)
from app.core.encryption import FieldEncryptor
from app.core.secrets import (
    AzureKeyVaultSecretProvider,
    LocalEnvSecretProvider,
    SecretProviderError,
    reset_secret_provider_cache,
)
from app.core.upload import (
    ClamAVMalwareScanner,
    SecurityScanError,
    cleanup_job_scratch,
    get_enclave_storage,
    get_job_scratch_dir,
    scan_zip_file,
)
from app.db.session import resolve_enclave_database_url

REPO_ROOT = Path(__file__).resolve().parents[2]


class _FakeKVClient:
    def __init__(self, secrets: dict[str, str]) -> None:
        self._secrets = secrets
        self.calls: list[str] = []

    def get_secret(self, name: str):
        self.calls.append(name)
        if name not in self._secrets:
            raise KeyError(name)
        return SimpleNamespace(value=self._secrets[name])


# --- Item 4: ALLOWED_DETAIL_KEYS audit allowlist ---


def test_item4_allowed_detail_keys_preserves_resolution_and_accept_failed_and_strips_phi():
    raw_details = {
        "resolution": "skip_duplicate",
        "skipped_records": 4,
        "warnings_resolved": 1,
        "email_cleared": True,
        "previous_parse_status": "failed",
        "new_parse_status": "accepted_failed",
        "accepted_failed_count": 1,
        "reason_code": "clinician_accepted_failed_patient",
        # Planted PHI keys that MUST be stripped:
        "patient_name": "Avery Synthetic",
        "health_card_number": "9981234567",
        "notes": "Sensitive clinical note",
    }
    clean = sanitize_audit_details(raw_details)
    for required_key in (
        "resolution",
        "skipped_records",
        "warnings_resolved",
        "email_cleared",
        "previous_parse_status",
        "new_parse_status",
        "accepted_failed_count",
        "reason_code",
    ):
        assert required_key in ALLOWED_DETAIL_KEYS
        assert clean[required_key] == raw_details[required_key]

    assert "patient_name" not in clean
    assert "health_card_number" not in clean
    assert "notes" not in clean


# --- Item 6: KeyVaultSecretProvider wired into FieldEncryptor & auth signing + Azure SDK imports ---


def test_item6_azure_keyvault_sdk_importable_and_wired_into_encryptor_and_auth(monkeypatch):
    import azure.identity
    import azure.keyvault.secrets

    assert hasattr(azure.keyvault.secrets, "SecretClient")
    assert hasattr(azure.identity, "DefaultAzureCredential")

    kv_a = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-test-kv.vault.azure.net",
        client=_FakeKVClient(
            {
                "clinic-alpha-field-encryption-key": "alpha-enc-key-secret-material-32",
                "clinic-alpha-blind-index-key": "alpha-blind-key-secret-material-32",
                "clinic-beta-field-encryption-key": "beta-enc-key-secret-material-32!",
                "clinic-beta-blind-index-key": "beta-blind-key-secret-material-32!",
                "auth-secret-key": "kv-signing-secret-alpha-1234567890",
            }
        ),
    )

    enc_alpha = FieldEncryptor.for_clinic(clinic_slug="alpha", secret_provider=kv_a)
    enc_beta = FieldEncryptor.for_clinic(clinic_slug="beta", secret_provider=kv_a)
    ct_alpha = enc_alpha.encrypt_str("416-555-0199")
    assert enc_alpha.decrypt_str(ct_alpha) == "416-555-0199"
    # Clinic Beta's key cannot decrypt Clinic Alpha's ciphertext
    with pytest.raises(Exception):
        enc_beta.decrypt_str(ct_alpha)
    # Blind indices are isolated per clinic
    assert enc_alpha.health_card_blind_index("9981234567") != enc_beta.health_card_blind_index("9981234567")

    # Auth token signing pulls signing key via KeyVaultSecretProvider
    monkeypatch.setattr("app.core.auth.get_secret_provider", lambda: kv_a)
    user = AuthenticatedUser(
        id=uuid4(),
        clinic_id=uuid4(),
        email="dr.kv@clinic.test",
        full_name="Dr. KeyVault",
        role="clinic_clinician",
    )
    tok = create_access_token(user, ttl_seconds=600)
    payload = decode_access_token(tok)
    assert payload["sub"] == str(user.id)

    # Rotating auth-secret-key in Key Vault invalidates tokens signed with the old key
    kv_rotated = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-test-kv.vault.azure.net",
        client=_FakeKVClient({"auth-secret-key": "kv-signing-secret-rotated-9876543210"}),
    )
    monkeypatch.setattr("app.core.auth.get_secret_provider", lambda: kv_rotated)
    with pytest.raises(HTTPException) as exc_info:
        decode_access_token(tok)
    assert exc_info.value.status_code == 401
    assert exc_info.value.detail == "invalid_token"


# --- Item 9: No hardcoded local passwords in schema SQL & init scripts exist ---


def test_item9_no_hardcoded_passwords_in_schema_sql_and_init_scripts_present():
    staging_sql = (REPO_ROOT / "app/db/schema/staging/001_staging_schema.sql").read_text(encoding="utf-8")
    enclave_sql = (REPO_ROOT / "app/db/schema/target/required_enclave_overlay.sql").read_text(encoding="utf-8")

    forbidden_patterns = [
        r"migration_app_local_password",
        r"enclave_app_local_password",
        r"migration_local_password",
        r"enclave_local_password",
        r"CREATE\s+ROLE\s+.*PASSWORD",
        r"ALTER\s+ROLE\s+.*PASSWORD",
    ]
    for name, content in [("001_staging_schema.sql", staging_sql), ("required_enclave_overlay.sql", enclave_sql)]:
        for pat in forbidden_patterns:
            assert not re.search(pat, content, flags=re.IGNORECASE), f"Hardcoded role/password pattern '{pat}' found in {name}"

    staging_init = REPO_ROOT / "app/db/init/099_init_staging_roles.sh"
    enclave_init = REPO_ROOT / "app/db/init/099_init_enclave_roles.sh"
    assert staging_init.is_file()
    assert enclave_init.is_file()
    assert "MIGRATION_APP_PASSWORD" in staging_init.read_text(encoding="utf-8")
    assert "ENCLAVE_APP_PASSWORD" in enclave_init.read_text(encoding="utf-8")
    assert "NOSUPERUSER NOCREATEDB NOCREATEROLE" in staging_init.read_text(encoding="utf-8")
    assert "NOSUPERUSER NOCREATEDB NOCREATEROLE" in enclave_init.read_text(encoding="utf-8")


# --- Item 10: Per-clinic enclave DB & Blob routing resolution ---


def test_item10_per_clinic_enclave_db_and_blob_routing(monkeypatch):
    # 1. Azure Key Vault provider routes each clinic to its own enclave DB URL and Blob container
    kv = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-routing-kv.vault.azure.net",
        client=_FakeKVClient(
            {
                "clinic-enclave-a-enclave-database-url": "postgresql://enclave_app:pwA@clinic-a-db:5432/enclave_a",
                "clinic-enclave-b-enclave-database-url": "postgresql://enclave_app:pwB@clinic-b-db:5432/enclave_b",
                "clinic-enclave-a-enclave-container": "clinic-a-enclave",
                "clinic-enclave-b-enclave-container": "clinic-b-enclave",
                "clinic-enclave-a-enclave-storage-connection-string": (
                    "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;"
                    "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;"
                    "BlobEndpoint=http://localhost:10000/devstoreaccount1;"
                ),
                "clinic-enclave-b-enclave-storage-connection-string": (
                    "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;"
                    "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;"
                    "BlobEndpoint=http://localhost:10000/devstoreaccount1;"
                ),
            }
        ),
    )

    assert resolve_enclave_database_url("enclave-a", secret_provider=kv).endswith("/enclave_a")
    assert resolve_enclave_database_url("enclave-b", secret_provider=kv).endswith("/enclave_b")
    with pytest.raises(SecretProviderError):
        resolve_enclave_database_url("enclave-unconfigured", secret_provider=kv)

    _, cont_a = get_enclave_storage("enclave-a", secret_provider=kv)
    _, cont_b = get_enclave_storage("enclave-b", secret_provider=kv)
    assert cont_a == "clinic-a-enclave"
    assert cont_b == "clinic-b-enclave"

    # 2. Local env clinic override works for APP_ENV=local
    monkeypatch.setenv("APP_ENV", "local")
    monkeypatch.setenv("CLINIC_ENCLAVE_ALPHA_ENCLAVE_DATABASE_URL", "postgresql://enclave_app:pw@localhost:5434/alpha_db")
    monkeypatch.setenv("CLINIC_ENCLAVE_ALPHA_ENCLAVE_CONTAINER", "alpha-container")
    reset_settings_cache()
    reset_secret_provider_cache()
    try:
        local_provider = LocalEnvSecretProvider()
        assert resolve_enclave_database_url("enclave-alpha", secret_provider=local_provider).endswith("/alpha_db")
        _, local_cont = get_enclave_storage("enclave-alpha", secret_provider=local_provider)
        assert local_cont == "alpha-container"
    finally:
        reset_settings_cache()
        reset_secret_provider_cache()


# --- Item 11: Disk-backed streaming ZIP processing & scratch cleanup ---


def test_item11_disk_backed_zip_scan_cleans_up_scratch_files(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_ENV", "local")
    monkeypatch.setenv("MALWARE_SCANNER_BACKEND", "stub_local")
    monkeypatch.setenv("SCRATCH_DIR", str(tmp_path / "scratch"))
    reset_settings_cache()

    try:
        job_id = uuid4()
        scratch_dir = get_job_scratch_dir(job_id)

        # Clean ZIP
        clean_zip = tmp_path / "clean.zip"
        with zipfile.ZipFile(clean_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("patients/p1.xml", b"<OmdCds><PatientRecord/></OmdCds>")
            zf.writestr("attachments/a1.pdf", b"%PDF-1.4\nSynthetic\n%%EOF")

        summary = scan_zip_file(clean_zip, scratch_dir=scratch_dir)
        assert summary["entry_count"] == 2
        assert list(scratch_dir.iterdir()) == []  # zero leftover member scratch files

        # Zip-slip ZIP fails and leaves zero leftover scratch files
        bad_zip = tmp_path / "slip.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("../escape.txt", b"evil")
        with pytest.raises(SecurityScanError, match="zip_slip"):
            scan_zip_file(bad_zip, scratch_dir=scratch_dir)
        assert list(scratch_dir.iterdir()) == []

        # cleanup_job_scratch removes the job's scratch directory completely
        (scratch_dir / "leftover.tmp").write_bytes(b"temp")
        cleanup_job_scratch(job_id)
        assert not scratch_dir.exists()
    finally:
        reset_settings_cache()


# --- Item 12: Password policy enforcement ---


def test_item12_password_policy_enforcement():
    # Valid strong password passes
    validate_password_policy("StrongClinicPass123!")

    # Too short
    with pytest.raises(PasswordPolicyError, match="password_too_short"):
        validate_password_policy("Short1!a")
    # Missing uppercase
    with pytest.raises(PasswordPolicyError, match="password_requires_uppercase"):
        validate_password_policy("lowercaseonly123!")
    # Missing lowercase
    with pytest.raises(PasswordPolicyError, match="password_requires_lowercase"):
        validate_password_policy("UPPERCASEONLY123!")
    # Missing digit
    with pytest.raises(PasswordPolicyError, match="password_requires_digit"):
        validate_password_policy("NoDigitsHereAtAll!")
    # Missing symbol
    with pytest.raises(PasswordPolicyError, match="password_requires_symbol"):
        validate_password_policy("NoSymbolsHere1234")


# --- Item 7 (fail-closed unit guard): ClamAV unreachable fails closed ---


def test_item7_clamav_fail_closed_when_unreachable(tmp_path):
    scanner = ClamAVMalwareScanner(host="127.0.0.1", port=1, timeout=1.0)
    assert scanner.ping() is False
    with pytest.raises(SecurityScanError, match="malware_scanner_unavailable"):
        scanner.scan_bytes(b"%PDF-1.4\nhello\n%%EOF")

    f = tmp_path / "sample.pdf"
    f.write_bytes(b"%PDF-1.4\nhello\n%%EOF")
    with pytest.raises(SecurityScanError, match="malware_scanner_unavailable"):
        scanner.scan_file(f)
