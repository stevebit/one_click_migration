"""Unit tests for Pre-Pilot Security Hardening: KeyVaultSecretProvider & ClamAV clamd scanner."""

from __future__ import annotations

import io
import socket
import socketserver
import struct
import threading
import zipfile
from types import SimpleNamespace

import pytest

from app.config import Settings, reset_settings_cache
from app.core.encryption import FieldEncryptor
from app.core.secrets import (
    AzureKeyVaultSecretProvider,
    LocalEnvSecretProvider,
    SecretProviderError,
    reset_secret_provider_cache,
)
from app.core.upload import (
    EICAR_SIGNATURE,
    ClamAVMalwareScanner,
    SecurityScanError,
    scan_uploaded_file,
    scan_zip_bytes,
)


class _FakeKVClient:
    def __init__(self, secrets: dict[str, str]) -> None:
        self._secrets = secrets
        self.calls: list[str] = []

    def get_secret(self, name: str):
        self.calls.append(name)
        if name not in self._secrets:
            raise KeyError(name)
        return SimpleNamespace(value=self._secrets[name])


def test_local_env_secret_provider_clinic_override_and_fallback(monkeypatch):
    monkeypatch.setenv("APP_ENV", "local")
    monkeypatch.setenv("CLINIC_MAPLE_HEALTH_FIELD_ENCRYPTION_KEY", "clinic-maple-custom-key-32-bytes!!")
    reset_settings_cache()
    reset_secret_provider_cache()

    provider = LocalEnvSecretProvider()
    assert provider.get_secret("field-encryption-key", clinic_slug="maple-health") == "clinic-maple-custom-key-32-bytes!!"
    # Unconfigured clinic falls back to local default
    enc, blind = provider.get_clinic_encryption_keys(clinic_slug="other-clinic")
    assert enc and blind


def test_azure_key_vault_secret_provider_per_clinic_vault_and_prefix_and_fail_closed():
    # 1. Per-clinic secret prefix on shared vault URL
    fake = _FakeKVClient(
        {
            "clinic-maple-field-encryption-key": "kv-maple-enc-key",
            "clinic-maple-blind-index-key": "kv-maple-blind-key",
            "auth-secret-key": "kv-global-auth-secret",
        }
    )
    kv = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-mig-kv.vault.azure.net",
        client=fake,
        cache_ttl_seconds=60,
    )
    enc = FieldEncryptor.for_clinic(clinic_slug="maple", secret_provider=kv)
    ct = enc.encrypt_str("416-555-9999")
    assert enc.decrypt_str(ct) == "416-555-9999"
    assert kv.get_auth_secret_key() == "kv-global-auth-secret"

    # Cache hit avoids duplicate KV call until invalidated
    calls_before = len(fake.calls)
    assert kv.get_secret("field-encryption-key", clinic_slug="maple") == "kv-maple-enc-key"
    assert len(fake.calls) == calls_before
    kv.invalidate("field-encryption-key", clinic_slug="maple")
    assert kv.get_secret("field-encryption-key", clinic_slug="maple") == "kv-maple-enc-key"
    assert len(fake.calls) == calls_before + 1

    # 2. Per-clinic dedicated Key Vault URL template
    seen_urls: list[str] = []

    def _factory(url: str):
        seen_urls.append(url)
        return _FakeKVClient({"field-encryption-key": f"key-for-{url}", "blind-index-key": "blind-key"})

    kv_tpl = AzureKeyVaultSecretProvider(
        vault_url_template="https://kv-{clinic_slug}.vault.azure.net",
        client_factory=_factory,
    )
    k1, _ = kv_tpl.get_clinic_encryption_keys(clinic_slug="ottawa-clinic")
    assert seen_urls == ["https://kv-ottawa-clinic.vault.azure.net"]
    assert "kv-ottawa-clinic" in k1

    # 3. Fail-closed validations
    with pytest.raises(SecretProviderError):
        AzureKeyVaultSecretProvider(vault_url="http://insecure.vault.azure.net")
    with pytest.raises(SecretProviderError):
        AzureKeyVaultSecretProvider(vault_url="https://not-a-keyvault.example.com")
    with pytest.raises(SecretProviderError):
        kv.get_secret("nonexistent-secret", clinic_slug="maple")


def test_settings_fail_closed_outside_local_requires_key_vault_and_non_stub_scanner():
    with pytest.raises(ValueError, match="local_env"):
        Settings(
            APP_ENV="staging",
            MALWARE_SCANNER_BACKEND="clamav",
            STORAGE_BACKEND="azure",
            SECRET_PROVIDER_BACKEND="local_env",
            FIELD_ENCRYPTION_KEY="prod-enc-key-value",
            BLIND_INDEX_KEY="prod-blind-key-value",
            AUTH_SECRET_KEY="prod-auth-secret-value",
            AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey=abc==",
        )

    with pytest.raises(ValueError, match="AZURE_KEY_VAULT_URL"):
        Settings(
            APP_ENV="production",
            MALWARE_SCANNER_BACKEND="clamav",
            STORAGE_BACKEND="azure",
            SECRET_PROVIDER_BACKEND="azure_key_vault",
            AZURE_KEY_VAULT_URL="",
            FIELD_ENCRYPTION_KEY="prod-enc-key-value",
            BLIND_INDEX_KEY="prod-blind-key-value",
            AUTH_SECRET_KEY="prod-auth-secret-value",
            AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey=abc==",
        )

    # Valid non-local configuration passes
    ok_settings = Settings(
        APP_ENV="production",
        MALWARE_SCANNER_BACKEND="clamav",
        STORAGE_BACKEND="azure",
        SECRET_PROVIDER_BACKEND="azure_key_vault",
        AZURE_KEY_VAULT_URL="https://northstar-prod-kv.vault.azure.net",
        FIELD_ENCRYPTION_KEY="prod-enc-key-value",
        BLIND_INDEX_KEY="prod-blind-key-value",
        AUTH_SECRET_KEY="prod-auth-secret-value",
        AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey=abc==",
    )
    assert ok_settings.secret_provider_backend == "azure_key_vault"


class _ClamdMockHandler(socketserver.BaseRequestHandler):
    """Minimal TCP server speaking the exact ClamAV clamd zPING / zINSTREAM wire protocol."""

    def handle(self) -> None:
        cmd = bytearray()
        while True:
            b = self.request.recv(1)
            if not b or b == b"\x00":
                break
            cmd.extend(b)
        if cmd == b"zPING":
            self.request.sendall(b"PONG\x00")
            return
        if cmd == b"zINSTREAM":
            payload = bytearray()
            while True:
                hdr = self._recv_exact(4)
                if not hdr:
                    break
                (chunk_len,) = struct.unpack("!I", hdr)
                if chunk_len == 0:
                    break
                payload.extend(self._recv_exact(chunk_len))
            if EICAR_SIGNATURE in payload:
                self.request.sendall(b"stream: Win.Test.EICAR_HDB-1 FOUND\x00")
            else:
                self.request.sendall(b"stream: OK\x00")

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.request.recv(n - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)


def _start_mock_clamd():
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _ClamdMockHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def test_clamav_scanner_eicar_clean_and_fail_closed_when_unreachable(monkeypatch):
    server, port = _start_mock_clamd()
    try:
        scanner = ClamAVMalwareScanner(host="127.0.0.1", port=port, timeout=5.0)
        assert scanner.ping() is True
        assert scanner.scan_bytes(b"%PDF-1.4\nClean synthetic document\n%%EOF") == (True, None)

        clean, reason = scanner.scan_bytes(EICAR_SIGNATURE)
        assert clean is False
        assert reason == "malware_detected:Win.Test.EICAR_HDB-1"

        # Wire via Settings -> scan_uploaded_file & scan_zip_bytes
        monkeypatch.setenv("APP_ENV", "local")
        monkeypatch.setenv("MALWARE_SCANNER_BACKEND", "clamav")
        monkeypatch.setenv("CLAMAV_HOST", "127.0.0.1")
        monkeypatch.setenv("CLAMAV_PORT", str(port))
        reset_settings_cache()

        clean_zip = io.BytesIO()
        with zipfile.ZipFile(clean_zip, "w") as zf:
            zf.writestr("patient.xml", b"<OmdCds><PatientRecord/></OmdCds>")
        assert scan_uploaded_file("clean.zip", "cds_zip", clean_zip.getvalue())["entry_count"] == 1

        infected_zip = io.BytesIO()
        with zipfile.ZipFile(infected_zip, "w") as zf:
            zf.writestr("eicar.txt", EICAR_SIGNATURE)
        with pytest.raises(SecurityScanError, match="malware_detected:Win.Test.EICAR_HDB-1"):
            scan_zip_bytes(infected_zip.getvalue())
    finally:
        server.shutdown()
        server.server_close()

    # Now clamd is stopped -> MUST fail closed (never treat unreachable scanner as clean!)
    closed_scanner = ClamAVMalwareScanner(host="127.0.0.1", port=port, timeout=2.0)
    assert closed_scanner.ping() is False
    with pytest.raises(SecurityScanError, match="malware_scanner_unavailable"):
        closed_scanner.scan_bytes(b"any payload")

    # Also verify fail-closed in production Settings when scanner is unreachable
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("MALWARE_SCANNER_BACKEND", "clamav")
    monkeypatch.setenv("STORAGE_BACKEND", "azure")
    monkeypatch.setenv("SECRET_PROVIDER_BACKEND", "azure_key_vault")
    monkeypatch.setenv("AZURE_KEY_VAULT_URL", "https://northstar-prod-kv.vault.azure.net")
    monkeypatch.setenv("FIELD_ENCRYPTION_KEY", "prod-enc-key-value")
    monkeypatch.setenv("BLIND_INDEX_KEY", "prod-blind-key-value")
    monkeypatch.setenv("AUTH_SECRET_KEY", "prod-auth-secret-value")
    monkeypatch.setenv(
        "AZURE_STORAGE_CONNECTION_STRING",
        "DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey=abc==",
    )
    monkeypatch.setenv("CLAMAV_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMAV_PORT", str(port))
    reset_settings_cache()
    try:
        with pytest.raises(SecurityScanError, match="malware_scanner_unavailable"):
            scan_uploaded_file("clean.xml", "cds_zip", b"<OmdCds/>")
    finally:
        reset_settings_cache()
