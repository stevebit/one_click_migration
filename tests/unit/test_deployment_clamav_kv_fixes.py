"""Targeted regression tests for Deployment, ClamAV >256 MB & Non-Local Key Vault Fixes (Bug 9)."""

from __future__ import annotations

import io
import re
import socket
import socketserver
import struct
import threading
import zipfile
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.config import (
    LOCAL_DEFAULT_AUTH_SECRET,
    LOCAL_DEFAULT_BLIND_KEY,
    LOCAL_DEFAULT_ENC_KEY,
    Settings,
    reset_settings_cache,
)
from app.core.auth import AuthenticatedUser, create_access_token, decode_access_token
from app.core.secrets import (
    AzureKeyVaultSecretProvider,
    SecretProviderError,
    get_secret_provider,
    reset_secret_provider_cache,
)
from app.core.upload import (
    EICAR_SIGNATURE,
    ClamAVMalwareScanner,
    MalwareScanner,
    SecurityScanError,
    scan_uploaded_file_path,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _FakeKVClient:
    def __init__(self, secrets: dict[str, str]) -> None:
        self._secrets = secrets
        self.calls: list[str] = []

    def get_secret(self, name: str):
        self.calls.append(name)
        if name not in self._secrets:
            raise KeyError(name)
        return SimpleNamespace(value=self._secrets[name])


def _start_custom_clamd(mode: str, *, max_stream_bytes: int = 128 * 1024):
    """Start a local TCP server emulating clamd wire protocol for specific failure/success modes."""

    class _Handler(socketserver.BaseRequestHandler):
        def _recv_exact(self, n: int) -> bytes:
            buf = bytearray()
            while len(buf) < n:
                chunk = self.request.recv(n - len(buf))
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf)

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

            if cmd != b"zINSTREAM":
                self.request.sendall(b"UNKNOWN COMMAND\x00")
                return

            if mode == "drop_empty":
                # Simulate clamd crashing mid-connection with zero response bytes
                return

            payload = bytearray()
            while True:
                hdr = self._recv_exact(4)
                if len(hdr) < 4:
                    return
                (chunk_len,) = struct.unpack("!I", hdr)
                if chunk_len == 0:
                    break
                data = self._recv_exact(chunk_len)
                payload.extend(data)
                if mode == "instream_limit" and len(payload) > max_stream_bytes:
                    # Match real clamd behavior: immediately reply with size-limit error & close
                    self.request.sendall(b"INSTREAM size limit exceeded. ERROR\x00")
                    return

            if mode == "max_file_size":
                self.request.sendall(b"stream: MaxFileSize exceeded ERROR\x00")
                return
            if mode == "max_scan_size":
                self.request.sendall(b"stream: MaxScanSize exceeded ERROR\x00")
                return
            if mode == "generic_error":
                self.request.sendall(b"stream: Can't allocate memory ERROR\x00")
                return

            if EICAR_SIGNATURE in payload:
                self.request.sendall(b"stream: Win.Test.EICAR_HDB-1 FOUND\x00")
            else:
                self.request.sendall(b"stream: OK\x00")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def _parse_clamd_mb(text: str, directive: str) -> int:
    m = re.search(rf"^{directive}\s+(\d+)([MG])\s*$", text, flags=re.MULTILINE | re.IGNORECASE)
    assert m is not None, f"Directive {directive} not found in docker/clamav/Dockerfile"
    val = int(m.group(1))
    unit = m.group(2).upper()
    return val * 1024 if unit == "G" else val


# ---------------------------------------------------------------------------
# Bug 9.1: ClamAV >256 MB config, size-limit classification & single-pass scan
# ---------------------------------------------------------------------------


def test_bug9_clamav_dockerfile_limits_support_over_256mb_clinic_exports():
    dockerfile = (REPO_ROOT / "docker/clamav/Dockerfile").read_text(encoding="utf-8")
    assert _parse_clamd_mb(dockerfile, "StreamMaxLength") >= 1024
    assert _parse_clamd_mb(dockerfile, "MaxFileSize") >= 1024
    assert _parse_clamd_mb(dockerfile, "MaxScanSize") >= 1024


def test_bug9_clamav_size_limit_error_classified_distinctly_from_unavailable_and_eicar(tmp_path: Path):
    # 1. Early mid-stream INSTREAM size limit exceeded (clamd closes socket mid-stream)
    srv, port = _start_custom_clamd("instream_limit", max_stream_bytes=64 * 1024)
    try:
        scanner = ClamAVMalwareScanner(host="127.0.0.1", port=port, timeout=5.0)
        large_payload = b"A" * (2 * 1024 * 1024)

        with pytest.raises(SecurityScanError) as exc_bytes:
            scanner.scan_bytes(large_payload)
        assert exc_bytes.value.reason_code == "malware_scan_size_limit_exceeded"

        large_file = tmp_path / "oversized.zip"
        large_file.write_bytes(large_payload)
        with pytest.raises(SecurityScanError) as exc_file:
            scanner.scan_file(large_file)
        assert exc_file.value.reason_code == "malware_scan_size_limit_exceeded"
    finally:
        srv.shutdown()
        srv.server_close()

    # 2. MaxFileSize and MaxScanSize responses also classify as malware_scan_size_limit_exceeded
    for mode in ("max_file_size", "max_scan_size"):
        srv, port = _start_custom_clamd(mode)
        try:
            scanner = ClamAVMalwareScanner(host="127.0.0.1", port=port, timeout=5.0)
            with pytest.raises(SecurityScanError) as exc_info:
                scanner.scan_bytes(b"synthetic payload")
            assert exc_info.value.reason_code == "malware_scan_size_limit_exceeded"
        finally:
            srv.shutdown()
            srv.server_close()

    # 3. EICAR detection still cleanly blocks with malware_detected:*
    srv, port = _start_custom_clamd("normal")
    try:
        scanner = ClamAVMalwareScanner(host="127.0.0.1", port=port, timeout=5.0)
        assert scanner.scan_bytes(b"clean clinical payload") == (True, None)
        clean, reason = scanner.scan_bytes(EICAR_SIGNATURE)
        assert clean is False
        assert reason == "malware_detected:Win.Test.EICAR_HDB-1"
    finally:
        srv.shutdown()
        srv.server_close()

    # 4. Dropped connection with empty response -> fail-closed malware_scanner_unavailable
    srv, port = _start_custom_clamd("drop_empty")
    try:
        scanner = ClamAVMalwareScanner(host="127.0.0.1", port=port, timeout=5.0)
        with pytest.raises(SecurityScanError) as exc_drop:
            scanner.scan_bytes(b"payload")
        assert exc_drop.value.reason_code == "malware_scanner_unavailable"
    finally:
        srv.shutdown()
        srv.server_close()

    # 5. Unreachable port -> fail-closed malware_scanner_unavailable
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
    unreachable = ClamAVMalwareScanner(host="127.0.0.1", port=closed_port, timeout=2.0)
    with pytest.raises(SecurityScanError) as exc_down:
        unreachable.scan_bytes(b"payload")
    assert exc_down.value.reason_code == "malware_scanner_unavailable"


def test_bug9_scan_uploaded_zip_does_not_double_stream_outer_or_nested_zips(
    tmp_path: Path, monkeypatch
):
    class _SpyScanner(MalwareScanner):
        def __init__(self) -> None:
            self.scanned_sizes: list[int] = []

        def scan_bytes(self, data: bytes) -> tuple[bool, str | None]:
            self.scanned_sizes.append(len(data))
            return True, None

        def scan_file(self, file_path: Path) -> tuple[bool, str | None]:
            self.scanned_sizes.append(file_path.stat().st_size)
            return True, None

    spy = _SpyScanner()
    monkeypatch.setattr("app.core.upload.get_malware_scanner", lambda: spy)

    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("inner_doc.pdf", b"%PDF-1.4\nSynthetic inner\n%%EOF")
    inner_bytes = inner_buf.getvalue()

    outer_zip = tmp_path / "clinic_export.zip"
    with zipfile.ZipFile(outer_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("patient.xml", b"<OmdCds><PatientRecord/></OmdCds>")
        zf.writestr("nested.zip", inner_bytes)

    summary = scan_uploaded_file_path(
        "clinic_export.zip", "cds_zip", outer_zip, scratch_dir=tmp_path / "scratch"
    )
    assert summary["entry_count"] == 2
    # Exactly 4 scans: outer zip (1) + patient.xml (1) + nested.zip (1) + inner_doc.pdf (1).
    # Before Bug 9 fix, outer zip and nested.zip were each streamed twice (6 scans).
    assert len(spy.scanned_sizes) == 4
    assert spy.scanned_sizes[0] == outer_zip.stat().st_size
    assert spy.scanned_sizes.count(outer_zip.stat().st_size) == 1
    assert spy.scanned_sizes.count(len(inner_bytes)) == 1


# ---------------------------------------------------------------------------
# Bug 9.2: Non-local Key Vault startup validation in app/config.py
# ---------------------------------------------------------------------------


def test_bug9_non_local_key_vault_starts_cleanly_without_plaintext_env_keys():
    # 1. Shared Key Vault URL without plaintext FIELD_ENCRYPTION_KEY / BLIND_INDEX_KEY / AUTH_SECRET_KEY
    cfg_url = Settings(
        APP_ENV="production",
        MALWARE_SCANNER_BACKEND="clamav",
        STORAGE_BACKEND="azure",
        SECRET_PROVIDER_BACKEND="azure_key_vault",
        AZURE_KEY_VAULT_URL="https://northstar-prod-kv.vault.azure.net",
        AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey=abc==",
    )
    assert cfg_url.secret_provider_backend == "azure_key_vault"
    assert cfg_url.field_encryption_key == LOCAL_DEFAULT_ENC_KEY
    assert cfg_url.blind_index_key == LOCAL_DEFAULT_BLIND_KEY
    assert cfg_url.auth_secret_key == LOCAL_DEFAULT_AUTH_SECRET

    # 2. Template-only Key Vault URL in staging without plaintext env keys
    cfg_tpl = Settings(
        APP_ENV="staging",
        MALWARE_SCANNER_BACKEND="clamav",
        STORAGE_BACKEND="azure",
        SECRET_PROVIDER_BACKEND="azure_key_vault",
        AZURE_KEY_VAULT_URL="",
        AZURE_KEY_VAULT_URL_TEMPLATE="https://kv-{clinic_slug}.vault.azure.net",
        AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=stageacct;AccountKey=abc==",
    )
    assert cfg_tpl.azure_key_vault_url_template == "https://kv-{clinic_slug}.vault.azure.net"
    assert cfg_tpl.azure_key_vault_platform_slug == "platform"


def test_bug9_non_local_validation_still_rejects_bad_kv_config_and_local_env_defaults():
    # Missing both URL and template in azure_key_vault mode
    with pytest.raises(ValueError, match="AZURE_KEY_VAULT_URL"):
        Settings(
            APP_ENV="production",
            MALWARE_SCANNER_BACKEND="clamav",
            STORAGE_BACKEND="azure",
            SECRET_PROVIDER_BACKEND="azure_key_vault",
            AZURE_KEY_VAULT_URL="",
            AZURE_KEY_VAULT_URL_TEMPLATE="",
            AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey=abc==",
        )

    # Non-Azure-Key-Vault hostname rejected at startup
    with pytest.raises(ValueError, match="AZURE_KEY_VAULT_URL_TEMPLATE"):
        Settings(
            APP_ENV="production",
            MALWARE_SCANNER_BACKEND="clamav",
            STORAGE_BACKEND="azure",
            SECRET_PROVIDER_BACKEND="azure_key_vault",
            AZURE_KEY_VAULT_URL_TEMPLATE="https://evil.example.com/{clinic_slug}",
            AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey=abc==",
        )

    # Template-only with empty platform slug rejected cleanly at startup
    with pytest.raises(ValueError, match="AZURE_KEY_VAULT_PLATFORM_SLUG"):
        Settings(
            APP_ENV="production",
            MALWARE_SCANNER_BACKEND="clamav",
            STORAGE_BACKEND="azure",
            SECRET_PROVIDER_BACKEND="azure_key_vault",
            AZURE_KEY_VAULT_URL="",
            AZURE_KEY_VAULT_URL_TEMPLATE="https://kv-{clinic_slug}.vault.azure.net",
            AZURE_KEY_VAULT_PLATFORM_SLUG="",
            AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey=abc==",
        )

    # local_env in non-local mode STILL rejects default local keys explicitly
    with pytest.raises(ValueError, match="FIELD_ENCRYPTION_KEY"):
        Settings(
            APP_ENV="staging",
            MALWARE_SCANNER_BACKEND="clamav",
            STORAGE_BACKEND="azure",
            SECRET_PROVIDER_BACKEND="local_env",
            AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=stageacct;AccountKey=abc==",
        )

    with pytest.raises(ValueError, match="BLIND_INDEX_KEY"):
        Settings(
            APP_ENV="staging",
            MALWARE_SCANNER_BACKEND="clamav",
            STORAGE_BACKEND="azure",
            SECRET_PROVIDER_BACKEND="local_env",
            FIELD_ENCRYPTION_KEY="custom-enc-key",
            AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=stageacct;AccountKey=abc==",
        )

    with pytest.raises(ValueError, match="AUTH_SECRET_KEY"):
        Settings(
            APP_ENV="staging",
            MALWARE_SCANNER_BACKEND="clamav",
            STORAGE_BACKEND="azure",
            SECRET_PROVIDER_BACKEND="local_env",
            FIELD_ENCRYPTION_KEY="custom-enc-key",
            BLIND_INDEX_KEY="custom-blind-key",
            AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=https;AccountName=stageacct;AccountKey=abc==",
        )

    # Azurite default credentials still rejected in azure_key_vault mode outside local
    with pytest.raises(ValueError, match="Azurite"):
        Settings(
            APP_ENV="production",
            MALWARE_SCANNER_BACKEND="clamav",
            STORAGE_BACKEND="azure",
            SECRET_PROVIDER_BACKEND="azure_key_vault",
            AZURE_KEY_VAULT_URL="https://northstar-prod-kv.vault.azure.net",
        )


# ---------------------------------------------------------------------------
# Bug 9.3: AZURE_KEY_VAULT_URL_TEMPLATE-only auth-secret-key lookup (clinic_slug=None)
# ---------------------------------------------------------------------------


def test_bug9_template_only_key_vault_resolves_global_auth_secret_and_signs_tokens(monkeypatch):
    seen_urls: list[str] = []
    vaults = {
        "https://kv-platform.vault.azure.net": _FakeKVClient(
            {"auth-secret-key": "kv-platform-signing-secret-2026!"}
        ),
        "https://kv-maple-clinic.vault.azure.net": _FakeKVClient(
            {
                "field-encryption-key": "maple-enc-key-32-bytes-material",
                "blind-index-key": "maple-blind-key-32-bytes-material",
            }
        ),
    }

    def _factory(url: str):
        seen_urls.append(url)
        return vaults[url]

    kv = AzureKeyVaultSecretProvider(
        vault_url=None,
        vault_url_template="https://kv-{clinic_slug}.vault.azure.net",
        client_factory=_factory,
    )

    # Global lookup with clinic_slug=None resolves cleanly to platform vault instead of crashing
    assert kv.get_auth_secret_key() == "kv-platform-signing-secret-2026!"
    assert seen_urls == ["https://kv-platform.vault.azure.net"]

    # Clinic-scoped lookup still resolves to clinic's dedicated vault
    enc, blind = kv.get_clinic_encryption_keys(clinic_slug="maple-clinic")
    assert enc == "maple-enc-key-32-bytes-material"
    assert blind == "maple-blind-key-32-bytes-material"
    assert seen_urls == [
        "https://kv-platform.vault.azure.net",
        "https://kv-maple-clinic.vault.azure.net",
    ]

    # End-to-end auth.py token signing & verification with template-only provider
    monkeypatch.setattr("app.core.auth.get_secret_provider", lambda: kv)
    user = AuthenticatedUser(
        id=uuid4(),
        clinic_id=uuid4(),
        email="clinician@maple.test",
        full_name="Dr. Template KV",
        role="clinic_clinician",
    )
    token = create_access_token(user, ttl_seconds=600)
    payload = decode_access_token(token)
    assert payload["sub"] == str(user.id)
    assert payload["role"] == "clinic_clinician"

    with pytest.raises(HTTPException) as exc_tampered:
        decode_access_token(token + "x")
    assert exc_tampered.value.status_code == 401


def test_bug9_template_only_custom_platform_slug_and_shared_vault_precedence(monkeypatch):
    # 1. Custom platform_slug via Settings -> get_secret_provider()
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("MALWARE_SCANNER_BACKEND", "clamav")
    monkeypatch.setenv("STORAGE_BACKEND", "azure")
    monkeypatch.setenv("SECRET_PROVIDER_BACKEND", "azure_key_vault")
    monkeypatch.setenv("AZURE_KEY_VAULT_URL", "")
    monkeypatch.setenv("AZURE_KEY_VAULT_URL_TEMPLATE", "https://kv-{clinic_slug}.vault.azure.net")
    monkeypatch.setenv("AZURE_KEY_VAULT_PLATFORM_SLUG", "northstar-core")
    monkeypatch.setenv(
        "AZURE_STORAGE_CONNECTION_STRING",
        "DefaultEndpointsProtocol=https;AccountName=prodacct;AccountKey=abc==",
    )
    reset_settings_cache()
    reset_secret_provider_cache()
    try:
        provider = get_secret_provider()
        assert isinstance(provider, AzureKeyVaultSecretProvider)
        url, secret_name = provider._resolve_vault_and_secret_name("auth-secret-key", None)
        assert url == "https://kv-northstar-core.vault.azure.net"
        assert secret_name == "auth-secret-key"
    finally:
        reset_settings_cache()
        reset_secret_provider_cache()

    # 2. When explicit vault_url AND vault_url_template are both set, global secrets use vault_url
    kv_both = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-shared-platform.vault.azure.net",
        vault_url_template="https://kv-{clinic_slug}.vault.azure.net",
        client_factory=lambda url: _FakeKVClient({"auth-secret-key": f"secret-from-{url}"}),
    )
    assert kv_both.get_auth_secret_key() == "secret-from-https://northstar-shared-platform.vault.azure.net"

    # 3. Empty platform_slug with template-only raises an explicit, clear SecretProviderError
    kv_no_slug = AzureKeyVaultSecretProvider(
        vault_url=None,
        vault_url_template="https://kv-{clinic_slug}.vault.azure.net",
        platform_slug="",
        client_factory=lambda url: _FakeKVClient({}),
    )
    with pytest.raises(SecretProviderError, match="AZURE_KEY_VAULT_PLATFORM_SLUG"):
        kv_no_slug.get_auth_secret_key()
