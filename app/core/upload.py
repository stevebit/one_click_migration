"""Stage 1: Streaming chunked & SAS uploads, per-clinic Blob routing, disk-backed malware/ZIP scanning."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import posixpath
import re
import selectors
import shutil
import socket
import struct
import tempfile
import uuid
import zipfile
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg
from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.storage.blob import BlobSasPermissions, BlobServiceClient, generate_blob_sas

from app.config import get_settings
from app.core.audit import write_staging_audit
from app.core.secrets import SecretProviderError, get_secret_provider

EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
ALLOWED_EXTENSIONS = {".zip", ".csv", ".txt", ".pdf", ".xml", ".json"}
ALLOWED_FILE_ROLES = frozenset(
    {
        "cds_zip",
        "patient_list_csv",
        "appointments_csv",
        "address_book_csv",
        "chart_pdf",
        "bulk_pdf_zip",
        "chr_json_zip",
        "other",
    }
)
ROLE_ALLOWED_EXTENSIONS: dict[str, set[str]] = {
    "cds_zip": {".zip"},
    "bulk_pdf_zip": {".zip"},
    "chr_json_zip": {".zip"},
    "patient_list_csv": {".csv", ".txt"},
    "appointments_csv": {".csv", ".txt"},
    "address_book_csv": {".csv", ".txt"},
    "chart_pdf": {".pdf"},
    "other": set(ALLOWED_EXTENSIONS),
}
ROLE_DISPLAY_NAMES: dict[str, str] = {
    "cds_zip": "CDS 5.1/5.2 XML ZIP",
    "bulk_pdf_zip": "Bulk PDF Charts ZIP",
    "chr_json_zip": "TELUS CHR JSON ZIP",
    "patient_list_csv": "Patient List (.csv / .txt)",
    "appointments_csv": "Appointments (.csv / .txt)",
    "address_book_csv": "Address Book (.csv / .txt)",
    "chart_pdf": "Chart PDF (.pdf)",
    "other": "Other File",
}
UPLOADABLE_JOB_STATUSES = frozenset({"uploaded"})
MIN_SAS_TTL_MINUTES = 1
MAX_SAS_TTL_MINUTES = 60
DEFAULT_SAS_TTL_MINUTES = 30
STREAM_CHUNK_SIZE = 65536
_UNSAFE_SEGMENT_CHARS_RE = re.compile(r"[^A-Za-z0-9_-]+")
_UNSAFE_FILENAME_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SAFE_EXT_RE = re.compile(r"^\.[A-Za-z0-9]{1,16}$")


class SecurityScanError(ValueError):
    """Raised when an uploaded file fails malware, zip-slip, or zip-bomb checks."""

    def __init__(self, reason_code: str, message: str = "") -> None:
        super().__init__(message or reason_code)
        self.reason_code = reason_code


class PayloadTooLargeError(ValueError):
    """Raised when an upload exceeds settings.max_upload_bytes."""

    def __init__(self, message: str = "payload_too_large") -> None:
        super().__init__(message)


class UploadSessionScopeError(PermissionError):
    """Raised when an upload session does not belong to the requested job or clinic."""


class DuplicateUploadError(ValueError):
    """Raised when an identical file (same SHA-256) is uploaded more than once for a job."""


def validate_file_role(file_role: str) -> str:
    """Strictly allowlist upload file_role values before any blob path is constructed."""
    if not isinstance(file_role, str) or file_role not in ALLOWED_FILE_ROLES:
        raise SecurityScanError("invalid_file_role", f"Disallowed file_role: {file_role!r}")
    return file_role


def validate_upload_before_store(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    file_role: str,
    original_filename: str,
    file_path: Path,
    sha256: str,
) -> None:
    """Immediate upload-time validation: extension allowlist, role match, ZIP structure, and duplicate check."""
    validate_file_role(file_role)
    safe_name = sanitize_blob_filename(original_filename)
    ext = Path(safe_name).suffix.lower()

    if ext not in ALLOWED_EXTENSIONS:
        allowed_list = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise SecurityScanError(
            "disallowed_file_extension",
            f"'{safe_name}' has a disallowed file extension ({ext or 'none'}). Allowed extensions: {allowed_list}.",
        )

    role_exts = ROLE_ALLOWED_EXTENSIONS.get(file_role, ALLOWED_EXTENSIONS)
    if ext not in role_exts:
        expected_str = ", ".join(sorted(role_exts))
        role_label = ROLE_DISPLAY_NAMES.get(file_role, file_role)
        raise SecurityScanError(
            "wrong_file_extension_for_role",
            f"'{safe_name}' cannot be uploaded as {role_label} — expected a {expected_str} file.",
        )

    if ext == ".zip" or file_role in {"cds_zip", "bulk_pdf_zip", "chr_json_zip"}:
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                zf.infolist()
        except (zipfile.BadZipFile, OSError) as exc:
            raise SecurityScanError(
                "invalid_zip_archive",
                f"'{safe_name}' is not a valid ZIP archive (invalid file header or corrupt ZIP structure).",
            ) from exc

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, file_role, original_filename
            FROM public.migration_files
            WHERE job_id = %s
              AND scan_status != 'rejected'
              AND sha256 = %s
            LIMIT 1
            """,
            (str(job_id), sha256),
        )
        existing = cur.fetchone()
    if existing:
        existing_role = ROLE_DISPLAY_NAMES.get(existing["file_role"], existing["file_role"])
        raise DuplicateUploadError(
            f"'{safe_name}' was already uploaded for this job as {existing_role} (duplicate file)."
        )


def validate_sas_ttl_minutes(ttl_minutes: int) -> int:
    """Strictly bound direct-to-Blob SAS upload TTL to [MIN_SAS_TTL_MINUTES, MAX_SAS_TTL_MINUTES]."""
    if isinstance(ttl_minutes, bool) or not isinstance(ttl_minutes, int):
        raise ValueError(
            f"invalid_sas_ttl_minutes:must_be_between_{MIN_SAS_TTL_MINUTES}_and_{MAX_SAS_TTL_MINUTES}"
        )
    if ttl_minutes < MIN_SAS_TTL_MINUTES or ttl_minutes > MAX_SAS_TTL_MINUTES:
        raise ValueError(
            f"invalid_sas_ttl_minutes:must_be_between_{MIN_SAS_TTL_MINUTES}_and_{MAX_SAS_TTL_MINUTES}"
        )
    return ttl_minutes


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file on disk using bounded streaming reads."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(STREAM_CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def download_verified_file(
    storage: StorageBackend,
    container: str,
    path: str,
    dest_path: Path,
    *,
    expected_sha256: str | None,
) -> int:
    """Download a blob to dest_path and verify its SHA-256 matches expected_sha256 (fail-closed)."""
    expected = (expected_sha256 or "").strip().lower()
    if not expected:
        raise SecurityScanError(
            "file_integrity_sha256_missing",
            "file_integrity_sha256_missing: Missing recorded SHA-256 digest",
        )
    size = storage.download_to_file(container, path, dest_path)
    actual = compute_file_sha256(dest_path).lower()
    if not hmac.compare_digest(actual, expected):
        dest_path.unlink(missing_ok=True)
        raise SecurityScanError(
            "file_integrity_sha256_mismatch",
            "file_integrity_sha256_mismatch: Downloaded blob SHA-256 does not match recorded digest",
        )
    return size


def get_verified_bytes(
    storage: StorageBackend,
    container: str,
    path: str,
    *,
    expected_sha256: str | None,
) -> bytes:
    """Download blob bytes and verify their SHA-256 matches expected_sha256 (fail-closed)."""
    expected = (expected_sha256 or "").strip().lower()
    if not expected:
        raise SecurityScanError(
            "file_integrity_sha256_missing",
            "file_integrity_sha256_missing: Missing recorded SHA-256 digest",
        )
    data = storage.get_bytes(container, path)
    actual = hashlib.sha256(data).hexdigest().lower()
    if not hmac.compare_digest(actual, expected):
        raise SecurityScanError(
            "file_integrity_sha256_mismatch",
            "file_integrity_sha256_mismatch: Downloaded blob SHA-256 does not match recorded digest",
        )
    return data


def sanitize_path_segment(value: str | None, *, fallback: str = "unknown", max_len: int = 80) -> str:
    """Normalize an untrusted identifier into a single safe blob path segment ([A-Za-z0-9_-]).

    Never permits '.', '..', '/', '\\', null bytes, or empty segments. When sanitization
    modifies the raw value, appends an 8-hex deterministic suffix to prevent collisions.
    """
    raw = "" if value is None else str(value)
    stripped = raw.replace("\x00", "").strip()
    cleaned = _UNSAFE_SEGMENT_CHARS_RE.sub("_", stripped).strip("_-")
    if not cleaned:
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8] if raw else ""
        base = _UNSAFE_SEGMENT_CHARS_RE.sub("_", fallback).strip("_-") or "item"
        return f"{base}_{digest}" if digest else base
    if cleaned != raw or len(cleaned) > max_len:
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
        head_max = max(8, max_len - 9)
        return f"{cleaned[:head_max].rstrip('_-') or 'item'}_{digest}"
    return cleaned


def sanitize_blob_filename(filename: str | None, *, fallback: str = "file.bin", max_len: int = 120) -> str:
    """Normalize an untrusted filename into a single safe leaf filename without traversal or separators."""
    raw = "" if filename is None else str(filename)
    cleaned_raw = raw.replace("\x00", "").replace("\\", "/")
    parts = [p for p in cleaned_raw.split("/") if p and p not in {".", ".."}]
    leaf = parts[-1] if parts else fallback
    # Strip leading dots so hidden/relative names like '.env' or '..pdf' are neutralized
    leaf = leaf.lstrip(".")
    if not leaf:
        return fallback
    p = Path(leaf)
    ext = p.suffix
    stem = p.stem if ext else leaf
    if not _SAFE_EXT_RE.match(ext):
        # Absorb non-standard suffix into stem
        stem = leaf
        ext = ""
    safe_stem = _UNSAFE_FILENAME_STEM_RE.sub("_", stem)
    while ".." in safe_stem:
        safe_stem = safe_stem.replace("..", "_")
    safe_stem = safe_stem.strip("._-")
    if not safe_stem:
        safe_stem = "file"
    max_stem = max(8, max_len - len(ext))
    if len(safe_stem) > max_stem:
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
        safe_stem = f"{safe_stem[: max(1, max_stem - 9)].rstrip('._-') or 'file'}_{digest}"
    result = f"{safe_stem}{ext}"
    if result in {".", ".."} or "/" in result or "\\" in result or ".." in result or "\x00" in result:
        return fallback
    return result


def validate_blob_path(path: str, *, required_prefix: str | None = None) -> str:
    """Reject traversal segments, backslashes, null bytes, absolute paths, or prefix escapes."""
    if not isinstance(path, str) or not path:
        raise SecurityScanError("path_traversal", "Empty blob path")
    if "\x00" in path or "\\" in path or path.startswith("/"):
        raise SecurityScanError("path_traversal", "Invalid blob path characters or absolute path")
    parts = path.split("/")
    for part in parts:
        if part in {"", ".", ".."}:
            raise SecurityScanError("path_traversal", "Path traversal or empty segment in blob path")
    if ":" in parts[0]:
        raise SecurityScanError("path_traversal", "Drive prefix not allowed in blob path")
    if required_prefix is not None:
        norm_prefix = required_prefix.rstrip("/") + "/"
        if not path.startswith(norm_prefix):
            raise SecurityScanError("path_traversal", "Blob path outside required prefix")
    return path


def validate_blob_prefix(prefix: str) -> str:
    """Validate a blob listing prefix (allows empty string or trailing slash, forbids traversal)."""
    if not isinstance(prefix, str):
        raise SecurityScanError("path_traversal", "Invalid blob prefix")
    if not prefix:
        return prefix
    if "\x00" in prefix or "\\" in prefix or prefix.startswith("/"):
        raise SecurityScanError("path_traversal", "Invalid blob prefix characters")
    trimmed = prefix[:-1] if prefix.endswith("/") else prefix
    if not trimmed:
        raise SecurityScanError("path_traversal", "Invalid blob prefix")
    parts = trimmed.split("/")
    for part in parts:
        if part in {"", ".", ".."}:
            raise SecurityScanError("path_traversal", "Path traversal in blob prefix")
    if ":" in parts[0]:
        raise SecurityScanError("path_traversal", "Drive prefix not allowed in blob prefix")
    return prefix


def get_job_scratch_dir(job_id: UUID | str | None = None) -> Path:
    """Return an ephemeral scratch directory on disk for streaming uploads / ZIP processing."""
    settings = get_settings()
    base = Path(settings.scratch_dir)
    target = base / f"job_{job_id}" if job_id else base / "misc"
    target.mkdir(parents=True, exist_ok=True)
    return target


def cleanup_job_scratch(job_id: UUID | str) -> None:
    """Best-effort removal of ephemeral scratch files for a job."""
    settings = get_settings()
    target = Path(settings.scratch_dir) / f"job_{job_id}"
    if target.exists():
        shutil.rmtree(target, ignore_errors=True)


def _parse_azure_conn_str(connection_string: str) -> dict[str, str]:
    parts: dict[str, str] = {}
    for seg in connection_string.split(";"):
        if "=" in seg:
            k, v = seg.split("=", 1)
            parts[k.strip()] = v.strip()
    return parts


class StorageBackend(ABC):
    @abstractmethod
    def put_bytes(self, container: str, path: str, data: bytes, content_type: str = "application/octet-stream") -> None: ...

    @abstractmethod
    def get_bytes(self, container: str, path: str) -> bytes: ...

    @abstractmethod
    def exists(self, container: str, path: str) -> bool: ...

    @abstractmethod
    def delete_blob(self, container: str, path: str) -> bool: ...

    @abstractmethod
    def list_prefix(self, container: str, prefix: str) -> list[str]: ...

    def put_file(
        self,
        container: str,
        path: str,
        file_path: Path,
        content_type: str = "application/octet-stream",
    ) -> None:
        self.put_bytes(container, path, file_path.read_bytes(), content_type=content_type)

    def download_to_file(self, container: str, path: str, dest_path: Path) -> int:
        data = self.get_bytes(container, path)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(data)
        return len(data)

    def get_blob_size(self, container: str, path: str) -> int:
        return len(self.get_bytes(container, path))

    def ping(self) -> bool:
        return True

    def generate_upload_sas(self, container: str, path: str, *, ttl_minutes: int = 30) -> dict[str, Any]:
        raise NotImplementedError("Direct-to-Blob SAS upload is not supported by this storage backend.")


class AzureBlobStorageBackend(StorageBackend):
    def __init__(self, connection_string: str) -> None:
        self._connection_string = connection_string
        self._client = BlobServiceClient.from_connection_string(connection_string)

    def _ensure_container(self, container: str):
        cc = self._client.get_container_client(container)
        try:
            cc.create_container()
        except ResourceExistsError:
            pass
        return cc

    def put_bytes(self, container: str, path: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        validate_blob_path(path)
        cc = self._ensure_container(container)
        cc.get_blob_client(path).upload_blob(data, overwrite=True, content_type=content_type)

    def put_file(
        self,
        container: str,
        path: str,
        file_path: Path,
        content_type: str = "application/octet-stream",
    ) -> None:
        validate_blob_path(path)
        cc = self._ensure_container(container)
        with open(file_path, "rb") as fh:
            cc.get_blob_client(path).upload_blob(fh, overwrite=True, content_type=content_type)

    def get_bytes(self, container: str, path: str) -> bytes:
        validate_blob_path(path)
        cc = self._ensure_container(container)
        return cc.get_blob_client(path).download_blob().readall()

    def download_to_file(self, container: str, path: str, dest_path: Path) -> int:
        validate_blob_path(path)
        cc = self._ensure_container(container)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        stream = cc.get_blob_client(path).download_blob()
        total = 0
        with open(dest_path, "wb") as fh:
            for chunk in stream.chunks():
                fh.write(chunk)
                total += len(chunk)
        return total

    def get_blob_size(self, container: str, path: str) -> int:
        validate_blob_path(path)
        cc = self._ensure_container(container)
        props = cc.get_blob_client(path).get_blob_properties()
        return int(props.size or 0)

    def exists(self, container: str, path: str) -> bool:
        validate_blob_path(path)
        cc = self._ensure_container(container)
        return cc.get_blob_client(path).exists()

    def delete_blob(self, container: str, path: str) -> bool:
        validate_blob_path(path)
        cc = self._ensure_container(container)
        try:
            cc.get_blob_client(path).delete_blob()
            return True
        except ResourceNotFoundError:
            return False

    def list_prefix(self, container: str, prefix: str) -> list[str]:
        validate_blob_prefix(prefix)
        cc = self._ensure_container(container)
        return [b.name for b in cc.list_blobs(name_starts_with=prefix)]

    def ping(self) -> bool:
        try:
            self._client.get_service_properties(timeout=5)
            return True
        except Exception:
            return False

    def generate_upload_sas(self, container: str, path: str, *, ttl_minutes: int = DEFAULT_SAS_TTL_MINUTES) -> dict[str, Any]:
        validate_blob_path(path)
        ttl = validate_sas_ttl_minutes(ttl_minutes)
        cc = self._ensure_container(container)
        parsed = _parse_azure_conn_str(self._connection_string)
        account_name = parsed.get("AccountName") or self._client.account_name
        account_key = parsed.get("AccountKey") or getattr(self._client.credential, "account_key", None)
        if not account_name or not account_key:
            raise RuntimeError("sas_generation_requires_account_key")
        expiry = datetime.now(timezone.utc) + timedelta(minutes=ttl)
        sas_token = generate_blob_sas(
            account_name=account_name,
            container_name=container,
            blob_name=path,
            account_key=account_key,
            permission=BlobSasPermissions(write=True, create=True),
            expiry=expiry,
        )
        blob_url = cc.get_blob_client(path).url
        return {
            "upload_url": f"{blob_url}?{sas_token}",
            "blob_path": path,
            "container": container,
            "method": "PUT",
            "expires_at": expiry.isoformat(),
            "required_headers": {"x-ms-blob-type": "BlockBlob"},
        }


class LocalFSStorageBackend(StorageBackend):
    def __init__(self, root_dir: str) -> None:
        self._root = Path(root_dir)
        self._root.mkdir(parents=True, exist_ok=True)

    def _resolve_container(self, container: str) -> Path:
        if (
            not isinstance(container, str)
            or not container
            or "/" in container
            or "\\" in container
            or "\x00" in container
            or container in {".", ".."}
        ):
            raise SecurityScanError("path_traversal", "Invalid storage container name")
        root = self._root.resolve()
        base = (root / container).resolve()
        if not base.is_relative_to(root) or base == root:
            raise SecurityScanError("path_traversal", "Container escapes storage root")
        return base

    def _resolve(self, container: str, path: str) -> Path:
        validate_blob_path(path)
        base = self._resolve_container(container)
        target = (base / path).resolve()
        if not target.is_relative_to(base) or target == base:
            raise SecurityScanError("path_traversal", "Blob path escapes container boundary")
        return target

    def put_bytes(self, container: str, path: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        target = self._resolve(container, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def put_file(
        self,
        container: str,
        path: str,
        file_path: Path,
        content_type: str = "application/octet-stream",
    ) -> None:
        target = self._resolve(container, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(file_path, target)

    def get_bytes(self, container: str, path: str) -> bytes:
        return self._resolve(container, path).read_bytes()

    def download_to_file(self, container: str, path: str, dest_path: Path) -> int:
        src = self._resolve(container, path)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest_path)
        return dest_path.stat().st_size

    def get_blob_size(self, container: str, path: str) -> int:
        return self._resolve(container, path).stat().st_size

    def exists(self, container: str, path: str) -> bool:
        return self._resolve(container, path).exists()

    def delete_blob(self, container: str, path: str) -> bool:
        target = self._resolve(container, path)
        if target.exists():
            target.unlink()
            return True
        return False

    def list_prefix(self, container: str, prefix: str) -> list[str]:
        base = self._resolve_container(container)
        if prefix:
            validate_blob_prefix(prefix)
        if not base.exists():
            return []
        results: list[str] = []
        for p in base.rglob("*"):
            if p.is_file():
                rel = p.relative_to(base).as_posix()
                if rel.startswith(prefix):
                    results.append(rel)
        return sorted(results)

    def ping(self) -> bool:
        try:
            self._root.mkdir(parents=True, exist_ok=True)
            return self._root.is_dir()
        except OSError:
            return False


def get_storage() -> StorageBackend:
    """Return staging Blob storage backend."""
    settings = get_settings()
    if settings.storage_backend == "local_fs":
        return LocalFSStorageBackend(settings.local_storage_dir)
    return AzureBlobStorageBackend(settings.azure_storage_connection_string)


def get_enclave_storage(
    enclave_identifier: str | None = None,
    *,
    clinic_slug: str | None = None,
    secret_provider=None,
) -> tuple[StorageBackend, str]:
    """Resolve per-clinic target enclave Blob storage & container via KeyVaultSecretProvider.

    In APP_ENV=local, falls back to local Azurite / settings.enclave_container unless clinic-specific
    overrides (CLINIC_<ID>_ENCLAVE_STORAGE_CONNECTION_STRING / CLINIC_<ID>_ENCLAVE_CONTAINER) are set.
    Outside APP_ENV=local, fails closed if clinic-scoped enclave storage credentials are missing.
    """
    settings = get_settings()
    provider = secret_provider or get_secret_provider()

    def _resolve(getter_name: str) -> str:
        fn = getattr(provider, getter_name)
        if enclave_identifier:
            try:
                return fn(clinic_slug=enclave_identifier)
            except SecretProviderError:
                if clinic_slug and clinic_slug != enclave_identifier:
                    return fn(clinic_slug=clinic_slug)
                raise
        if clinic_slug:
            return fn(clinic_slug=clinic_slug)
        if settings.app_env != "local":
            raise SecretProviderError("enclave_identifier required for enclave storage outside local mode.")
        return fn(clinic_slug=None)

    container = _resolve("get_enclave_container")
    if settings.storage_backend == "local_fs":
        return LocalFSStorageBackend(settings.local_storage_dir), container
    conn_str = _resolve("get_enclave_storage_connection_string")
    return AzureBlobStorageBackend(conn_str), container


class MalwareScanner(ABC):
    @abstractmethod
    def scan_bytes(self, data: bytes) -> tuple[bool, str | None]: ...

    def ping(self) -> bool:
        return True

    def scan_file(self, file_path: Path) -> tuple[bool, str | None]:
        return self.scan_bytes(file_path.read_bytes())


class LocalStubMalwareScanner(MalwareScanner):
    """Local dev scanner that detects the standard EICAR test string (streaming-safe)."""

    def ping(self) -> bool:
        return True

    def scan_bytes(self, data: bytes) -> tuple[bool, str | None]:
        if EICAR_SIGNATURE in data:
            return False, "malware_eicar_detected"
        return True, None

    def scan_file(self, file_path: Path) -> tuple[bool, str | None]:
        overlap = len(EICAR_SIGNATURE) + 16
        tail = b""
        with open(file_path, "rb") as fh:
            while True:
                chunk = fh.read(STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                if EICAR_SIGNATURE in (tail + chunk):
                    return False, "malware_eicar_detected"
                tail = chunk[-overlap:]
        return True, None


class ClamAVMalwareScanner(MalwareScanner):
    """Real ClamAV (clamd) TCP scanner using the standard zINSTREAM / zPING wire protocol.

    Fail-closed: raises SecurityScanError('malware_scanner_unavailable') if clamd is unreachable,
    times out, or returns an unexpected response.
    """

    def __init__(self, host: str, port: int = 3310, timeout: float = 30.0) -> None:
        self._host = host
        self._port = int(port)
        self._timeout = float(timeout)

    def ping(self) -> bool:
        try:
            with socket.create_connection((self._host, self._port), timeout=self._timeout) as sock:
                sock.settimeout(self._timeout)
                sock.sendall(b"zPING\x00")
                resp = self._recv_response(sock)
            return resp.strip().upper() == "PONG"
        except OSError:
            return False

    @staticmethod
    def _recv_response(sock: socket.socket) -> str:
        chunks: list[bytes] = []
        while True:
            buf = sock.recv(4096)
            if not buf:
                break
            if b"\x00" in buf:
                chunks.append(buf.split(b"\x00", 1)[0])
                break
            chunks.append(buf)
            if sum(len(c) for c in chunks) > 16384:
                break
        return b"".join(chunks).decode("utf-8", errors="replace").strip()

    @staticmethod
    def _is_size_limit_error(resp: str) -> bool:
        low = resp.lower()
        return any(
            token in low
            for token in (
                "size limit exceeded",
                "instream size limit",
                "streammaxlength",
                "maxfilesize",
                "maxscansize",
                "max file size",
                "max scan size",
            )
        )

    def _parse_instream_response(self, resp: str) -> tuple[bool, str | None]:
        if not resp:
            raise SecurityScanError(
                "malware_scanner_unavailable", "malware_scanner_unavailable: Empty response from ClamAV clamd"
            )
        if resp.endswith("OK"):
            return True, None
        if "FOUND" in resp:
            sig_raw = resp.split(":", 1)[-1].replace("FOUND", "").strip()
            safe_sig = re.sub(r"[^A-Za-z0-9._-]+", "_", sig_raw)[:64] or "signature"
            return False, f"malware_detected:{safe_sig}"
        if self._is_size_limit_error(resp):
            raise SecurityScanError(
                "malware_scan_size_limit_exceeded",
                f"malware_scan_size_limit_exceeded: {resp[:160]}",
            )
        raise SecurityScanError("malware_scanner_error", f"Unexpected ClamAV response: {resp[:80]}")

    def _send_instream(self, sock: socket.socket, chunk_iter) -> str:
        """Stream chunks via zINSTREAM, capturing early clamd rejections (e.g. size limits) cleanly."""
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        send_err: OSError | None = None
        sel: selectors.BaseSelector | None = None
        try:
            sel = selectors.DefaultSelector()
            sel.register(sock, selectors.EVENT_READ)
        except (OSError, ValueError):
            if sel is not None:
                sel.close()
                sel = None

        try:
            try:
                sock.sendall(b"zINSTREAM\x00")
                for idx, chunk in enumerate(chunk_iter):
                    if not chunk:
                        continue
                    sock.sendall(struct.pack("!I", len(chunk)))
                    sock.sendall(chunk)
                    # Periodically check if clamd already replied early (e.g. INSTREAM size limit exceeded)
                    # so we capture its exact error banner before hitting a TCP RST.
                    if sel is not None and (idx & 15) == 15 and sel.select(timeout=0):
                        early_resp = self._recv_response(sock)
                        if early_resp:
                            return early_resp
                sock.sendall(struct.pack("!I", 0))
            except (BrokenPipeError, ConnectionResetError, OSError) as exc:
                send_err = exc
        finally:
            if sel is not None:
                sel.close()

        resp = ""
        try:
            if send_err is not None:
                sock.settimeout(min(self._timeout, 2.0))
            resp = self._recv_response(sock)
        except (OSError, TimeoutError):
            resp = ""

        if resp:
            return resp
        if send_err is not None:
            raise send_err
        return resp

    def scan_bytes(self, data: bytes) -> tuple[bool, str | None]:
        view = memoryview(data)

        def _chunks():
            for idx in range(0, len(view), STREAM_CHUNK_SIZE):
                yield view[idx : idx + STREAM_CHUNK_SIZE]

        try:
            with socket.create_connection((self._host, self._port), timeout=self._timeout) as sock:
                sock.settimeout(self._timeout)
                resp = self._send_instream(sock, _chunks())
        except (OSError, TimeoutError) as exc:
            raise SecurityScanError(
                "malware_scanner_unavailable",
                f"malware_scanner_unavailable: ClamAV clamd unreachable at {self._host}:{self._port}",
            ) from exc
        return self._parse_instream_response(resp)

    def scan_file(self, file_path: Path) -> tuple[bool, str | None]:
        """Stream a file from disk directly into clamd over zINSTREAM without loading it into RAM."""
        try:
            with socket.create_connection((self._host, self._port), timeout=self._timeout) as sock:
                sock.settimeout(self._timeout)
                with open(file_path, "rb") as fh:
                    def _file_chunks():
                        while True:
                            chunk = fh.read(STREAM_CHUNK_SIZE)
                            if not chunk:
                                break
                            yield chunk

                    resp = self._send_instream(sock, _file_chunks())
        except (OSError, TimeoutError) as exc:
            raise SecurityScanError(
                "malware_scanner_unavailable",
                f"malware_scanner_unavailable: ClamAV clamd unreachable at {self._host}:{self._port}",
            ) from exc
        return self._parse_instream_response(resp)


def get_malware_scanner() -> MalwareScanner:
    settings = get_settings()
    if settings.malware_scanner_backend == "stub_local":
        if settings.app_env != "local":
            raise RuntimeError("stub_local malware scanner forbidden outside local mode")
        return LocalStubMalwareScanner()
    if settings.malware_scanner_backend == "clamav":
        return ClamAVMalwareScanner(
            host=settings.clamav_host,
            port=settings.clamav_port,
            timeout=settings.clamav_timeout_seconds,
        )
    raise RuntimeError(f"Malware scanner backend '{settings.malware_scanner_backend}' not configured")


def _validate_zip_member_path(name: str) -> None:
    """Reject zip-slip traversal paths."""
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        raise SecurityScanError("zip_slip_absolute_path")
    if ":" in normalized.split("/")[0]:
        raise SecurityScanError("zip_slip_drive_prefix")
    parts = [p for p in normalized.split("/") if p]
    if any(p == ".." for p in parts):
        raise SecurityScanError("zip_slip_parent_traversal")
    normed = posixpath.normpath(normalized)
    if normed.startswith("..") or normed.startswith("/"):
        raise SecurityScanError("zip_slip_traversal")


def scan_zip_file(
    zip_path: Path,
    *,
    depth: int = 0,
    scratch_dir: Path | None = None,
    scanner: MalwareScanner | None = None,
    skip_outer_scan: bool = False,
) -> dict[str, Any]:
    """Disk-backed streaming ZIP validation (zip-slip, entry count, ratio, size, nesting, malware)."""
    settings = get_settings()
    if depth > settings.max_zip_nesting_depth:
        raise SecurityScanError("zip_nesting_limit_exceeded")

    scanner = scanner or get_malware_scanner()
    if not skip_outer_scan:
        clean, reason = scanner.scan_file(zip_path)
        if not clean:
            raise SecurityScanError(reason or "malware_detected")

    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except zipfile.BadZipFile as exc:
        raise SecurityScanError("invalid_zip_archive") from exc

    work_dir = scratch_dir or get_job_scratch_dir(None)
    work_dir.mkdir(parents=True, exist_ok=True)

    with zf:
        infos = zf.infolist()
        if len(infos) > settings.max_zip_entries:
            raise SecurityScanError("zip_entry_limit_exceeded")

        total_extracted = 0
        for info in infos:
            _validate_zip_member_path(info.filename)
            if info.is_dir():
                continue
            if total_extracted + info.file_size > settings.max_extracted_bytes:
                raise SecurityScanError("zip_extracted_size_limit_exceeded")
            if info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > settings.max_zip_ratio and info.file_size > 1024 * 1024:
                    raise SecurityScanError("zip_bomb_ratio_exceeded")
            elif info.file_size > 0:
                raise SecurityScanError("zip_bomb_zero_compressed_size")

            # Stream member to ephemeral scratch file on disk instead of buffering in RAM
            tmp_fd, tmp_name = tempfile.mkstemp(prefix="zip_member_", dir=str(work_dir))
            tmp_path = Path(tmp_name)
            try:
                actual_member_size = 0
                with os.fdopen(tmp_fd, "wb") as out_fh, zf.open(info, "r") as mf:
                    while True:
                        chunk = mf.read(STREAM_CHUNK_SIZE)
                        if not chunk:
                            break
                        actual_member_size += len(chunk)
                        if total_extracted + actual_member_size > settings.max_extracted_bytes:
                            raise SecurityScanError("zip_extracted_size_limit_exceeded")
                        out_fh.write(chunk)
                total_extracted += actual_member_size
                if info.compress_size > 0 and actual_member_size > 1024 * 1024:
                    if (actual_member_size / info.compress_size) > settings.max_zip_ratio:
                        raise SecurityScanError("zip_bomb_ratio_exceeded")

                clean_m, reason_m = scanner.scan_file(tmp_path)
                if not clean_m:
                    raise SecurityScanError(reason_m or "malware_detected")

                if info.filename.lower().endswith(".zip"):
                    scan_zip_file(
                        tmp_path,
                        depth=depth + 1,
                        scratch_dir=work_dir,
                        scanner=scanner,
                        skip_outer_scan=True,
                    )
            finally:
                tmp_path.unlink(missing_ok=True)

    return {"entry_count": len(infos), "total_extracted_bytes": total_extracted}


def scan_zip_bytes(data: bytes, *, depth: int = 0) -> dict[str, Any]:
    """Compatibility wrapper writing bytes to an ephemeral scratch file and invoking scan_zip_file."""
    work_dir = get_job_scratch_dir(None)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix="scan_zip_", suffix=".zip", dir=str(work_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(data)
        return scan_zip_file(tmp_path, depth=depth, scratch_dir=work_dir)
    finally:
        tmp_path.unlink(missing_ok=True)


def scan_uploaded_file_path(
    filename: str,
    file_role: str,
    file_path: Path,
    *,
    scratch_dir: Path | None = None,
) -> dict[str, Any]:
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise SecurityScanError("disallowed_file_extension")
    if ext == ".zip" or file_role in {"cds_zip", "bulk_pdf_zip", "chr_json_zip"}:
        # Delegate directly to scan_zip_file so the outer archive is streamed to the scanner once.
        return scan_zip_file(file_path, scratch_dir=scratch_dir)
    scanner = get_malware_scanner()
    clean, reason = scanner.scan_file(file_path)
    if not clean:
        raise SecurityScanError(reason or "malware_detected")
    return {"entry_count": 1, "total_extracted_bytes": file_path.stat().st_size}


def scan_uploaded_file(filename: str, file_role: str, data: bytes) -> dict[str, Any]:
    work_dir = get_job_scratch_dir(None)
    ext = Path(filename).suffix.lower() or ".bin"
    tmp_fd, tmp_name = tempfile.mkstemp(prefix="scan_upload_", suffix=ext, dir=str(work_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(data)
        return scan_uploaded_file_path(filename, file_role, tmp_path, scratch_dir=work_dir)
    finally:
        tmp_path.unlink(missing_ok=True)


def store_original_file_from_path(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    clinic_id: UUID | str,
    file_role: str,
    original_filename: str,
    file_path: Path,
    size_bytes: int,
    sha256: str,
    uploaded_by: UUID | str,
    actor_role: str,
    storage: StorageBackend | None = None,
    upload_method: str = "multipart",
) -> dict[str, Any]:
    """Stream an original upload from a disk scratch file into staging Blob and record SHA-256."""
    settings = get_settings()
    validate_file_role(file_role)
    if size_bytes > settings.max_upload_bytes:
        raise PayloadTooLargeError("payload_too_large")
    storage = storage or get_storage()
    safe_name = sanitize_blob_filename(original_filename)
    storage_path = validate_blob_path(
        f"jobs/{job_id}/originals/{file_role}/{sha256[:12]}_{safe_name}",
        required_prefix=f"jobs/{job_id}/",
    )

    storage.put_file(settings.staging_container, storage_path, file_path)

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_files (
                job_id, clinic_id, file_role, original_filename,
                storage_path, size_bytes, sha256, scan_status, uploaded_by
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, 'pending', %s)
            RETURNING *
            """,
            (
                str(job_id),
                str(clinic_id),
                file_role,
                safe_name,
                storage_path,
                size_bytes,
                sha256,
                str(uploaded_by),
            ),
        )
        rec = cur.fetchone()

    write_staging_audit(
        conn,
        clinic_id=clinic_id,
        job_id=job_id,
        event_type="file_uploaded",
        action="upload_file",
        resource_type="migration_file",
        resource_id=str(rec["id"]),
        actor_id=uploaded_by,
        actor_role=actor_role,
        details={
            "file_role": file_role,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "upload_method": upload_method,
        },
    )
    return dict(rec)


def store_original_file(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    clinic_id: UUID | str,
    file_role: str,
    original_filename: str,
    data: bytes,
    uploaded_by: UUID | str,
    actor_role: str,
    storage: StorageBackend | None = None,
) -> dict[str, Any]:
    """Store an immutable original upload from bytes (enforces max_upload_bytes)."""
    settings = get_settings()
    validate_file_role(file_role)
    if len(data) > settings.max_upload_bytes:
        raise PayloadTooLargeError("payload_too_large")
    storage = storage or get_storage()
    safe_name = sanitize_blob_filename(original_filename)
    digest = hashlib.sha256(data).hexdigest()
    storage_path = validate_blob_path(
        f"jobs/{job_id}/originals/{file_role}/{digest[:12]}_{safe_name}",
        required_prefix=f"jobs/{job_id}/",
    )

    storage.put_bytes(settings.staging_container, storage_path, data)

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_files (
                job_id, clinic_id, file_role, original_filename,
                storage_path, size_bytes, sha256, scan_status, uploaded_by
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, 'pending', %s)
            RETURNING *
            """,
            (
                str(job_id),
                str(clinic_id),
                file_role,
                safe_name,
                storage_path,
                len(data),
                digest,
                str(uploaded_by),
            ),
        )
        rec = cur.fetchone()

    write_staging_audit(
        conn,
        clinic_id=clinic_id,
        job_id=job_id,
        event_type="file_uploaded",
        action="upload_file",
        resource_type="migration_file",
        resource_id=str(rec["id"]),
        actor_id=uploaded_by,
        actor_role=actor_role,
        details={"file_role": file_role, "size_bytes": len(data), "sha256": digest},
    )
    return dict(rec)


def scan_job_files(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    clinic_id: UUID | str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    storage: StorageBackend | None = None,
) -> list[dict[str, Any]]:
    """Scan all pending uploaded files for a job using ephemeral disk scratch files (bounded RAM)."""
    settings = get_settings()
    storage = storage or get_storage()
    with conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM public.migration_files WHERE job_id = %s ORDER BY created_at",
            (str(job_id),),
        )
        files = cur.fetchall()
    if not files:
        raise SecurityScanError("no_files_uploaded")

    scratch_dir = get_job_scratch_dir(job_id)
    results: list[dict[str, Any]] = []
    for f in files:
        ext = Path(f["original_filename"]).suffix.lower() or ".bin"
        tmp_fd, tmp_name = tempfile.mkstemp(prefix="scan_job_file_", suffix=ext, dir=str(scratch_dir))
        os.close(tmp_fd)
        tmp_path = Path(tmp_name)
        try:
            download_verified_file(
                storage,
                settings.staging_container,
                f["storage_path"],
                tmp_path,
                expected_sha256=f["sha256"],
            )
            summary = scan_uploaded_file_path(
                f["original_filename"], f["file_role"], tmp_path, scratch_dir=scratch_dir
            )
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE public.migration_files SET scan_status = 'clean', scan_reason_code = NULL WHERE id = %s",
                    (str(f["id"]),),
                )
            write_staging_audit(
                conn,
                clinic_id=clinic_id,
                job_id=job_id,
                event_type="file_scanned",
                action="scan_clean",
                resource_type="migration_file",
                resource_id=str(f["id"]),
                actor_id=actor_id,
                actor_role=actor_role,
                details={"file_role": f["file_role"], "scan_status": "clean", "sha256": f["sha256"]},
            )
            results.append({"file_id": str(f["id"]), "status": "clean", **summary})
        except SecurityScanError as exc:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE public.migration_files SET scan_status = 'rejected', scan_reason_code = %s WHERE id = %s",
                    (exc.reason_code, str(f["id"])),
                )
            write_staging_audit(
                conn,
                clinic_id=clinic_id,
                job_id=job_id,
                event_type="file_rejected",
                action="scan_rejected",
                resource_type="migration_file",
                resource_id=str(f["id"]),
                actor_id=actor_id,
                actor_role=actor_role,
                severity="warning",
                details={
                    "file_role": f["file_role"],
                    "scan_status": "rejected",
                    "scan_reason_code": exc.reason_code,
                },
            )
            # Durably commit the rejected scan status and append-only file_rejected audit entry
            # BEFORE raising so caller rollbacks in API/worker error handlers never erase them.
            conn.commit()
            raise
        finally:
            tmp_path.unlink(missing_ok=True)
    return results


def init_chunked_upload(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    clinic_id: UUID | str,
    file_role: str,
    original_filename: str,
    total_chunks: int,
    created_by: UUID | str,
) -> dict[str, Any]:
    validate_file_role(file_role)
    if total_chunks < 1:
        raise ValueError("total_chunks_must_be_positive")
    safe_name = sanitize_blob_filename(original_filename)
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_upload_sessions (
                job_id, clinic_id, file_role, original_filename, total_chunks, received_bytes, created_by
            ) VALUES (%s, %s, %s, %s, %s, 0, %s)
            RETURNING *
            """,
            (str(job_id), str(clinic_id), file_role, safe_name, total_chunks, str(created_by)),
        )
        return dict(cur.fetchone())


def save_upload_chunk_from_path(
    conn: psycopg.Connection,
    *,
    session_id: UUID | str,
    chunk_index: int,
    file_path: Path,
    chunk_size: int,
    storage: StorageBackend | None = None,
) -> dict[str, Any]:
    """Stream one chunk from disk scratch file to staging Blob, enforcing cumulative max_upload_bytes."""
    settings = get_settings()
    if chunk_size > settings.max_upload_bytes:
        raise PayloadTooLargeError("payload_too_large")
    storage = storage or get_storage()
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM public.migration_upload_sessions WHERE id = %s FOR UPDATE", (str(session_id),))
        sess = cur.fetchone()
        if not sess or sess["status"] != "in_progress":
            raise ValueError("upload_session_not_active")
        if chunk_index < 0 or chunk_index >= int(sess["total_chunks"]):
            raise ValueError("invalid_chunk_index")

        received_list = list(sess["received_chunks"] or [])
        prior_bytes = int(sess.get("received_bytes") or 0)
        new_total = prior_bytes + (chunk_size if chunk_index not in received_list else 0)
        if new_total > settings.max_upload_bytes:
            raise PayloadTooLargeError("payload_too_large")

        chunk_path = f"jobs/{sess['job_id']}/chunks/{session_id}/{chunk_index:06d}.part"
        storage.put_file(settings.staging_container, chunk_path, file_path)
        received = sorted(set(received_list) | {chunk_index})
        cur.execute(
            """
            UPDATE public.migration_upload_sessions
            SET received_chunks = %s::jsonb, received_bytes = %s
            WHERE id = %s
            RETURNING *
            """,
            (json.dumps(received), new_total, str(session_id)),
        )
        return dict(cur.fetchone())


def save_upload_chunk(
    conn: psycopg.Connection,
    *,
    session_id: UUID | str,
    chunk_index: int,
    data: bytes,
    storage: StorageBackend | None = None,
) -> dict[str, Any]:
    work_dir = get_job_scratch_dir(None)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix="chunk_", dir=str(work_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(data)
        return save_upload_chunk_from_path(
            conn,
            session_id=session_id,
            chunk_index=chunk_index,
            file_path=tmp_path,
            chunk_size=len(data),
            storage=storage,
        )
    finally:
        tmp_path.unlink(missing_ok=True)


def complete_chunked_upload(
    conn: psycopg.Connection,
    *,
    session_id: UUID | str,
    actor_id: UUID | str,
    actor_role: str,
    storage: StorageBackend | None = None,
) -> dict[str, Any]:
    """Assemble uploaded chunks via disk scratch files (bounded RAM) and upload final original blob."""
    settings = get_settings()
    storage = storage or get_storage()
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM public.migration_upload_sessions WHERE id = %s FOR UPDATE", (str(session_id),))
        sess = cur.fetchone()
        if not sess or sess["status"] != "in_progress":
            raise ValueError("upload_session_not_active")
        expected = list(range(sess["total_chunks"]))
        if sorted(sess["received_chunks"] or []) != expected:
            raise ValueError("missing_upload_chunks")

        scratch_dir = get_job_scratch_dir(sess["job_id"])
        asm_fd, asm_name = tempfile.mkstemp(prefix="assembled_", dir=str(scratch_dir))
        asm_path = Path(asm_name)
        part_fd, part_name = tempfile.mkstemp(prefix="chunk_dl_", dir=str(scratch_dir))
        os.close(part_fd)
        part_path = Path(part_name)
        try:
            hasher = hashlib.sha256()
            total_size = 0
            chunk_paths: list[str] = []
            with os.fdopen(asm_fd, "wb") as out_fh:
                for idx in expected:
                    chunk_path = f"jobs/{sess['job_id']}/chunks/{session_id}/{idx:06d}.part"
                    chunk_paths.append(chunk_path)
                    storage.download_to_file(settings.staging_container, chunk_path, part_path)
                    with open(part_path, "rb") as pfh:
                        while True:
                            buf = pfh.read(STREAM_CHUNK_SIZE)
                            if not buf:
                                break
                            total_size += len(buf)
                            if total_size > settings.max_upload_bytes:
                                raise PayloadTooLargeError("payload_too_large")
                            hasher.update(buf)
                            out_fh.write(buf)

            digest = hasher.hexdigest()
            rec = store_original_file_from_path(
                conn,
                job_id=sess["job_id"],
                clinic_id=sess["clinic_id"],
                file_role=sess["file_role"],
                original_filename=sess["original_filename"],
                file_path=asm_path,
                size_bytes=total_size,
                sha256=digest,
                uploaded_by=actor_id,
                actor_role=actor_role,
                storage=storage,
                upload_method="chunked",
            )
            cur.execute(
                "UPDATE public.migration_upload_sessions SET status = 'completed', received_bytes = %s WHERE id = %s",
                (total_size, str(session_id)),
            )
            for cp in chunk_paths:
                storage.delete_blob(settings.staging_container, cp)
            return rec
        finally:
            asm_path.unlink(missing_ok=True)
            part_path.unlink(missing_ok=True)


def prepare_sas_upload(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    clinic_id: UUID | str,
    file_role: str,
    original_filename: str,
    expected_size_bytes: int | None,
    created_by: UUID | str,
    actor_role: str,
    ttl_minutes: int = DEFAULT_SAS_TTL_MINUTES,
    storage: StorageBackend | None = None,
) -> dict[str, Any]:
    """Generate a short-lived direct-to-Blob SAS upload URL targeting an isolated sas_inbox path."""
    settings = get_settings()
    validate_file_role(file_role)
    ttl = validate_sas_ttl_minutes(ttl_minutes)
    if expected_size_bytes is not None:
        if expected_size_bytes < 0:
            raise ValueError("invalid_expected_size")
        if expected_size_bytes > settings.max_upload_bytes:
            raise PayloadTooLargeError("payload_too_large")

    safe_name = sanitize_blob_filename(original_filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise SecurityScanError("disallowed_file_extension")

    storage = storage or get_storage()
    nonce = uuid.uuid4().hex[:12]
    # Mint SAS exclusively to an untrusted client-writable inbox path; on completion the server
    # copies verified bytes to an immutable server-only path under jobs/{job_id}/originals/.
    sas_inbox_path = validate_blob_path(
        f"jobs/{job_id}/sas_inbox/{file_role}/{nonce}_{safe_name}",
        required_prefix=f"jobs/{job_id}/",
    )
    sas_info = storage.generate_upload_sas(settings.staging_container, sas_inbox_path, ttl_minutes=ttl)

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_upload_sessions (
                job_id, clinic_id, file_role, original_filename,
                total_chunks, received_bytes, storage_path, status, created_by
            ) VALUES (%s, %s, %s, %s, 1, %s, %s, 'in_progress', %s)
            RETURNING *
            """,
            (
                str(job_id),
                str(clinic_id),
                file_role,
                safe_name,
                int(expected_size_bytes or 0),
                sas_inbox_path,
                str(created_by),
            ),
        )
        sess = dict(cur.fetchone())

    write_staging_audit(
        conn,
        clinic_id=clinic_id,
        job_id=job_id,
        event_type="sas_upload_prepared",
        action="prepare_sas_upload",
        resource_type="migration_upload_session",
        resource_id=str(sess["id"]),
        actor_id=created_by,
        actor_role=actor_role,
        details={
            "file_role": file_role,
            "size_bytes": int(expected_size_bytes or 0),
            "upload_method": "direct_sas",
            "blob_path": sas_inbox_path,
        },
    )
    return {
        "session_id": str(sess["id"]),
        "max_upload_bytes": settings.max_upload_bytes,
        **sas_info,
    }


def complete_sas_upload(
    conn: psycopg.Connection,
    *,
    session_id: UUID | str,
    actor_id: UUID | str,
    actor_role: str,
    expected_job_id: UUID | str | None = None,
    expected_clinic_id: UUID | str | None = None,
    storage: StorageBackend | None = None,
) -> dict[str, Any]:
    """Finalize a direct-to-Blob SAS upload: verify scope & size, copy to immutable server-only path, record SHA-256."""
    settings = get_settings()
    storage = storage or get_storage()
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM public.migration_upload_sessions WHERE id = %s FOR UPDATE", (str(session_id),))
        sess = cur.fetchone()
        if not sess:
            raise ValueError("sas_upload_session_not_found")
        if expected_clinic_id is not None and str(sess["clinic_id"]) != str(expected_clinic_id):
            raise UploadSessionScopeError("sas_session_clinic_mismatch")
        if expected_job_id is not None and str(sess["job_id"]) != str(expected_job_id):
            raise UploadSessionScopeError("sas_session_job_mismatch")
        if sess["status"] != "in_progress" or not sess.get("storage_path"):
            raise ValueError("sas_upload_session_not_active")
        validate_file_role(sess["file_role"])
        sas_inbox_path = validate_blob_path(
            sess["storage_path"],
            required_prefix=f"jobs/{sess['job_id']}/",
        )
        if not storage.exists(settings.staging_container, sas_inbox_path):
            raise ValueError("sas_blob_not_uploaded")

        actual_size = storage.get_blob_size(settings.staging_container, sas_inbox_path)
        if actual_size > settings.max_upload_bytes:
            storage.delete_blob(settings.staging_container, sas_inbox_path)
            cur.execute(
                "UPDATE public.migration_upload_sessions SET status = 'aborted' WHERE id = %s",
                (str(session_id),),
            )
            raise PayloadTooLargeError("payload_too_large")

        scratch_dir = get_job_scratch_dir(sess["job_id"])
        tmp_fd, tmp_name = tempfile.mkstemp(prefix="sas_verify_", dir=str(scratch_dir))
        os.close(tmp_fd)
        tmp_path = Path(tmp_name)
        try:
            storage.download_to_file(settings.staging_container, sas_inbox_path, tmp_path)
            hasher = hashlib.sha256()
            downloaded_size = 0
            with open(tmp_path, "rb") as fh:
                while True:
                    buf = fh.read(STREAM_CHUNK_SIZE)
                    if not buf:
                        break
                    downloaded_size += len(buf)
                    if downloaded_size > settings.max_upload_bytes:
                        storage.delete_blob(settings.staging_container, sas_inbox_path)
                        cur.execute(
                            "UPDATE public.migration_upload_sessions SET status = 'aborted' WHERE id = %s",
                            (str(session_id),),
                        )
                        raise PayloadTooLargeError("payload_too_large")
                    hasher.update(buf)
            digest = hasher.hexdigest()

            # Seal into an immutable server-only path that the client's blob-scoped SAS cannot write to.
            sealed_nonce = uuid.uuid4().hex[:8]
            safe_name = sanitize_blob_filename(sess["original_filename"])
            immutable_storage_path = validate_blob_path(
                f"jobs/{sess['job_id']}/originals/{sess['file_role']}/{digest[:12]}_{sealed_nonce}_{safe_name}",
                required_prefix=f"jobs/{sess['job_id']}/",
            )
            storage.put_file(settings.staging_container, immutable_storage_path, tmp_path)
        finally:
            tmp_path.unlink(missing_ok=True)

        # Remove the client-writable SAS inbox blob now that the sealed copy is durably stored.
        if sas_inbox_path != immutable_storage_path:
            storage.delete_blob(settings.staging_container, sas_inbox_path)

        cur.execute(
            """
            INSERT INTO public.migration_files (
                job_id, clinic_id, file_role, original_filename,
                storage_path, size_bytes, sha256, scan_status, uploaded_by
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, 'pending', %s)
            RETURNING *
            """,
            (
                str(sess["job_id"]),
                str(sess["clinic_id"]),
                sess["file_role"],
                safe_name,
                immutable_storage_path,
                downloaded_size,
                digest,
                str(actor_id),
            ),
        )
        rec = dict(cur.fetchone())
        cur.execute(
            "UPDATE public.migration_upload_sessions SET status = 'completed', received_bytes = %s, storage_path = %s WHERE id = %s",
            (downloaded_size, immutable_storage_path, str(session_id)),
        )

    write_staging_audit(
        conn,
        clinic_id=sess["clinic_id"],
        job_id=sess["job_id"],
        event_type="file_uploaded",
        action="complete_sas_upload",
        resource_type="migration_file",
        resource_id=str(rec["id"]),
        actor_id=actor_id,
        actor_role=actor_role,
        details={
            "file_role": sess["file_role"],
            "size_bytes": downloaded_size,
            "sha256": digest,
            "upload_method": "direct_sas",
        },
    )
    return rec
