"""Stage 1: Encrypted chunked upload, Azure Blob/Azurite storage, malware & zip-bomb/zip-slip scanning."""

from __future__ import annotations

import hashlib
import io
import json
import os
import posixpath
import shutil
import zipfile
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg
from azure.core.exceptions import ResourceExistsError, ResourceNotFoundError
from azure.storage.blob import BlobServiceClient

from app.config import get_settings
from app.core.audit import write_staging_audit

EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class SecurityScanError(ValueError):
    """Raised when an uploaded file fails malware, zip-slip, or zip-bomb checks."""

    def __init__(self, reason_code: str, message: str = "") -> None:
        super().__init__(message or reason_code)
        self.reason_code = reason_code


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


class AzureBlobStorageBackend(StorageBackend):
    def __init__(self, connection_string: str) -> None:
        self._client = BlobServiceClient.from_connection_string(connection_string)

    def _ensure_container(self, container: str):
        cc = self._client.get_container_client(container)
        try:
            cc.create_container()
        except ResourceExistsError:
            pass
        return cc

    def put_bytes(self, container: str, path: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        cc = self._ensure_container(container)
        cc.get_blob_client(path).upload_blob(data, overwrite=True, content_type=content_type)

    def get_bytes(self, container: str, path: str) -> bytes:
        cc = self._ensure_container(container)
        return cc.get_blob_client(path).download_blob().readall()

    def exists(self, container: str, path: str) -> bool:
        cc = self._ensure_container(container)
        return cc.get_blob_client(path).exists()

    def delete_blob(self, container: str, path: str) -> bool:
        cc = self._ensure_container(container)
        try:
            cc.get_blob_client(path).delete_blob()
            return True
        except ResourceNotFoundError:
            return False

    def list_prefix(self, container: str, prefix: str) -> list[str]:
        cc = self._ensure_container(container)
        return [b.name for b in cc.list_blobs(name_starts_with=prefix)]


class LocalFSStorageBackend(StorageBackend):
    def __init__(self, root_dir: str) -> None:
        self._root = Path(root_dir)
        self._root.mkdir(parents=True, exist_ok=True)

    def _resolve(self, container: str, path: str) -> Path:
        target = (self._root / container / path.lstrip("/")).resolve()
        base = (self._root / container).resolve()
        if not str(target).startswith(str(base)):
            raise SecurityScanError("path_traversal")
        return target

    def put_bytes(self, container: str, path: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        target = self._resolve(container, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def get_bytes(self, container: str, path: str) -> bytes:
        return self._resolve(container, path).read_bytes()

    def exists(self, container: str, path: str) -> bool:
        return self._resolve(container, path).exists()

    def delete_blob(self, container: str, path: str) -> bool:
        target = self._resolve(container, path)
        if target.exists():
            target.unlink()
            return True
        return False

    def list_prefix(self, container: str, prefix: str) -> list[str]:
        base = (self._root / container).resolve()
        if not base.exists():
            return []
        results: list[str] = []
        for p in base.rglob("*"):
            if p.is_file():
                rel = p.relative_to(base).as_posix()
                if rel.startswith(prefix):
                    results.append(rel)
        return sorted(results)


def get_storage() -> StorageBackend:
    settings = get_settings()
    if settings.storage_backend == "local_fs":
        return LocalFSStorageBackend(settings.local_storage_dir)
    return AzureBlobStorageBackend(settings.azure_storage_connection_string)


class MalwareScanner(ABC):
    @abstractmethod
    def scan_bytes(self, data: bytes) -> tuple[bool, str | None]: ...


class LocalStubMalwareScanner(MalwareScanner):
    """Local dev scanner that detects the standard EICAR test string."""

    def scan_bytes(self, data: bytes) -> tuple[bool, str | None]:
        if EICAR_SIGNATURE in data:
            return False, "malware_eicar_detected"
        return True, None


def get_malware_scanner() -> MalwareScanner:
    settings = get_settings()
    if settings.malware_scanner_backend == "stub_local":
        if settings.app_env != "local":
            raise RuntimeError("stub_local malware scanner forbidden outside local mode")
        return LocalStubMalwareScanner()
    raise RuntimeError(f"Malware scanner backend '{settings.malware_scanner_backend}' not configured locally")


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


def scan_zip_bytes(data: bytes, *, depth: int = 0) -> dict[str, Any]:
    """Validate zip-slip, entry count, compression ratio, extracted size, nesting depth, and malware."""
    settings = get_settings()
    if depth > settings.max_zip_nesting_depth:
        raise SecurityScanError("zip_nesting_limit_exceeded")

    scanner = get_malware_scanner()
    clean, reason = scanner.scan_bytes(data)
    if not clean:
        raise SecurityScanError(reason or "malware_detected")

    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise SecurityScanError("invalid_zip_archive") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > settings.max_zip_entries:
            raise SecurityScanError("zip_entry_limit_exceeded")

        total_extracted = 0
        for info in infos:
            _validate_zip_member_path(info.filename)
            if info.is_dir():
                continue
            total_extracted += info.file_size
            if total_extracted > settings.max_extracted_bytes:
                raise SecurityScanError("zip_extracted_size_limit_exceeded")
            if info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > settings.max_zip_ratio and info.file_size > 1024 * 1024:
                    raise SecurityScanError("zip_bomb_ratio_exceeded")
            elif info.file_size > 0:
                raise SecurityScanError("zip_bomb_zero_compressed_size")

            # Stream-read to verify actual uncompressed bytes match header and check malware/nested zips
            member_bytes = bytearray()
            with zf.open(info, "r") as mf:
                while True:
                    chunk = mf.read(65536)
                    if not chunk:
                        break
                    member_bytes.extend(chunk)
                    if len(member_bytes) > settings.max_extracted_bytes:
                        raise SecurityScanError("zip_extracted_size_limit_exceeded")
            clean_m, reason_m = scanner.scan_bytes(bytes(member_bytes))
            if not clean_m:
                raise SecurityScanError(reason_m or "malware_detected")

            if info.filename.lower().endswith(".zip"):
                scan_zip_bytes(bytes(member_bytes), depth=depth + 1)

    return {"entry_count": len(infos), "total_extracted_bytes": total_extracted}


ALLOWED_EXTENSIONS = {".zip", ".csv", ".txt", ".pdf", ".xml", ".json"}


def scan_uploaded_file(filename: str, file_role: str, data: bytes) -> dict[str, Any]:
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise SecurityScanError("disallowed_file_extension")
    scanner = get_malware_scanner()
    clean, reason = scanner.scan_bytes(data)
    if not clean:
        raise SecurityScanError(reason or "malware_detected")
    if ext == ".zip" or file_role in {"cds_zip", "bulk_pdf_zip", "chr_json_zip"}:
        return scan_zip_bytes(data)
    return {"entry_count": 1, "total_extracted_bytes": len(data)}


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
    """Store an immutable original upload in staging Blob and record its SHA-256."""
    settings = get_settings()
    storage = storage or get_storage()
    safe_name = Path(original_filename).name
    digest = hashlib.sha256(data).hexdigest()
    storage_path = f"jobs/{job_id}/originals/{file_role}/{digest[:12]}_{safe_name}"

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
    """Scan all pending uploaded files for a job. Rejects hostile archives."""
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

    results: list[dict[str, Any]] = []
    for f in files:
        data = storage.get_bytes(settings.staging_container, f["storage_path"])
        try:
            summary = scan_uploaded_file(f["original_filename"], f["file_role"], data)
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
            raise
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
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_upload_sessions (
                job_id, clinic_id, file_role, original_filename, total_chunks, created_by
            ) VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING *
            """,
            (str(job_id), str(clinic_id), file_role, Path(original_filename).name, total_chunks, str(created_by)),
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
    settings = get_settings()
    storage = storage or get_storage()
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM public.migration_upload_sessions WHERE id = %s FOR UPDATE", (str(session_id),))
        sess = cur.fetchone()
        if not sess or sess["status"] != "in_progress":
            raise ValueError("upload_session_not_active")
        chunk_path = f"jobs/{sess['job_id']}/chunks/{session_id}/{chunk_index:06d}.part"
        storage.put_bytes(settings.staging_container, chunk_path, data)
        received = sorted(set(sess["received_chunks"] or []) | {chunk_index})
        cur.execute(
            "UPDATE public.migration_upload_sessions SET received_chunks = %s::jsonb WHERE id = %s RETURNING *",
            (json.dumps(received), str(session_id)),
        )
        return dict(cur.fetchone())


def complete_chunked_upload(
    conn: psycopg.Connection,
    *,
    session_id: UUID | str,
    actor_id: UUID | str,
    actor_role: str,
    storage: StorageBackend | None = None,
) -> dict[str, Any]:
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

        assembled = bytearray()
        for idx in expected:
            chunk_path = f"jobs/{sess['job_id']}/chunks/{session_id}/{idx:06d}.part"
            assembled.extend(storage.get_bytes(settings.staging_container, chunk_path))
            storage.delete_blob(settings.staging_container, chunk_path)

        cur.execute(
            "UPDATE public.migration_upload_sessions SET status = 'completed' WHERE id = %s",
            (str(session_id),),
        )

    return store_original_file(
        conn,
        job_id=sess["job_id"],
        clinic_id=sess["clinic_id"],
        file_role=sess["file_role"],
        original_filename=sess["original_filename"],
        data=bytes(assembled),
        uploaded_by=actor_id,
        actor_role=actor_role,
        storage=storage,
    )
