"""FastAPI entry point: Upload Portal, Clinician Sample-Chart Validation UI, and API."""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode
from uuid import UUID

from cryptography.exceptions import InvalidTag
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import __version__
from app.adapters import ADAPTERS
from app.config import get_settings
from app.core.archive import build_certificate_payload, generate_completion_certificate_pdf
from app.core.audit import log_safe_event, write_staging_audit
from app.core.auth import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    AccountLockedError,
    AuthenticatedUser,
    _lookup_session,
    authenticate_user,
    can_view_decrypted_phi,
    create_session,
    decode_access_token,
    enforce_clinic_scope,
    enforce_clinician_signoff_authority,
    extract_request_token,
    get_current_user,
    get_optional_user,
    require_roles,
    revoke_session,
    verify_csrf_for_cookie_request,
)
from app.core.autodetect import detect_export_kit, is_ignorable_upload_filename
from app.core.cds_parser import UnsafeXMLError
from app.core.chart_preview import build_patient_preview_card, select_featured_patient_ids
from app.core.cutover_writer import PreflightError, RollbackBlockedError, execute_cutover, rollback_batch
from app.core.encryption import FieldEncryptor
from app.core.jobs import (
    IllegalStateTransitionError,
    JobAlreadyProcessingError,
    create_job,
    get_job,
    queue_dry_run,
    request_cutover,
    transition_job,
)
from app.core.pipeline import run_dry_run_pipeline
from app.core.staging_wipe import (
    WipeBlockedError,
    auto_finalize_accepted_job,
    confirm_staging_destruction,
    count_quarantined_dicom_files,
    execute_staging_wipe,
)
from app.core.upload import (
    DEFAULT_SAS_TTL_MINUTES,
    MAX_SAS_TTL_MINUTES,
    MIN_SAS_TTL_MINUTES,
    STREAM_CHUNK_SIZE,
    UPLOADABLE_JOB_STATUSES,
    DuplicateUploadError,
    PayloadTooLargeError,
    SecurityScanError,
    UploadSessionScopeError,
    complete_chunked_upload,
    complete_sas_upload,
    get_job_scratch_dir,
    get_malware_scanner,
    get_storage,
    init_chunked_upload,
    prepare_sas_upload,
    sanitize_blob_filename,
    save_upload_chunk_from_path,
    store_original_file_from_path,
    validate_file_role,
    validate_upload_before_store,
)
from app.core.validator import (
    DuplicateAlreadyResolvedError,
    accept_failed_patient,
    is_duplicate_patient_warning_code,
    mark_sample_chart_reviewed,
    record_cutover_signoff,
    record_final_acceptance,
    resolve_count_discrepancy,
    resolve_duplicate_patient,
)
from app.db.session import enclave_conn_for_clinic, staging_conn

app = FastAPI(
    title="Northstar One-Click EMR Migration Platform",
    version=__version__,
    description="Standalone multi-EMR migration service built to PHIPA requirements.",
)

app.mount(
    "/static",
    StaticFiles(directory=str(Path(__file__).resolve().parent / "static")),
    name="static",
)

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))
REDACTED_PHI_PLACEHOLDER = "[Redacted — clinical role required]"
UNREADABLE_WARNING_PLACEHOLDER = "[Unreadable encrypted warning — decryption failed]"


def _safe_decrypt_warning_text(
    encryptor: FieldEncryptor | None,
    ciphertext: str | None,
    *,
    job_id: UUID | str,
    warning_id: Any,
) -> str:
    if encryptor is None or ciphertext is None:
        return ""
    try:
        return encryptor.decrypt_str(ciphertext) or ""
    except (InvalidTag, ValueError, Exception) as exc:
        log_safe_event(
            "warning_decryption_failed",
            job_id=str(job_id),
            warning_id=str(warning_id),
            error_type=type(exc).__name__,
        )
        return UNREADABLE_WARNING_PLACEHOLDER


def _safe_decrypt_suggestion_json(
    encryptor: FieldEncryptor | None,
    ciphertext: str | None,
    *,
    job_id: UUID | str,
    suggestion_id: Any,
) -> Any:
    if encryptor is None or ciphertext is None:
        return {}
    try:
        return encryptor.decrypt_json(ciphertext)
    except (InvalidTag, ValueError, Exception) as exc:
        log_safe_event(
            "ai_suggestion_decryption_failed",
            job_id=str(job_id),
            suggestion_id=str(suggestion_id),
            error_type=type(exc).__name__,
        )
        return {"error": "Unreadable encrypted suggestion"}


def _humanize_key(key: str) -> str:
    return key.replace("_", " ").strip().title()


def _format_value(val: Any) -> str:
    if val is None or val == "":
        return "—"
    if isinstance(val, bool):
        return "Yes" if val else "No"
    if isinstance(val, list):
        if not val:
            return "—"
        return ", ".join(_format_value(v) for v in val)
    if isinstance(val, dict):
        parts = [f"{_humanize_key(str(k))}: {_format_value(v)}" for k, v in val.items() if v not in (None, "", [], {})]
        return "; ".join(parts) if parts else "—"
    return str(val)


def _format_ai_suggestion_fields(payload: Any) -> list[tuple[str, str]]:
    if isinstance(payload, str):
        return [("Details", payload)]
    if not isinstance(payload, dict):
        return [("Details", _format_value(payload))]
    skip_keys = {"suggestion_type", "source_page", "confidence"}
    fields: list[tuple[str, str]] = []
    for k, v in payload.items():
        if k in skip_keys or v in (None, "", [], {}):
            continue
        fields.append((_humanize_key(str(k)), _format_value(v)))
    if not fields:
        for k, v in payload.items():
            if v not in (None, "", [], {}):
                fields.append((_humanize_key(str(k)), _format_value(v)))
    return fields or [("Details", "—")]


def _format_confidence_display(confidence: Any) -> str:
    try:
        val = float(confidence) if confidence is not None else 0.0
    except (TypeError, ValueError):
        return "Not scored"
    if val <= 0.0:
        return "Not scored"
    return f"{int(round(val * 100))}% ({val:.2f})"


def _format_fhir_row_fields(row: Any) -> list[tuple[str, str]]:
    if not isinstance(row, dict):
        return [("Value", _format_value(row))]
    fields: list[tuple[str, str]] = []
    for k, v in row.items():
        if v in (None, "", [], {}):
            continue
        fields.append((_humanize_key(str(k)), _format_value(v)))
    return fields


def _get_upload_kit(
    adapter_name: str, mode: str, files: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], str]:
    """Return adapter/mode-aware checklist items and the next missing upload role."""
    if mode == "bulk_pdf" or adapter_name == "bulk_pdf":
        specs = [
            ("bulk_pdf_zip", "Bulk PDF Charts ZIP", True, "ZIP archive containing patient chart PDFs (.zip)", ".zip"),
            ("patient_list_csv", "Patient List CSV (PatientList.csv)", True, "CSV mapping patient IDs to demographics (.csv / .txt)", ".csv,.txt"),
        ]
    elif adapter_name == "ps_suite":
        is_initial = mode != "delta"
        specs = [
            ("cds_zip", "CDS 5.1/5.2 XML ZIP", True, "TELUS PS Suite CDS XML export archive (.zip)", ".zip"),
            ("patient_list_csv", "Patient List (PatientList.txt)", is_initial, "PS Suite PatientList.txt or .csv", ".txt,.csv"),
            ("appointments_csv", "Appointments (Appointments.csv)", is_initial, "PS Suite Appointments.csv", ".csv,.txt"),
            ("address_book_csv", "Address Book (AddressBook.csv)", is_initial, "PS Suite AddressBook.csv", ".csv,.txt"),
        ]
    else:
        specs = [
            ("cds_zip", "CDS 5.1/5.2 XML ZIP", True, "OntarioMD CDS 5.1/5.2 XML export archive (.zip)", ".zip"),
            ("patient_list_csv", "Patient List CSV / .txt", False, "Optional reconciliation patient list (.csv / .txt)", ".csv,.txt"),
            ("appointments_csv", "Appointments CSV", False, "Optional supplemental appointments (.csv / .txt)", ".csv,.txt"),
            ("address_book_csv", "Address Book CSV", False, "Optional referral / address book (.csv / .txt)", ".csv,.txt"),
        ]

    uploaded_by_role: dict[str, list[str]] = {}
    for f in files:
        if f.get("scan_status") != "rejected":
            uploaded_by_role.setdefault(f["file_role"], []).append(f["original_filename"])

    kit: list[dict[str, Any]] = []
    for role, label, required, hint, accept in specs:
        matched = uploaded_by_role.get(role, [])
        kit.append(
            {
                "role": role,
                "label": label,
                "required": required,
                "hint": hint,
                "accept": accept,
                "uploaded": len(matched) > 0,
                "uploaded_files": matched,
            }
        )

    next_role = next((item["role"] for item in kit if item["required"] and not item["uploaded"]), None)
    if next_role is None:
        next_role = next((item["role"] for item in kit if not item["uploaded"]), None)
    if next_role is None:
        next_role = kit[0]["role"] if kit else "cds_zip"
    return kit, next_role


def _friendly_ui_error(status_code: int, detail: str) -> tuple[str, str]:
    code = str(detail or "").strip()
    if status_code == 403:
        if code in {"clinical_role_required_for_phi", "clinician_role_required"}:
            return (
                "Clinician Role Required",
                "This page contains decrypted patient health information or clinical sign-off controls restricted to authorized clinic clinicians.",
            )
        if code == "cross_clinic_access_denied":
            return (
                "Clinic Access Restricted",
                "You do not have permission to view migration jobs belonging to another clinic.",
            )
        return (
            "Access Restricted",
            "Your account role does not have permission to access this page.",
        )
    if status_code == 404:
        return (
            "Not Found",
            "The requested migration job or patient record could not be found.",
        )
    return ("Request Error", code or "Unable to complete your request.")


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException):
    if request.url.path.startswith("/ui/"):
        if exc.status_code == 401:
            next_path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
            return RedirectResponse(
                url=f"/ui/login?next={quote(next_path, safe='/?=&')}",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        if exc.status_code in {403, 404}:
            user = _get_optional_user(request)
            title, message = _friendly_ui_error(exc.status_code, str(exc.detail or ""))
            back_url = None
            parts = [p for p in request.url.path.split("/") if p]
            if len(parts) >= 4 and parts[0] == "ui" and parts[1] == "jobs":
                back_url = f"/ui/jobs/{parts[2]}"
            return templates.TemplateResponse(
                request=request,
                name="error.html",
                context={
                    "status_code": exc.status_code,
                    "error_title": title,
                    "error_message": message,
                    "back_url": back_url,
                    "user": user,
                    "csrf_token": user.csrf_token if user else "",
                },
                status_code=exc.status_code,
            )
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=exc.headers,
    )

_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


@app.middleware("http")
async def security_and_phi_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    settings = get_settings()
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Content-Security-Policy", _CSP_HEADER)
    if request.url.path not in {"/health", "/ready"} and not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
    if settings.app_env != "local":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


class LoginRequest(BaseModel):
    email: str
    password: str


class CreateJobRequest(BaseModel):
    clinic_id: UUID
    adapter_name: str = "ps_suite"
    mode: str = "initial"


class ChunkInitRequest(BaseModel):
    file_role: str
    original_filename: str
    total_chunks: int


class SASUploadPrepareRequest(BaseModel):
    file_role: str
    original_filename: str
    expected_size_bytes: int | None = None
    ttl_minutes: int = Field(default=DEFAULT_SAS_TTL_MINUTES, ge=MIN_SAS_TTL_MINUTES, le=MAX_SAS_TTL_MINUTES)


class QueueDryRunRequest(BaseModel):
    enable_ai_suggestions: bool = False


class SignoffRequest(BaseModel):
    acknowledged_scope_limits: list[str] = []
    notes: str | None = None


class AISuggestionReviewRequest(BaseModel):
    decision: str  # 'approved' or 'rejected'


class DuplicateResolutionRequest(BaseModel):
    action: str  # 'skip_duplicate' or 'keep_separate'


class AcceptFailedPatientRequest(BaseModel):
    reason: str
    reason_code: str = "clinician_accepted_failed_patient"


class ResolveCountDiscrepancyRequest(BaseModel):
    reason: str


class ApproveAndCutoverRequest(BaseModel):
    acknowledged_scope_limits: list[str] = []
    notes: str | None = None


class AcceptAndCertifyRequest(BaseModel):
    notes: str | None = None


class ConfirmDestructionRequest(BaseModel):
    confirm_key_purged: bool = False
    confirm_backup_retention_expired: bool = False


def _humanize_job_error(error_code: str | None, failed_stage_label: str) -> str:
    """Convert a technical job error_code into a clear, strictly PHI-free explanation."""
    raw = (error_code or "").strip()
    if not raw:
        return f"{failed_stage_label} did not complete. Review the audit details or retry with a verified clinic export."
    exact = {
        "malware_detected": "Security scan blocked an uploaded file because a malware signature was detected.",
        "malware_scanner_unavailable": "Malware scanning service is temporarily unavailable; upload was halted fail-closed.",
        "zip_slip": "Archive rejected because it contains unsafe directory traversal paths.",
        "zip_bomb": "Archive rejected because it exceeds safe extraction size or compression ratio limits.",
        "invalid_zip_archive": "Uploaded archive is corrupted or not a valid ZIP file.",
        "missing_cds_zip_upload": "No OntarioMD CDS XML archive (.zip) was found in the dropped export kit.",
        "bulk_pdf_requires_zip_and_patient_list": "Bulk PDF migration requires both a PDF Charts ZIP and a Patient List CSV/TXT.",
        "unsafe_xml_entity": "XML file was blocked because it contains prohibited DTD or XML entity declarations.",
        "signoff_hash_mismatch_or_missing": "Staged data changed after clinician sign-off. Re-verify and approve cutover again.",
        "valid_clinician_signoff_required": "A valid clinic clinician authorization is required before enclave cutover.",
        "enclave_clinic_identity_mismatch": "Target enclave clinic binding does not match this clinic. Cutover halted fail-closed.",
        "duplicate_patient_email_in_staging": "Two staged patients share the same email address. Resolve the duplicate before cutover.",
        "duplicate_patient_email_in_enclave": "A staged patient email conflicts with a different patient already in the enclave.",
        "cutover_unique_violation": "A unique constraint conflict occurred while writing to the clinic enclave.",
        "cutover_db_error": "A database error occurred while writing to the clinic enclave. No partial batch was left active.",
        "unresolved_failed_patients": "One or more failed patient files must be resolved before cutover can proceed.",
    }
    if raw in exact:
        return exact[raw]
    if raw.startswith("post_cutover_reconciliation_failed:"):
        parts = raw.split(":")
        tbl = parts[1] if len(parts) > 1 else "records"
        counts = parts[2].replace("_vs_", " vs ") if len(parts) > 2 else ""
        return f"Post-cutover enclave reconciliation mismatch on {tbl} ({counts}). The cutover batch was halted safely."
    if raw.startswith("missing_enclave_table:") or raw.startswith("missing_provenance_columns:"):
        return f"Target clinic enclave schema preflight check failed ({raw}). Contact Northstar operations."
    if raw.startswith("malware_"):
        return f"Security scan rejected the export ({raw})."
    return f"{failed_stage_label} failed ({raw})."


def _compute_three_step_state(
    job: dict[str, Any],
    destruction_record: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compute the 3-step stepper state (1. Drop Export -> 2. Verify & Cut Over -> 3. Live & Certified).

    On failed jobs, highlights the actual failed stage using job.last_stable_status (and error_code)
    and produces a clear PHI-free error banner message.
    """
    st = str(job.get("status") or "uploaded")
    last_stable = str(job.get("last_stable_status") or "")
    err_code = str(job.get("error_code") or "")
    destruction_confirmed = bool(
        st == "wiped" and destruction_record and destruction_record.get("status") == "destruction_confirmed"
    )

    failed_step: int | None = None
    failed_stage_label = ""
    failed_error_message = ""

    if st in {"failed", "rejected"}:
        if last_stable in {"cut_over", "accepted"} or err_code.startswith(("wipe_", "staging_key_purge", "enclave_")):
            failed_step = 3
            failed_stage_label = "Step 3 — Live & Certified"
            steps = {1: "done", 2: "done", 3: "error"}
        elif (
            last_stable in {"awaiting_signoff", "approved", "cutting_over", "rolled_back"}
            or err_code.startswith(
                ("cutover_", "post_cutover_", "signoff_", "duplicate_patient_email", "missing_enclave_", "enclave_clinic_")
            )
        ):
            failed_step = 2
            failed_stage_label = "Step 2 — Verify & Cut Over"
            steps = {1: "done", 2: "error", 3: "pending"}
        else:
            failed_step = 1
            failed_stage_label = "Step 1 — Drop Export & Dry-Run"
            steps = {1: "error", 2: "pending", 3: "pending"}
        failed_error_message = _humanize_job_error(err_code, failed_stage_label)
    elif st == "rolled_back":
        steps = {1: "done", 2: "error", 3: "pending"}
    elif destruction_confirmed:
        steps = {1: "done", 2: "done", 3: "done"}
    elif st in {"cut_over", "accepted", "wiped"}:
        steps = {1: "done", 2: "done", 3: "current"}
    elif st in {"awaiting_signoff", "approved", "cutting_over"}:
        steps = {1: "done", 2: "current", 3: "pending"}
    else:
        steps = {1: "current", 2: "pending", 3: "pending"}

    return {
        "steps": steps,
        "failed_step": failed_step,
        "failed_stage_label": failed_stage_label,
        "failed_error_message": failed_error_message,
        "destruction_confirmed": destruction_confirmed,
    }


def _resolve_clinic_for_drop(
    conn: Any,
    user: AuthenticatedUser,
    requested_clinic_id: str | None,
) -> UUID:
    """Auto-infer the clinic from the logged-in user (or validate operator selection)."""
    if user.role != "northstar_operator":
        if not user.clinic_id:
            raise HTTPException(status_code=403, detail="clinic_scope_missing")
        if requested_clinic_id:
            try:
                req_uuid = UUID(requested_clinic_id)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="invalid_clinic_id") from exc
            enforce_clinic_scope(user, req_uuid)
            return req_uuid
        return user.clinic_id

    # Operator: use requested clinic_id if given, otherwise first configured clinic
    with conn.cursor() as cur:
        if requested_clinic_id:
            try:
                req_uuid = UUID(requested_clinic_id)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="invalid_clinic_id") from exc
            cur.execute("SELECT id FROM public.migration_clinics WHERE id = %s", (str(req_uuid),))
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="clinic_not_found")
            return UUID(str(row["id"]))
        cur.execute("SELECT id FROM public.migration_clinics ORDER BY name LIMIT 1")
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=400, detail="no_clinics_configured")
        return UUID(str(row["id"]))


async def _stream_uploads_to_tempdir(
    files: list[UploadFile],
    temp_dir: Path,
    *,
    max_upload_bytes: int,
) -> list[tuple[str, Path, int, str]]:
    """Stream multipart UploadFiles to disk with size-cap enforcement and SHA-256 hashing."""
    staged: list[tuple[str, Path, int, str]] = []
    for idx, up in enumerate(files):
        orig_name = up.filename or f"upload_{idx}.bin"
        try:
            if is_ignorable_upload_filename(orig_name):
                continue
            safe_leaf = sanitize_blob_filename(orig_name, fallback=f"upload_{idx}.bin")
            dest = temp_dir / f"{idx:04d}_{safe_leaf}"
            hasher = hashlib.sha256()
            size_bytes = 0
            with open(dest, "wb") as out_fh:
                while True:
                    chunk = await up.read(STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    size_bytes += len(chunk)
                    if size_bytes > max_upload_bytes:
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail="payload_too_large",
                        )
                    hasher.update(chunk)
                    out_fh.write(chunk)
            staged.append((orig_name, dest, size_bytes, hasher.hexdigest()))
        finally:
            await up.close()
    return staged


def _load_certified_payload(
    conn: Any,
    job_id: UUID,
    user: AuthenticatedUser,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify job clinic scope and destruction_confirmed gate, then build PHI-free certificate payload."""
    job = get_job(conn, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="job_not_found")
    enforce_clinic_scope(user, job["clinic_id"])
    with conn.cursor() as cur:
        cur.execute(
            "SELECT name FROM public.migration_clinics WHERE id = %s",
            (str(job["clinic_id"]),),
        )
        clinic_row = cur.fetchone()
        clinic_name = str(clinic_row["name"]) if clinic_row and clinic_row.get("name") else ""
        cur.execute(
            "SELECT signoff_type, signed_at FROM public.migration_signoffs WHERE job_id = %s",
            (str(job_id),),
        )
        signoffs = {r["signoff_type"]: str(r["signed_at"]) for r in cur.fetchall()}
        cur.execute(
            """
            SELECT status, blobs_deleted, rows_deleted, key_purged, key_purge_verified,
                   backup_retention_expired, staging_key_scope, requested_at, confirmed_at
            FROM public.migration_destruction_records
            WHERE job_id = %s
            ORDER BY requested_at DESC
            LIMIT 1
            """,
            (str(job_id),),
        )
        dest_row = cur.fetchone()
    dest = dict(dest_row) if dest_row else None
    if job["status"] != "wiped" or not dest or dest.get("status") != "destruction_confirmed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="certificate_requires_destruction_confirmed",
        )
    payload = build_certificate_payload(
        job=job,
        signoffs=signoffs,
        destruction=dest,
        clinic_name=clinic_name,
    )
    return job, payload


def _enforce_job_uploadable(job: dict[str, Any]) -> None:
    """Reject uploads unless the job is in an explicit pre-scan uploadable status."""
    if job["status"] not in UPLOADABLE_JOB_STATUSES:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"upload_not_allowed_in_status:{job['status']}",
        )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.get("/ready")
def ready() -> JSONResponse:
    """Readiness probe verifying staging DB, Blob storage, and malware scanner (ClamAV ping)."""
    checks: dict[str, str] = {}

    try:
        with staging_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        checks["staging_db"] = "ok"
    except Exception:
        checks["staging_db"] = "unavailable"

    try:
        checks["blob_storage"] = "ok" if get_storage().ping() else "unavailable"
    except Exception:
        checks["blob_storage"] = "unavailable"

    try:
        checks["malware_scanner"] = "ok" if get_malware_scanner().ping() else "unavailable"
    except Exception:
        checks["malware_scanner"] = "unavailable"

    all_ok = all(v == "ok" for v in checks.values())
    return JSONResponse(
        status_code=status.HTTP_200_OK if all_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"status": "ready" if all_ok else "degraded", "version": __version__, "checks": checks},
    )


@app.post("/api/auth/login")
def login(body: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    settings = get_settings()
    client_ip = request.client.host if request.client else None
    with staging_conn() as conn:
        try:
            user = authenticate_user(conn, body.email, body.password, client_ip=client_ip)
        except AccountLockedError as exc:
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="account_locked",
                headers={"Retry-After": str(exc.retry_after_seconds)},
            ) from exc
        if not user:
            conn.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_credentials")
        token, csrf_token, session_id = create_session(conn, user)
        write_staging_audit(
            conn,
            clinic_id=user.clinic_id,
            job_id=None,
            event_type="user_login",
            action="login",
            resource_type="migration_session",
            resource_id=session_id,
            actor_id=user.id,
            actor_role=user.role,
        )
        conn.commit()
    is_secure = settings.app_env != "local"
    response.set_cookie(
        SESSION_COOKIE_NAME,
        token,
        httponly=True,
        samesite="lax",
        secure=is_secure,
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE_NAME,
        csrf_token,
        httponly=False,
        samesite="lax",
        secure=is_secure,
        path="/",
    )
    return {
        "access_token": token,
        "csrf_token": csrf_token,
        "user": {
            "id": str(user.id),
            "clinic_id": str(user.clinic_id) if user.clinic_id else None,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
        },
    }


@app.post("/api/auth/logout")
def logout(request: Request, response: Response) -> dict[str, bool]:
    settings = get_settings()
    token, auth_source = extract_request_token(request)
    if token:
        with staging_conn() as conn:
            if auth_source == "cookie":
                try:
                    payload = decode_access_token(token)
                    session_row = _lookup_session(conn, payload, touch_activity=False)
                except HTTPException:
                    session_row = None
                verify_csrf_for_cookie_request(request, session_row)
            revoked_id = revoke_session(conn, token)
            if revoked_id:
                try:
                    payload = decode_access_token(token, allow_expired=True)
                except HTTPException:
                    payload = {}
                write_staging_audit(
                    conn,
                    clinic_id=payload.get("clinic_id"),
                    job_id=None,
                    event_type="user_logout",
                    action="logout",
                    resource_type="migration_session",
                    resource_id=revoked_id,
                    actor_id=payload.get("sub"),
                    actor_role=payload.get("role"),
                )
            conn.commit()
    is_secure = settings.app_env != "local"
    response.delete_cookie(SESSION_COOKIE_NAME, path="/", samesite="lax", secure=is_secure)
    response.delete_cookie(CSRF_COOKIE_NAME, path="/", samesite="lax", secure=is_secure)
    return {"ok": True}


def _get_optional_user(request: Request) -> AuthenticatedUser | None:
    return get_optional_user(request)


@app.get("/api/clinics")
def list_clinics(user: AuthenticatedUser = Depends(get_current_user)) -> list[dict[str, Any]]:
    with staging_conn() as conn:
        with conn.cursor() as cur:
            if user.role == "northstar_operator":
                cur.execute("SELECT id, slug, name, enclave_identifier FROM public.migration_clinics ORDER BY name")
            else:
                cur.execute(
                    "SELECT id, slug, name, enclave_identifier FROM public.migration_clinics WHERE id = %s",
                    (str(user.clinic_id),),
                )
            return [
                {
                    "id": str(r["id"]),
                    "slug": r["slug"],
                    "name": r["name"],
                    "enclave_identifier": r["enclave_identifier"],
                }
                for r in cur.fetchall()
            ]


@app.get("/api/jobs")
def list_jobs(user: AuthenticatedUser = Depends(get_current_user)) -> list[dict[str, Any]]:
    with staging_conn() as conn:
        with conn.cursor() as cur:
            if user.role == "northstar_operator":
                cur.execute(
                    "SELECT id, clinic_id, adapter_name, mode, status, enable_ai_suggestions, created_at FROM public.migration_jobs ORDER BY created_at DESC LIMIT 50"
                )
            else:
                cur.execute(
                    "SELECT id, clinic_id, adapter_name, mode, status, enable_ai_suggestions, created_at FROM public.migration_jobs WHERE clinic_id = %s ORDER BY created_at DESC LIMIT 50",
                    (str(user.clinic_id),),
                )
            return [
                {
                    "id": str(r["id"]),
                    "clinic_id": str(r["clinic_id"]),
                    "adapter_name": r["adapter_name"],
                    "mode": r["mode"],
                    "status": r["status"],
                    "enable_ai_suggestions": bool(r.get("enable_ai_suggestions", False)),
                    "created_at": str(r["created_at"]),
                }
                for r in cur.fetchall()
            ]


@app.get("/api/adapters")
def list_adapters() -> list[dict[str, str]]:
    return [
        {
            "name": a.name,
            "display_name": a.display_name,
            "source_system": a.source_system,
            "market_share_note": a.market_share_note,
        }
        for a in ADAPTERS.values()
    ]


@app.post("/api/jobs")
def api_create_job(
    body: CreateJobRequest,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    enforce_clinic_scope(user, body.clinic_id)
    if body.adapter_name not in ADAPTERS:
        raise HTTPException(status_code=400, detail="unknown_adapter")
    with staging_conn() as conn:
        job = create_job(
            conn,
            clinic_id=body.clinic_id,
            adapter_name=body.adapter_name,
            mode=body.mode,
            created_by=user.id,
            actor_role=user.role,
        )
        conn.commit()
    return {"id": str(job["id"]), "status": job["status"], "adapter_name": job["adapter_name"], "mode": job["mode"]}


@app.post("/api/jobs/detect")
async def api_detect_export_kit(
    files: list[UploadFile] = File(...),
    adapter_override: str | None = Form(default=None),
    mode_override: str | None = Form(default=None),
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    """Inspect dropped export files (filenames, CSV headers, bounded XML headers) to auto-detect EMR and roles."""
    settings = get_settings()
    if adapter_override and adapter_override not in ADAPTERS:
        raise HTTPException(status_code=400, detail="unknown_adapter")
    if mode_override and mode_override not in {"initial", "delta", "bulk_pdf"}:
        raise HTTPException(status_code=400, detail="invalid_mode")

    base_scratch = Path(settings.scratch_dir)
    base_scratch.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix="detect_", dir=str(base_scratch)))
    try:
        staged = await _stream_uploads_to_tempdir(
            files, temp_dir, max_upload_bytes=settings.max_upload_bytes
        )
        if not staged:
            raise HTTPException(status_code=400, detail="no_files_uploaded")
        detection = detect_export_kit(
            [(name, path) for name, path, _, _ in staged],
            adapter_override=adapter_override or None,
            mode_override=mode_override or None,
        )
        return detection.to_dict()
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@app.post("/api/jobs/drop-and-run")
async def api_drop_and_run(
    files: list[UploadFile] = File(...),
    clinic_id: str | None = Form(default=None),
    adapter_override: str | None = Form(default=None),
    mode_override: str | None = Form(default=None),
    file_role_overrides: str | None = Form(default=None),
    enable_ai_suggestions: bool = Form(default=False),
    background: bool = Form(default=False),
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    """Step 1 Drop Export: auto-infer clinic, detect EMR + file roles, create job, upload, and immediately dry-run."""
    settings = get_settings()
    if adapter_override and adapter_override not in ADAPTERS:
        raise HTTPException(status_code=400, detail="unknown_adapter")
    if mode_override and mode_override not in {"initial", "delta", "bulk_pdf"}:
        raise HTTPException(status_code=400, detail="invalid_mode")

    parsed_role_overrides: dict[str, str] = {}
    if file_role_overrides and file_role_overrides.strip():
        try:
            raw_map = json.loads(file_role_overrides)
            if not isinstance(raw_map, dict):
                raise ValueError("file_role_overrides must be a JSON object")
            for fname, role in raw_map.items():
                validate_file_role(str(role))
                parsed_role_overrides[str(fname)] = str(role)
        except (ValueError, SecurityScanError) as exc:
            raise HTTPException(status_code=400, detail=f"invalid_file_role_overrides:{exc}") from exc

    base_scratch = Path(settings.scratch_dir)
    base_scratch.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix="drop_run_", dir=str(base_scratch)))
    try:
        staged = await _stream_uploads_to_tempdir(
            files, temp_dir, max_upload_bytes=settings.max_upload_bytes
        )
        if not staged:
            raise HTTPException(status_code=400, detail="no_files_uploaded")

        detection = detect_export_kit(
            [(name, path) for name, path, _, _ in staged],
            adapter_override=adapter_override or None,
            mode_override=mode_override or None,
            file_role_overrides=parsed_role_overrides,
        )
        if not detection.files:
            raise HTTPException(status_code=400, detail="no_files_uploaded")

        # Pair each detected file with its streamed temp file
        staged_by_index = list(zip(detection.files, staged))
        loose_xml_items = [(df, item) for df, item in staged_by_index if df.is_loose_xml]
        regular_items = [(df, item) for df, item in staged_by_index if not df.is_loose_xml]

        upload_queue: list[tuple[str, str, Path, int, str]] = []
        if loose_xml_items:
            bundle_path = temp_dir / "cds_export_bundle.zip"
            with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for df, (orig_name, fpath, _, _) in loose_xml_items:
                    member_name = sanitize_blob_filename(orig_name, fallback="patient.xml")
                    zf.write(fpath, arcname=member_name)
            b_bytes = bundle_path.read_bytes()
            upload_queue.append(
                (
                    "cds_zip",
                    "cds_export_bundle.zip",
                    bundle_path,
                    len(b_bytes),
                    hashlib.sha256(b_bytes).hexdigest(),
                )
            )
        for df, (orig_name, fpath, size_bytes, digest) in regular_items:
            upload_queue.append((df.role, orig_name, fpath, size_bytes, digest))

        with staging_conn() as sconn:
            resolved_clinic_id = _resolve_clinic_for_drop(sconn, user, clinic_id)
            job = create_job(
                sconn,
                clinic_id=resolved_clinic_id,
                adapter_name=detection.adapter_name,
                mode=detection.mode,
                created_by=user.id,
                actor_role=user.role,
            )
            job_id = job["id"]
            try:
                for role, orig_name, fpath, size_bytes, digest in upload_queue:
                    validate_upload_before_store(
                        sconn,
                        job_id=job_id,
                        file_role=role,
                        original_filename=orig_name,
                        file_path=fpath,
                        sha256=digest,
                    )
                    store_original_file_from_path(
                        sconn,
                        job_id=job_id,
                        clinic_id=resolved_clinic_id,
                        file_role=role,
                        original_filename=orig_name,
                        file_path=fpath,
                        size_bytes=size_bytes,
                        sha256=digest,
                        uploaded_by=user.id,
                        actor_role=user.role,
                        upload_method="drop_export",
                    )
                write_staging_audit(
                    sconn,
                    clinic_id=resolved_clinic_id,
                    job_id=job_id,
                    event_type="drop_export_started",
                    action="drop_and_run",
                    resource_type="migration_job",
                    resource_id=str(job_id),
                    actor_id=user.id,
                    actor_role=user.role,
                    details={
                        "auto_detected_adapter": detection.adapter_name,
                        "adapter_name": detection.adapter_name,
                        "mode": detection.mode,
                        "file_count": len(upload_queue),
                    },
                )
                sconn.commit()
            except DuplicateUploadError as exc:
                sconn.rollback()
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
            except PayloadTooLargeError as exc:
                sconn.rollback()
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="payload_too_large",
                ) from exc
            except (SecurityScanError, ValueError) as exc:
                sconn.rollback()
                raise HTTPException(status_code=400, detail=str(exc)) from exc

            if background:
                updated = queue_dry_run(
                    sconn,
                    job_id=job_id,
                    enable_ai_suggestions=enable_ai_suggestions,
                    actor_id=user.id,
                    actor_role=user.role,
                )
                sconn.commit()
                return {
                    "job_id": str(job_id),
                    "status": updated["status"],
                    "detection": detection.to_dict(),
                    "redirect_url": f"/ui/jobs/{job_id}",
                }

            try:
                with enclave_conn_for_clinic(sconn, resolved_clinic_id) as econn:
                    report = run_dry_run_pipeline(
                        sconn,
                        econn,
                        job_id=job_id,
                        actor_id=user.id,
                        actor_role=user.role,
                        enable_ai_suggestions=enable_ai_suggestions,
                    )
            except (SecurityScanError, UnsafeXMLError, ValueError) as exc:
                sconn.rollback()
                if isinstance(exc, SecurityScanError):
                    err_code = exc.reason_code
                elif isinstance(exc, UnsafeXMLError):
                    err_code = exc.code
                else:
                    err_code = str(exc) or type(exc).__name__
                try:
                    cur_job = get_job(sconn, job_id)
                    if cur_job and cur_job["status"] not in {"failed", "awaiting_signoff"}:
                        transition_job(
                            sconn,
                            job_id=job_id,
                            to_status="failed",
                            actor_id=user.id,
                            actor_role=user.role,
                            error_code=err_code,
                        )
                        sconn.commit()
                except Exception:
                    sconn.rollback()
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "detail": err_code,
                        "job_id": str(job_id),
                        "status": "failed",
                        "detection": detection.to_dict(),
                        "redirect_url": f"/ui/jobs/{job_id}",
                    },
                )

            refreshed = get_job(sconn, job_id)
            return {
                "job_id": str(job_id),
                "status": refreshed["status"] if refreshed else "awaiting_signoff",
                "detection": detection.to_dict(),
                "reconciliation": report,
                "redirect_url": f"/ui/jobs/{job_id}",
            }
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@app.get("/api/jobs/{job_id}")
def api_get_job(job_id: UUID, user: AuthenticatedUser = Depends(get_current_user)) -> dict[str, Any]:
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT status, confirmed_at
                FROM public.migration_destruction_records
                WHERE job_id = %s
                ORDER BY requested_at DESC
                LIMIT 1
                """,
                (str(job_id),),
            )
            dest = cur.fetchone()
    return {
        "id": str(job["id"]),
        "clinic_id": str(job["clinic_id"]),
        "adapter_name": job["adapter_name"],
        "mode": job["mode"],
        "status": job["status"],
        "last_stable_status": job.get("last_stable_status"),
        "enable_ai_suggestions": bool(job.get("enable_ai_suggestions", False)),
        "cutover_requested": bool(job.get("cutover_requested", False)),
        "mapper_version": job["mapper_version"],
        "staged_data_hash": job["staged_data_hash"],
        "reconciliation": job["reconciliation_json"],
        "manifest": job["manifest_json"],
        "error_code": job["error_code"],
        "auto_accept_window_days": get_settings().auto_accept_window_days,
        "destruction_status": dest["status"] if dest else None,
        "destruction_confirmed": bool(dest and dest["status"] == "destruction_confirmed"),
    }


@app.post("/api/jobs/{job_id}/upload")
async def api_upload_file(
    job_id: UUID,
    file_role: str = Form(...),
    file: UploadFile = File(...),
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    settings = get_settings()
    try:
        validate_file_role(file_role)
    except SecurityScanError as exc:
        raise HTTPException(status_code=400, detail=exc.reason_code) from exc
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        _enforce_job_uploadable(job)
        clinic_id = job["clinic_id"]

    scratch_dir = get_job_scratch_dir(job_id)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix="upload_", dir=str(scratch_dir))
    tmp_path = Path(tmp_name)
    try:
        hasher = hashlib.sha256()
        total_bytes = 0
        with os.fdopen(tmp_fd, "wb") as out_fh:
            while True:
                chunk = await file.read(STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > settings.max_upload_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail="payload_too_large",
                    )
                hasher.update(chunk)
                out_fh.write(chunk)
        digest = hasher.hexdigest()

        with staging_conn() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM public.migration_jobs WHERE id = %s FOR SHARE", (str(job_id),))
                    locked_job = cur.fetchone()
                if not locked_job:
                    raise HTTPException(status_code=404, detail="job_not_found")
                _enforce_job_uploadable(dict(locked_job))
                validate_upload_before_store(
                    conn,
                    job_id=job_id,
                    file_role=file_role,
                    original_filename=file.filename or "upload.bin",
                    file_path=tmp_path,
                    sha256=digest,
                )
                rec = store_original_file_from_path(
                    conn,
                    job_id=job_id,
                    clinic_id=clinic_id,
                    file_role=file_role,
                    original_filename=file.filename or "upload.bin",
                    file_path=tmp_path,
                    size_bytes=total_bytes,
                    sha256=digest,
                    uploaded_by=user.id,
                    actor_role=user.role,
                    upload_method="multipart",
                )
                conn.commit()
            except DuplicateUploadError as exc:
                conn.rollback()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=str(exc),
                ) from exc
            except PayloadTooLargeError as exc:
                conn.rollback()
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="payload_too_large",
                ) from exc
            except SecurityScanError as exc:
                conn.rollback()
                raise HTTPException(status_code=400, detail=str(exc) or exc.reason_code) from exc
            except ValueError as exc:
                conn.rollback()
                raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        await file.close()
        tmp_path.unlink(missing_ok=True)
    return {"file_id": str(rec["id"]), "sha256": rec["sha256"], "size_bytes": rec["size_bytes"]}


@app.post("/api/jobs/{job_id}/uploads/init")
def api_chunk_init(
    job_id: UUID,
    body: ChunkInitRequest,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM public.migration_jobs WHERE id = %s FOR SHARE", (str(job_id),))
            job = cur.fetchone()
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        job_dict = dict(job)
        enforce_clinic_scope(user, job_dict["clinic_id"])
        _enforce_job_uploadable(job_dict)
        try:
            sess = init_chunked_upload(
                conn,
                job_id=job_id,
                clinic_id=job_dict["clinic_id"],
                file_role=body.file_role,
                original_filename=body.original_filename,
                total_chunks=body.total_chunks,
                created_by=user.id,
            )
            conn.commit()
        except SecurityScanError as exc:
            conn.rollback()
            raise HTTPException(status_code=400, detail=exc.reason_code) from exc
        except ValueError as exc:
            conn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"session_id": str(sess["id"]), "total_chunks": sess["total_chunks"]}


@app.put("/api/uploads/{session_id}/chunks/{chunk_index}")
async def api_chunk_put(
    session_id: UUID,
    chunk_index: int,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    settings = get_settings()
    cl_hdr = request.headers.get("content-length")
    if cl_hdr:
        try:
            if int(cl_hdr) > settings.max_upload_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="payload_too_large",
                )
        except ValueError:
            pass

    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT job_id, clinic_id, received_bytes FROM public.migration_upload_sessions WHERE id = %s",
                (str(session_id),),
            )
            row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="session_not_found")
        enforce_clinic_scope(user, row["clinic_id"])
        job_id = row["job_id"]
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        _enforce_job_uploadable(job)
        prior_bytes = int(row.get("received_bytes") or 0)

    scratch_dir = get_job_scratch_dir(job_id)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix="chunk_", dir=str(scratch_dir))
    tmp_path = Path(tmp_name)
    try:
        chunk_bytes = 0
        with os.fdopen(tmp_fd, "wb") as out_fh:
            async for part in request.stream():
                if not part:
                    continue
                chunk_bytes += len(part)
                if chunk_bytes > settings.max_upload_bytes or (prior_bytes + chunk_bytes) > settings.max_upload_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail="payload_too_large",
                    )
                out_fh.write(part)

        with staging_conn() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM public.migration_jobs WHERE id = %s FOR SHARE", (str(job_id),))
                    locked_job = cur.fetchone()
                if not locked_job:
                    raise HTTPException(status_code=404, detail="job_not_found")
                _enforce_job_uploadable(dict(locked_job))
                sess = save_upload_chunk_from_path(
                    conn,
                    session_id=session_id,
                    chunk_index=chunk_index,
                    file_path=tmp_path,
                    chunk_size=chunk_bytes,
                )
                conn.commit()
            except PayloadTooLargeError as exc:
                conn.rollback()
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="payload_too_large",
                ) from exc
            except SecurityScanError as exc:
                conn.rollback()
                raise HTTPException(status_code=400, detail=exc.reason_code) from exc
            except ValueError as exc:
                conn.rollback()
                raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        tmp_path.unlink(missing_ok=True)
    return {"session_id": str(sess["id"]), "received_chunks": sess["received_chunks"]}


@app.post("/api/uploads/{session_id}/complete")
def api_chunk_complete(
    session_id: UUID,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT job_id, clinic_id FROM public.migration_upload_sessions WHERE id = %s", (str(session_id),))
            row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="session_not_found")
        enforce_clinic_scope(user, row["clinic_id"])
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM public.migration_jobs WHERE id = %s FOR SHARE", (str(row["job_id"]),))
            locked_job = cur.fetchone()
        if not locked_job:
            raise HTTPException(status_code=404, detail="job_not_found")
        _enforce_job_uploadable(dict(locked_job))
        try:
            rec = complete_chunked_upload(conn, session_id=session_id, actor_id=user.id, actor_role=user.role)
            conn.commit()
        except PayloadTooLargeError as exc:
            conn.rollback()
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="payload_too_large",
            ) from exc
        except ValueError as exc:
            conn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"file_id": str(rec["id"]), "sha256": rec["sha256"], "size_bytes": rec["size_bytes"]}


@app.post("/api/jobs/{job_id}/uploads/sas")
def api_prepare_sas_upload(
    job_id: UUID,
    body: SASUploadPrepareRequest,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM public.migration_jobs WHERE id = %s FOR SHARE", (str(job_id),))
            job = cur.fetchone()
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        job_dict = dict(job)
        enforce_clinic_scope(user, job_dict["clinic_id"])
        _enforce_job_uploadable(job_dict)
        try:
            res = prepare_sas_upload(
                conn,
                job_id=job_id,
                clinic_id=job_dict["clinic_id"],
                file_role=body.file_role,
                original_filename=body.original_filename,
                expected_size_bytes=body.expected_size_bytes,
                created_by=user.id,
                actor_role=user.role,
                ttl_minutes=body.ttl_minutes,
            )
            conn.commit()
        except PayloadTooLargeError as exc:
            conn.rollback()
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="payload_too_large",
            ) from exc
        except (SecurityScanError, ValueError, NotImplementedError) as exc:
            conn.rollback()
            detail = exc.reason_code if isinstance(exc, SecurityScanError) else str(exc)
            raise HTTPException(status_code=400, detail=detail) from exc
    return res


@app.post("/api/jobs/{job_id}/uploads/sas/{session_id}/complete")
def api_complete_sas_upload(
    job_id: UUID,
    session_id: UUID,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM public.migration_jobs WHERE id = %s FOR SHARE", (str(job_id),))
            job = cur.fetchone()
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        job_dict = dict(job)
        enforce_clinic_scope(user, job_dict["clinic_id"])
        _enforce_job_uploadable(job_dict)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT job_id, clinic_id FROM public.migration_upload_sessions WHERE id = %s",
                (str(session_id),),
            )
            sess_row = cur.fetchone()
        if not sess_row:
            raise HTTPException(status_code=404, detail="session_not_found")
        if str(sess_row["clinic_id"]) != str(job_dict["clinic_id"]):
            raise HTTPException(status_code=403, detail="sas_session_clinic_mismatch")
        if str(sess_row["job_id"]) != str(job_id):
            raise HTTPException(status_code=403, detail="sas_session_job_mismatch")
        try:
            rec = complete_sas_upload(
                conn,
                session_id=session_id,
                actor_id=user.id,
                actor_role=user.role,
                expected_job_id=job_id,
                expected_clinic_id=job_dict["clinic_id"],
            )
            conn.commit()
        except UploadSessionScopeError as exc:
            conn.rollback()
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except PayloadTooLargeError as exc:
            conn.commit()  # persist aborted session status
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="payload_too_large",
            ) from exc
        except ValueError as exc:
            conn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"file_id": str(rec["id"]), "sha256": rec["sha256"], "size_bytes": rec["size_bytes"]}


@app.post("/api/jobs/{job_id}/queue-dry-run")
def api_queue_dry_run(
    job_id: UUID,
    body: QueueDryRunRequest | None = None,
    enable_ai_suggestions: bool = False,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    ai_flag = body.enable_ai_suggestions if body is not None else enable_ai_suggestions
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        try:
            updated = queue_dry_run(
                conn,
                job_id=job_id,
                enable_ai_suggestions=ai_flag,
                actor_id=user.id,
                actor_role=user.role,
            )
            conn.commit()
        except (IllegalStateTransitionError, ValueError) as exc:
            conn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "job_id": str(updated["id"]),
        "status": updated["status"],
        "enable_ai_suggestions": bool(updated["enable_ai_suggestions"]),
    }


@app.post("/api/jobs/{job_id}/dry-run")
def api_dry_run(
    job_id: UUID,
    enable_ai_suggestions: bool = False,
    background: bool = False,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as sconn:
        job = get_job(sconn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        if background:
            try:
                updated = queue_dry_run(
                    sconn,
                    job_id=job_id,
                    enable_ai_suggestions=enable_ai_suggestions,
                    actor_id=user.id,
                    actor_role=user.role,
                )
                sconn.commit()
            except (IllegalStateTransitionError, ValueError) as exc:
                sconn.rollback()
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            return {
                "job_id": str(updated["id"]),
                "status": updated["status"],
                "enable_ai_suggestions": bool(updated["enable_ai_suggestions"]),
            }
        try:
            with enclave_conn_for_clinic(sconn, job["clinic_id"]) as econn:
                report = run_dry_run_pipeline(
                    sconn,
                    econn,
                    job_id=job_id,
                    actor_id=user.id,
                    actor_role=user.role,
                    enable_ai_suggestions=enable_ai_suggestions,
                )
        except JobAlreadyProcessingError as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail="job_already_processing") from exc
        except SecurityScanError as exc:
            sconn.rollback()
            if exc.reason_code != "no_files_uploaded":
                try:
                    cur_job = get_job(sconn, job_id)
                    if cur_job and cur_job["status"] in {"uploaded", "queued_dry_run", "scanned"}:
                        transition_job(
                            sconn,
                            job_id=job_id,
                            to_status="failed",
                            actor_id=user.id,
                            actor_role=user.role,
                            error_code=exc.reason_code,
                        )
                        sconn.commit()
                except Exception:
                    sconn.rollback()
            raise HTTPException(status_code=400, detail=exc.reason_code) from exc
        except ValueError as exc:
            sconn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return report


@app.post("/api/jobs/{job_id}/patients/{patient_staging_id}/resolve-duplicate")
def api_resolve_duplicate_patient(
    job_id: UUID,
    patient_staging_id: UUID,
    body: DuplicateResolutionRequest,
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician")),
) -> dict[str, Any]:
    with staging_conn() as conn:
        try:
            res = resolve_duplicate_patient(
                conn,
                job_id=job_id,
                patient_staging_id=patient_staging_id,
                action=body.action,
                user=user,
            )
            conn.commit()
        except DuplicateAlreadyResolvedError as exc:
            conn.rollback()
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except ValueError as exc:
            conn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return res


@app.post("/api/jobs/{job_id}/patients/{patient_staging_id}/accept-failed")
def api_accept_failed_patient(
    job_id: UUID,
    patient_staging_id: UUID,
    body: AcceptFailedPatientRequest,
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician")),
) -> dict[str, Any]:
    with staging_conn() as conn:
        try:
            res = accept_failed_patient(
                conn,
                job_id=job_id,
                patient_staging_id=patient_staging_id,
                reason=body.reason,
                reason_code=body.reason_code,
                user=user,
            )
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return res


@app.post("/api/jobs/{job_id}/warnings/{warning_id}/resolve")
def api_resolve_warning(
    job_id: UUID,
    warning_id: UUID,
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician")),
) -> dict[str, Any]:
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinician_signoff_authority(user, job["clinic_id"])
        if job["status"] not in {"awaiting_signoff", "failed"}:
            raise HTTPException(
                status_code=409,
                detail=f"invalid_job_status_for_warning_resolution:{job['status']}",
            )
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, warning_code, severity, resolved
                FROM public.migration_warnings
                WHERE id = %s AND job_id = %s
                FOR UPDATE
                """,
                (str(warning_id), str(job_id)),
            )
            warn = cur.fetchone()
            if not warn:
                raise HTTPException(status_code=404, detail="warning_not_found")
            if is_duplicate_patient_warning_code(warn["warning_code"]):
                conn.rollback()
                raise HTTPException(
                    status_code=409,
                    detail="duplicate_warning_requires_duplicate_resolution",
                )
            cur.execute(
                "UPDATE public.migration_warnings SET resolved = true, resolved_by = %s WHERE id = %s AND job_id = %s RETURNING id",
                (str(user.id), str(warning_id), str(job_id)),
            )
            cur.execute(
                "SELECT count(*) AS cnt FROM public.migration_warnings WHERE job_id = %s AND severity = 'blocking' AND resolved = false",
                (str(job_id),),
            )
            blocking_left = int(cur.fetchone()["cnt"])
            recon = dict(job.get("reconciliation_json") or {})
            recon["blocking_unresolved_warnings"] = blocking_left
            cur.execute(
                """
                UPDATE public.migration_jobs
                SET reconciliation_json = %s::jsonb, updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
                """,
                (json.dumps(recon), str(job_id)),
            )
        write_staging_audit(
            conn,
            clinic_id=job["clinic_id"],
            job_id=job_id,
            event_type="warning_resolved",
            action="resolve_warning",
            resource_type="migration_warning",
            resource_id=str(warning_id),
            actor_id=user.id,
            actor_role=user.role,
        )
        conn.commit()
    return {"resolved": True, "warning_id": str(warning_id)}


@app.post("/api/jobs/{job_id}/ai-suggestions/{suggestion_id}/review")
def api_review_ai_suggestion(
    job_id: UUID,
    suggestion_id: UUID,
    body: AISuggestionReviewRequest,
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician")),
) -> dict[str, Any]:
    if body.decision not in {"approved", "rejected"}:
        raise HTTPException(status_code=400, detail="invalid_decision")
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinician_signoff_authority(user, job["clinic_id"])
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE public.migration_ai_suggestions
                SET status = %s, reviewed_by = %s, reviewed_at = CURRENT_TIMESTAMP
                WHERE id = %s AND job_id = %s
                RETURNING id, status
                """,
                (body.decision, str(user.id), str(suggestion_id), str(job_id)),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="suggestion_not_found")
        write_staging_audit(
            conn,
            clinic_id=job["clinic_id"],
            job_id=job_id,
            event_type="ai_suggestion_reviewed",
            action=f"ai_suggestion_{body.decision}",
            resource_type="migration_ai_suggestion",
            resource_id=str(suggestion_id),
            actor_id=user.id,
            actor_role=user.role,
            details={"suggestion_id": str(suggestion_id), "suggestion_status": body.decision},
        )
        conn.commit()
    return {"id": str(row["id"]), "status": row["status"]}


@app.post("/api/jobs/{job_id}/resolve-count-discrepancy")
def api_resolve_count_discrepancy(
    job_id: UUID,
    body: ResolveCountDiscrepancyRequest,
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician")),
) -> dict[str, Any]:
    with staging_conn() as conn:
        try:
            res = resolve_count_discrepancy(conn, job_id=job_id, reason=body.reason, user=user)
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return res


@app.get("/api/jobs/{job_id}/patients/{patient_staging_id}/preview")
def api_patient_preview_card(
    job_id: UUID,
    patient_staging_id: UUID,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Clinician-only JSON side-by-side preview card for the Step 2 spot-check drawer."""
    if not can_view_decrypted_phi(user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="clinical_role_required_for_phi",
        )
    storage = get_storage()
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"], allow_operator=False)
        if job["status"] == "wiped":
            raise HTTPException(status_code=409, detail="staging_wiped")
        stg_encryptor = FieldEncryptor.for_staging_clinic_id(
            conn, job["clinic_id"], job_id=job_id, allow_legacy_fallback=True, read_only=True
        )
        enclave_encryptor = FieldEncryptor.for_clinic_id(conn, job["clinic_id"])
        card = build_patient_preview_card(
            conn,
            job=job,
            patient_staging_id=patient_staging_id,
            storage=storage,
            staging_encryptor=stg_encryptor,
            enclave_encryptor=enclave_encryptor,
            is_duplicate_code_fn=is_duplicate_patient_warning_code,
        )
        if not card:
            raise HTTPException(status_code=404, detail="patient_not_found")
        mark_sample_chart_reviewed(conn, job_id=job_id, patient_staging_id=patient_staging_id, user=user)
        write_staging_audit(
            conn,
            clinic_id=job["clinic_id"],
            job_id=job_id,
            event_type="sample_chart_viewed",
            action="view_decrypted_phi",
            resource_type="migration_patient",
            resource_id=str(patient_staging_id),
            actor_id=user.id,
            actor_role=user.role,
            details={
                "view_type": "spot_check_drawer",
                "patient_ref": str(patient_staging_id),
                "decrypted_record_count": card["total_records"],
                "decrypted_warning_count": len(card["warnings"]),
            },
        )
        conn.commit()
    return card


@app.post("/api/jobs/{job_id}/approve-and-cutover")
def api_approve_and_cutover(
    job_id: UUID,
    body: ApproveAndCutoverRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Step 2 atomic clinician-only action: log cutover attestation, pin hash/mapper, and run enclave cutover."""
    with staging_conn() as sconn:
        try:
            signoff = record_cutover_signoff(
                sconn,
                job_id=job_id,
                user=user,
                acknowledged_scope_limits=body.acknowledged_scope_limits,
                notes=body.notes,
                enforce_probable_duplicates_and_counts=True,
            )
            sconn.commit()
        except ValueError as exc:
            sconn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        job = get_job(sconn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        try:
            with enclave_conn_for_clinic(sconn, job["clinic_id"]) as econn:
                cutover_res = execute_cutover(
                    sconn,
                    econn,
                    job_id=job_id,
                    actor_id=user.id,
                    actor_role=user.role,
                )
        except JobAlreadyProcessingError as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail="job_already_processing") from exc
        except (PreflightError, IllegalStateTransitionError, SecurityScanError, ValueError) as exc:
            sconn.rollback()
            detail = exc.reason_code if isinstance(exc, SecurityScanError) else str(exc)
            raise HTTPException(status_code=400, detail=detail) from exc
        except RuntimeError as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "job_id": str(job_id),
        "status": "cut_over",
        "signoff_id": str(signoff["id"]),
        "staged_data_hash": signoff["staged_data_hash"],
        "cutover": cutover_res,
    }


@app.post("/api/jobs/{job_id}/cutover-signoff")
def api_cutover_signoff(
    job_id: UUID,
    body: SignoffRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    with staging_conn() as conn:
        try:
            signoff = record_cutover_signoff(
                conn,
                job_id=job_id,
                user=user,
                acknowledged_scope_limits=body.acknowledged_scope_limits,
                notes=body.notes,
            )
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"signoff_id": str(signoff["id"]), "staged_data_hash": signoff["staged_data_hash"]}


@app.post("/api/jobs/{job_id}/cutover")
def api_execute_cutover(
    job_id: UUID,
    background: bool = False,
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as sconn:
        job = get_job(sconn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        if background:
            try:
                updated = request_cutover(sconn, job_id=job_id, actor_id=user.id, actor_role=user.role)
                sconn.commit()
            except (IllegalStateTransitionError, ValueError) as exc:
                sconn.rollback()
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            return {
                "job_id": str(updated["id"]),
                "status": updated["status"],
                "cutover_requested": bool(updated.get("cutover_requested", True)),
            }
        try:
            with enclave_conn_for_clinic(sconn, job["clinic_id"]) as econn:
                result = execute_cutover(sconn, econn, job_id=job_id, actor_id=user.id, actor_role=user.role)
        except JobAlreadyProcessingError as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail="job_already_processing") from exc
        except (PreflightError, IllegalStateTransitionError, SecurityScanError, ValueError) as exc:
            sconn.rollback()
            detail = exc.reason_code if isinstance(exc, SecurityScanError) else str(exc)
            raise HTTPException(status_code=400, detail=detail) from exc
        except RuntimeError as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    return result


@app.post("/api/jobs/{job_id}/rollback")
def api_rollback(
    job_id: UUID,
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as sconn:
        job = get_job(sconn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        try:
            with enclave_conn_for_clinic(sconn, job["clinic_id"]) as econn:
                result = rollback_batch(sconn, econn, job_id=job_id, actor_id=user.id, actor_role=user.role)
        except JobAlreadyProcessingError as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail="job_already_processing") from exc
        except (RollbackBlockedError, IllegalStateTransitionError, ValueError) as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    return result


@app.post("/api/jobs/{job_id}/accept-and-certify")
def api_accept_and_certify(
    job_id: UUID,
    body: AcceptAndCertifyRequest | None = None,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Step 3 clinician-only action: Accept Migration + automatic verified Stage 6 wipe, key purge, and certification."""
    notes = body.notes if body is not None else "Clinician accepted live enclave migration."
    with staging_conn() as sconn:
        try:
            signoff = record_final_acceptance(sconn, job_id=job_id, user=user, notes=notes)
            sconn.commit()
        except ValueError as exc:
            sconn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        job = get_job(sconn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        with enclave_conn_for_clinic(sconn, job["clinic_id"]) as econn:
            fin = auto_finalize_accepted_job(
                sconn,
                econn,
                job_id=job_id,
                actor_id=user.id,
                actor_role=user.role,
            )
    confirmed = bool(fin.get("destruction_confirmed", False))
    return {
        "job_id": str(job_id),
        "signoff_id": str(signoff["id"]),
        "status": fin["status"],
        "auto_wipe_status": fin["auto_wipe_status"],
        "blocker_code": fin.get("blocker_code"),
        "destruction_status": fin["destruction_status"],
        "destruction_confirmed": confirmed,
        "key_purged": bool(fin.get("key_purged", False)),
        "key_purge_verified": bool(fin.get("key_purge_verified", False)),
        "blobs_deleted": int(fin.get("blobs_deleted") or 0),
        "rows_deleted": int(fin.get("rows_deleted") or 0),
        "confirmed_at": fin.get("confirmed_at"),
        "certificate_pdf_url": f"/api/jobs/{job_id}/certificate.pdf" if confirmed else None,
        "certificate_json_url": f"/api/jobs/{job_id}/certificate.json" if confirmed else None,
    }


@app.post("/api/jobs/{job_id}/final-acceptance")
def api_final_acceptance(
    job_id: UUID,
    body: SignoffRequest,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    with staging_conn() as conn:
        try:
            signoff = record_final_acceptance(conn, job_id=job_id, user=user, notes=body.notes)
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"signoff_id": str(signoff["id"]), "status": "accepted"}


@app.post("/api/jobs/{job_id}/wipe")
def api_wipe(
    job_id: UUID,
    confirm_key_purged: bool = False,
    confirm_dicom_disposition: bool = False,
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as sconn:
        job = get_job(sconn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        try:
            with enclave_conn_for_clinic(sconn, job["clinic_id"]) as econn:
                dest = execute_staging_wipe(
                    sconn,
                    econn,
                    job_id=job_id,
                    actor_id=user.id,
                    actor_role=user.role,
                    confirm_key_purged=confirm_key_purged,
                    confirm_dicom_disposition=confirm_dicom_disposition,
                )
        except WipeBlockedError as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "destruction_id": str(dest["id"]),
        "status": dest["status"],
        "destruction_confirmed": dest["status"] == "destruction_confirmed",
        "key_purged": bool(dest["key_purged"]),
        "key_purge_verified": bool(dest.get("key_purge_verified", False)),
        "key_purge_error": dest.get("key_purge_error"),
        "backup_retention_expired": bool(dest.get("backup_retention_expired", False)),
        "staging_key_scope": dest.get("staging_key_scope"),
        "blobs_deleted": dest["blobs_deleted"],
        "rows_deleted": dest["rows_deleted"],
    }


@app.post("/api/jobs/{job_id}/confirm-destruction")
def api_confirm_destruction(
    job_id: UUID,
    body: ConfirmDestructionRequest | None = None,
    confirm_key_purged: bool = False,
    confirm_backup_retention_expired: bool = False,
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    key_purged_flag = body.confirm_key_purged if body is not None else confirm_key_purged
    backup_expired_flag = (
        body.confirm_backup_retention_expired if body is not None else confirm_backup_retention_expired
    )
    with staging_conn() as sconn:
        job = get_job(sconn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        try:
            with enclave_conn_for_clinic(sconn, job["clinic_id"]) as econn:
                dest = confirm_staging_destruction(
                    sconn,
                    econn,
                    job_id=job_id,
                    actor_id=user.id,
                    actor_role=user.role,
                    confirm_key_purged=key_purged_flag,
                    confirm_backup_retention_expired=backup_expired_flag,
                )
        except WipeBlockedError as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "destruction_id": str(dest["id"]),
        "status": dest["status"],
        "destruction_confirmed": dest["status"] == "destruction_confirmed",
        "key_purged": bool(dest["key_purged"]),
        "key_purge_verified": bool(dest.get("key_purge_verified", False)),
        "key_purge_error": dest.get("key_purge_error"),
        "backup_retention_expired": bool(dest.get("backup_retention_expired", False)),
        "staging_key_scope": dest.get("staging_key_scope"),
        "confirmed_at": str(dest["confirmed_at"]) if dest.get("confirmed_at") else None,
    }


@app.get("/api/jobs/{job_id}/certificate.pdf")
def api_certificate(job_id: UUID, user: AuthenticatedUser = Depends(get_current_user)) -> Response:
    with staging_conn() as conn:
        job, payload = _load_certified_payload(conn, job_id, user)
        write_staging_audit(
            conn,
            clinic_id=job["clinic_id"],
            job_id=job_id,
            event_type="certificate_downloaded",
            action="download_certificate_pdf",
            resource_type="migration_certificate",
            resource_id=str(job_id),
            actor_id=user.id,
            actor_role=user.role,
            details={
                "certificate_format": "pdf",
                "destruction_status": payload["destruction_status"],
                "destruction_confirmed": True,
            },
        )
        conn.commit()
    pdf_bytes = generate_completion_certificate_pdf(payload)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'inline; filename="northstar-audit-destruction-certificate-{job_id}.pdf"'
        },
    )


@app.get("/api/jobs/{job_id}/certificate.json")
def api_certificate_json(job_id: UUID, user: AuthenticatedUser = Depends(get_current_user)) -> dict[str, Any]:
    with staging_conn() as conn:
        job, payload = _load_certified_payload(conn, job_id, user)
        write_staging_audit(
            conn,
            clinic_id=job["clinic_id"],
            job_id=job_id,
            event_type="certificate_downloaded",
            action="download_certificate_json",
            resource_type="migration_certificate",
            resource_id=str(job_id),
            actor_id=user.id,
            actor_role=user.role,
            details={
                "certificate_format": "json",
                "destruction_status": payload["destruction_status"],
                "destruction_confirmed": True,
            },
        )
        conn.commit()
    return payload


# --- Clinician Validation & Migration Progress Web UI ---


@app.get("/ui/login", response_class=HTMLResponse)
def ui_login(request: Request, next: str | None = Query(default=None)):
    user = _get_optional_user(request)
    safe_next = next if (next and next.startswith("/") and not next.startswith("//")) else "/"
    if user:
        return RedirectResponse(url=safe_next, status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "adapters": list(ADAPTERS.values()),
            "version": __version__,
            "user": None,
            "csrf_token": "",
            "clinics": [],
            "default_clinic_id": "",
            "auto_accept_window_days": get_settings().auto_accept_window_days,
            "jobs": [],
            "next_url": safe_next,
        },
    )


@app.get("/", response_class=HTMLResponse)
def ui_dashboard(request: Request) -> HTMLResponse:
    user = _get_optional_user(request)
    clinics: list[dict[str, Any]] = []
    jobs: list[dict[str, Any]] = []
    if user:
        with staging_conn() as conn:
            with conn.cursor() as cur:
                if user.role == "northstar_operator":
                    cur.execute("SELECT id, slug, name FROM public.migration_clinics ORDER BY name")
                    clinics = [dict(r) for r in cur.fetchall()]
                    cur.execute(
                        """
                        SELECT j.id, j.clinic_id, j.adapter_name, j.mode, j.status, j.last_stable_status,
                               j.error_code, j.created_at,
                               (
                                   SELECT d.status FROM public.migration_destruction_records d
                                   WHERE d.job_id = j.id
                                   ORDER BY d.requested_at DESC LIMIT 1
                               ) AS destruction_status
                        FROM public.migration_jobs j
                        ORDER BY j.created_at DESC
                        LIMIT 25
                        """
                    )
                    jobs = [dict(r) for r in cur.fetchall()]
                else:
                    cur.execute("SELECT id, slug, name FROM public.migration_clinics WHERE id = %s", (str(user.clinic_id),))
                    clinics = [dict(r) for r in cur.fetchall()]
                    cur.execute(
                        """
                        SELECT j.id, j.clinic_id, j.adapter_name, j.mode, j.status, j.last_stable_status,
                               j.error_code, j.created_at,
                               (
                                   SELECT d.status FROM public.migration_destruction_records d
                                   WHERE d.job_id = j.id
                                   ORDER BY d.requested_at DESC LIMIT 1
                               ) AS destruction_status
                        FROM public.migration_jobs j
                        WHERE j.clinic_id = %s
                        ORDER BY j.created_at DESC
                        LIMIT 25
                        """,
                        (str(user.clinic_id),),
                    )
                    jobs = [dict(r) for r in cur.fetchall()]
    default_clinic_id = str(clinics[0]["id"]) if clinics else (str(user.clinic_id) if (user and user.clinic_id) else "")
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "adapters": list(ADAPTERS.values()),
            "version": __version__,
            "user": user,
            "csrf_token": user.csrf_token if user else "",
            "clinics": clinics,
            "default_clinic_id": default_clinic_id,
            "auto_accept_window_days": get_settings().auto_accept_window_days,
            "jobs": jobs,
        },
    )


@app.get("/ui/jobs/{job_id}", response_class=HTMLResponse)
def ui_job_detail(
    job_id: UUID,
    request: Request,
    warning_page: int = Query(default=1, ge=1),
    warning_page_size: int = Query(default=50, ge=1, le=200),
    warning_severity: str | None = Query(default=None),
    warning_category: str | None = Query(default=None),
    patient_page: int = Query(default=1, ge=1),
    patient_page_size: int = Query(default=25, ge=1, le=200),
    user: AuthenticatedUser = Depends(get_current_user),
) -> HTMLResponse:
    valid_severities = {"blocking", "warning", "info"}
    sev_filter = warning_severity if warning_severity in valid_severities else None
    cat_filter = (warning_category or "").strip() or None

    allow_phi = can_view_decrypted_phi(user)

    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        with conn.cursor() as cur:
            cur.execute(
                "SELECT name FROM public.migration_clinics WHERE id = %s",
                (str(job["clinic_id"]),),
            )
            clinic_row = cur.fetchone()
            clinic_name = str(clinic_row["name"]) if clinic_row and clinic_row.get("name") else ""
            cur.execute(
                """
                SELECT p.id, p.source_patient_key, p.parse_status, p.dedup_status, p.duplicate_resolution,
                       p.risk_score, p.risk_reasons, p.sample_selected, p.sample_reviewed, p.archive_source, p.error_code,
                       EXISTS (
                           SELECT 1 FROM public.migration_records r
                           WHERE r.job_id = p.job_id AND r.patient_staging_id = p.id
                       ) AND NOT EXISTS (
                           SELECT 1 FROM public.migration_records r
                           WHERE r.job_id = p.job_id AND r.patient_staging_id = p.id AND r.cutover_status != 'skipped'
                       ) AS is_skipped,
                       EXISTS (
                           SELECT 1 FROM public.migration_warnings w
                           WHERE w.job_id = p.job_id
                             AND w.patient_staging_id = p.id
                             AND (
                                 w.warning_code LIKE 'intra_job_duplicate%%'
                                 OR w.warning_code IN ('patient_hin_dob_conflict', 'patient_probable_duplicate')
                             )
                             AND w.resolved = false
                       ) AS has_unresolved_duplicate
                FROM public.migration_patients p
                WHERE p.job_id = %s
                ORDER BY
                    EXISTS (
                        SELECT 1 FROM public.migration_warnings w
                        WHERE w.job_id = p.job_id
                          AND w.patient_staging_id = p.id
                          AND (
                              w.warning_code LIKE 'intra_job_duplicate%%'
                              OR w.warning_code IN ('patient_hin_dob_conflict', 'patient_probable_duplicate')
                          )
                          AND w.resolved = false
                    ) DESC,
                    p.sample_selected DESC,
                    p.risk_score DESC,
                    p.source_patient_key ASC
                """,
                (str(job_id),),
            )
            all_patients = [dict(r) for r in cur.fetchall()]
            cur.execute(
                "SELECT id, file_role, original_filename, size_bytes, scan_status, scan_reason_code FROM public.migration_files WHERE job_id = %s ORDER BY created_at",
                (str(job_id),),
            )
            files = [dict(r) for r in cur.fetchall()]

            # Distinct warning categories for filter dropdown
            cur.execute(
                "SELECT DISTINCT clinical_category FROM public.migration_warnings WHERE job_id = %s ORDER BY clinical_category",
                (str(job_id),),
            )
            warning_categories = [r["clinical_category"] for r in cur.fetchall()]

            where_clauses = ["job_id = %s"]
            where_params: list[Any] = [str(job_id)]
            if sev_filter:
                where_clauses.append("severity = %s")
                where_params.append(sev_filter)
            if cat_filter:
                where_clauses.append("clinical_category = %s")
                where_params.append(cat_filter)
            where_sql = " AND ".join(where_clauses)

            cur.execute(
                f"SELECT count(*) AS cnt FROM public.migration_warnings WHERE {where_sql}",
                where_params,
            )
            warnings_total = int(cur.fetchone()["cnt"])
            warnings_total_pages = max(1, math.ceil(warnings_total / warning_page_size))
            effective_page = min(warning_page, warnings_total_pages)
            offset = (effective_page - 1) * warning_page_size

            cur.execute(
                f"""
                SELECT id, patient_staging_id, clinical_category, warning_code, severity, source_path,
                       encrypted_raw_text, resolved
                FROM public.migration_warnings
                WHERE {where_sql}
                ORDER BY CASE severity WHEN 'blocking' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, created_at, id
                LIMIT %s OFFSET %s
                """,
                [*where_params, warning_page_size, offset],
            )
            warning_rows = cur.fetchall()
            cur.execute(
                """
                SELECT id, patient_staging_id, suggestion_type, encrypted_suggestion_json,
                       source_page, confidence, status
                FROM public.migration_ai_suggestions
                WHERE job_id = %s
                ORDER BY created_at
                """,
                (str(job_id),),
            )
            suggestion_rows = cur.fetchall()

            # Exception-only blocking queue + non-blocking warning summary by category
            cur.execute(
                """
                SELECT id, patient_staging_id, clinical_category, warning_code, severity, source_path,
                       encrypted_raw_text, resolved
                FROM public.migration_warnings
                WHERE job_id = %s
                  AND resolved = false
                  AND (severity = 'blocking' OR warning_code = 'patient_probable_duplicate')
                ORDER BY CASE severity WHEN 'blocking' THEN 0 ELSE 1 END, created_at, id
                """,
                (str(job_id),),
            )
            blocking_warning_rows = cur.fetchall()

            cur.execute(
                """
                SELECT clinical_category, severity, count(*) AS cnt
                FROM public.migration_warnings
                WHERE job_id = %s AND severity != 'blocking'
                GROUP BY clinical_category, severity
                ORDER BY count(*) DESC, clinical_category ASC
                """,
                (str(job_id),),
            )
            non_blocking_summary_rows = cur.fetchall()

            # Never instantiate or decrypt staging PHI for non-clinical roles (and skip on wiped/empty jobs).
            should_load_featured = bool(
                allow_phi
                and job["status"] not in {"uploaded", "queued_dry_run", "scanned", "parsed", "mapped", "wiped"}
                and len(all_patients) > 0
            )
            encryptor: FieldEncryptor | None = None
            enclave_encryptor: FieldEncryptor | None = None
            if allow_phi and (warning_rows or blocking_warning_rows or suggestion_rows or should_load_featured):
                try:
                    encryptor = FieldEncryptor.for_staging_clinic_id(
                        conn, job["clinic_id"], job_id=job_id, allow_legacy_fallback=True, read_only=True
                    )
                except Exception as exc:
                    log_safe_event(
                        "staging_encryptor_init_failed",
                        job_id=str(job_id),
                        error_type=type(exc).__name__,
                    )
                    encryptor = None
                if should_load_featured and encryptor is not None:
                    try:
                        enclave_encryptor = FieldEncryptor.for_clinic_id(conn, job["clinic_id"])
                    except Exception:
                        enclave_encryptor = None

            warnings = [
                {
                    "id": str(w["id"]),
                    "category": w["clinical_category"],
                    "code": w["warning_code"],
                    "severity": w["severity"],
                    "source_path": w["source_path"],
                    "raw_text": (
                        _safe_decrypt_warning_text(
                            encryptor,
                            w["encrypted_raw_text"],
                            job_id=job_id,
                            warning_id=w["id"],
                        )
                        if (allow_phi and encryptor is not None)
                        else (
                            UNREADABLE_WARNING_PLACEHOLDER
                            if allow_phi
                            else REDACTED_PHI_PLACEHOLDER
                        )
                    ),
                    "resolved": w["resolved"],
                    "requires_duplicate_resolution": is_duplicate_patient_warning_code(w["warning_code"]),
                }
                for w in warning_rows
            ]

            blocking_warnings_queue = [
                {
                    "id": str(w["id"]),
                    "patient_staging_id": str(w["patient_staging_id"]) if w.get("patient_staging_id") else None,
                    "category": w["clinical_category"],
                    "code": w["warning_code"],
                    "severity": w["severity"],
                    "source_path": w["source_path"],
                    "raw_text": (
                        _safe_decrypt_warning_text(
                            encryptor,
                            w["encrypted_raw_text"],
                            job_id=job_id,
                            warning_id=w["id"],
                        )
                        if (allow_phi and encryptor is not None)
                        else (
                            UNREADABLE_WARNING_PLACEHOLDER
                            if allow_phi
                            else REDACTED_PHI_PLACEHOLDER
                        )
                    ),
                    "requires_duplicate_resolution": is_duplicate_patient_warning_code(w["warning_code"]),
                }
                for w in blocking_warning_rows
            ]

            featured_charts: list[dict[str, Any]] = []
            featured_ids: list[str] = []
            if should_load_featured and encryptor is not None and enclave_encryptor is not None:
                featured_ids = select_featured_patient_ids(conn, job_id, limit=3)
                storage_inst = get_storage()
                for fpid in featured_ids:
                    card = build_patient_preview_card(
                        conn,
                        job=job,
                        patient_staging_id=fpid,
                        storage=storage_inst,
                        staging_encryptor=encryptor,
                        enclave_encryptor=enclave_encryptor,
                        is_duplicate_code_fn=is_duplicate_patient_warning_code,
                    )
                    if card:
                        featured_charts.append(card)

            ai_suggestions = []
            for s in suggestion_rows:
                dec_payload = (
                    _safe_decrypt_suggestion_json(
                        encryptor,
                        s["encrypted_suggestion_json"],
                        job_id=job_id,
                        suggestion_id=s["id"],
                    )
                    if (allow_phi and encryptor is not None)
                    else (
                        {"error": "Unreadable encrypted suggestion"}
                        if allow_phi
                        else REDACTED_PHI_PLACEHOLDER
                    )
                )
                ai_suggestions.append(
                    {
                        "id": str(s["id"]),
                        "suggestion_type": s["suggestion_type"],
                        "payload": dec_payload,
                        "fields": _format_ai_suggestion_fields(dec_payload),
                        "source_page": s["source_page"],
                        "confidence": float(s["confidence"]) if s["confidence"] is not None else 0.0,
                        "confidence_display": _format_confidence_display(s["confidence"]),
                        "status": s["status"],
                    }
                )

            cur.execute(
                """
                SELECT id, status, key_purged, key_purge_verified, key_purge_error,
                       backup_retention_expired, staging_key_scope, blobs_deleted, rows_deleted,
                       requested_at, confirmed_at
                FROM public.migration_destruction_records
                WHERE job_id = %s
                ORDER BY requested_at DESC
                LIMIT 1
                """,
                (str(job_id),),
            )
            dest_row = cur.fetchone()
            destruction_record = dict(dest_row) if dest_row else None

            cur.execute(
                """
                SELECT completed_at, rows_written, rows_updated, blobs_written
                FROM public.migration_batches
                WHERE job_id = %s AND status = 'completed'
                ORDER BY completed_at DESC
                LIMIT 1
                """,
                (str(job_id),),
            )
            batch_row = cur.fetchone()
            latest_completed_batch = dict(batch_row) if batch_row else None

            cur.execute(
                "SELECT count(*) AS cnt FROM public.migration_records WHERE job_id = %s",
                (str(job_id),),
            )
            staged_records_remaining = int(cur.fetchone()["cnt"])

        # Audit every decrypted PHI view by authorized clinical staff (strictly PHI-free audit details).
        if allow_phi and (warning_rows or blocking_warning_rows or suggestion_rows or featured_charts):
            patient_refs = sorted(
                {
                    *[
                        str(row["patient_staging_id"])
                        for row in (*warning_rows, *blocking_warning_rows, *suggestion_rows)
                        if row.get("patient_staging_id")
                    ],
                    *featured_ids,
                }
            )
            write_staging_audit(
                conn,
                clinic_id=job["clinic_id"],
                job_id=job_id,
                event_type="phi_viewed",
                action="view_decrypted_phi",
                resource_type="migration_job",
                resource_id=str(job_id),
                actor_id=user.id,
                actor_role=user.role,
                details={
                    "view_type": "job_detail",
                    "patient_ref": (
                        patient_refs[0]
                        if len(patient_refs) == 1
                        else ("multiple" if len(patient_refs) > 1 else "job_level")
                    ),
                    "patient_refs": patient_refs,
                    "decrypted_warning_count": len(warnings),
                    "decrypted_suggestion_count": len(ai_suggestions),
                    "decrypted_record_count": sum(c["total_records"] for c in featured_charts),
                },
            )
            conn.commit()

        quarantined_dicom_count = (
            count_quarantined_dicom_files(conn, job_id=job_id)
            if job["status"] in {"cut_over", "accepted"}
            else 0
        )

    active_samples = [p for p in all_patients if p["sample_selected"] and p["parse_status"] == "parsed" and not p["is_skipped"]]
    samples_total = len(active_samples)
    samples_reviewed = sum(1 for p in active_samples if p["sample_reviewed"])

    recon = dict(job.get("reconciliation_json") or {})
    domain_counts = recon.get("domain_counts") or {}
    warning_counts = recon.get("warning_counts") or {}
    failed_patients_list = [p for p in all_patients if p["parse_status"] == "failed"]
    unresolved_count_discrepancies = (
        list(recon.get("count_discrepancies") or [])
        if not bool(recon.get("count_discrepancies_resolved", False))
        else []
    )

    # Non-blocking warning breakdown by category
    non_blocking_by_category: dict[str, int] = {}
    for row in non_blocking_summary_rows:
        cat_name = str(row["clinical_category"] or "general")
        non_blocking_by_category[cat_name] = non_blocking_by_category.get(cat_name, 0) + int(row["cnt"])
    non_blocking_total = sum(non_blocking_by_category.values())

    blocking_queue_total = (
        len(failed_patients_list)
        + len(blocking_warnings_queue)
        + len(unresolved_count_discrepancies)
    )

    verification_summary = {
        "parsed_patients": int(recon.get("parsed_patients", 0)),
        "failed_patients": int(recon.get("failed_patients", 0)),
        "accepted_failed_patients": int(recon.get("accepted_failed_patients", 0)),
        "medications": int(domain_counts.get("fhir_medications", 0)),
        "allergies": int(domain_counts.get("fhir_allergies", 0)),
        "labs_and_reports": int(domain_counts.get("fhir_diagnostic_reports", 0))
        + int(domain_counts.get("fhir_observations", 0)),
        "documents": int(domain_counts.get("fhir_documents", 0)),
        "encounters": int(domain_counts.get("fhir_encounters", 0)),
        "total_fhir_records": int(sum(int(v) for v in domain_counts.values())),
        "total_warnings": int(sum(int(v) for v in warning_counts.values())),
        "uncoded_allergies": int(recon.get("uncoded_allergies", 0)),
        "missing_din_active_meds": int(recon.get("missing_din_active_meds", 0)),
        "orphaned_attachments": len(recon.get("orphaned_attachments") or []),
    }

    three_step = _compute_three_step_state(job, destruction_record)
    auto_accept_window_days = get_settings().auto_accept_window_days
    auto_accept_deadline: str | None = None
    cutover_completed_at: str | None = None
    if latest_completed_batch and latest_completed_batch.get("completed_at"):
        completed_dt = latest_completed_batch["completed_at"]
        cutover_completed_at = str(completed_dt)
        if isinstance(completed_dt, datetime):
            auto_accept_deadline = (completed_dt + timedelta(days=auto_accept_window_days)).date().isoformat()
    elif job["status"] == "cut_over" and isinstance(job.get("updated_at"), datetime):
        auto_accept_deadline = (job["updated_at"] + timedelta(days=auto_accept_window_days)).date().isoformat()

    spot_check_patients = [
        {
            "id": str(p["id"]),
            "source_patient_key": p["source_patient_key"],
            "parse_status": p["parse_status"],
            "dedup_status": p["dedup_status"],
            "risk_score": int(p.get("risk_score") or 0),
            "risk_reasons": list(p.get("risk_reasons") or []),
            "is_skipped": bool(p.get("is_skipped", False)),
        }
        for p in all_patients
        if p["parse_status"] == "parsed" and not p.get("is_skipped", False)
    ]

    patients_total = len(all_patients)
    patients_total_pages = max(1, math.ceil(patients_total / patient_page_size))
    effective_patient_page = min(patient_page, patients_total_pages)
    p_start = (effective_patient_page - 1) * patient_page_size
    patients = all_patients[p_start : p_start + patient_page_size]

    upload_kit, next_upload_role = _get_upload_kit(job["adapter_name"], job["mode"], files)

    def _job_page_url(*, w_page: int, p_page: int) -> str:
        params: dict[str, Any] = {
            "warning_page": w_page,
            "warning_page_size": warning_page_size,
            "patient_page": p_page,
            "patient_page_size": patient_page_size,
        }
        if sev_filter:
            params["warning_severity"] = sev_filter
        if cat_filter:
            params["warning_category"] = cat_filter
        return f"/ui/jobs/{job_id}?{urlencode(params)}"

    return templates.TemplateResponse(
        request=request,
        name="job_detail.html",
        context={
            "job": job,
            "clinic_name": clinic_name,
            "audit_drawer_open": bool(sev_filter or cat_filter or warning_page > 1 or patient_page > 1),
            "three_step": three_step,
            "verification_summary": verification_summary,
            "blocking_queue_total": blocking_queue_total,
            "failed_patients_list": failed_patients_list,
            "blocking_warnings_queue": blocking_warnings_queue,
            "unresolved_count_discrepancies": unresolved_count_discrepancies,
            "non_blocking_by_category": non_blocking_by_category,
            "non_blocking_total": non_blocking_total,
            "featured_charts": featured_charts,
            "spot_check_patients": spot_check_patients,
            "auto_accept_window_days": auto_accept_window_days,
            "auto_accept_deadline": auto_accept_deadline,
            "cutover_completed_at": cutover_completed_at,
            "latest_completed_batch": latest_completed_batch,
            "certificate_ready": three_step["destruction_confirmed"],
            "patients": patients,
            "patients_total": patients_total,
            "patient_page": effective_patient_page,
            "patient_page_size": patient_page_size,
            "patients_total_pages": patients_total_pages,
            "patient_prev_url": _job_page_url(w_page=effective_page, p_page=effective_patient_page - 1) if effective_patient_page > 1 else None,
            "patient_next_url": _job_page_url(w_page=effective_page, p_page=effective_patient_page + 1) if effective_patient_page < patients_total_pages else None,
            "files": files,
            "upload_kit": upload_kit,
            "next_upload_role": next_upload_role,
            "warnings": warnings,
            "warnings_total": warnings_total,
            "warning_page": effective_page,
            "warning_page_size": warning_page_size,
            "warnings_total_pages": warnings_total_pages,
            "warning_severity": sev_filter or "",
            "warning_category": cat_filter or "",
            "warning_categories": warning_categories,
            "warning_prev_url": _job_page_url(w_page=effective_page - 1, p_page=effective_patient_page) if effective_page > 1 else None,
            "warning_next_url": _job_page_url(w_page=effective_page + 1, p_page=effective_patient_page) if effective_page < warnings_total_pages else None,
            "samples_total": samples_total,
            "samples_reviewed": samples_reviewed,
            "ai_suggestions": ai_suggestions,
            "quarantined_dicom_count": quarantined_dicom_count,
            "destruction_record": destruction_record,
            "staged_records_remaining": staged_records_remaining,
            "can_view_phi": allow_phi,
            "user": user,
            "csrf_token": user.csrf_token or "",
        },
    )


@app.get("/ui/jobs/{job_id}/patients/{patient_staging_id}", response_class=HTMLResponse)
def ui_sample_chart_comparison(
    job_id: UUID,
    patient_staging_id: UUID,
    request: Request,
    user: AuthenticatedUser = Depends(get_current_user),
) -> HTMLResponse:
    """Side-by-side raw source CDS XML vs mapped Northstar FHIR R4 chart for clinician sign-off.

    Strictly restricted to authorized clinical roles for the owning clinic; non-clinical roles
    receive 403 and no PHI is decrypted. Every view writes a PHI-free audit log row.
    """
    if not can_view_decrypted_phi(user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="clinical_role_required_for_phi",
        )

    settings = get_settings()
    storage = get_storage()
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"], allow_operator=False)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM public.migration_patients WHERE id = %s AND job_id = %s",
                (str(patient_staging_id), str(job_id)),
            )
            pat = cur.fetchone()
            if not pat:
                raise HTTPException(status_code=404, detail="patient_not_found")
            pat_dict = dict(pat)
            encryptor = FieldEncryptor.for_staging_clinic_id(
                conn, job["clinic_id"], job_id=job_id, allow_legacy_fallback=True, read_only=True
            )
            enclave_encryptor = FieldEncryptor.for_clinic_id(conn, job["clinic_id"])
            cur.execute(
                """
                SELECT target_table, source_record_key, encrypted_row_json
                FROM public.migration_records
                WHERE job_id = %s AND patient_staging_id = %s
                ORDER BY target_table, source_record_key
                """,
                (str(job_id), str(patient_staging_id)),
            )
            recs = []
            for r in cur.fetchall():
                row_obj = encryptor.decrypt_json(r["encrypted_row_json"])
                if r["target_table"] == "fhir_patients" and isinstance(row_obj, dict):
                    row_obj = enclave_encryptor.decrypt_patient_fields(row_obj)
                recs.append(
                    {
                        "table": r["target_table"],
                        "key": r["source_record_key"],
                        "row": row_obj,
                        "fields": _format_fhir_row_fields(row_obj),
                    }
                )
            cur.execute(
                """
                SELECT id, clinical_category, warning_code, severity, source_path, encrypted_raw_text, resolved
                FROM public.migration_warnings
                WHERE job_id = %s AND patient_staging_id = %s
                """,
                (str(job_id), str(patient_staging_id)),
            )
            warnings = [
                {
                    "id": str(w["id"]),
                    "category": w["clinical_category"],
                    "code": w["warning_code"],
                    "severity": w["severity"],
                    "source_path": w["source_path"],
                    "raw_text": _safe_decrypt_warning_text(
                        encryptor,
                        w["encrypted_raw_text"],
                        job_id=job_id,
                        warning_id=w["id"],
                    ),
                    "resolved": w["resolved"],
                    "requires_duplicate_resolution": is_duplicate_patient_warning_code(w["warning_code"]),
                }
                for w in cur.fetchall()
            ]
        # Mark sample chart reviewed when viewed by a clinician
        if mark_sample_chart_reviewed(conn, job_id=job_id, patient_staging_id=patient_staging_id, user=user):
            pat_dict["sample_reviewed"] = True
        # Audit every decrypted PHI chart view (BUILD_SPEC 4.3 — strictly PHI-free details)
        write_staging_audit(
            conn,
            clinic_id=job["clinic_id"],
            job_id=job_id,
            event_type="sample_chart_viewed",
            action="view_decrypted_phi",
            resource_type="migration_patient",
            resource_id=str(patient_staging_id),
            actor_id=user.id,
            actor_role=user.role,
            details={
                "view_type": "sample_chart",
                "patient_ref": str(patient_staging_id),
                "decrypted_record_count": len(recs),
                "decrypted_warning_count": len(warnings),
            },
        )
        conn.commit()

    raw_xml_text = ""
    if pat_dict["encrypted_raw_xml_path"] and storage.exists(settings.staging_container, pat_dict["encrypted_raw_xml_path"]):
        enc_xml = storage.get_bytes(settings.staging_container, pat_dict["encrypted_raw_xml_path"]).decode("ascii")
        raw_xml_text = encryptor.decrypt_str(enc_xml) or ""

    return templates.TemplateResponse(
        request=request,
        name="sample_chart.html",
        context={
            "job": job,
            "patient": pat_dict,
            "raw_xml": raw_xml_text,
            "records": recs,
            "warnings": warnings,
            "user": user,
            "csrf_token": user.csrf_token or "",
        },
    )
