"""FastAPI entry point: Upload Portal, Clinician Sample-Chart Validation UI, and API."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from app import __version__
from app.adapters import ADAPTERS
from app.config import get_settings
from app.core.archive import generate_completion_certificate_pdf
from app.core.audit import write_staging_audit
from app.core.auth import (
    AuthenticatedUser,
    authenticate_user,
    create_access_token,
    decode_access_token,
    enforce_clinic_scope,
    enforce_clinician_signoff_authority,
    get_current_user,
    load_user_by_id,
    require_roles,
)
from app.core.cutover_writer import PreflightError, RollbackBlockedError, execute_cutover, rollback_batch
from app.core.encryption import FieldEncryptor
from app.core.jobs import IllegalStateTransitionError, JobAlreadyProcessingError, create_job, get_job, transition_job
from app.core.pipeline import run_dry_run_pipeline
from app.core.staging_wipe import WipeBlockedError, execute_staging_wipe
from app.core.upload import (
    SecurityScanError,
    complete_chunked_upload,
    get_storage,
    init_chunked_upload,
    save_upload_chunk,
    store_original_file,
)
from app.core.validator import record_cutover_signoff, record_final_acceptance, resolve_duplicate_patient
from app.db.session import enclave_conn, staging_conn

app = FastAPI(
    title="Northstar One-Click EMR Migration Platform",
    version=__version__,
    description="Standalone multi-EMR migration service built to PHIPA requirements.",
)

templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent / "templates"))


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


class SignoffRequest(BaseModel):
    acknowledged_scope_limits: list[str] = []
    notes: str | None = None


class AISuggestionReviewRequest(BaseModel):
    decision: str  # 'approved' or 'rejected'


class DuplicateResolutionRequest(BaseModel):
    action: str  # 'skip_duplicate' or 'keep_separate'


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.post("/api/auth/login")
def login(body: LoginRequest, response: Response) -> dict[str, Any]:
    with staging_conn() as conn:
        user = authenticate_user(conn, body.email, body.password)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_credentials")
    token = create_access_token(user)
    response.set_cookie("migration_session", token, httponly=True, samesite="lax")
    return {
        "access_token": token,
        "user": {
            "id": str(user.id),
            "clinic_id": str(user.clinic_id) if user.clinic_id else None,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
        },
    }


@app.post("/api/auth/logout")
def logout(response: Response) -> dict[str, bool]:
    response.delete_cookie("migration_session")
    return {"ok": True}


def _get_optional_user(request: Request) -> AuthenticatedUser | None:
    token: str | None = None
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
    elif request.cookies.get("migration_session"):
        token = request.cookies.get("migration_session")
    if not token:
        return None
    try:
        payload = decode_access_token(token)
        with staging_conn() as conn:
            return load_user_by_id(conn, payload["sub"])
    except HTTPException:
        return None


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
                    "SELECT id, clinic_id, adapter_name, mode, status, created_at FROM public.migration_jobs ORDER BY created_at DESC LIMIT 50"
                )
            else:
                cur.execute(
                    "SELECT id, clinic_id, adapter_name, mode, status, created_at FROM public.migration_jobs WHERE clinic_id = %s ORDER BY created_at DESC LIMIT 50",
                    (str(user.clinic_id),),
                )
            return [
                {
                    "id": str(r["id"]),
                    "clinic_id": str(r["clinic_id"]),
                    "adapter_name": r["adapter_name"],
                    "mode": r["mode"],
                    "status": r["status"],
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


@app.get("/api/jobs/{job_id}")
def api_get_job(job_id: UUID, user: AuthenticatedUser = Depends(get_current_user)) -> dict[str, Any]:
    with staging_conn() as conn:
        job = get_job(conn, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="job_not_found")
    enforce_clinic_scope(user, job["clinic_id"])
    return {
        "id": str(job["id"]),
        "clinic_id": str(job["clinic_id"]),
        "adapter_name": job["adapter_name"],
        "mode": job["mode"],
        "status": job["status"],
        "mapper_version": job["mapper_version"],
        "staged_data_hash": job["staged_data_hash"],
        "reconciliation": job["reconciliation_json"],
        "manifest": job["manifest_json"],
        "error_code": job["error_code"],
    }


@app.post("/api/jobs/{job_id}/upload")
async def api_upload_file(
    job_id: UUID,
    file_role: str = Form(...),
    file: UploadFile = File(...),
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    data = await file.read()
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        rec = store_original_file(
            conn,
            job_id=job_id,
            clinic_id=job["clinic_id"],
            file_role=file_role,
            original_filename=file.filename or "upload.bin",
            data=data,
            uploaded_by=user.id,
            actor_role=user.role,
        )
        conn.commit()
    return {"file_id": str(rec["id"]), "sha256": rec["sha256"], "size_bytes": rec["size_bytes"]}


@app.post("/api/jobs/{job_id}/uploads/init")
def api_chunk_init(
    job_id: UUID,
    body: ChunkInitRequest,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        sess = init_chunked_upload(
            conn,
            job_id=job_id,
            clinic_id=job["clinic_id"],
            file_role=body.file_role,
            original_filename=body.original_filename,
            total_chunks=body.total_chunks,
            created_by=user.id,
        )
        conn.commit()
    return {"session_id": str(sess["id"]), "total_chunks": sess["total_chunks"]}


@app.put("/api/uploads/{session_id}/chunks/{chunk_index}")
async def api_chunk_put(
    session_id: UUID,
    chunk_index: int,
    request: Request,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    data = await request.body()
    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT clinic_id FROM public.migration_upload_sessions WHERE id = %s", (str(session_id),))
            row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="session_not_found")
        enforce_clinic_scope(user, row["clinic_id"])
        sess = save_upload_chunk(conn, session_id=session_id, chunk_index=chunk_index, data=data)
        conn.commit()
    return {"session_id": str(sess["id"]), "received_chunks": sess["received_chunks"]}


@app.post("/api/uploads/{session_id}/complete")
def api_chunk_complete(
    session_id: UUID,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT clinic_id FROM public.migration_upload_sessions WHERE id = %s", (str(session_id),))
            row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="session_not_found")
        enforce_clinic_scope(user, row["clinic_id"])
        rec = complete_chunked_upload(conn, session_id=session_id, actor_id=user.id, actor_role=user.role)
        conn.commit()
    return {"file_id": str(rec["id"]), "sha256": rec["sha256"], "size_bytes": rec["size_bytes"]}


@app.post("/api/jobs/{job_id}/dry-run")
def api_dry_run(
    job_id: UUID,
    enable_ai_suggestions: bool = False,
    user: AuthenticatedUser = Depends(require_roles("clinic_uploader", "clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as sconn:
        job = get_job(sconn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        try:
            with enclave_conn() as econn:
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
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE public.migration_warnings SET resolved = true, resolved_by = %s WHERE id = %s AND job_id = %s RETURNING id",
                (str(user.id), str(warning_id), str(job_id)),
            )
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="warning_not_found")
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
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as sconn:
        job = get_job(sconn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        try:
            with enclave_conn() as econn:
                result = execute_cutover(sconn, econn, job_id=job_id, actor_id=user.id, actor_role=user.role)
        except JobAlreadyProcessingError as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail="job_already_processing") from exc
        except (PreflightError, IllegalStateTransitionError, ValueError) as exc:
            sconn.rollback()
            raise HTTPException(status_code=400, detail=str(exc)) from exc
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
            with enclave_conn() as econn:
                result = rollback_batch(sconn, econn, job_id=job_id, actor_id=user.id, actor_role=user.role)
        except (RollbackBlockedError, IllegalStateTransitionError, ValueError) as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    return result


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
    user: AuthenticatedUser = Depends(require_roles("clinic_clinician", "northstar_operator")),
) -> dict[str, Any]:
    with staging_conn() as sconn:
        job = get_job(sconn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        try:
            with enclave_conn() as econn:
                dest = execute_staging_wipe(
                    sconn,
                    econn,
                    job_id=job_id,
                    actor_id=user.id,
                    actor_role=user.role,
                    confirm_key_purged=confirm_key_purged,
                )
        except WipeBlockedError as exc:
            sconn.rollback()
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "destruction_id": str(dest["id"]),
        "status": dest["status"],
        "blobs_deleted": dest["blobs_deleted"],
        "rows_deleted": dest["rows_deleted"],
    }


@app.get("/api/jobs/{job_id}/certificate.pdf")
def api_certificate(job_id: UUID, user: AuthenticatedUser = Depends(get_current_user)) -> Response:
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        with conn.cursor() as cur:
            cur.execute("SELECT signoff_type, signed_at FROM public.migration_signoffs WHERE job_id = %s", (str(job_id),))
            signoffs = {r["signoff_type"]: str(r["signed_at"]) for r in cur.fetchall()}
            cur.execute("SELECT status FROM public.migration_destruction_records WHERE job_id = %s ORDER BY requested_at DESC LIMIT 1", (str(job_id),))
            dest = cur.fetchone()
    recon = job.get("reconciliation_json") or {}
    pdf_bytes = generate_completion_certificate_pdf(
        {
            "job_id": str(job["id"]),
            "clinic_id": str(job["clinic_id"]),
            "adapter_name": job["adapter_name"],
            "status": job["status"],
            "mapper_version": job["mapper_version"],
            "staged_data_hash": job["staged_data_hash"],
            "patient_count": recon.get("parsed_patients", 0),
            "records_written": sum((recon.get("domain_counts") or {}).values()),
            "warnings_count": sum((recon.get("warning_counts") or {}).values()),
            "cutover_signoff_at": signoffs.get("cutover_authorization", "Pending"),
            "final_acceptance_at": signoffs.get("final_acceptance", "Pending"),
            "destruction_status": dest["status"] if dest else "Not wiped",
        }
    )
    return Response(content=pdf_bytes, media_type="application/pdf")


# --- Clinician Validation & Migration Progress Web UI ---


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
                        "SELECT id, clinic_id, adapter_name, mode, status, created_at FROM public.migration_jobs ORDER BY created_at DESC LIMIT 25"
                    )
                    jobs = [dict(r) for r in cur.fetchall()]
                else:
                    cur.execute("SELECT id, slug, name FROM public.migration_clinics WHERE id = %s", (str(user.clinic_id),))
                    clinics = [dict(r) for r in cur.fetchall()]
                    cur.execute(
                        "SELECT id, clinic_id, adapter_name, mode, status, created_at FROM public.migration_jobs WHERE clinic_id = %s ORDER BY created_at DESC LIMIT 25",
                        (str(user.clinic_id),),
                    )
                    jobs = [dict(r) for r in cur.fetchall()]
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "adapters": list(ADAPTERS.values()),
            "version": __version__,
            "user": user,
            "clinics": clinics,
            "jobs": jobs,
        },
    )


@app.get("/ui/jobs/{job_id}", response_class=HTMLResponse)
def ui_job_detail(
    job_id: UUID,
    request: Request,
    user: AuthenticatedUser = Depends(get_current_user),
) -> HTMLResponse:
    encryptor = FieldEncryptor()
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, source_patient_key, parse_status, dedup_status, risk_score,
                       risk_reasons, sample_selected, sample_reviewed, archive_source
                FROM public.migration_patients
                WHERE job_id = %s
                ORDER BY sample_selected DESC, risk_score DESC
                """,
                (str(job_id),),
            )
            patients = cur.fetchall()
            cur.execute(
                "SELECT id, file_role, original_filename, size_bytes, scan_status FROM public.migration_files WHERE job_id = %s ORDER BY created_at",
                (str(job_id),),
            )
            files = cur.fetchall()
            cur.execute(
                """
                SELECT id, clinical_category, warning_code, severity, source_path, encrypted_raw_text, resolved
                FROM public.migration_warnings
                WHERE job_id = %s
                ORDER BY CASE severity WHEN 'blocking' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, created_at
                LIMIT 50
                """,
                (str(job_id),),
            )
            warnings = [
                {
                    "id": str(w["id"]),
                    "category": w["clinical_category"],
                    "code": w["warning_code"],
                    "severity": w["severity"],
                    "source_path": w["source_path"],
                    "raw_text": encryptor.decrypt_str(w["encrypted_raw_text"]),
                    "resolved": w["resolved"],
                }
                for w in cur.fetchall()
            ]
            cur.execute(
                """
                SELECT id, suggestion_type, encrypted_suggestion_json, source_page, confidence, status
                FROM public.migration_ai_suggestions
                WHERE job_id = %s
                ORDER BY created_at
                """,
                (str(job_id),),
            )
            ai_suggestions = [
                {
                    "id": str(s["id"]),
                    "suggestion_type": s["suggestion_type"],
                    "payload": encryptor.decrypt_json(s["encrypted_suggestion_json"]),
                    "source_page": s["source_page"],
                    "confidence": float(s["confidence"]),
                    "status": s["status"],
                }
                for s in cur.fetchall()
            ]
    return templates.TemplateResponse(
        request=request,
        name="job_detail.html",
        context={
            "job": job,
            "patients": patients,
            "files": files,
            "warnings": warnings,
            "ai_suggestions": ai_suggestions,
            "user": user,
        },
    )


@app.get("/ui/jobs/{job_id}/patients/{patient_staging_id}", response_class=HTMLResponse)
def ui_sample_chart_comparison(
    job_id: UUID,
    patient_staging_id: UUID,
    request: Request,
    user: AuthenticatedUser = Depends(get_current_user),
) -> HTMLResponse:
    """Side-by-side raw source CDS XML vs mapped Northstar FHIR R4 chart for clinician sign-off."""
    settings = get_settings()
    encryptor = FieldEncryptor()
    storage = get_storage()
    with staging_conn() as conn:
        job = get_job(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="job_not_found")
        enforce_clinic_scope(user, job["clinic_id"])
        with conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM public.migration_patients WHERE id = %s AND job_id = %s",
                (str(patient_staging_id), str(job_id)),
            )
            pat = cur.fetchone()
            if not pat:
                raise HTTPException(status_code=404, detail="patient_not_found")
            cur.execute(
                """
                SELECT target_table, source_record_key, encrypted_row_json
                FROM public.migration_records
                WHERE job_id = %s AND patient_staging_id = %s
                ORDER BY target_table, source_record_key
                """,
                (str(job_id), str(patient_staging_id)),
            )
            recs = [
                {
                    "table": r["target_table"],
                    "key": r["source_record_key"],
                    "row": encryptor.decrypt_json(r["encrypted_row_json"]),
                }
                for r in cur.fetchall()
            ]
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
                    "raw_text": encryptor.decrypt_str(w["encrypted_raw_text"]),
                    "resolved": w["resolved"],
                }
                for w in cur.fetchall()
            ]
        # Audit chart view (BUILD_SPEC 4.3)
        write_staging_audit(
            conn,
            clinic_id=job["clinic_id"],
            job_id=job_id,
            event_type="sample_chart_viewed",
            action="view_sample_chart",
            resource_type="migration_patient",
            resource_id=str(patient_staging_id),
            actor_id=user.id,
            actor_role=user.role,
        )
        conn.commit()

    raw_xml_text = ""
    if pat["encrypted_raw_xml_path"] and storage.exists(settings.staging_container, pat["encrypted_raw_xml_path"]):
        enc_xml = storage.get_bytes(settings.staging_container, pat["encrypted_raw_xml_path"]).decode("ascii")
        raw_xml_text = encryptor.decrypt_str(enc_xml) or ""

    return templates.TemplateResponse(
        request=request,
        name="sample_chart.html",
        context={
            "job": job,
            "patient": pat,
            "raw_xml": raw_xml_text,
            "records": recs,
            "warnings": warnings,
            "user": user,
        },
    )
