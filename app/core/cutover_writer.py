"""Stage 5: Preflight verification, idempotent/resumable cutover writer, delta upsert, and safe rollback."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Callable
from uuid import UUID

import psycopg
from psycopg import sql

from app import MAPPER_VERSION
from app.config import get_settings
from app.core.audit import log_safe_event, write_enclave_audit, write_staging_audit
from app.core.encryption import FieldEncryptor
from app.core.jobs import (
    JobAlreadyProcessingError,
    get_job,
    release_job_lock,
    transition_job,
    try_acquire_job_lock,
)
from app.core.upload import (
    SecurityScanError,
    StorageBackend,
    get_enclave_storage,
    get_storage,
    get_verified_bytes,
)
from app.core.validator import compute_staged_data_hash
from app.db.session import get_clinic_enclave_meta

# FK-safe write order from docs/target-schema-map.md
WRITE_ORDER: list[str] = [
    "fhir_patients",
    "fhir_organizations",
    "fhir_locations",
    "fhir_encounters",
    "fhir_allergies",
    "fhir_medications",
    "fhir_medication_requests",
    "fhir_conditions",
    "fhir_procedures",
    "fhir_family_history",
    "fhir_immunizations",
    "fhir_documents",
    "fhir_diagnostic_reports",
    "fhir_observations",
    "fhir_appointments",
    "fhir_coverage",
    "cdm_flowsheet_entries",
]

REQUIRED_PROVENANCE_COLS = {
    "migration_job_id",
    "migration_batch_id",
    "source_system",
    "source_record_key",
    "source_content_hash",
}

# Nullable clinical date columns in the target enclave schema that have DEFAULT CURRENT_TIMESTAMP.
# Explicitly pass NULL whenever a staged record omits them so missing source dates are never fabricated as "now".
CLINICAL_DATE_COLS_NO_DEFAULT_NOW: dict[str, tuple[str, ...]] = {
    "fhir_encounters": ("period_start",),
    "fhir_observations": ("effective_datetime",),
    "fhir_documents": ("document_date", "date_entered_in_emr"),
    "fhir_diagnostic_reports": ("date_entered_in_emr",),
    "cdm_flowsheet_entries": ("entry_date",),
    "fhir_allergies": ("recorded_date",),
    "fhir_conditions": ("recorded_date",),
    "fhir_medication_requests": ("authored_on",),
}


def _detect_clinician_edit(existing: dict[str, Any]) -> list[str]:
    """Return non-empty list of reasons when an enclave row shows post-import clinician edits/review."""
    reasons: list[str] = []
    mvid = existing.get("meta_version_id")
    if mvid is not None and int(mvid) > 1:
        reasons.append(f"meta_version_id={mvid}")
    updated_at = existing.get("updated_at")
    created_at = existing.get("created_at")
    if updated_at is not None and created_at is not None and updated_at > created_at:
        reasons.append("updated_at_after_created_at")
    if existing.get("reviewed_at") is not None:
        reasons.append("reviewed_at_set")
    if existing.get("reviewed_by") is not None:
        reasons.append("reviewed_by_set")
    if existing.get("review_datetime") is not None:
        reasons.append("review_datetime_set")
    review_status = existing.get("review_status")
    if isinstance(review_status, str) and review_status.strip().lower() not in {"", "unreviewed"}:
        reasons.append(f"review_status={review_status}")
    if (
        existing.get("physician_approved") is True
        or existing.get("physician_approved_at") is not None
        or existing.get("physician_approved_by") is not None
    ):
        reasons.append("physician_approved")
    if (
        existing.get("physician_review_completed_at") is not None
        or existing.get("physician_review_started_at") is not None
        or existing.get("physician_reviewer_id") is not None
        or existing.get("sign_and_send_opened_at") is not None
    ):
        reasons.append("physician_review_completed")
    prs = existing.get("physician_review_status")
    if isinstance(prs, str) and prs.strip().lower() not in {"", "pending", "not_applicable"}:
        reasons.append(f"physician_review_status={prs}")
    if existing.get("signed_at") is not None or existing.get("signed_by") is not None:
        reasons.append("signed")
    return reasons


class PreflightError(ValueError):
    """Raised when enclave schema, sign-off, or safety preflight fails."""


class RollbackBlockedError(ValueError):
    """Raised when clinician-edited rows are detected in the enclave during rollback."""


def run_cutover_preflight(
    staging_c: psycopg.Connection,
    enclave_c: psycopg.Connection,
    *,
    job_id: UUID | str,
    encryptor: FieldEncryptor,
    staging_encryptor: FieldEncryptor | None = None,
) -> dict[str, Any]:
    """Verify valid sign-off hash, matching enclave schema + overlay, separate staging/enclave keys."""
    job = get_job(staging_c, job_id)
    if not job:
        raise PreflightError("job_not_found")
    if job["status"] not in {"approved", "cutting_over"}:
        raise PreflightError(f"invalid_job_status_for_cutover:{job['status']}")

    # 1. Verify Sign-off 1 matches current staged_data_hash and MAPPER_VERSION
    current_hash = compute_staged_data_hash(staging_c, job_id)
    if not job["cutover_signoff_hash"] or job["cutover_signoff_hash"] != current_hash:
        raise PreflightError("signoff_hash_mismatch_or_missing")
    if job["mapper_version"] != MAPPER_VERSION:
        raise PreflightError("mapper_version_changed_voids_signoff")

    with staging_c.cursor() as cur:
        cur.execute(
            """
            SELECT * FROM public.migration_signoffs
            WHERE job_id = %s AND signoff_type = 'cutover_authorization'
            ORDER BY signed_at DESC LIMIT 1
            """,
            (str(job_id),),
        )
        signoff = cur.fetchone()
    if not signoff or signoff["staged_data_hash"] != current_hash or signoff["signer_role"] != "clinic_clinician":
        raise PreflightError("valid_clinician_signoff_required")

    # 1b. Verify zero unaccepted failed patients remain
    with staging_c.cursor() as cur:
        cur.execute(
            "SELECT count(*) AS cnt FROM public.migration_patients WHERE job_id = %s AND parse_status = 'failed'",
            (str(job_id),),
        )
        if cur.fetchone()["cnt"] > 0:
            raise PreflightError("unresolved_failed_patients")

    # 1c. Verify clinic identity matches target enclave (Clinic A cannot write to Clinic B's enclave)
    clinic_meta = get_clinic_enclave_meta(staging_c, job["clinic_id"])
    expected_enclave_id = (clinic_meta.get("enclave_identifier") or "").strip()
    if not expected_enclave_id:
        raise PreflightError("clinic_enclave_identifier_missing")

    # 2. Verify active enclave & per-job staging encryption keys round-trip and are strictly distinct.
    #    Preflight is strictly read-only: pass read_only=True so a missing per-job key is never created
    #    as a side effect of running preflight.
    stg_encryptor = staging_encryptor or FieldEncryptor.for_staging(
        clinic_slug=clinic_meta["slug"],
        job_id=job_id,
        allow_legacy_fallback=True,
        read_only=True,
        conn=staging_c,
    )
    try:
        stg_encryptor.assert_distinct_key(encryptor)
    except ValueError as exc:
        raise PreflightError("staging_and_enclave_keys_must_be_separate") from exc

    probe = encryptor.encrypt_str("preflight-probe")
    if not probe or encryptor.decrypt_str(probe) != "preflight-probe":
        raise PreflightError("encryption_key_check_failed")
    if getattr(stg_encryptor, "_read_only", False):
        if not stg_encryptor.verify_key_roundtrip():
            raise PreflightError("staging_encryption_key_check_failed")
    else:
        stg_probe = stg_encryptor.encrypt_str("staging-preflight-probe")
        if not stg_probe or stg_encryptor.decrypt_str(stg_probe) != "staging-preflight-probe":
            raise PreflightError("staging_encryption_key_check_failed")

    # 3. Compare live enclave schema with pinned subset + required overlay; refuse on ANY mismatch
    with enclave_c.cursor() as cur:
        cur.execute(
            """
            SELECT table_name, column_name, data_type
            FROM information_schema.columns
            WHERE table_schema = 'public'
            """
        )
        enclave_cols: dict[str, dict[str, str]] = {}
        for row in cur.fetchall():
            enclave_cols.setdefault(row["table_name"], {})[row["column_name"]] = row["data_type"]

    for table in WRITE_ORDER:
        if table not in enclave_cols:
            raise PreflightError(f"missing_enclave_table:{table}")
        missing = REQUIRED_PROVENANCE_COLS - set(enclave_cols[table].keys())
        if missing:
            raise PreflightError(f"missing_provenance_columns:{table}:{sorted(missing)}")

    # Check specific overlay requirements
    pat_cols = enclave_cols["fhir_patients"]
    if (
        pat_cols.get("phone") != "text"
        or pat_cols.get("sin") != "text"
        or "health_card_blind_index" not in pat_cols
    ):
        raise PreflightError("enclave_patient_encryption_overlay_missing")
    if "is_historical_import" not in enclave_cols["fhir_encounters"]:
        raise PreflightError("enclave_encounter_historical_flag_missing")
    if "review_status" not in enclave_cols["fhir_diagnostic_reports"]:
        raise PreflightError("enclave_diagnostic_report_review_status_missing")
    if "migration_warnings" not in enclave_cols:
        raise PreflightError("enclave_migration_warnings_table_missing")

    # 3b. Enforce clinic-identity binding on the target enclave DB
    if "enclave_clinic_binding" in enclave_cols:
        with enclave_c.cursor() as ecur:
            ecur.execute(
                "SELECT clinic_id, enclave_identifier FROM public.enclave_clinic_binding WHERE id = 1"
            )
            binding = ecur.fetchone()
        if binding is not None:
            if (
                str(binding["clinic_id"]) != str(job["clinic_id"])
                or (binding["enclave_identifier"] or "").strip() != expected_enclave_id
            ):
                raise PreflightError("enclave_clinic_identity_mismatch")

    # Cross-check existing migrated jobs in enclave to prevent cross-clinic contamination even without binding table
    with enclave_c.cursor() as ecur:
        ecur.execute(
            "SELECT DISTINCT migration_job_id FROM public.fhir_patients WHERE migration_job_id IS NOT NULL"
        )
        enclave_job_ids = [str(r["migration_job_id"]) for r in ecur.fetchall()]
    if enclave_job_ids:
        with staging_c.cursor() as scur:
            scur.execute(
                "SELECT DISTINCT clinic_id FROM public.migration_jobs WHERE id = ANY(%s::uuid[])",
                (enclave_job_ids,),
            )
            other_clinics = [str(r["clinic_id"]) for r in scur.fetchall() if str(r["clinic_id"]) != str(job["clinic_id"])]
        if other_clinics:
            raise PreflightError("enclave_clinic_identity_mismatch")

    # 4. Check staged fhir_patients for duplicate non-null emails within the job or conflicting in enclave
    with staging_c.cursor() as cur:
        cur.execute(
            """
            SELECT source_system, source_record_key, encrypted_row_json
            FROM public.migration_records
            WHERE job_id = %s AND target_table = 'fhir_patients' AND cutover_status != 'skipped'
            ORDER BY created_at, id
            """,
            (str(job_id),),
        )
        staged_patient_rows = cur.fetchall()

    seen_emails: set[str] = set()
    staged_email_owners: dict[str, tuple[str | None, str, str]] = {}
    for rec in staged_patient_rows:
        pdata = stg_encryptor.decrypt_json(rec["encrypted_row_json"])
        raw_email = (pdata.get("email") or "").strip()
        if not raw_email:
            continue
        email_norm = raw_email.lower()
        if email_norm in seen_emails:
            raise PreflightError("duplicate_patient_email_in_staging")
        seen_emails.add(email_norm)
        staged_email_owners[email_norm] = (
            str(pdata["id"]) if pdata.get("id") else None,
            rec["source_system"],
            rec["source_record_key"],
        )

    if staged_email_owners:
        with enclave_c.cursor() as ecur:
            ecur.execute(
                """
                SELECT id, email, source_system, source_record_key
                FROM public.fhir_patients
                WHERE email IS NOT NULL AND lower(email) = ANY(%s)
                """,
                (list(staged_email_owners.keys()),),
            )
            for erow in ecur.fetchall():
                em_norm = (erow["email"] or "").strip().lower()
                owner = staged_email_owners.get(em_norm)
                if not owner:
                    continue
                staged_id, staged_sys, staged_key = owner
                same_id = staged_id is not None and str(erow["id"]) == staged_id
                same_key = (
                    erow["source_system"] == staged_sys
                    and erow["source_record_key"] == staged_key
                )
                if not (same_id or same_key):
                    raise PreflightError("duplicate_patient_email_in_enclave")

    return {
        "ok": True,
        "staged_data_hash": current_hash,
        "signoff_id": str(signoff["id"]),
        "enclave_identifier": expected_enclave_id,
    }


def _load_enclave_column_types(enclave_c: psycopg.Connection) -> dict[str, dict[str, str]]:
    """Return {table_name: {column_name: data_type}} for public enclave tables."""
    with enclave_c.cursor() as ecur:
        ecur.execute(
            """
            SELECT table_name, column_name, data_type
            FROM information_schema.columns
            WHERE table_schema = 'public'
            """
        )
        col_types: dict[str, dict[str, str]] = {}
        for row in ecur.fetchall():
            col_types.setdefault(row["table_name"], {})[row["column_name"]] = row["data_type"]
    return col_types


def _serialize_val(val: Any, column_data_type: str | None = None) -> Any:
    """Adapt Python values for psycopg writes, preserving native lists for PostgreSQL ARRAY columns."""
    if val is None:
        return None
    col_type = (column_data_type or "").strip().upper()
    if col_type == "ARRAY" or col_type.endswith("[]"):
        if isinstance(val, list):
            return val
        if isinstance(val, tuple):
            return list(val)
        if isinstance(val, str):
            stripped = val.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, list):
                        return parsed
                except ValueError:
                    pass
        return val
    if isinstance(val, (dict, list)):
        return json.dumps(val, default=str)
    return val


def execute_cutover(
    staging_c: psycopg.Connection,
    enclave_c: psycopg.Connection,
    *,
    job_id: UUID | str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    storage: StorageBackend | None = None,
    enclave_storage: StorageBackend | None = None,
    encryptor: FieldEncryptor | None = None,
    staging_encryptor: FieldEncryptor | None = None,
    crash_after_records: int | None = None,
    on_batch_progress: Callable[[int], None] | None = None,
    _lock_held: bool = False,
) -> dict[str, Any]:
    """Run preflight, write blobs first, then idempotently write staged rows & warnings to enclave."""
    settings = get_settings()
    staging_storage = storage or get_storage()
    job_initial = get_job(staging_c, job_id)
    if not job_initial:
        raise PreflightError("job_not_found")
    clinic_meta = get_clinic_enclave_meta(staging_c, job_initial["clinic_id"])
    enclave_encryptor = encryptor or FieldEncryptor.for_clinic(clinic_slug=clinic_meta["slug"])
    stg_encryptor = staging_encryptor or FieldEncryptor.for_staging(
        clinic_slug=clinic_meta["slug"],
        job_id=job_id,
        allow_legacy_fallback=True,
        conn=staging_c,
    )
    resolved_enclave_storage, enclave_container = get_enclave_storage(
        clinic_meta["enclave_identifier"], clinic_slug=clinic_meta["slug"]
    )
    target_storage = enclave_storage or (storage if storage is not None else resolved_enclave_storage)

    acquired_here = False
    if not _lock_held:
        if not try_acquire_job_lock(staging_c, job_id):
            raise JobAlreadyProcessingError("job_already_processing")
        acquired_here = True

    batch_id = None
    try:
        preflight = run_cutover_preflight(
            staging_c,
            enclave_c,
            job_id=job_id,
            encryptor=enclave_encryptor,
            staging_encryptor=stg_encryptor,
        )
        job = get_job(staging_c, job_id)
        assert job is not None
        mode = "delta" if job["mode"] == "delta" else "initial"

        if job["status"] == "approved":
            transition_job(
                staging_c,
                job_id=job_id,
                to_status="cutting_over",
                actor_id=actor_id,
                actor_role=actor_role,
                extra_updates={"cutover_requested": False},
            )
            staging_c.commit()

        # Bind clinic identity on target enclave DB so no other clinic can ever write to this enclave
        with enclave_c.cursor() as ecur:
            ecur.execute(
                """
                SELECT to_regclass('public.enclave_clinic_binding') AS tbl
                """
            )
            if ecur.fetchone()["tbl"] is not None:
                ecur.execute(
                    """
                    INSERT INTO public.enclave_clinic_binding (id, clinic_id, enclave_identifier)
                    VALUES (1, %s, %s)
                    ON CONFLICT (id) DO NOTHING
                    """,
                    (str(job["clinic_id"]), clinic_meta["enclave_identifier"]),
                )
        enclave_c.commit()

        # Reuse running batch if resuming after a hard crash, otherwise create a new batch
        with staging_c.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM public.migration_batches
                WHERE job_id = %s AND status = 'running'
                ORDER BY batch_number DESC LIMIT 1
                """,
                (str(job_id),),
            )
            batch = cur.fetchone()
            if not batch:
                cur.execute(
                    "SELECT COALESCE(MAX(batch_number), 0) + 1 AS next_num FROM public.migration_batches WHERE job_id = %s",
                    (str(job_id),),
                )
                next_num = cur.fetchone()["next_num"]
                cur.execute(
                    """
                    INSERT INTO public.migration_batches (job_id, clinic_id, batch_number, mode, status)
                    VALUES (%s, %s, %s, %s, 'running')
                    RETURNING *
                    """,
                    (str(job_id), str(job["clinic_id"]), next_num, mode),
                )
                batch = cur.fetchone()
            batch_id = batch["id"]
            cur.execute(
                "UPDATE public.migration_jobs SET current_batch_id = %s WHERE id = %s",
                (str(batch_id), str(job_id)),
            )
        staging_c.commit()

        enclave_col_types = _load_enclave_column_types(enclave_c)

        rows_written = 0
        rows_updated = 0
        rows_conflicted = 0
        blobs_written = 0
        processed_total = 0
        matched_existing_patients = 0
        patient_uuid_remaps: dict[str, str] = {}
        conflicts: list[dict[str, Any]] = []

        try:
            for table in WRITE_ORDER:
                table_col_types = enclave_col_types.get(table, {})
                with staging_c.cursor() as cur:
                    cur.execute(
                        """
                        SELECT * FROM public.migration_records
                        WHERE job_id = %s AND target_table = %s AND cutover_status != 'skipped'
                        ORDER BY created_at, id
                        """,
                        (str(job_id), table),
                    )
                    recs = cur.fetchall()

                # Process in bounded chunks
                chunk_size = settings.cutover_batch_size
                for start in range(0, len(recs), chunk_size):
                    chunk = recs[start : start + chunk_size]
                    for rec in chunk:
                        if crash_after_records is not None and processed_total >= crash_after_records:
                            raise RuntimeError("simulated_worker_crash_mid_cutover")

                        row_data: dict[str, Any] = stg_encryptor.decrypt_json(rec["encrypted_row_json"])
                        row_data["migration_job_id"] = str(job_id)
                        row_data["migration_batch_id"] = str(batch_id)
                        row_data["source_system"] = rec["source_system"]
                        row_data["source_record_key"] = rec["source_record_key"]
                        row_data["source_content_hash"] = rec["source_content_hash"]
                        # Never let Postgres silently default missing clinical dates to CURRENT_TIMESTAMP
                        for date_col in CLINICAL_DATE_COLS_NO_DEFAULT_NOW.get(table, ()):
                            row_data.setdefault(date_col, None)
                        # Remap child FK patient_id if an existing enclave patient was reused under a prior UUID
                        if table != "fhir_patients" and patient_uuid_remaps:
                            staged_pid = row_data.get("patient_id")
                            if isinstance(staged_pid, str) and staged_pid in patient_uuid_remaps:
                                row_data["patient_id"] = patient_uuid_remaps[staged_pid]

                        with enclave_c.cursor() as ecur:
                            ecur.execute(
                                sql.SQL(
                                    "SELECT * FROM public.{tbl} WHERE source_system = %s AND source_record_key = %s"
                                ).format(tbl=sql.Identifier(table)),
                                (rec["source_system"], rec["source_record_key"]),
                            )
                            existing = ecur.fetchone()

                            if existing is None and table == "fhir_patients" and row_data.get("id"):
                                ecur.execute(
                                    "SELECT id FROM public.fhir_patients WHERE id = %s",
                                    (str(row_data["id"]),),
                                )
                                existing_by_id = ecur.fetchone()
                                if existing_by_id is not None:
                                    enclave_id = str(existing_by_id["id"])
                                    new_status = "written"
                                    matched_existing_patients += 1
                                    with staging_c.cursor() as scur:
                                        scur.execute(
                                            """
                                            UPDATE public.migration_records
                                            SET cutover_batch_id = %s, cutover_status = %s, enclave_row_id = %s
                                            WHERE id = %s
                                            """,
                                            (str(batch_id), new_status, enclave_id, str(rec["id"])),
                                        )
                                    processed_total += 1
                                    continue

                            if existing is None:
                                # New row: write blob FIRST before any DB row points to it
                                if rec["blob_staging_path"] and rec["blob_target_path"]:
                                    if not target_storage.exists(enclave_container, rec["blob_target_path"]):
                                        blob_bytes = get_verified_bytes(
                                            staging_storage,
                                            settings.staging_container,
                                            rec["blob_staging_path"],
                                            expected_sha256=rec["blob_sha256"],
                                        )
                                        target_storage.put_bytes(
                                            enclave_container,
                                            rec["blob_target_path"],
                                            blob_bytes,
                                            content_type=rec["blob_content_type"] or "application/octet-stream",
                                        )
                                        blobs_written += 1

                                cols = list(row_data.keys())
                                vals = [_serialize_val(row_data[c], table_col_types.get(c)) for c in cols]
                                stmt = sql.SQL(
                                    "INSERT INTO public.{tbl} ({cols}) VALUES ({placeholders}) "
                                    "ON CONFLICT (source_system, source_record_key) WHERE source_record_key IS NOT NULL DO NOTHING "
                                    "RETURNING id"
                                ).format(
                                    tbl=sql.Identifier(table),
                                    cols=sql.SQL(", ").join(sql.Identifier(c) for c in cols),
                                    placeholders=sql.SQL(", ").join(sql.Placeholder() for _ in cols),
                                )
                                ecur.execute(stmt, vals)
                                inserted = ecur.fetchone()
                                if inserted:
                                    enclave_id = str(inserted["id"])
                                    rows_written += 1
                                else:
                                    ecur.execute(
                                        sql.SQL(
                                            "SELECT id FROM public.{tbl} WHERE source_system = %s AND source_record_key = %s"
                                        ).format(tbl=sql.Identifier(table)),
                                        (rec["source_system"], rec["source_record_key"]),
                                    )
                                    conflict_row = ecur.fetchone()
                                    enclave_id = str(conflict_row["id"]) if conflict_row else None
                                new_status = "written"
                            elif mode == "delta" and existing["source_content_hash"] != rec["source_content_hash"]:
                                edit_reasons = _detect_clinician_edit(existing)
                                if edit_reasons:
                                    # Protect post-import clinician edits: never overwrite or copy new blob; flag conflict cleanly.
                                    enclave_id = str(existing["id"])
                                    new_status = "skipped"
                                    rows_conflicted += 1
                                    conflicts.append(
                                        {
                                            "table": table,
                                            "source_record_key": rec["source_record_key"],
                                            "enclave_row_id": enclave_id,
                                            "reasons": edit_reasons,
                                        }
                                    )
                                    conflict_path = f"{table}:{rec['source_record_key']}"
                                    conflict_text = (
                                        f"Delta update skipped to protect post-import clinician edit on {table} "
                                        f"(enclave_row_id={enclave_id}, reasons={','.join(edit_reasons)}, "
                                        f"incoming_hash={rec['source_content_hash']})"
                                    )
                                    with staging_c.cursor() as scur:
                                        scur.execute(
                                            """
                                            SELECT 1 FROM public.migration_warnings
                                            WHERE job_id = %s
                                              AND warning_code = 'delta_clinician_edit_conflict'
                                              AND source_path = %s
                                            LIMIT 1
                                            """,
                                            (str(job_id), conflict_path),
                                        )
                                        if scur.fetchone() is None:
                                            scur.execute(
                                                """
                                                INSERT INTO public.migration_warnings (
                                                    job_id, clinic_id, patient_staging_id, clinical_category,
                                                    warning_code, severity, source_path, encrypted_raw_text
                                                ) VALUES (%s, %s, %s, %s, 'delta_clinician_edit_conflict', 'warning', %s, %s)
                                                """,
                                                (
                                                    str(job_id),
                                                    str(job["clinic_id"]),
                                                    str(rec["patient_staging_id"]) if rec["patient_staging_id"] else None,
                                                    table,
                                                    conflict_path,
                                                    stg_encryptor.encrypt_str(conflict_text),
                                                ),
                                            )
                                else:
                                    # Safe delta update: write blob FIRST only when blob bytes actually changed (or missing)
                                    if rec["blob_staging_path"] and rec["blob_target_path"]:
                                        existing_blob_url = existing.get("content_url") or existing.get("presented_form_url")
                                        existing_fhir = (
                                            existing.get("fhir_resource")
                                            if isinstance(existing.get("fhir_resource"), dict)
                                            else {}
                                        )
                                        existing_sha = existing_fhir.get("sha256")
                                        existing_blob_present = bool(
                                            existing_blob_url and target_storage.exists(enclave_container, existing_blob_url)
                                        )
                                        if existing_blob_present and rec["blob_sha256"]:
                                            if existing_sha is not None:
                                                sha_matches = existing_sha == rec["blob_sha256"]
                                            else:
                                                # Backward-compatible check for legacy enclave rows missing fhir_resource.sha256
                                                sha_matches = (
                                                    hashlib.sha256(
                                                        target_storage.get_bytes(enclave_container, existing_blob_url)
                                                    ).hexdigest()
                                                    == rec["blob_sha256"]
                                                )
                                        else:
                                            sha_matches = False
                                        blob_unchanged = bool(existing_blob_present and sha_matches)
                                        if blob_unchanged:
                                            if "content_url" in row_data and row_data["content_url"] == rec["blob_target_path"]:
                                                row_data["content_url"] = existing_blob_url
                                            if (
                                                "presented_form_url" in row_data
                                                and row_data["presented_form_url"] == rec["blob_target_path"]
                                            ):
                                                row_data["presented_form_url"] = existing_blob_url
                                        elif not target_storage.exists(enclave_container, rec["blob_target_path"]):
                                            blob_bytes = get_verified_bytes(
                                                staging_storage,
                                                settings.staging_container,
                                                rec["blob_staging_path"],
                                                expected_sha256=rec["blob_sha256"],
                                            )
                                            target_storage.put_bytes(
                                                enclave_container,
                                                rec["blob_target_path"],
                                                blob_bytes,
                                                content_type=rec["blob_content_type"] or "application/octet-stream",
                                            )
                                            blobs_written += 1
                                    elif (
                                        table == "fhir_diagnostic_reports"
                                        and row_data.get("presented_form_url")
                                        and not target_storage.exists(enclave_container, row_data["presented_form_url"])
                                    ):
                                        # Defensive fallback if a diagnostic report lacks blob_staging_path:
                                        # never overwrite a valid existing presented_form_url with a non-existent blob path.
                                        existing_dr_url = existing.get("presented_form_url")
                                        if existing_dr_url and target_storage.exists(enclave_container, existing_dr_url):
                                            row_data["presented_form_url"] = existing_dr_url

                                    # Milestone 2: capture prior version before updating (staging-scoped key)!
                                    # Guard against duplicate snapshots on retry so the earliest pre-batch
                                    # state is always preserved.
                                    prior_enc = stg_encryptor.encrypt_json(dict(existing))
                                    with staging_c.cursor() as scur:
                                        scur.execute(
                                            """
                                            SELECT 1 FROM public.migration_prior_versions
                                            WHERE batch_id = %s AND target_table = %s AND enclave_row_id = %s
                                            LIMIT 1
                                            """,
                                            (str(batch_id), table, str(existing["id"])),
                                        )
                                        if scur.fetchone() is None:
                                            scur.execute(
                                                """
                                                INSERT INTO public.migration_prior_versions (
                                                    job_id, batch_id, target_table, enclave_row_id, encrypted_prior_row_json
                                                ) VALUES (%s, %s, %s, %s, %s)
                                                """,
                                                (str(job_id), str(batch_id), table, str(existing["id"]), prior_enc),
                                            )
                                    update_cols = [c for c in row_data.keys() if c not in {"id", "created_at"}]
                                    set_clause = sql.SQL(", ").join(
                                        sql.SQL("{col} = %s").format(col=sql.Identifier(c)) for c in update_cols
                                    )
                                    vals = [
                                        _serialize_val(row_data[c], table_col_types.get(c)) for c in update_cols
                                    ] + [existing["id"]]
                                    ecur.execute(
                                        sql.SQL("UPDATE public.{tbl} SET {sets} WHERE id = %s").format(
                                            tbl=sql.Identifier(table), sets=set_clause
                                        ),
                                        vals,
                                    )
                                    enclave_id = str(existing["id"])
                                    rows_updated += 1
                                    new_status = "updated"
                            else:
                                # Existing unchanged row (delta no-op or initial retry): never copy duplicate blobs.
                                # Only repair if the live enclave blob referenced by the existing row is missing.
                                if rec["blob_staging_path"] and rec["blob_target_path"]:
                                    existing_blob_url = existing.get("content_url") or existing.get("presented_form_url")
                                    if existing_blob_url and not target_storage.exists(enclave_container, existing_blob_url):
                                        blob_bytes = get_verified_bytes(
                                            staging_storage,
                                            settings.staging_container,
                                            rec["blob_staging_path"],
                                            expected_sha256=rec["blob_sha256"],
                                        )
                                        target_storage.put_bytes(
                                            enclave_container,
                                            existing_blob_url,
                                            blob_bytes,
                                            content_type=rec["blob_content_type"] or "application/octet-stream",
                                        )
                                        blobs_written += 1
                                enclave_id = str(existing["id"])
                                if (
                                    table == "fhir_patients"
                                    and row_data.get("id")
                                    and str(row_data["id"]) != enclave_id
                                ):
                                    patient_uuid_remaps[str(row_data["id"])] = enclave_id
                                new_status = "written"

                        with staging_c.cursor() as scur:
                            scur.execute(
                                """
                                UPDATE public.migration_records
                                SET cutover_batch_id = %s, cutover_status = %s, enclave_row_id = %s
                                WHERE id = %s
                                """,
                                (str(batch_id), new_status, enclave_id, str(rec["id"])),
                            )
                        processed_total += 1

                    # Commit staging FIRST (prior-version snapshots + record tracking) before committing enclave.
                    # If a crash or failure occurs between commits, rollback sees the snapshot and leaves
                    # pre-existing live enclave rows intact instead of deleting them.
                    staging_c.commit()
                    enclave_c.commit()
                    if on_batch_progress:
                        on_batch_progress(processed_total)

            # Copy encrypted migration_warnings into enclave so staging wipe never destroys them (BUILD_SPEC 4.2)
            with staging_c.cursor() as scur:
                scur.execute(
                    """
                    SELECT w.*, r.enclave_row_id AS patient_enclave_id, r.source_system
                    FROM public.migration_warnings w
                    LEFT JOIN public.migration_records r
                      ON r.patient_staging_id = w.patient_staging_id
                     AND r.target_table = 'fhir_patients'
                     AND r.enclave_row_id IS NOT NULL
                    WHERE w.job_id = %s
                    """,
                    (str(job_id),),
                )
                warnings = scur.fetchall()

            for w in warnings:
                w_key = f"warning:{w['id']}"
                # Re-encrypt warning text from staging key -> enclave clinic key so Stage 6
                # purge of the staging key never renders live enclave warnings undecryptable.
                plain_warning_text = stg_encryptor.decrypt_str(w["encrypted_raw_text"])
                enclave_warning_text = enclave_encryptor.encrypt_str(plain_warning_text)
                with enclave_c.cursor() as ecur:
                    ecur.execute(
                        """
                        INSERT INTO public.migration_warnings (
                            patient_id, clinical_category, warning_code, severity, source_path,
                            encrypted_raw_text, migration_job_id, migration_batch_id,
                            source_system, source_record_key, source_content_hash
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (source_system, source_record_key) DO NOTHING
                        """,
                        (
                            w["patient_enclave_id"],
                            w["clinical_category"],
                            w["warning_code"],
                            w["severity"],
                            w["source_path"],
                            enclave_warning_text,
                            str(job_id),
                            str(batch_id),
                            w["source_system"] or job["adapter_name"],
                            w_key,
                            w["warning_code"],
                        ),
                    )
                with staging_c.cursor() as scur:
                    scur.execute("UPDATE public.migration_warnings SET enclave_copied = true WHERE id = %s", (str(w["id"]),))
            enclave_c.commit()
            staging_c.commit()

            # Post-cutover reconciliation: re-read enclave counts against non-skipped staging counts.
            # Supports both newly inserted rows (migration_job_id = job_id) and idempotently matched
            # pre-existing enclave rows from earlier imports (recorded via enclave_row_id).
            reconciled_counts: dict[str, dict[str, int]] = {}
            for table in WRITE_ORDER:
                with staging_c.cursor() as scur:
                    scur.execute(
                        """
                        SELECT count(*) AS cnt,
                               array_remove(array_agg(DISTINCT enclave_row_id), NULL) AS row_ids
                        FROM public.migration_records
                        WHERE job_id = %s AND target_table = %s AND cutover_status != 'skipped'
                        """,
                        (str(job_id), table),
                    )
                    st_row = scur.fetchone()
                    staged_cnt = int(st_row["cnt"])
                    recorded_enclave_ids = [str(rid) for rid in (st_row["row_ids"] or []) if rid]
                with enclave_c.cursor() as ecur:
                    if recorded_enclave_ids:
                        ecur.execute(
                            sql.SQL(
                                "SELECT count(*) AS cnt FROM public.{tbl} "
                                "WHERE migration_job_id = %s OR id::text = ANY(%s)"
                            ).format(tbl=sql.Identifier(table)),
                            (str(job_id), recorded_enclave_ids),
                        )
                    else:
                        ecur.execute(
                            sql.SQL(
                                "SELECT count(*) AS cnt FROM public.{tbl} WHERE migration_job_id = %s"
                            ).format(tbl=sql.Identifier(table)),
                            (str(job_id),),
                        )
                    enclave_cnt = int(ecur.fetchone()["cnt"])
                effective_enclave_cnt = enclave_cnt
                if mode == "initial" and effective_enclave_cnt < staged_cnt:
                    raise RuntimeError(
                        f"post_cutover_reconciliation_failed:{table}:{effective_enclave_cnt}_vs_{staged_cnt}"
                    )
                reconciled_counts[table] = {"staged": staged_cnt, "enclave": effective_enclave_cnt}

            with staging_c.cursor() as scur:
                scur.execute(
                    """
                    UPDATE public.migration_batches
                    SET status = 'completed', rows_written = %s, rows_updated = %s,
                        blobs_written = %s, completed_at = CURRENT_TIMESTAMP
                    WHERE id = %s
                    """,
                    (rows_written, rows_updated, blobs_written, str(batch_id)),
                )

            transition_job(staging_c, job_id=job_id, to_status="cut_over", actor_id=actor_id, actor_role=actor_role)
            if rows_conflicted > 0:
                write_staging_audit(
                    staging_c,
                    clinic_id=job["clinic_id"],
                    job_id=job_id,
                    event_type="delta_conflict_detected",
                    action="delta_clinician_edit_preserved",
                    resource_type="migration_batch",
                    resource_id=str(batch_id),
                    actor_id=actor_id,
                    actor_role=actor_role,
                    details={
                        "batch_id": str(batch_id),
                        "rows_conflicted": rows_conflicted,
                        "conflicts": conflicts,
                    },
                )
            write_enclave_audit(
                enclave_c,
                event_type="migration_cutover",
                action="cutover_completed",
                resource_type="migration_batch",
                resource_id=str(batch_id),
                actor_id=actor_id,
                actor_role=actor_role,
                details={
                    "batch_id": str(batch_id),
                    "rows_written": rows_written,
                    "rows_updated": rows_updated,
                    "rows_conflicted": rows_conflicted,
                    "blobs_written": blobs_written,
                    "staged_data_hash": preflight["staged_data_hash"],
                    "reconciled": True,
                },
            )
            enclave_c.commit()
            staging_c.commit()

            return {
                "batch_id": str(batch_id),
                "rows_written": rows_written,
                "rows_updated": rows_updated,
                "rows_conflicted": rows_conflicted,
                "conflicts": conflicts,
                "blobs_written": blobs_written,
                "reconciled_counts": reconciled_counts,
            }
        except Exception as exc:
            if isinstance(exc, RuntimeError) and str(exc) == "simulated_worker_crash_mid_cutover":
                raise
            enclave_c.rollback()
            staging_c.rollback()
            if isinstance(exc, SecurityScanError):
                err_code = exc.reason_code
            elif isinstance(exc, RuntimeError) and str(exc).startswith("post_cutover_reconciliation_failed:"):
                err_code = str(exc)
            elif isinstance(exc, psycopg.errors.UniqueViolation):
                err_code = "cutover_unique_violation"
            elif isinstance(exc, psycopg.Error):
                err_code = "cutover_db_error"
            else:
                err_code = f"cutover_failed:{type(exc).__name__}"
            log_safe_event("cutover_failed", job_id=job_id, batch_id=batch_id, error_code=err_code)
            try:
                if batch_id is not None:
                    with staging_c.cursor() as scur:
                        scur.execute(
                            """
                            UPDATE public.migration_batches
                            SET status = 'failed', completed_at = CURRENT_TIMESTAMP
                            WHERE id = %s AND status = 'running'
                            """,
                            (str(batch_id),),
                        )
                cur_job = get_job(staging_c, job_id)
                if cur_job and cur_job["status"] in {"cutting_over", "approved"}:
                    transition_job(
                        staging_c,
                        job_id=job_id,
                        to_status="failed",
                        actor_id=actor_id,
                        actor_role=actor_role,
                        error_code=err_code,
                    )
                staging_c.commit()
            except Exception:
                staging_c.rollback()
            raise
    finally:
        if acquired_here:
            release_job_lock(staging_c, job_id)


def rollback_batch(
    staging_c: psycopg.Connection,
    enclave_c: psycopg.Connection,
    *,
    job_id: UUID | str,
    batch_id: UUID | str | None = None,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    storage: StorageBackend | None = None,
    enclave_storage: StorageBackend | None = None,
    encryptor: FieldEncryptor | None = None,
    staging_encryptor: FieldEncryptor | None = None,
    _lock_held: bool = False,
) -> dict[str, Any]:
    """Rollback a cutover batch in reverse FK order.

    BUILD_SPEC 4.2 Stage 5:
    - Acquires the same per-job PostgreSQL advisory lock used by execute_cutover() and
      atomically verifies job status before touching any enclave rows.
    - Rejects rollback while job status is 'cutting_over' or after Final Acceptance ('accepted'/'wiped').
    - If any imported row was edited, reviewed, physician-approved, or signed in the enclave
      after import, STOP and report it; never delete clinician work silently.
    - For Milestone 2 delta updates, restore prior versions from migration_prior_versions,
      preserving PostgreSQL ARRAY (e.g. text[]) columns as native lists.
    """
    acquired_here = False
    if not _lock_held:
        if not try_acquire_job_lock(staging_c, job_id):
            raise JobAlreadyProcessingError("job_already_processing")
        acquired_here = True

    try:
        # Atomically lock the job row while holding the per-job advisory lock so status cannot race with cutover.
        with staging_c.cursor() as scur:
            scur.execute("SELECT * FROM public.migration_jobs WHERE id = %s FOR UPDATE", (str(job_id),))
            job_row = scur.fetchone()
        job = dict(job_row) if job_row else None
        if not job:
            raise ValueError("job_not_found")
        if job["status"] in {"accepted", "wiped"}:
            raise RollbackBlockedError("rollback_closed_after_final_acceptance")
        if job["status"] == "cutting_over":
            raise RollbackBlockedError("rollback_blocked_while_cutting_over")
        if job["status"] not in {"cut_over", "failed"}:
            raise RollbackBlockedError(f"invalid_job_status_for_rollback:{job['status']}")

        clinic_meta = get_clinic_enclave_meta(staging_c, job["clinic_id"])
        stg_encryptor = staging_encryptor or FieldEncryptor.for_staging(
            clinic_slug=clinic_meta["slug"],
            job_id=job_id,
            allow_legacy_fallback=True,
            read_only=True,
            conn=staging_c,
        )
        resolved_enclave_storage, enclave_container = get_enclave_storage(
            clinic_meta["enclave_identifier"], clinic_slug=clinic_meta["slug"]
        )
        target_storage = enclave_storage or (storage if storage is not None else resolved_enclave_storage)

        target_batch_id = str(batch_id or job["current_batch_id"])
        if not target_batch_id or target_batch_id == "None":
            raise ValueError("no_batch_to_rollback")

        # Scope by migration_batch_id for delta/explicit batch rollbacks; for initial job rollback,
        # scope by migration_job_id so idempotent retries cannot bypass clinician-edit checks or leave rows behind.
        use_job_scope = (job["mode"] != "delta") and (batch_id is None)
        scope_col = "migration_job_id" if use_job_scope else "migration_batch_id"
        scope_val = str(job_id) if use_job_scope else target_batch_id

        enclave_col_types = _load_enclave_column_types(enclave_c)

        # 1. Check for post-import clinician edits, reviews, approvals, or signatures across all tables
        edited_rows: list[str] = []
        for table in WRITE_ORDER:
            col_names = set(enclave_col_types.get(table, {}).keys())
            checks = []
            if "meta_version_id" in col_names:
                checks.append("meta_version_id > 1")
            if "updated_at" in col_names and "created_at" in col_names:
                checks.append("updated_at > created_at")
            if "reviewed_at" in col_names:
                checks.append("reviewed_at IS NOT NULL")
            if "reviewed_by" in col_names:
                checks.append("reviewed_by IS NOT NULL")
            if "review_datetime" in col_names:
                checks.append("review_datetime IS NOT NULL")
            if "review_status" in col_names:
                checks.append("review_status IS NOT NULL AND lower(btrim(review_status)) NOT IN ('', 'unreviewed')")
            if "physician_approved" in col_names:
                checks.append("physician_approved IS TRUE")
            if "physician_approved_at" in col_names:
                checks.append("physician_approved_at IS NOT NULL")
            if "physician_approved_by" in col_names:
                checks.append("physician_approved_by IS NOT NULL")
            if "physician_review_completed_at" in col_names:
                checks.append("physician_review_completed_at IS NOT NULL")
            if "physician_review_started_at" in col_names:
                checks.append("physician_review_started_at IS NOT NULL")
            if "physician_reviewer_id" in col_names:
                checks.append("physician_reviewer_id IS NOT NULL")
            if "sign_and_send_opened_at" in col_names:
                checks.append("sign_and_send_opened_at IS NOT NULL")
            if "physician_review_status" in col_names:
                checks.append(
                    "physician_review_status IS NOT NULL AND lower(btrim(physician_review_status)) NOT IN ('', 'pending', 'not_applicable')"
                )
            if "signed_at" in col_names:
                checks.append("signed_at IS NOT NULL")
            if "signed_by" in col_names:
                checks.append("signed_by IS NOT NULL")
            if not checks:
                continue
            with enclave_c.cursor() as ecur:
                ecur.execute(
                    sql.SQL(
                        "SELECT id FROM public.{tbl} WHERE {scol} = %s AND ({cond})"
                    ).format(
                        tbl=sql.Identifier(table),
                        scol=sql.Identifier(scope_col),
                        cond=sql.SQL(" OR ".join(checks)),
                    ),
                    (scope_val,),
                )
                for row in ecur.fetchall():
                    edited_rows.append(f"{table}:{row['id']}")

        if edited_rows:
            raise RollbackBlockedError(f"clinician_edited_rows_detected:{len(edited_rows)}")

        # 2. Restore prior versions for delta-updated rows (Milestone 2).
        # Because staging commits prior-version snapshots BEFORE enclave commits, a crash between
        # the two commits can leave a snapshot in migration_prior_versions whose enclave UPDATE
        # never committed. Restricting the restore UPDATE to WHERE migration_batch_id = target_batch_id
        # ensures rows whose enclave commit never landed are left completely untouched, while rows
        # that were updated by this batch are restored to their earliest pre-batch state.
        with staging_c.cursor() as scur:
            scur.execute(
                "SELECT * FROM public.migration_prior_versions WHERE batch_id = %s ORDER BY captured_at ASC",
                (target_batch_id,),
            )
            prior_rows = scur.fetchall()
        seen_prior_keys: set[tuple[str, str]] = set()
        protected_prior_ids: dict[str, set[str]] = {}
        protected_blob_urls: set[str] = set()
        rows_restored = 0
        for pr in prior_rows:
            table = pr["target_table"]
            row_id_str = str(pr["enclave_row_id"])
            key = (table, row_id_str)
            if key in seen_prior_keys:
                continue
            seen_prior_keys.add(key)
            protected_prior_ids.setdefault(table, set()).add(row_id_str)

            table_col_types = enclave_col_types.get(table, {})
            prior_data = stg_encryptor.decrypt_json(pr["encrypted_prior_row_json"])
            for url_col in ("content_url", "presented_form_url"):
                uval = prior_data.get(url_col)
                if isinstance(uval, str) and uval:
                    protected_blob_urls.add(uval)

            update_cols = [c for c in prior_data.keys() if c not in {"id"}]
            set_clause = sql.SQL(", ").join(
                sql.SQL("{col} = %s").format(col=sql.Identifier(c)) for c in update_cols
            )
            vals = [
                _serialize_val(prior_data[c], table_col_types.get(c)) for c in update_cols
            ] + [pr["enclave_row_id"], target_batch_id]
            with enclave_c.cursor() as ecur:
                ecur.execute(
                    sql.SQL(
                        "UPDATE public.{tbl} SET {sets} WHERE id = %s AND migration_batch_id = %s"
                    ).format(tbl=sql.Identifier(table), sets=set_clause),
                    vals,
                )
                if ecur.rowcount > 0:
                    rows_restored += 1

        # 3. Delete enclave migration_warnings & newly inserted rows in reverse FK order.
        # Defense-in-depth: never delete any row present in migration_prior_versions for this batch.
        rows_deleted = 0
        with enclave_c.cursor() as ecur:
            ecur.execute(
                sql.SQL("DELETE FROM public.migration_warnings WHERE {scol} = %s").format(
                    scol=sql.Identifier(scope_col)
                ),
                (scope_val,),
            )
            rows_deleted += ecur.rowcount

        for table in reversed(WRITE_ORDER):
            protected_ids = sorted(protected_prior_ids.get(table, set()))
            with enclave_c.cursor() as ecur:
                if protected_ids:
                    ecur.execute(
                        sql.SQL(
                            "DELETE FROM public.{tbl} WHERE {scol} = %s AND NOT (id::text = ANY(%s))"
                        ).format(tbl=sql.Identifier(table), scol=sql.Identifier(scope_col)),
                        (scope_val, protected_ids),
                    )
                else:
                    ecur.execute(
                        sql.SQL("DELETE FROM public.{tbl} WHERE {scol} = %s").format(
                            tbl=sql.Identifier(table), scol=sql.Identifier(scope_col)
                        ),
                        (scope_val,),
                    )
                rows_deleted += ecur.rowcount

        # 4. Delete blobs written by this batch (never delete blobs still referenced by restored/live rows)
        blobs_deleted = 0
        with staging_c.cursor() as scur:
            if use_job_scope:
                scur.execute(
                    """
                    SELECT DISTINCT blob_target_path FROM public.migration_records
                    WHERE job_id = %s AND blob_target_path IS NOT NULL
                    """,
                    (str(job_id),),
                )
            else:
                scur.execute(
                    """
                    SELECT DISTINCT blob_target_path FROM public.migration_records
                    WHERE job_id = %s
                      AND cutover_batch_id = %s
                      AND blob_target_path IS NOT NULL
                      AND cutover_status IN ('written', 'updated')
                    """,
                    (str(job_id), target_batch_id),
                )
            for r in scur.fetchall():
                bpath = r["blob_target_path"]
                if bpath in protected_blob_urls:
                    continue
                if target_storage.delete_blob(enclave_container, bpath):
                    blobs_deleted += 1

            scur.execute(
                """
                UPDATE public.migration_records
                SET cutover_status = 'rolled_back'
                WHERE job_id = %s AND cutover_batch_id = %s
                """,
                (str(job_id), target_batch_id),
            )
            scur.execute(
                """
                UPDATE public.migration_batches
                SET status = 'rolled_back', rolled_back_at = CURRENT_TIMESTAMP
                WHERE id = %s
                """,
                (target_batch_id,),
            )

        transition_job(
            staging_c,
            job_id=job_id,
            to_status="rolled_back",
            actor_id=actor_id,
            actor_role=actor_role,
            extra_updates={"cutover_requested": False},
        )
        write_enclave_audit(
            enclave_c,
            event_type="migration_rollback",
            action="batch_rolled_back",
            resource_type="migration_batch",
            resource_id=target_batch_id,
            actor_id=actor_id,
            actor_role=actor_role,
            details={
                "batch_id": target_batch_id,
                "rows_deleted": rows_deleted,
                "blobs_deleted": blobs_deleted,
            },
        )
        enclave_c.commit()
        staging_c.commit()

        return {
            "batch_id": target_batch_id,
            "rows_deleted": rows_deleted,
            "rows_restored": rows_restored,
            "blobs_deleted": blobs_deleted,
        }
    finally:
        if acquired_here:
            release_job_lock(staging_c, job_id)
