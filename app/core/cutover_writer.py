"""Stage 5: Preflight verification, idempotent/resumable cutover writer, delta upsert, and safe rollback."""

from __future__ import annotations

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
from app.core.upload import StorageBackend, get_storage
from app.core.validator import compute_staged_data_hash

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
    "fhir_diagnostic_reports",
    "fhir_observations",
    "fhir_documents",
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
) -> dict[str, Any]:
    """Verify valid sign-off hash, matching enclave schema + overlay, active encryption key."""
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

    # 2. Verify active encryption key round-trips
    probe = encryptor.encrypt_str("preflight-probe")
    if not probe or encryptor.decrypt_str(probe) != "preflight-probe":
        raise PreflightError("encryption_key_check_failed")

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
    if pat_cols.get("phone") != "text" or "health_card_blind_index" not in pat_cols:
        raise PreflightError("enclave_patient_encryption_overlay_missing")
    if "is_historical_import" not in enclave_cols["fhir_encounters"]:
        raise PreflightError("enclave_encounter_historical_flag_missing")
    if "review_status" not in enclave_cols["fhir_diagnostic_reports"]:
        raise PreflightError("enclave_diagnostic_report_review_status_missing")
    if "migration_warnings" not in enclave_cols:
        raise PreflightError("enclave_migration_warnings_table_missing")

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
        pdata = encryptor.decrypt_json(rec["encrypted_row_json"])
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

    return {"ok": True, "staged_data_hash": current_hash, "signoff_id": str(signoff["id"])}


def _serialize_val(val: Any) -> Any:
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
    encryptor: FieldEncryptor | None = None,
    crash_after_records: int | None = None,
    on_batch_progress: Callable[[int], None] | None = None,
    _lock_held: bool = False,
) -> dict[str, Any]:
    """Run preflight, write blobs first, then idempotently write staged rows & warnings to enclave."""
    settings = get_settings()
    storage = storage or get_storage()
    encryptor = encryptor or FieldEncryptor()

    acquired_here = False
    if not _lock_held:
        if not try_acquire_job_lock(staging_c, job_id):
            raise JobAlreadyProcessingError("job_already_processing")
        acquired_here = True

    batch_id = None
    try:
        preflight = run_cutover_preflight(staging_c, enclave_c, job_id=job_id, encryptor=encryptor)
        job = get_job(staging_c, job_id)
        assert job is not None
        mode = "delta" if job["mode"] == "delta" else "initial"

        if job["status"] == "approved":
            transition_job(staging_c, job_id=job_id, to_status="cutting_over", actor_id=actor_id, actor_role=actor_role)
            staging_c.commit()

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

        rows_written = 0
        rows_updated = 0
        blobs_written = 0
        processed_total = 0
        matched_existing_patients = 0

        try:
            for table in WRITE_ORDER:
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

                        # 1. Blobs FIRST, before any DB row points to them
                        if rec["blob_staging_path"] and rec["blob_target_path"]:
                            if not storage.exists(settings.enclave_container, rec["blob_target_path"]):
                                blob_bytes = storage.get_bytes(settings.staging_container, rec["blob_staging_path"])
                                storage.put_bytes(
                                    settings.enclave_container,
                                    rec["blob_target_path"],
                                    blob_bytes,
                                    content_type=rec["blob_content_type"] or "application/octet-stream",
                                )
                                blobs_written += 1

                        row_data: dict[str, Any] = encryptor.decrypt_json(rec["encrypted_row_json"])
                        row_data["migration_job_id"] = str(job_id)
                        row_data["migration_batch_id"] = str(batch_id)
                        row_data["source_system"] = rec["source_system"]
                        row_data["source_record_key"] = rec["source_record_key"]
                        row_data["source_content_hash"] = rec["source_content_hash"]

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
                                cols = list(row_data.keys())
                                vals = [_serialize_val(row_data[c]) for c in cols]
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
                                enclave_id = str(inserted["id"]) if inserted else None
                                if inserted:
                                    rows_written += 1
                                new_status = "written"
                            elif mode == "delta" and existing["source_content_hash"] != rec["source_content_hash"]:
                                # Milestone 2: capture prior version before updating!
                                prior_enc = encryptor.encrypt_json(dict(existing))
                                with staging_c.cursor() as scur:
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
                                vals = [_serialize_val(row_data[c]) for c in update_cols] + [existing["id"]]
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
                                enclave_id = str(existing["id"])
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

                    enclave_c.commit()
                    staging_c.commit()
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
                     AND r.cutover_status != 'skipped'
                    WHERE w.job_id = %s
                    """,
                    (str(job_id),),
                )
                warnings = scur.fetchall()

            for w in warnings:
                w_key = f"warning:{w['id']}"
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
                            w["encrypted_raw_text"],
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

            # Post-cutover reconciliation: re-read enclave counts against non-skipped staging counts
            reconciled_counts: dict[str, dict[str, int]] = {}
            for table in WRITE_ORDER:
                with staging_c.cursor() as scur:
                    scur.execute(
                        """
                        SELECT count(*) AS cnt FROM public.migration_records
                        WHERE job_id = %s AND target_table = %s AND cutover_status != 'skipped'
                        """,
                        (str(job_id), table),
                    )
                    staged_cnt = scur.fetchone()["cnt"]
                with enclave_c.cursor() as ecur:
                    ecur.execute(
                        sql.SQL(
                            "SELECT count(*) AS cnt FROM public.{tbl} WHERE migration_job_id = %s"
                        ).format(tbl=sql.Identifier(table)),
                        (str(job_id),),
                    )
                    enclave_cnt = ecur.fetchone()["cnt"]
                effective_enclave_cnt = (
                    enclave_cnt + matched_existing_patients if table == "fhir_patients" else enclave_cnt
                )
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
                "blobs_written": blobs_written,
                "reconciled_counts": reconciled_counts,
            }
        except Exception as exc:
            if isinstance(exc, RuntimeError) and str(exc) == "simulated_worker_crash_mid_cutover":
                raise
            enclave_c.rollback()
            staging_c.rollback()
            if isinstance(exc, psycopg.errors.UniqueViolation):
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
    encryptor: FieldEncryptor | None = None,
) -> dict[str, Any]:
    """Rollback a cutover batch in reverse FK order.

    BUILD_SPEC 4.2 Stage 5:
    - Rollback is available only until Final Acceptance ('accepted').
    - If any imported row was edited in the enclave after import, STOP and report it;
      never delete clinician work silently.
    - For Milestone 2 delta updates, restore prior versions from migration_prior_versions.
    """
    settings = get_settings()
    storage = storage or get_storage()
    encryptor = encryptor or FieldEncryptor()

    job = get_job(staging_c, job_id)
    if not job:
        raise ValueError("job_not_found")
    if job["status"] in {"accepted", "wiped"}:
        raise RollbackBlockedError("rollback_closed_after_final_acceptance")

    target_batch_id = str(batch_id or job["current_batch_id"])
    if not target_batch_id or target_batch_id == "None":
        raise ValueError("no_batch_to_rollback")

    # Scope by migration_batch_id for delta/explicit batch rollbacks; for initial job rollback,
    # scope by migration_job_id so idempotent retries cannot bypass clinician-edit checks or leave rows behind.
    use_job_scope = (job["mode"] != "delta") and (batch_id is None)
    scope_col = "migration_job_id" if use_job_scope else "migration_batch_id"
    scope_val = str(job_id) if use_job_scope else target_batch_id

    # 1. Check for post-import clinician edits across all tables before deleting anything
    edited_rows: list[str] = []
    for table in WRITE_ORDER:
        with enclave_c.cursor() as ecur:
            ecur.execute(
                """
                SELECT column_name FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = %s
                """,
                (table,),
            )
            col_names = {r["column_name"] for r in ecur.fetchall()}
            checks = []
            if "meta_version_id" in col_names:
                checks.append("meta_version_id > 1")
            if "updated_at" in col_names and "created_at" in col_names:
                checks.append("updated_at > created_at + interval '1 second'")
            if not checks:
                continue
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

    # 2. Restore prior versions for delta-updated rows (Milestone 2)
    with staging_c.cursor() as scur:
        scur.execute(
            "SELECT * FROM public.migration_prior_versions WHERE batch_id = %s ORDER BY captured_at DESC",
            (target_batch_id,),
        )
        prior_rows = scur.fetchall()
    restored_keys: set[tuple[str, str]] = set()
    rows_restored = 0
    for pr in prior_rows:
        table = pr["target_table"]
        prior_data = encryptor.decrypt_json(pr["encrypted_prior_row_json"])
        restored_keys.add((table, str(pr["enclave_row_id"])))
        update_cols = [c for c in prior_data.keys() if c not in {"id"}]
        set_clause = sql.SQL(", ").join(
            sql.SQL("{col} = %s").format(col=sql.Identifier(c)) for c in update_cols
        )
        vals = [_serialize_val(prior_data[c]) for c in update_cols] + [pr["enclave_row_id"]]
        with enclave_c.cursor() as ecur:
            ecur.execute(
                sql.SQL("UPDATE public.{tbl} SET {sets} WHERE id = %s").format(
                    tbl=sql.Identifier(table), sets=set_clause
                ),
                vals,
            )
        rows_restored += 1

    # 3. Delete enclave migration_warnings & newly inserted rows in reverse FK order
    rows_deleted = 0
    with enclave_c.cursor() as ecur:
        ecur.execute(
            sql.SQL("DELETE FROM public.migration_warnings WHERE {scol} = %s").format(scol=sql.Identifier(scope_col)),
            (scope_val,),
        )
        rows_deleted += ecur.rowcount

    for table in reversed(WRITE_ORDER):
        with enclave_c.cursor() as ecur:
            ecur.execute(
                sql.SQL("DELETE FROM public.{tbl} WHERE {scol} = %s").format(
                    tbl=sql.Identifier(table), scol=sql.Identifier(scope_col)
                ),
                (scope_val,),
            )
            rows_deleted += ecur.rowcount

    # 4. Delete blobs written by this batch
    blobs_deleted = 0
    with staging_c.cursor() as scur:
        if use_job_scope:
            scur.execute(
                """
                SELECT blob_target_path FROM public.migration_records
                WHERE job_id = %s AND blob_target_path IS NOT NULL
                """,
                (str(job_id),),
            )
        else:
            scur.execute(
                """
                SELECT blob_target_path FROM public.migration_records
                WHERE job_id = %s AND cutover_batch_id = %s AND blob_target_path IS NOT NULL
                """,
                (str(job_id), target_batch_id),
            )
        for r in scur.fetchall():
            if storage.delete_blob(settings.enclave_container, r["blob_target_path"]):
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

    transition_job(staging_c, job_id=job_id, to_status="rolled_back", actor_id=actor_id, actor_role=actor_role)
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
