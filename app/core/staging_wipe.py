"""Stage 6: Verified staging wipe and two-phase destruction record (deletion_requested -> destruction_confirmed)."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import psycopg

from app.config import get_settings
from app.core.audit import write_enclave_audit, write_staging_audit
from app.core.jobs import get_job, transition_job
from app.core.secrets import (
    KeyVaultSecretProvider,
    SecretProviderError,
    get_secret_provider,
    staging_key_scope_name,
)
from app.core.upload import (
    SecurityScanError,
    StorageBackend,
    cleanup_job_scratch,
    get_enclave_storage,
    get_storage,
    validate_blob_path,
)
from app.db.session import get_clinic_enclave_meta


class WipeBlockedError(ValueError):
    """Raised when staging wipe preconditions are not met."""


def count_quarantined_dicom_files(
    staging_c: psycopg.Connection,
    *,
    job_id: UUID | str,
    storage: StorageBackend | None = None,
) -> int:
    """Count quarantined DICOM (.dcm/.dicom) files for a job via staging blobs and warning records."""
    settings = get_settings()
    staging_storage = storage or get_storage()
    quarantine_prefix = f"jobs/{job_id}/quarantine/"
    dcm_blobs = [
        b
        for b in staging_storage.list_prefix(settings.staging_container, quarantine_prefix)
        if b.lower().endswith((".dcm", ".dicom"))
    ]
    with staging_c.cursor() as scur:
        scur.execute(
            """
            SELECT count(*) AS cnt
            FROM public.migration_warnings
            WHERE job_id = %s
              AND warning_code = 'unsupported_attachment_format_dicom'
            """,
            (str(job_id),),
        )
        dicom_warnings = int(scur.fetchone()["cnt"])
    return max(len(dcm_blobs), dicom_warnings)


def execute_staging_wipe(
    staging_c: psycopg.Connection,
    enclave_c: psycopg.Connection,
    *,
    job_id: UUID | str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    storage: StorageBackend | None = None,
    enclave_storage: StorageBackend | None = None,
    confirm_key_purged: bool = False,
    confirm_dicom_disposition: bool = False,
    secret_provider: KeyVaultSecretProvider | None = None,
) -> dict[str, Any]:
    """Wipe staging PHI only after Final Acceptance, DICOM disposition gate, and enclave verification.

    Excludes records/patients skipped during duplicate resolution (cutover_status = 'skipped') from
    enclave completeness checks so jobs with skipped duplicates wipe cleanly.
    Always records status='deletion_requested' with backup_retention_expired=False and
    confirmed_at=NULL on Phase 1 wipe — key-purge confirmation and backup-retention-expiry
    confirmation are strictly separated so a single wipe call can never certify backup retention
    expired. Invalidates only the staging-scoped key cache (never touching live enclave clinic keys).
    """
    settings = get_settings()
    staging_storage = storage or get_storage()

    job = get_job(staging_c, job_id)
    if not job:
        raise WipeBlockedError("job_not_found")
    if job["status"] != "accepted":
        raise WipeBlockedError(f"wipe_requires_final_acceptance:{job['status']}")

    # 0. Gate Stage 6 wipe on explicit clinic DICOM disposition confirmation when quarantined .dcm files exist
    quarantined_dicom_count = count_quarantined_dicom_files(
        staging_c, job_id=job_id, storage=staging_storage
    )
    if quarantined_dicom_count > 0 and not confirm_dicom_disposition:
        raise WipeBlockedError(f"dicom_disposition_confirmation_required:{quarantined_dicom_count}")

    clinic_meta = get_clinic_enclave_meta(staging_c, job["clinic_id"])
    resolved_enclave_storage, enclave_container = get_enclave_storage(
        clinic_meta["enclave_identifier"], clinic_slug=clinic_meta["slug"]
    )
    target_storage = enclave_storage or (storage if storage is not None else resolved_enclave_storage)

    # 1. Verify warnings, non-skipped archives, and non-skipped attachments exist in the enclave BEFORE deleting staging
    with staging_c.cursor() as scur:
        scur.execute("SELECT count(*) AS cnt FROM public.migration_warnings WHERE job_id = %s", (str(job_id),))
        staged_warnings = scur.fetchone()["cnt"]
        scur.execute(
            "SELECT id FROM public.migration_jobs WHERE clinic_id = %s",
            (str(job["clinic_id"]),),
        )
        clinic_job_ids = [str(r["id"]) for r in scur.fetchall()]
        scur.execute(
            """
            SELECT p.id AS patient_staging_id, pr.enclave_row_id AS patient_enclave_id
            FROM public.migration_patients p
            LEFT JOIN public.migration_records pr
              ON pr.job_id = p.job_id
             AND pr.patient_staging_id = p.id
             AND pr.target_table = 'fhir_patients'
             AND pr.enclave_row_id IS NOT NULL
            WHERE p.job_id = %s
              AND p.archive_blob_path IS NOT NULL
              AND EXISTS (
                  SELECT 1
                  FROM public.migration_records r
                  WHERE r.job_id = p.job_id
                    AND r.patient_staging_id = p.id
                    AND r.cutover_status != 'skipped'
              )
            """,
            (str(job_id),),
        )
        staged_archive_rows = scur.fetchall()
        staged_archives = len(staged_archive_rows)
        staged_archive_patient_ids = [
            str(r["patient_enclave_id"]) for r in staged_archive_rows if r["patient_enclave_id"]
        ]
        scur.execute(
            """
            SELECT target_table, enclave_row_id, blob_target_path
            FROM public.migration_records
            WHERE job_id = %s
              AND blob_target_path IS NOT NULL
              AND cutover_status != 'skipped'
            """,
            (str(job_id),),
        )
        blob_records = scur.fetchall()
        scur.execute(
            """
            SELECT enclave_row_id
            FROM public.migration_records
            WHERE job_id = %s
              AND target_table = 'fhir_diagnostic_reports'
              AND cutover_status != 'skipped'
              AND enclave_row_id IS NOT NULL
            """,
            (str(job_id),),
        )
        all_dr_ids = list({str(r["enclave_row_id"]) for r in scur.fetchall()})

        scur.execute(
            """
            SELECT storage_path AS path FROM public.migration_files WHERE job_id = %s AND storage_path IS NOT NULL
            UNION ALL
            SELECT archive_blob_path AS path FROM public.migration_patients WHERE job_id = %s AND archive_blob_path IS NOT NULL
            UNION ALL
            SELECT encrypted_raw_xml_path AS path FROM public.migration_patients WHERE job_id = %s AND encrypted_raw_xml_path IS NOT NULL
            UNION ALL
            SELECT blob_staging_path AS path FROM public.migration_records WHERE job_id = %s AND blob_staging_path IS NOT NULL
            """,
            (str(job_id), str(job_id), str(job_id), str(job_id)),
        )
        recorded_staging_paths = [r["path"] for r in scur.fetchall() if r["path"]]

    job_staging_prefix = f"jobs/{job_id}/"
    for spath in recorded_staging_paths:
        try:
            validate_blob_path(spath, required_prefix=job_staging_prefix)
        except SecurityScanError as exc:
            raise WipeBlockedError("staging_blob_path_outside_job_scope") from exc

    with enclave_c.cursor() as ecur:
        ecur.execute("SELECT count(*) AS cnt FROM public.migration_warnings WHERE migration_job_id = %s", (str(job_id),))
        enclave_warnings = ecur.fetchone()["cnt"]
        if staged_archive_patient_ids and clinic_job_ids:
            # Verify archives exist across initial + delta jobs for this clinic's staged patient set
            ecur.execute(
                """
                SELECT count(DISTINCT patient_id) AS cnt
                FROM public.fhir_documents
                WHERE document_type = 'legacy_chart_archive'
                  AND migration_job_id = ANY(%s::uuid[])
                  AND patient_id = ANY(%s::uuid[])
                """,
                (clinic_job_ids, staged_archive_patient_ids),
            )
            enclave_archives = ecur.fetchone()["cnt"]
        else:
            enclave_archives = 0

        # Resolve live enclave blob URLs so unchanged delta rows reusing initial job blobs verify cleanly
        live_doc_urls: dict[str, str] = {}
        live_dr_urls: dict[str, str] = {}
        doc_ids = [
            str(r["enclave_row_id"])
            for r in blob_records
            if r["target_table"] == "fhir_documents" and r["enclave_row_id"]
        ]
        if doc_ids:
            ecur.execute(
                "SELECT id, content_url FROM public.fhir_documents WHERE id = ANY(%s::uuid[])",
                (doc_ids,),
            )
            live_doc_urls = {str(row["id"]): row["content_url"] for row in ecur.fetchall() if row["content_url"]}

        # Verify EVERY diagnostic report presented_form_url linked to this job (even if blob_target_path was NULL)
        dr_id_set = list(
            set(all_dr_ids)
            | {
                str(r["enclave_row_id"])
                for r in blob_records
                if r["target_table"] == "fhir_diagnostic_reports" and r["enclave_row_id"]
            }
        )
        if dr_id_set:
            ecur.execute(
                """
                SELECT id, presented_form_url
                FROM public.fhir_diagnostic_reports
                WHERE presented_form_url IS NOT NULL
                  AND (id = ANY(%s::uuid[]) OR migration_job_id = %s)
                """,
                (dr_id_set, str(job_id)),
            )
        else:
            ecur.execute(
                """
                SELECT id, presented_form_url
                FROM public.fhir_diagnostic_reports
                WHERE presented_form_url IS NOT NULL
                  AND migration_job_id = %s
                """,
                (str(job_id),),
            )
        live_dr_urls = {
            str(row["id"]): row["presented_form_url"] for row in ecur.fetchall() if row["presented_form_url"]
        }

    target_blobs: list[str] = []
    seen_target_blobs: set[str] = set()
    for r in blob_records:
        eid = str(r["enclave_row_id"]) if r["enclave_row_id"] else None
        live_path = None
        if eid and r["target_table"] == "fhir_documents":
            live_path = live_doc_urls.get(eid)
        elif eid and r["target_table"] == "fhir_diagnostic_reports":
            live_path = live_dr_urls.get(eid)
        resolved_path = live_path or r["blob_target_path"]
        if resolved_path and resolved_path not in seen_target_blobs:
            seen_target_blobs.add(resolved_path)
            target_blobs.append(resolved_path)
    for dr_url in live_dr_urls.values():
        if dr_url and dr_url not in seen_target_blobs:
            seen_target_blobs.add(dr_url)
            target_blobs.append(dr_url)

    if enclave_warnings < staged_warnings:
        raise WipeBlockedError(f"enclave_warnings_incomplete:{enclave_warnings}_vs_{staged_warnings}")
    if enclave_archives < staged_archives:
        raise WipeBlockedError(f"enclave_archives_incomplete:{enclave_archives}_vs_{staged_archives}")
    for p in target_blobs:
        try:
            validate_blob_path(p)
        except SecurityScanError as exc:
            raise WipeBlockedError("invalid_enclave_blob_path") from exc
    missing_blobs = [p for p in target_blobs if not target_storage.exists(enclave_container, p)]
    if missing_blobs:
        raise WipeBlockedError(f"enclave_attachments_missing:{len(missing_blobs)}")

    # 2. Delete all staging blobs for this job (originals, extracted, attachments, quarantine, derivatives, archives)
    prefix = f"jobs/{job_id}/"
    staging_blobs = staging_storage.list_prefix(settings.staging_container, prefix)
    blobs_deleted = 0
    for bpath in staging_blobs:
        if staging_storage.delete_blob(settings.staging_container, bpath):
            blobs_deleted += 1

    remaining_blobs = staging_storage.list_prefix(settings.staging_container, prefix)
    if remaining_blobs:
        raise WipeBlockedError(f"staging_blobs_remaining:{len(remaining_blobs)}")

    # Remove any leftover ephemeral disk scratch files for this job
    cleanup_job_scratch(job_id)

    # Invalidate ONLY this job's staging-scoped key cache (never touching other jobs or live enclave keys).
    provider = secret_provider or get_secret_provider()
    staging_key_scope = staging_key_scope_name(clinic_meta["slug"], job_id=job_id)
    provider.invalidate_staging_keys(clinic_slug=clinic_meta["slug"], job_id=job_id)

    # If the caller requests immediate key purge during Phase 1, delete/purge ONLY this job's
    # staging key and verify completion; failures are recorded explicitly (never assumed purged).
    p1_key_purged = False
    p1_key_purge_verified = False
    p1_key_purge_error: str | None = None
    if confirm_key_purged:
        try:
            provider.delete_and_purge_staging_key(clinic_slug=clinic_meta["slug"], job_id=job_id)
            verified, verify_err = provider.verify_staging_key_purged(
                clinic_slug=clinic_meta["slug"], job_id=job_id
            )
            if verified:
                p1_key_purged = True
                p1_key_purge_verified = True
            else:
                p1_key_purge_error = verify_err or "staging_key_purge_unverified"
        except Exception as exc:
            p1_key_purge_error = str(exc) or f"key_purge_request_failed:{type(exc).__name__}"

    # 3. Delete all staging PHI rows while preserving audit_logs, signoffs, and destruction records
    rows_deleted = 0
    with staging_c.cursor() as scur:
        for tbl in (
            "migration_ai_suggestions",
            "migration_prior_versions",
            "migration_warnings",
            "migration_records",
            "migration_patients",
            "migration_upload_sessions",
            "migration_files",
        ):
            scur.execute(f"DELETE FROM public.{tbl} WHERE job_id = %s", (str(job_id),))
            rows_deleted += scur.rowcount

        # Phase 1 wipe ALWAYS records deletion_requested and backup_retention_expired=False.
        # Even if confirm_key_purged=True (operator confirmed staging key purge in Key Vault),
        # backup retention expiry MUST be confirmed separately in Phase 2 (confirm_staging_destruction).
        destruction_status = "deletion_requested"
        verification = {
            "warnings_verified": enclave_warnings,
            "archives_verified": enclave_archives,
            "attachments_verified": len(target_blobs),
            "remaining_staging_blobs": 0,
            "destruction_confirmed": False,
            "key_purged": p1_key_purged,
            "key_purge_verified": p1_key_purge_verified,
            "key_purge_error": p1_key_purge_error,
            "backup_retention_expired": False,
            "staging_key_scope": staging_key_scope,
            "enclave_key_untouched": True,
            "quarantined_dicom_count": quarantined_dicom_count,
            "dicom_disposition_confirmed": bool(confirm_dicom_disposition) if quarantined_dicom_count > 0 else None,
        }
        scur.execute(
            """
            INSERT INTO public.migration_destruction_records (
                job_id, clinic_id, status, requested_by, confirmed_at,
                blobs_deleted, rows_deleted, key_purged, key_purged_at,
                key_purge_verified, key_purge_verified_at, key_purge_error,
                backup_retention_expired, backup_retention_expired_at,
                staging_key_scope, verification_json
            ) VALUES (
                %s, %s, %s, %s, NULL,
                %s, %s, %s, CASE WHEN %s THEN CURRENT_TIMESTAMP ELSE NULL END,
                %s, CASE WHEN %s THEN CURRENT_TIMESTAMP ELSE NULL END, %s,
                false, NULL, %s, %s::jsonb
            )
            RETURNING *
            """,
            (
                str(job_id),
                str(job["clinic_id"]),
                destruction_status,
                str(actor_id) if actor_id else None,
                blobs_deleted,
                rows_deleted,
                p1_key_purged,
                p1_key_purged,
                p1_key_purge_verified,
                p1_key_purge_verified,
                p1_key_purge_error,
                staging_key_scope,
                json.dumps(verification),
            ),
        )
        dest_rec = dict(scur.fetchone())

    transition_job(staging_c, job_id=job_id, to_status="wiped", actor_id=actor_id, actor_role=actor_role)
    audit_details = {
        "destruction_status": destruction_status,
        "destruction_confirmed": False,
        "blobs_deleted": blobs_deleted,
        "rows_deleted": rows_deleted,
        "key_purged": p1_key_purged,
        "key_purge_verified": p1_key_purge_verified,
        "key_purge_error": p1_key_purge_error,
        "backup_retention_expired": False,
        "staging_key_scope": staging_key_scope,
        "quarantined_dicom_count": quarantined_dicom_count,
        "dicom_disposition_confirmed": bool(confirm_dicom_disposition) if quarantined_dicom_count > 0 else None,
        "warnings_verified": enclave_warnings,
        "archives_verified": enclave_archives,
        "attachments_verified": len(target_blobs),
    }
    write_staging_audit(
        staging_c,
        clinic_id=job["clinic_id"],
        job_id=job_id,
        event_type="staging_wiped",
        action="wipe_staging",
        resource_type="migration_destruction_record",
        resource_id=str(dest_rec["id"]),
        actor_id=actor_id,
        actor_role=actor_role,
        details=audit_details,
    )
    write_enclave_audit(
        enclave_c,
        event_type="staging_wiped",
        action="wipe_staging",
        resource_type="migration_job",
        resource_id=str(job_id),
        actor_id=actor_id,
        actor_role=actor_role,
        details=audit_details,
    )
    enclave_c.commit()
    staging_c.commit()
    return dest_rec


def confirm_staging_destruction(
    staging_c: psycopg.Connection,
    enclave_c: psycopg.Connection | None = None,
    *,
    job_id: UUID | str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    confirm_key_purged: bool = False,
    confirm_backup_retention_expired: bool = False,
    secret_provider: KeyVaultSecretProvider | None = None,
    purge_verify_max_attempts: int = 5,
    purge_verify_poll_interval: float = 0.05,
) -> dict[str, Any]:
    """Phase 2 destruction confirmation: mark destruction_confirmed only after requesting per-job
    staging-key deletion/purge, verifying the purge actually completed (key is gone and not
    recoverable), AND explicit backup-retention-expiry confirmation.

    If key deletion/purge cannot be verified, records the failure explicitly on the destruction
    record and in audit_logs, keeps status='deletion_requested', and raises WipeBlockedError.
    """
    job = get_job(staging_c, job_id)
    if not job:
        raise WipeBlockedError("job_not_found")
    if job["status"] != "wiped":
        raise WipeBlockedError(f"confirm_destruction_requires_wiped_job:{job['status']}")

    clinic_meta = get_clinic_enclave_meta(staging_c, job["clinic_id"])
    provider = secret_provider or get_secret_provider()
    staging_key_scope = staging_key_scope_name(clinic_meta["slug"], job_id=job_id)

    with staging_c.cursor() as scur:
        scur.execute(
            """
            SELECT *
            FROM public.migration_destruction_records
            WHERE job_id = %s
            ORDER BY requested_at DESC
            LIMIT 1
            FOR UPDATE
            """,
            (str(job_id),),
        )
        existing = scur.fetchone()
        if not existing:
            raise WipeBlockedError("destruction_record_not_found")

        effective_key_purged = bool(existing["key_purged"]) or bool(confirm_key_purged)
        if not (effective_key_purged and confirm_backup_retention_expired):
            raise WipeBlockedError("explicit_key_purge_and_backup_expiry_confirmation_required")

        # Invalidate ONLY this job's staging key cache, request deletion/purge of ONLY this job's
        # staging key, and poll/verify the purge actually completed before marking complete.
        provider.invalidate_staging_keys(clinic_slug=clinic_meta["slug"], job_id=job_id)

        purge_failure_reason: str | None = None
        try:
            provider.delete_and_purge_staging_key(clinic_slug=clinic_meta["slug"], job_id=job_id)
        except (SecretProviderError, Exception) as exc:
            purge_failure_reason = str(exc) or f"key_purge_request_failed:{type(exc).__name__}"

        if purge_failure_reason is None:
            verified, verify_error = provider.verify_staging_key_purged(
                clinic_slug=clinic_meta["slug"],
                job_id=job_id,
                max_attempts=purge_verify_max_attempts,
                poll_interval_seconds=purge_verify_poll_interval,
            )
            if not verified:
                purge_failure_reason = verify_error or "staging_key_purge_unverified"

        verification = dict(existing.get("verification_json") or {})
        effective_scope = existing.get("staging_key_scope") or staging_key_scope
        if not effective_scope.endswith(f":job:{job_id}"):
            effective_scope = staging_key_scope

        if purge_failure_reason is not None:
            # Fail closed: record failure explicitly, never mark destruction_confirmed.
            verification["destruction_confirmed"] = False
            verification["key_purged"] = False
            verification["key_purge_verified"] = False
            verification["key_purge_error"] = purge_failure_reason
            verification["staging_key_scope"] = effective_scope
            verification["enclave_key_untouched"] = True

            scur.execute(
                """
                UPDATE public.migration_destruction_records
                SET status = 'deletion_requested',
                    key_purged = false,
                    key_purge_verified = false,
                    key_purge_error = %s,
                    staging_key_scope = %s,
                    confirmed_at = NULL,
                    verification_json = %s::jsonb
                WHERE id = %s
                RETURNING *
                """,
                (purge_failure_reason, effective_scope, json.dumps(verification), str(existing["id"])),
            )
            failed_rec = dict(scur.fetchone())

            failure_audit_details = {
                "destruction_status": "deletion_requested",
                "destruction_confirmed": False,
                "key_purged": False,
                "key_purge_verified": False,
                "key_purge_error": purge_failure_reason,
                "error_code": purge_failure_reason,
                "staging_key_scope": effective_scope,
            }
            write_staging_audit(
                staging_c,
                clinic_id=job["clinic_id"],
                job_id=job_id,
                event_type="staging_key_purge_verification_failed",
                action="verify_key_purge",
                resource_type="migration_destruction_record",
                resource_id=str(failed_rec["id"]),
                actor_id=actor_id,
                actor_role=actor_role,
                severity="error",
                details=failure_audit_details,
            )
            if enclave_c is not None:
                write_enclave_audit(
                    enclave_c,
                    event_type="staging_key_purge_verification_failed",
                    action="verify_key_purge",
                    resource_type="migration_job",
                    resource_id=str(job_id),
                    actor_id=actor_id,
                    actor_role=actor_role,
                    severity="error",
                    details=failure_audit_details,
                )
                enclave_c.commit()
            # Persist the recorded verification failure and audit entry before raising.
            staging_c.commit()
            raise WipeBlockedError(f"staging_key_purge_verification_failed:{purge_failure_reason}")

        verification["destruction_confirmed"] = True
        verification["key_purged"] = True
        verification["key_purge_verified"] = True
        verification["key_purge_error"] = None
        verification["backup_retention_expired"] = True
        verification["staging_key_scope"] = effective_scope
        verification["enclave_key_untouched"] = True
        if actor_id:
            verification["confirmed_by"] = str(actor_id)

        scur.execute(
            """
            UPDATE public.migration_destruction_records
            SET status = 'destruction_confirmed',
                key_purged = true,
                key_purged_at = COALESCE(key_purged_at, CURRENT_TIMESTAMP),
                key_purge_verified = true,
                key_purge_verified_at = CURRENT_TIMESTAMP,
                key_purge_error = NULL,
                backup_retention_expired = true,
                backup_retention_expired_at = COALESCE(backup_retention_expired_at, CURRENT_TIMESTAMP),
                staging_key_scope = %s,
                confirmed_at = COALESCE(confirmed_at, CURRENT_TIMESTAMP),
                verification_json = %s::jsonb
            WHERE id = %s
            RETURNING *
            """,
            (effective_scope, json.dumps(verification), str(existing["id"])),
        )
        dest_rec = dict(scur.fetchone())

    audit_details = {
        "destruction_status": "destruction_confirmed",
        "destruction_confirmed": True,
        "key_purged": True,
        "key_purge_verified": True,
        "backup_retention_expired": True,
        "staging_key_scope": dest_rec.get("staging_key_scope") or staging_key_scope,
    }
    write_staging_audit(
        staging_c,
        clinic_id=job["clinic_id"],
        job_id=job_id,
        event_type="staging_destruction_confirmed",
        action="confirm_destruction",
        resource_type="migration_destruction_record",
        resource_id=str(dest_rec["id"]),
        actor_id=actor_id,
        actor_role=actor_role,
        details=audit_details,
    )
    if enclave_c is not None:
        write_enclave_audit(
            enclave_c,
            event_type="staging_destruction_confirmed",
            action="confirm_destruction",
            resource_type="migration_job",
            resource_id=str(job_id),
            actor_id=actor_id,
            actor_role=actor_role,
            details=audit_details,
        )
        enclave_c.commit()
    staging_c.commit()
    return dest_rec


def auto_finalize_accepted_job(
    staging_c: psycopg.Connection,
    enclave_c: psycopg.Connection,
    *,
    job_id: UUID | str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    storage: StorageBackend | None = None,
    enclave_storage: StorageBackend | None = None,
    secret_provider: KeyVaultSecretProvider | None = None,
) -> dict[str, Any]:
    """Automatic Step 3 Stage 6 finalization triggered immediately after clinician Accept Migration.

    Happy path:
      1. Verifies zero unresolved quarantined DICOM files and full enclave presence (warnings,
         Legacy PDF Chart Archives, attachments) BEFORE deleting any staging PHI.
      2. Deletes all staging blobs, ephemeral scratch files, and staging PHI rows.
      3. Requests + verifies per-job staging encryption key purge and confirms destruction.

    Fail-closed recovery path:
      - If DICOM files are quarantined or enclave presence verification fails, leaves job in
        'accepted' (pre-destruction), withholds the certificate, logs a PHI-free audit event,
        and returns auto_wipe_status='blocked' with blocker_code so manual ops controls appear.
      - If per-job staging key purge verification fails, keeps destruction status='deletion_requested'
        (never falsely confirming destruction), withholds the certificate, and returns
        auto_wipe_status='key_purge_failed' so ops retry controls appear.
    """
    job = get_job(staging_c, job_id)
    if not job:
        raise WipeBlockedError("job_not_found")
    if job["status"] != "accepted":
        raise WipeBlockedError(f"auto_finalize_requires_accepted_job:{job['status']}")

    # Phase 1: Verified staging wipe + per-job key purge request
    try:
        dest_p1 = execute_staging_wipe(
            staging_c,
            enclave_c,
            job_id=job_id,
            actor_id=actor_id,
            actor_role=actor_role,
            storage=storage,
            enclave_storage=enclave_storage,
            confirm_key_purged=True,
            confirm_dicom_disposition=False,
            secret_provider=secret_provider,
        )
    except WipeBlockedError as exc:
        blocker_code = str(exc)
        staging_c.rollback()
        enclave_c.rollback()
        write_staging_audit(
            staging_c,
            clinic_id=job["clinic_id"],
            job_id=job_id,
            event_type="auto_stage6_blocked",
            action="auto_finalize_blocked",
            resource_type="migration_job",
            resource_id=str(job_id),
            actor_id=actor_id,
            actor_role=actor_role,
            severity="warning",
            details={
                "auto_wipe_status": "blocked",
                "error_code": blocker_code,
                "destruction_confirmed": False,
            },
        )
        staging_c.commit()
        return {
            "status": "accepted",
            "auto_wipe_status": "blocked",
            "blocker_code": blocker_code,
            "destruction_status": "Not wiped",
            "destruction_confirmed": False,
            "key_purged": False,
            "key_purge_verified": False,
            "blobs_deleted": 0,
            "rows_deleted": 0,
            "confirmed_at": None,
        }

    # Phase 2: Verify per-job key purge completed and confirm destruction
    try:
        dest_final = confirm_staging_destruction(
            staging_c,
            enclave_c,
            job_id=job_id,
            actor_id=actor_id,
            actor_role=actor_role,
            confirm_key_purged=True,
            confirm_backup_retention_expired=True,
            secret_provider=secret_provider,
        )
    except WipeBlockedError as exc:
        blocker_code = str(exc)
        return {
            "status": "wiped",
            "auto_wipe_status": "key_purge_failed",
            "blocker_code": blocker_code,
            "destruction_id": str(dest_p1["id"]),
            "destruction_status": "deletion_requested",
            "destruction_confirmed": False,
            "key_purged": False,
            "key_purge_verified": False,
            "blobs_deleted": int(dest_p1.get("blobs_deleted") or 0),
            "rows_deleted": int(dest_p1.get("rows_deleted") or 0),
            "confirmed_at": None,
        }

    return {
        "status": "wiped",
        "auto_wipe_status": "destruction_confirmed",
        "blocker_code": None,
        "destruction_id": str(dest_final["id"]),
        "destruction_status": dest_final["status"],
        "destruction_confirmed": dest_final["status"] == "destruction_confirmed",
        "key_purged": bool(dest_final.get("key_purged", False)),
        "key_purge_verified": bool(dest_final.get("key_purge_verified", False)),
        "backup_retention_expired": bool(dest_final.get("backup_retention_expired", False)),
        "staging_key_scope": dest_final.get("staging_key_scope"),
        "blobs_deleted": int(dest_final.get("blobs_deleted") or 0),
        "rows_deleted": int(dest_final.get("rows_deleted") or 0),
        "confirmed_at": str(dest_final["confirmed_at"]) if dest_final.get("confirmed_at") else None,
    }
