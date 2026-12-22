"""Stage 6: Verified staging wipe and two-phase destruction record (deletion_requested -> destruction_confirmed)."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import psycopg

from app.config import get_settings
from app.core.audit import write_enclave_audit, write_staging_audit
from app.core.jobs import get_job, transition_job
from app.core.upload import StorageBackend, get_storage


class WipeBlockedError(ValueError):
    """Raised when staging wipe preconditions are not met."""


def execute_staging_wipe(
    staging_c: psycopg.Connection,
    enclave_c: psycopg.Connection,
    *,
    job_id: UUID | str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    storage: StorageBackend | None = None,
    confirm_key_purged: bool = False,
) -> dict[str, Any]:
    """Wipe staging PHI only after Final Acceptance AND enclave verification of warnings, archives, and attachments."""
    settings = get_settings()
    storage = storage or get_storage()

    job = get_job(staging_c, job_id)
    if not job:
        raise WipeBlockedError("job_not_found")
    if job["status"] != "accepted":
        raise WipeBlockedError(f"wipe_requires_final_acceptance:{job['status']}")

    # 1. Verify warnings, archives, and attachments exist in the enclave BEFORE deleting staging
    with staging_c.cursor() as scur:
        scur.execute("SELECT count(*) AS cnt FROM public.migration_warnings WHERE job_id = %s", (str(job_id),))
        staged_warnings = scur.fetchone()["cnt"]
        scur.execute(
            "SELECT count(*) AS cnt FROM public.migration_patients WHERE job_id = %s AND archive_blob_path IS NOT NULL",
            (str(job_id),),
        )
        staged_archives = scur.fetchone()["cnt"]
        scur.execute(
            "SELECT blob_target_path FROM public.migration_records WHERE job_id = %s AND blob_target_path IS NOT NULL",
            (str(job_id),),
        )
        target_blobs = [r["blob_target_path"] for r in scur.fetchall()]

    with enclave_c.cursor() as ecur:
        ecur.execute("SELECT count(*) AS cnt FROM public.migration_warnings WHERE migration_job_id = %s", (str(job_id),))
        enclave_warnings = ecur.fetchone()["cnt"]
        ecur.execute(
            """
            SELECT count(*) AS cnt FROM public.fhir_documents
            WHERE migration_job_id = %s AND document_type = 'legacy_chart_archive'
            """,
            (str(job_id),),
        )
        enclave_archives = ecur.fetchone()["cnt"]

    if enclave_warnings < staged_warnings:
        raise WipeBlockedError(f"enclave_warnings_incomplete:{enclave_warnings}_vs_{staged_warnings}")
    if enclave_archives < staged_archives:
        raise WipeBlockedError(f"enclave_archives_incomplete:{enclave_archives}_vs_{staged_archives}")
    missing_blobs = [p for p in target_blobs if not storage.exists(settings.enclave_container, p)]
    if missing_blobs:
        raise WipeBlockedError(f"enclave_attachments_missing:{len(missing_blobs)}")

    # 2. Delete all staging blobs for this job (originals, extracted, attachments, derivatives, archives)
    prefix = f"jobs/{job_id}/"
    staging_blobs = storage.list_prefix(settings.staging_container, prefix)
    blobs_deleted = 0
    for bpath in staging_blobs:
        if storage.delete_blob(settings.staging_container, bpath):
            blobs_deleted += 1

    remaining_blobs = storage.list_prefix(settings.staging_container, prefix)
    if remaining_blobs:
        raise WipeBlockedError(f"staging_blobs_remaining:{len(remaining_blobs)}")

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

        destruction_status = "destruction_confirmed" if confirm_key_purged else "deletion_requested"
        verification = {
            "warnings_verified": enclave_warnings,
            "archives_verified": enclave_archives,
            "attachments_verified": len(target_blobs),
            "remaining_staging_blobs": 0,
        }
        scur.execute(
            """
            INSERT INTO public.migration_destruction_records (
                job_id, clinic_id, status, requested_by, confirmed_at,
                blobs_deleted, rows_deleted, key_purged, verification_json
            ) VALUES (
                %s, %s, %s, %s,
                CASE WHEN %s THEN CURRENT_TIMESTAMP ELSE NULL END,
                %s, %s, %s, %s::jsonb
            )
            RETURNING *
            """,
            (
                str(job_id),
                str(job["clinic_id"]),
                destruction_status,
                str(actor_id) if actor_id else None,
                confirm_key_purged,
                blobs_deleted,
                rows_deleted,
                confirm_key_purged,
                json.dumps(verification),
            ),
        )
        dest_rec = dict(scur.fetchone())

    transition_job(staging_c, job_id=job_id, to_status="wiped", actor_id=actor_id, actor_role=actor_role)
    audit_details = {
        "destruction_status": destruction_status,
        "blobs_deleted": blobs_deleted,
        "rows_deleted": rows_deleted,
        "key_purged": confirm_key_purged,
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
