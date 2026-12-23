"""Append-only, strictly PHI-free audit logging for staging and enclave DBs."""

from __future__ import annotations

import json
import logging
from typing import Any
from uuid import UUID

import psycopg

logger = logging.getLogger("one_click_migration")

# Explicit allowlist of keys permitted in audit details to prevent accidental PHI leakage.
ALLOWED_DETAIL_KEYS = frozenset(
    {
        "from_status",
        "to_status",
        "adapter_name",
        "mode",
        "file_role",
        "file_id",
        "size_bytes",
        "sha256",
        "scan_status",
        "scan_reason_code",
        "batch_id",
        "batch_number",
        "rows_written",
        "rows_updated",
        "rows_deleted",
        "blobs_written",
        "blobs_deleted",
        "patient_count",
        "warning_count",
        "blocking_warning_count",
        "sample_count",
        "sample_patient_ids",
        "signoff_type",
        "staged_data_hash",
        "mapper_version",
        "acknowledged_scope_limits",
        "destruction_status",
        "destruction_confirmed",
        "key_purged",
        "key_purge_verified",
        "key_purge_error",
        "backup_retention_expired",
        "staging_key_scope",
        "view_type",
        "patient_ref",
        "patient_refs",
        "decrypted_warning_count",
        "decrypted_suggestion_count",
        "decrypted_record_count",
        "quarantined_dicom_count",
        "dicom_disposition_confirmed",
        "rows_conflicted",
        "error_code",
        "reconciled",
        "warnings_verified",
        "archives_verified",
        "attachments_verified",
        "counts",
        "suggestion_id",
        "suggestion_status",
        "source_system",
        "reason_code",
        "resolution",
        "skipped_records",
        "warnings_resolved",
        "email_cleared",
        "previous_parse_status",
        "new_parse_status",
        "accepted_failed_count",
        "enable_ai_suggestions",
        "enclave_identifier",
        "lockout_seconds",
        "failed_attempts",
        "auth_failure_reason",
        "idle_timeout_seconds",
        "upload_method",
        "blob_path",
        "auto_detected_adapter",
        "file_count",
        "certificate_format",
        "auto_wipe_status",
        "count_discrepancies_resolved",
    }
)


def sanitize_audit_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Filter details strictly to the PHI-free allowlist."""
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for k, v in details.items():
        if k not in ALLOWED_DETAIL_KEYS:
            continue
        if isinstance(v, (str, int, float, bool)) or v is None:
            clean[k] = v
        elif isinstance(v, UUID):
            clean[k] = str(v)
        elif isinstance(v, (list, dict)):
            clean[k] = json.loads(json.dumps(v, default=str))
    return clean


def log_safe_event(event_code: str, **fields: Any) -> None:
    """Emit a structured log line containing only IDs, counts, and error codes (never PHI)."""
    safe = {k: str(v) for k, v in fields.items() if k in ALLOWED_DETAIL_KEYS or k.endswith("_id")}
    logger.info("event=%s %s", event_code, json.dumps(safe, sort_keys=True))


def write_staging_audit(
    conn: psycopg.Connection,
    *,
    clinic_id: UUID | str | None,
    job_id: UUID | str | None,
    event_type: str,
    action: str,
    resource_type: str,
    resource_id: str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    severity: str = "info",
    details: dict[str, Any] | None = None,
) -> None:
    safe_details = sanitize_audit_details(details)
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.audit_logs (
                clinic_id, job_id, event_type, severity,
                actor_id, actor_role, resource_type, resource_id, action, details
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
            """,
            (
                str(clinic_id) if clinic_id else None,
                str(job_id) if job_id else None,
                event_type,
                severity,
                str(actor_id) if actor_id else None,
                actor_role,
                resource_type,
                str(resource_id),
                action,
                json.dumps(safe_details),
            ),
        )
    log_safe_event(
        event_type,
        clinic_id=clinic_id,
        job_id=job_id,
        resource_id=resource_id,
        **safe_details,
    )


def write_enclave_audit(
    conn: psycopg.Connection,
    *,
    event_type: str,
    action: str,
    resource_type: str,
    resource_id: str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    severity: str = "info",
    description: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Write a strictly PHI-free audit entry into the target enclave's audit_logs table."""
    safe_details = sanitize_audit_details(details)
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.audit_logs (
                event_type, severity, user_role, resource_type, resource_id,
                action, details, actor_id, actor_type, description
            ) VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s)
            """,
            (
                event_type[:50],
                severity[:20],
                (actor_role or "migration_service")[:50],
                resource_type[:50],
                str(resource_id),
                action[:50],
                json.dumps(safe_details),
                str(actor_id) if actor_id else None,
                "migration_service",
                (description or action)[:255],
            ),
        )
