"""Enforced job state machine (BUILD_SPEC Section 4.1)."""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import UUID

import psycopg

from app import MAPPER_VERSION
from app.core.audit import write_staging_audit

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "uploaded": {"queued_dry_run", "scanned", "failed"},
    "queued_dry_run": {"scanned", "failed"},
    "scanned": {"parsed", "failed"},
    "parsed": {"mapped", "failed"},
    "mapped": {"awaiting_signoff", "failed"},
    "awaiting_signoff": {"approved", "rejected", "failed"},
    "approved": {"cutting_over", "rejected", "failed"},
    "cutting_over": {"cut_over", "failed"},
    "cut_over": {"accepted", "rolled_back", "failed"},
    "accepted": {"wiped", "failed"},
    "wiped": set(),
    "rejected": {"uploaded", "queued_dry_run", "scanned"},
    "rolled_back": {"approved", "awaiting_signoff", "rejected"},
    "failed": {
        "uploaded",
        "queued_dry_run",
        "scanned",
        "parsed",
        "mapped",
        "awaiting_signoff",
        "approved",
        "cutting_over",
        "cut_over",
        "accepted",
        "rolled_back",
    },
}


class IllegalStateTransitionError(ValueError):
    """Raised when a job transition violates the enforced state machine."""


class JobAlreadyProcessingError(RuntimeError):
    """Raised when a job is already claimed/processing by another worker or caller."""


def job_advisory_lock_key(job_id: UUID | str) -> int:
    """Deterministic signed 64-bit PostgreSQL advisory lock key for a migration job."""
    digest = hashlib.sha256(f"northstar:migration_job:{job_id}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def try_acquire_job_lock(conn: psycopg.Connection, job_id: UUID | str) -> bool:
    """Acquire a non-blocking session-level PostgreSQL advisory lock for job_id."""
    key = job_advisory_lock_key(job_id)
    with conn.cursor() as cur:
        cur.execute("SELECT pg_try_advisory_lock(%s) AS acquired", (key,))
        row = cur.fetchone()
    return bool(row and row["acquired"])


def release_job_lock(conn: psycopg.Connection, job_id: UUID | str) -> None:
    """Release a session-level PostgreSQL advisory lock for job_id (best-effort)."""
    key = job_advisory_lock_key(job_id)
    try:
        if conn.info.transaction_status == psycopg.pq.TransactionStatus.INERROR:
            conn.rollback()
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_unlock(%s)", (key,))
    except Exception:
        pass


def create_job(
    conn: psycopg.Connection,
    *,
    clinic_id: UUID | str,
    adapter_name: str,
    mode: str,
    created_by: UUID | str,
    actor_role: str,
) -> dict[str, Any]:
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_jobs (
                clinic_id, adapter_name, mode, status, mapper_version, created_by
            ) VALUES (%s, %s, %s, 'uploaded', %s, %s)
            RETURNING *
            """,
            (str(clinic_id), adapter_name, mode, MAPPER_VERSION, str(created_by)),
        )
        job = cur.fetchone()
    write_staging_audit(
        conn,
        clinic_id=clinic_id,
        job_id=job["id"],
        event_type="job_created",
        action="create_job",
        resource_type="migration_job",
        resource_id=str(job["id"]),
        actor_id=created_by,
        actor_role=actor_role,
        details={"adapter_name": adapter_name, "mode": mode, "mapper_version": MAPPER_VERSION},
    )
    return dict(job)


def get_job(conn: psycopg.Connection, job_id: UUID | str) -> dict[str, Any] | None:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM public.migration_jobs WHERE id = %s", (str(job_id),))
        row = cur.fetchone()
    return dict(row) if row else None


def transition_job(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    to_status: str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    error_code: str | None = None,
    extra_updates: dict[str, Any] | None = None,
) -> dict[str, Any]:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM public.migration_jobs WHERE id = %s FOR UPDATE", (str(job_id),))
        job = cur.fetchone()
        if not job:
            raise ValueError(f"Job not found: {job_id}")
        from_status = job["status"]
        allowed = ALLOWED_TRANSITIONS.get(from_status, set())
        if to_status not in allowed:
            raise IllegalStateTransitionError(
                f"Illegal transition from '{from_status}' to '{to_status}'"
            )
        last_stable = from_status if to_status == "failed" else job["last_stable_status"]

        sets = [
            "status = %s",
            "last_stable_status = %s",
            "error_code = %s",
            "updated_at = CURRENT_TIMESTAMP",
        ]
        params: list[Any] = [to_status, last_stable, error_code]

        if extra_updates:
            allowed_cols = {
                "staged_data_hash",
                "cutover_signoff_hash",
                "current_batch_id",
                "manifest_json",
                "reconciliation_json",
                "mapper_version",
                "enable_ai_suggestions",
                "cutover_requested",
                "cutover_requested_at",
            }
            for col, val in extra_updates.items():
                if col not in allowed_cols:
                    raise ValueError(f"Disallowed update column: {col}")
                if col.endswith("_json"):
                    sets.append(f"{col} = %s::jsonb")
                else:
                    sets.append(f"{col} = %s")
                params.append(val)

        params.append(str(job_id))
        cur.execute(
            f"UPDATE public.migration_jobs SET {', '.join(sets)} WHERE id = %s RETURNING *",
            params,
        )
        updated = cur.fetchone()

    write_staging_audit(
        conn,
        clinic_id=updated["clinic_id"],
        job_id=updated["id"],
        event_type="job_transition",
        action=f"transition_{from_status}_to_{to_status}",
        resource_type="migration_job",
        resource_id=str(updated["id"]),
        actor_id=actor_id,
        actor_role=actor_role,
        severity="error" if to_status == "failed" else "info",
        details={
            "from_status": from_status,
            "to_status": to_status,
            "error_code": error_code,
        },
    )
    return dict(updated)


def queue_dry_run(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    enable_ai_suggestions: bool = False,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
) -> dict[str, Any]:
    """Explicitly mark a multi-file upload complete and queue the job for worker dry-run execution."""
    with conn.cursor() as cur:
        cur.execute("SELECT id, clinic_id, status FROM public.migration_jobs WHERE id = %s FOR UPDATE", (str(job_id),))
        job = cur.fetchone()
        if not job:
            raise ValueError("job_not_found")
        cur.execute("SELECT count(*) AS cnt FROM public.migration_files WHERE job_id = %s", (str(job_id),))
        if int(cur.fetchone()["cnt"]) == 0:
            raise ValueError("no_files_uploaded")

    updated = transition_job(
        conn,
        job_id=job_id,
        to_status="queued_dry_run",
        actor_id=actor_id,
        actor_role=actor_role,
        extra_updates={"enable_ai_suggestions": bool(enable_ai_suggestions)},
    )
    write_staging_audit(
        conn,
        clinic_id=updated["clinic_id"],
        job_id=updated["id"],
        event_type="dry_run_queued",
        action="queue_dry_run",
        resource_type="migration_job",
        resource_id=str(updated["id"]),
        actor_id=actor_id,
        actor_role=actor_role,
        details={"enable_ai_suggestions": bool(enable_ai_suggestions)},
    )
    return updated


def request_cutover(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
) -> dict[str, Any]:
    """Explicitly authorize the background worker to execute cutover for an approved job."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM public.migration_jobs WHERE id = %s FOR UPDATE",
            (str(job_id),),
        )
        job = cur.fetchone()
        if not job:
            raise ValueError("job_not_found")
        if job["status"] != "approved":
            raise IllegalStateTransitionError(
                f"invalid_job_status_for_cutover:{job['status']}"
            )
        cur.execute(
            """
            UPDATE public.migration_jobs
            SET cutover_requested = true,
                cutover_requested_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = %s
            RETURNING *
            """,
            (str(job_id),),
        )
        updated = dict(cur.fetchone())

    write_staging_audit(
        conn,
        clinic_id=updated["clinic_id"],
        job_id=updated["id"],
        event_type="cutover_requested",
        action="request_cutover",
        resource_type="migration_job",
        resource_id=str(updated["id"]),
        actor_id=actor_id,
        actor_role=actor_role,
        details={"status": updated["status"]},
    )
    return updated
