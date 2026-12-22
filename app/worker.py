"""Separate background job worker process (BUILD_SPEC Section 3)."""

from __future__ import annotations

import logging
import time

import psycopg

from app.core.audit import log_safe_event
from app.core.cutover_writer import execute_cutover
from app.core.jobs import (
    JobAlreadyProcessingError,
    release_job_lock,
    transition_job,
    try_acquire_job_lock,
)
from app.core.pipeline import run_dry_run_pipeline
from app.db.session import enclave_conn, staging_conn

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


def _claim_next_job(sconn: psycopg.Connection) -> tuple[str, str] | None:
    """Find and claim one queued job using a session advisory lock + short row verification.

    Commits immediately after verifying the job status so no row lock on migration_jobs
    is held across pipeline execution (eliminating migration_jobs <-> migration_files deadlocks).
    Caller MUST call release_job_lock(sconn, job_id) when finished.
    """
    with sconn.cursor() as cur:
        cur.execute(
            """
            SELECT j.id, j.status
            FROM public.migration_jobs j
            WHERE (j.status = 'uploaded' AND EXISTS (SELECT 1 FROM public.migration_files f WHERE f.job_id = j.id))
               OR j.status = 'approved'
            ORDER BY j.updated_at ASC
            LIMIT 10
            """
        )
        candidates = cur.fetchall()

    for cand in candidates:
        job_id = str(cand["id"])
        if not try_acquire_job_lock(sconn, job_id):
            continue
        try:
            with sconn.cursor() as cur:
                cur.execute(
                    """
                    SELECT j.id, j.status,
                           EXISTS (SELECT 1 FROM public.migration_files f WHERE f.job_id = j.id) AS has_files
                    FROM public.migration_jobs j
                    WHERE j.id = %s
                    FOR UPDATE NOWAIT
                    """,
                    (job_id,),
                )
                row = cur.fetchone()
            if not row:
                sconn.rollback()
                release_job_lock(sconn, job_id)
                continue
            status = row["status"]
            if (status == "uploaded" and row["has_files"]) or status == "approved":
                # Release row lock immediately; session advisory lock protects the job while we run it.
                sconn.commit()
                return job_id, status
            sconn.rollback()
            release_job_lock(sconn, job_id)
        except psycopg.errors.LockNotAvailable:
            sconn.rollback()
            release_job_lock(sconn, job_id)
            continue
        except Exception:
            sconn.rollback()
            release_job_lock(sconn, job_id)
            raise
    return None


def process_next_queued_job() -> bool:
    """Process one queued job (dry-run for 'uploaded' with files, or cutover for 'approved')."""
    with staging_conn() as sconn:
        claimed = _claim_next_job(sconn)
        if not claimed:
            return False

        job_id, status = claimed
        log_safe_event("worker_picked_job", job_id=job_id, from_status=status)

        try:
            for attempt in range(2):
                try:
                    with enclave_conn() as econn:
                        if status == "uploaded":
                            run_dry_run_pipeline(
                                sconn, econn, job_id=job_id, actor_role="worker", _lock_held=True
                            )
                        elif status == "approved":
                            execute_cutover(
                                sconn, econn, job_id=job_id, actor_role="worker", _lock_held=True
                            )
                    return True
                except psycopg.errors.DeadlockDetected:
                    sconn.rollback()
                    if attempt == 0:
                        time.sleep(0.1)
                        continue
                    raise
                except JobAlreadyProcessingError:
                    sconn.rollback()
                    return False
        except Exception as exc:
            # Never log raw exception message (may contain PHI); log class/code only.
            err_code = type(exc).__name__
            log_safe_event("worker_job_failed", job_id=job_id, error_code=err_code)
            sconn.rollback()
            try:
                transition_job(sconn, job_id=job_id, to_status="failed", actor_role="worker", error_code=err_code)
                sconn.commit()
            except Exception:
                sconn.rollback()
            return True
        finally:
            release_job_lock(sconn, job_id)


def main() -> None:
    log_safe_event("worker_started")
    while True:
        worked = process_next_queued_job()
        if not worked:
            time.sleep(2.0)


if __name__ == "__main__":
    main()
