"""Separate background job worker process (BUILD_SPEC Section 3)."""

from __future__ import annotations

import logging
import time

from app.core.audit import log_safe_event
from app.core.cutover_writer import execute_cutover
from app.core.jobs import transition_job
from app.core.pipeline import run_dry_run_pipeline
from app.db.session import enclave_conn, staging_conn

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


def process_next_queued_job() -> bool:
    """Process one queued job (dry-run for 'uploaded' with files, or cutover for 'approved')."""
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT j.id, j.status
                FROM public.migration_jobs j
                WHERE (j.status = 'uploaded' AND EXISTS (SELECT 1 FROM public.migration_files f WHERE f.job_id = j.id))
                   OR j.status = 'approved'
                ORDER BY j.updated_at ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
                """
            )
            row = cur.fetchone()
        if not row:
            return False

        job_id = row["id"]
        status = row["status"]
        log_safe_event("worker_picked_job", job_id=job_id, from_status=status)

        try:
            with enclave_conn() as econn:
                if status == "uploaded":
                    run_dry_run_pipeline(sconn, econn, job_id=job_id, actor_role="worker")
                elif status == "approved":
                    execute_cutover(sconn, econn, job_id=job_id, actor_role="worker")
            return True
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


def main() -> None:
    log_safe_event("worker_started")
    while True:
        worked = process_next_queued_job()
        if not worked:
            time.sleep(2.0)


if __name__ == "__main__":
    main()
