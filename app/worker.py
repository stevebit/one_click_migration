"""Separate background job worker process with explicit dry-run queueing and graceful SIGTERM shutdown."""

from __future__ import annotations

import logging
import signal
import threading
import time
from types import FrameType

import psycopg

from app.core.audit import log_safe_event
from app.core.cds_parser import UnsafeXMLError
from app.core.cutover_writer import execute_cutover
from app.core.jobs import (
    JobAlreadyProcessingError,
    get_job,
    release_job_lock,
    transition_job,
    try_acquire_job_lock,
)
from app.core.pipeline import run_dry_run_pipeline
from app.core.upload import SecurityScanError
from app.db.session import close_pools, enclave_conn_for_clinic, staging_conn

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

_shutdown_event = threading.Event()


def request_shutdown() -> None:
    _shutdown_event.set()


def reset_shutdown() -> None:
    _shutdown_event.clear()


def is_shutdown_requested() -> bool:
    return _shutdown_event.is_set()


def _handle_signal(signum: int, _frame: FrameType | None) -> None:
    log_safe_event("worker_shutdown_signal", reason_code=f"signal_{signum}")
    _shutdown_event.set()


def install_signal_handlers() -> None:
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)


def _claim_next_job(sconn: psycopg.Connection) -> tuple[str, str, str, bool] | None:
    """Find and claim one explicitly queued job using a session advisory lock + short row verification.

    IMPORTANT: Never claims status='uploaded' so multi-file uploads cannot be raced mid-upload.
    Never claims status='approved' unless cutover_requested=true so Sign-Off 1 alone never
    auto-triggers cutover without an explicit user click on "One-Click Cutover to Enclave".
    Only claims:
      - status = 'queued_dry_run' (with at least one uploaded file)
      - status = 'approved' AND cutover_requested = true (explicitly requested cutover)

    Caller MUST call release_job_lock(sconn, job_id) when finished.
    """
    with sconn.cursor() as cur:
        cur.execute(
            """
            SELECT j.id, j.clinic_id, j.status, j.enable_ai_suggestions
            FROM public.migration_jobs j
            WHERE (j.status = 'queued_dry_run' AND EXISTS (SELECT 1 FROM public.migration_files f WHERE f.job_id = j.id))
               OR (j.status = 'approved' AND j.cutover_requested = true)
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
                    SELECT j.id, j.clinic_id, j.status, j.enable_ai_suggestions, j.cutover_requested,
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
            if (status == "queued_dry_run" and row["has_files"]) or (
                status == "approved" and bool(row.get("cutover_requested", False))
            ):
                sconn.commit()
                return job_id, str(row["clinic_id"]), status, bool(row.get("enable_ai_suggestions", False))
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
    """Process one explicitly queued job ('queued_dry_run' with files, or 'approved' for cutover)."""
    with staging_conn() as sconn:
        claimed = _claim_next_job(sconn)
        if not claimed:
            return False

        job_id, clinic_id, status, enable_ai_suggestions = claimed
        log_safe_event(
            "worker_picked_job",
            job_id=job_id,
            clinic_id=clinic_id,
            from_status=status,
            enable_ai_suggestions=enable_ai_suggestions,
        )

        try:
            for attempt in range(2):
                try:
                    with enclave_conn_for_clinic(sconn, clinic_id) as econn:
                        if status == "queued_dry_run":
                            run_dry_run_pipeline(
                                sconn,
                                econn,
                                job_id=job_id,
                                actor_role="worker",
                                enable_ai_suggestions=enable_ai_suggestions,
                                _lock_held=True,
                            )
                        elif status == "approved":
                            execute_cutover(
                                sconn,
                                econn,
                                job_id=job_id,
                                actor_role="worker",
                                _lock_held=True,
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
            if isinstance(exc, SecurityScanError):
                err_code = exc.reason_code
            elif isinstance(exc, UnsafeXMLError):
                err_code = exc.code
            else:
                err_code = type(exc).__name__
            log_safe_event("worker_job_failed", job_id=job_id, error_code=err_code)
            sconn.rollback()
            try:
                cur_job = get_job(sconn, job_id)
                if cur_job and cur_job["status"] != "failed":
                    transition_job(sconn, job_id=job_id, to_status="failed", actor_role="worker", error_code=err_code)
                    sconn.commit()
            except Exception:
                sconn.rollback()
            return True
        finally:
            release_job_lock(sconn, job_id)


def run_worker_loop(poll_interval_seconds: float = 2.0) -> None:
    """Poll loop that finishes any in-flight job cleanly and exits promptly on SIGTERM/SIGINT."""
    log_safe_event("worker_started")
    try:
        while not _shutdown_event.is_set():
            worked = process_next_queued_job()
            if not worked:
                _shutdown_event.wait(timeout=poll_interval_seconds)
    finally:
        close_pools()
        log_safe_event("worker_stopped")


def main() -> None:
    install_signal_handlers()
    run_worker_loop()


if __name__ == "__main__":
    main()
