"""Collect stress-run metrics for jobs already processed (e.g. by the background worker).
Usage: .venv/bin/python stress_packs/collect_results.py <pack>=<job_id> ...
Strictly local."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

os.environ["APP_ENV"] = "local"
REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "stress_packs"))
os.chdir(REPO)

from run_stress_test import check_large_pdf, enclave_counts, staging_stats  # noqa: E402
from app.core.jobs import get_job  # noqa: E402
from app.db.session import enclave_conn, staging_conn  # noqa: E402

out = {}
with staging_conn() as sconn, enclave_conn() as econn:
    for arg in sys.argv[1:]:
        pack, job_id = arg.split("=", 1)
        job = get_job(sconn, job_id)
        recon = job.get("reconciliation_json") or {}
        out[pack] = {
            "job_id": job_id,
            "status": job["status"],
            "error_code": job.get("error_code"),
            "created_at": str(job["created_at"]),
            "updated_at": str(job["updated_at"]),
            "reconciliation": {k: recon.get(k) for k in (
                "parsed_patients", "failed_patients", "probable_duplicate_patients", "conflicting_patients",
                "manifest_counts", "count_discrepancies", "blocking_unresolved_warnings", "orphaned_attachments",
                "uncoded_allergies", "missing_din_active_meds", "sample_count")},
            "staging": staging_stats(sconn, job_id),
            "enclave_rows_for_job": enclave_counts(econn, job_id),
            "large_pdf_check": check_large_pdf(sconn, econn, job_id),
            "audit_events": [dict(r) for r in sconn.execute(
                "SELECT event_type, actor_role, created_at FROM audit_logs WHERE job_id=%s ORDER BY created_at", (job_id,)).fetchall()]
            if True else [],
        }
print(json.dumps(out, indent=1, default=str))
