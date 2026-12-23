#!/usr/bin/env python3
"""Run Avaros, TELUS CHR, Bulk PDF, and Imaging stress packs end-to-end against local Docker stack.

Strictly APP_ENV=local only. Verifies dry-run, duplicate resolution, clinician sign-off,
full cutover to enclave Postgres & Azurite, and quarantine isolation of DICOM/hostile files.
"""

from __future__ import annotations

import json
import os
import sys
import time
import traceback
from pathlib import Path

os.environ["APP_ENV"] = "local"
REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
os.chdir(REPO)

from app.config import get_settings  # noqa: E402
from app.core.auth import AuthenticatedUser, create_clinic_and_user  # noqa: E402
from app.core.cutover_writer import execute_cutover  # noqa: E402
from app.core.jobs import JobAlreadyProcessingError, create_job, get_job  # noqa: E402
from app.core.pipeline import run_dry_run_pipeline  # noqa: E402
from app.core.upload import get_storage, store_original_file  # noqa: E402
from app.core.validator import record_cutover_signoff, resolve_duplicate_patient  # noqa: E402
from app.db.session import enclave_conn, staging_conn  # noqa: E402

settings = get_settings()
for url in (settings.staging_database_url, settings.enclave_database_url, settings.azure_storage_connection_string):
    if "localhost" not in url and "127.0.0.1" not in url:
        raise SystemExit("Refusing: non-local endpoint configured")
if settings.app_env != "local":
    raise SystemExit("Refusing: APP_ENV != local")

PACKS_DIR = REPO / "stress_packs"
RUN_TAG = os.environ.get("STRESS_RUN_TAG", "hardening")

PACK_CONFIGS = {
    "avaros": {
        "adapter": "avaros",
        "mode": "initial",
        "enable_ai": False,
        "files": [("cds_zip", "avaros_35/avaros_cds_35.zip")],
    },
    "telus_chr": {
        "adapter": "telus_chr",
        "mode": "initial",
        "enable_ai": False,
        "files": [("cds_zip", "telus_chr_35/telus_chr_35.zip")],
    },
    "bulk_pdf": {
        "adapter": "bulk_pdf",
        "mode": "bulk_pdf",
        "enable_ai": True,
        "files": [
            ("bulk_pdf_zip", "bulk_pdf_35/bulk_pdf_35.zip"),
            ("patient_list_csv", "bulk_pdf_35/PatientList.csv"),
        ],
    },
    "imaging_stress": {
        "adapter": "telus_chr",
        "mode": "initial",
        "enable_ai": False,
        "files": [("cds_zip", "imaging_stress_30/imaging_stress_30.zip")],
    },
}

ENCLAVE_TRUNCATE_TABLES = [
    "migration_warnings", "cdm_flowsheet_entries", "fhir_coverage", "fhir_locations",
    "fhir_organizations", "fhir_appointments", "fhir_documents", "fhir_observations",
    "fhir_diagnostic_reports", "fhir_immunizations", "fhir_family_history", "fhir_procedures",
    "fhir_conditions", "fhir_medication_requests", "fhir_medications", "fhir_allergies",
    "fhir_encounters", "fhir_patients",
]


def q(conn, sql, params=()):
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def reset_local_enclave(econn):
    with econn.cursor() as cur:
        cur.execute(
            "TRUNCATE TABLE " + ", ".join(f"public.{t}" for t in ENCLAVE_TRUNCATE_TABLES) + " RESTART IDENTITY CASCADE"
        )
    econn.commit()


def _wait_status(sconn, job_id, targets, timeout_s=120.0):
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        sconn.commit()
        j = get_job(sconn, job_id)
        if j and j["status"] in targets:
            return j
        time.sleep(0.25)
    return get_job(sconn, job_id)


def run_one(pack_name: str) -> dict:
    cfg = PACK_CONFIGS[pack_name]
    res: dict = {"pack": pack_name, "adapter": cfg["adapter"], "mode": cfg["mode"], "errors": []}
    slug = f"{RUN_TAG}-{pack_name.replace('_', '-')}"
    storage = get_storage()

    with staging_conn() as sconn, enclave_conn() as econn:
        reset_local_enclave(econn)
        clinic_id, clinician_id = create_clinic_and_user(
            sconn,
            clinic_slug=slug,
            clinic_name=f"Stress {pack_name}",
            enclave_identifier=f"local-enclave-{slug}",
            user_email=f"dr.{slug}@clinic.test",
            user_full_name=f"Dr. {pack_name}",
            role="clinic_clinician",
            password="StressTest123!",
        )
        clinician = AuthenticatedUser(
            id=clinician_id, clinic_id=clinic_id, email=f"dr.{slug}@clinic.test",
            full_name=f"Dr. {pack_name}", role="clinic_clinician",
        )
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name=cfg["adapter"], mode=cfg["mode"],
            created_by=clinician_id, actor_role="clinic_clinician",
        )
        job_id = str(job["id"])
        res["job_id"] = job_id

        for role, rel in cfg["files"]:
            data = (PACKS_DIR / rel).read_bytes()
            store_original_file(
                sconn, job_id=job_id, clinic_id=clinic_id, file_role=role,
                original_filename=Path(rel).name, data=data,
                uploaded_by=clinician_id, actor_role="clinic_clinician",
            )
        sconn.commit()

        t0 = time.perf_counter()
        try:
            report = run_dry_run_pipeline(
                sconn, econn, job_id=job_id, actor_id=clinician_id, actor_role="clinic_clinician",
                enable_ai_suggestions=cfg["enable_ai"],
            )
            res["dry_run_executor"] = "direct"
        except JobAlreadyProcessingError:
            sconn.rollback()
            res["dry_run_executor"] = "worker"
            j = _wait_status(sconn, job_id, {"awaiting_signoff", "failed"})
            report = (j or {}).get("reconciliation_json")
        res["dry_run_seconds"] = round(time.perf_counter() - t0, 2)
        res["status_after_dry_run"] = get_job(sconn, job_id)["status"]
        res["reconciliation"] = {
            k: (report or {}).get(k)
            for k in (
                "parsed_patients", "failed_patients", "exact_duplicate_patients",
                "probable_duplicate_patients", "conflicting_patients",
                "blocking_unresolved_warnings", "warning_counts", "sample_count",
            )
        }

        # Verify sign-off is blocked while duplicates remain unresolved
        dedup_flagged = q(
            sconn,
            "SELECT id, source_patient_key, dedup_status FROM public.migration_patients WHERE job_id=%s AND dedup_status<>'new' ORDER BY source_patient_key",
            (job_id,),
        )
        res["dedup_flagged_count"] = len(dedup_flagged)
        if dedup_flagged:
            try:
                record_cutover_signoff(
                    sconn, job_id=job_id, user=clinician,
                    acknowledged_scope_limits=(report or {}).get("scope_gaps", []),
                )
                sconn.rollback()
                res["signoff_blocked_by_duplicates"] = False
            except ValueError as exc:
                sconn.rollback()
                res["signoff_blocked_by_duplicates"] = (str(exc) == "unresolved_blocking_warnings")

            resolved_keys = []
            for d in dedup_flagged:
                resolve_duplicate_patient(
                    sconn, job_id=job_id, patient_staging_id=d["id"], action="skip_duplicate", user=clinician
                )
                resolved_keys.append(d["source_patient_key"])
            sconn.commit()
            res["resolved_duplicate_keys"] = resolved_keys

        # Sign-off 1 + Cutover
        record_cutover_signoff(
            sconn, job_id=job_id, user=clinician,
            acknowledged_scope_limits=(report or {}).get("scope_gaps", []),
            notes="Local stress test cutover authorization (synthetic data)",
        )
        sconn.commit()

        t1 = time.perf_counter()
        try:
            cres = execute_cutover(sconn, econn, job_id=job_id, actor_id=clinician_id, actor_role="clinic_clinician")
            res["cutover_executor"] = "direct"
            res["rows_written"] = cres["rows_written"]
            res["blobs_written"] = cres["blobs_written"]
        except JobAlreadyProcessingError:
            sconn.rollback()
            res["cutover_executor"] = "worker"
            _wait_status(sconn, job_id, {"cut_over", "failed"})
        res["cutover_seconds"] = round(time.perf_counter() - t1, 2)
        res["final_status"] = get_job(sconn, job_id)["status"]

        # Verify enclave tables, document MIME types, Azurite blobs, and quarantine isolation
        enclave_docs = q(
            econn,
            "SELECT content_type, document_type, content_url, visible_to_patient, notify_patient_on_release, fhir_resource FROM public.fhir_documents WHERE migration_job_id=%s",
            (job_id,),
        )
        by_mime: dict[str, int] = {}
        by_doc_type: dict[str, int] = {}
        enclave_blobs_verified = 0
        enclave_blobs_missing = 0
        quarantined_docs_in_db = 0
        quarantined_with_enclave_url = 0
        unsafe_visible = 0
        for d in enclave_docs:
            ct = d["content_type"] or "none"
            by_mime[ct] = by_mime.get(ct, 0) + 1
            dt = d["document_type"] or "none"
            by_doc_type[dt] = by_doc_type.get(dt, 0) + 1
            if d["visible_to_patient"] or d["notify_patient_on_release"]:
                unsafe_visible += 1
            is_q = bool((d["fhir_resource"] or {}).get("quarantined"))
            if is_q:
                quarantined_docs_in_db += 1
                if d["content_url"] is not None:
                    quarantined_with_enclave_url += 1
            elif d["content_url"]:
                if storage.exists(settings.enclave_container, d["content_url"]):
                    enclave_blobs_verified += 1
                else:
                    enclave_blobs_missing += 1

        quarantine_staging_blobs = storage.list_prefix(settings.staging_container, f"jobs/{job_id}/quarantine/")
        rad_drs = q(
            econn,
            "SELECT count(*) AS cnt, count(*) FILTER (WHERE visible_to_patient = false AND review_status = 'unreviewed') AS safe_cnt FROM public.fhir_diagnostic_reports WHERE migration_job_id=%s AND category='RAD'",
            (job_id,),
        )[0]
        ai_sugs = q(
            sconn,
            "SELECT count(*) AS cnt, count(*) FILTER (WHERE status = 'unverified') AS unverified_cnt FROM public.migration_ai_suggestions WHERE job_id=%s",
            (job_id,),
        )[0]
        pat_cnt = q(econn, "SELECT count(*) AS cnt FROM public.fhir_patients WHERE migration_job_id=%s", (job_id,))[0]["cnt"]
        warn_enclave = q(econn, "SELECT count(*) AS cnt FROM public.migration_warnings WHERE migration_job_id=%s", (job_id,))[0]["cnt"]
        obs_cnt = q(econn, "SELECT count(*) AS cnt FROM public.fhir_observations WHERE migration_job_id=%s", (job_id,))[0]["cnt"]

        res["verification"] = {
            "enclave_patients": pat_cnt,
            "enclave_documents_total": len(enclave_docs),
            "enclave_documents_by_mime": by_mime,
            "enclave_documents_by_type": by_doc_type,
            "enclave_blobs_verified_in_azurite": enclave_blobs_verified,
            "enclave_blobs_missing_in_azurite": enclave_blobs_missing,
            "enclave_rad_diagnostic_reports": rad_drs["cnt"],
            "enclave_rad_reports_safe_hidden_unreviewed": rad_drs["safe_cnt"],
            "enclave_observations": obs_cnt,
            "enclave_warnings_copied": warn_enclave,
            "quarantined_docs_metadata_preserved": quarantined_docs_in_db,
            "quarantined_leaked_to_enclave_url": quarantined_with_enclave_url,
            "quarantined_staging_blobs": len(quarantine_staging_blobs),
            "unsafe_patient_visible_docs": unsafe_visible,
            "ai_suggestions_total": ai_sugs["cnt"],
            "ai_suggestions_unverified": ai_sugs["unverified_cnt"],
        }
    return res


def main() -> None:
    targets = sys.argv[1:] or list(PACK_CONFIGS.keys())
    out = {}
    for name in targets:
        print(f"=== Running {name} ===", flush=True)
        try:
            out[name] = run_one(name)
        except Exception as exc:
            out[name] = {"pack": name, "fatal": repr(exc), "tb": traceback.format_exc()}
        print(json.dumps(out[name], indent=2, default=str), flush=True)
    out_path = PACKS_DIR / "results_remaining_and_imaging.json"
    out_path.write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
