"""Stress-test runner for the three 100-patient competitor EMR packs (PS Suite, Accuro, OSCAR).

Strictly APP_ENV=local against the local Docker Compose stack only.
Lives in stress_packs/ (untracked); does not modify any git-tracked source.
Usage: .venv/bin/python stress_packs/run_stress_test.py [pack ...]
"""
from __future__ import annotations

import hashlib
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
from app.core.encryption import FieldEncryptor  # noqa: E402
from app.core.jobs import JobAlreadyProcessingError, create_job, get_job  # noqa: E402
from app.core.pipeline import run_dry_run_pipeline  # noqa: E402
from app.core.upload import get_storage, store_original_file  # noqa: E402
from app.core.validator import record_cutover_signoff, resolve_duplicate_patient  # noqa: E402
from app.db.session import enclave_conn, staging_conn  # noqa: E402

settings = get_settings()
for url in (settings.staging_database_url, settings.enclave_database_url, settings.azure_storage_connection_string):
    if "localhost" not in url and "127.0.0.1" not in url:
        raise SystemExit("Refusing: non-local database/storage endpoint configured")
if settings.app_env != "local":
    raise SystemExit("Refusing: APP_ENV is not local")

PACKS_DIR = REPO / "stress_packs"
PACKS = {
    "ps_suite": [
        ("cds_zip", "ps_suite_100/ps_suite_cds_100.zip"),
        ("patient_list_csv", "ps_suite_100/PatientList.txt"),
        ("appointments_csv", "ps_suite_100/Appointments.csv"),
        ("address_book_csv", "ps_suite_100/AddressBook.csv"),
    ],
    "accuro": [("cds_zip", "accuro_100/accuro_cds_100.zip")],
    "oscar": [("cds_zip", "oscar_100/oscar_cds_100.zip")],
}
RUN_TAG = os.environ.get("STRESS_RUN_TAG", "stress")
ENCLAVE_TABLES = [
    "fhir_patients", "fhir_encounters", "fhir_medications", "fhir_medication_requests",
    "fhir_observations", "fhir_documents", "fhir_allergies", "fhir_conditions",
    "fhir_procedures", "fhir_immunizations", "fhir_family_history", "fhir_diagnostic_reports",
    "fhir_appointments", "fhir_coverage", "cdm_flowsheet_entries", "migration_warnings",
]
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


def reset_local_enclave_for_isolated_clinic_pack(econn):
    """Simulate a dedicated per-clinic enclave DB on the single local Docker Postgres container."""
    with econn.cursor() as cur:
        cur.execute(
            "TRUNCATE TABLE " + ", ".join(f"public.{t}" for t in ENCLAVE_TRUNCATE_TABLES) + " RESTART IDENTITY CASCADE"
        )
    econn.commit()


def staging_stats(sconn, job_id):
    out = {}
    out["patients_by_parse_status"] = {r["parse_status"]: r["cnt"] for r in q(sconn,
        "SELECT parse_status, count(*) cnt FROM migration_patients WHERE job_id=%s GROUP BY 1", (job_id,))}
    out["patients_by_dedup_status"] = {r["dedup_status"]: r["cnt"] for r in q(sconn,
        "SELECT dedup_status, count(*) cnt FROM migration_patients WHERE job_id=%s GROUP BY 1", (job_id,))}
    out["failed_patients"] = [dict(r) for r in q(sconn,
        "SELECT source_file, source_patient_key, error_code FROM migration_patients WHERE job_id=%s AND parse_status='failed'", (job_id,))]
    out["archive_source"] = {r["archive_source"] or "none": r["cnt"] for r in q(sconn,
        "SELECT archive_source, count(*) cnt FROM migration_patients WHERE job_id=%s GROUP BY 1", (job_id,))}
    out["staged_by_table"] = {r["target_table"]: r["cnt"] for r in q(sconn,
        "SELECT target_table, count(*) cnt FROM migration_records WHERE job_id=%s GROUP BY 1 ORDER BY 1", (job_id,))}
    out["staged_active_by_table"] = {r["target_table"]: r["cnt"] for r in q(sconn,
        "SELECT target_table, count(*) cnt FROM migration_records WHERE job_id=%s AND cutover_status != 'skipped' GROUP BY 1 ORDER BY 1", (job_id,))}
    out["staged_total"] = sum(out["staged_by_table"].values())
    out["staged_with_blob"] = q(sconn,
        "SELECT count(*) cnt FROM migration_records WHERE job_id=%s AND blob_staging_path IS NOT NULL", (job_id,))[0]["cnt"]
    out["staged_attachments_non_archive"] = q(sconn,
        "SELECT count(*) cnt FROM migration_records WHERE job_id=%s AND blob_staging_path IS NOT NULL AND source_record_key NOT LIKE 'archive:%%'", (job_id,))[0]["cnt"]
    out["warnings_by_severity"] = {r["severity"]: r["cnt"] for r in q(sconn,
        "SELECT severity, count(*) cnt FROM migration_warnings WHERE job_id=%s GROUP BY 1", (job_id,))}
    out["warning_codes"] = [dict(r) for r in q(sconn,
        "SELECT warning_code, severity, count(*) cnt FROM migration_warnings WHERE job_id=%s GROUP BY 1,2 ORDER BY 3 DESC", (job_id,))]
    out["cutover_status_of_records"] = {r["cutover_status"]: r["cnt"] for r in q(sconn,
        "SELECT cutover_status, count(*) cnt FROM migration_records WHERE job_id=%s GROUP BY 1", (job_id,))}
    out["intra_job_same_hin_groups"] = [dict(r) for r in q(sconn,
        "SELECT hin_blind_index, count(*) cnt, array_agg(source_patient_key ORDER BY source_patient_key) keys FROM migration_patients WHERE job_id=%s AND hin_blind_index IS NOT NULL GROUP BY 1 HAVING count(*)>1", (job_id,))]
    for g in out["intra_job_same_hin_groups"]:
        g.pop("hin_blind_index", None)
    out["intra_job_same_demographic_key_groups"] = [dict(r) for r in q(sconn,
        "SELECT demographic_match_key, count(*) cnt, array_agg(source_patient_key ORDER BY source_patient_key) keys FROM migration_patients WHERE job_id=%s AND demographic_match_key IS NOT NULL GROUP BY 1 HAVING count(*)>1", (job_id,))]
    for g in out["intra_job_same_demographic_key_groups"]:
        g.pop("demographic_match_key", None)
    out["dedup_flagged_patients"] = [dict(r) for r in q(sconn,
        "SELECT id, source_patient_key, dedup_status, risk_reasons FROM migration_patients WHERE job_id=%s AND dedup_status<>'new' ORDER BY source_patient_key", (job_id,))]
    return out


def check_field_quality(sconn, job_id):
    """Decrypt staged rows and verify field population across demographics, labs, vitals, medications."""
    enc = FieldEncryptor()
    out = {}

    # Demographics
    pat_rows = q(sconn, "SELECT encrypted_row_json FROM migration_records WHERE job_id=%s AND target_table='fhir_patients'", (job_id,))
    given_ok = family_ok = postal_ok = 0
    for r in pat_rows:
        d = enc.decrypt_json(r["encrypted_row_json"])
        if d.get("given_name"):
            given_ok += 1
        if d.get("family_name"):
            family_ok += 1
        if d.get("address_postal_code"):
            postal_ok += 1
    out["patients_total"] = len(pat_rows)
    out["patients_with_given_name"] = given_ok
    out["patients_with_family_name"] = family_ok
    out["patients_with_postal_code"] = postal_ok

    # Medications & MedicationRequests
    med_rows = q(sconn, "SELECT encrypted_row_json FROM migration_records WHERE job_id=%s AND target_table='fhir_medications'", (job_id,))
    med_status_counts: dict[str, int] = {}
    med_with_strength = 0
    for r in med_rows:
        d = enc.decrypt_json(r["encrypted_row_json"])
        st = d.get("status") or "none"
        med_status_counts[st] = med_status_counts.get(st, 0) + 1
        if d.get("drug_strength"):
            med_with_strength += 1
    out["medications_by_status"] = med_status_counts
    out["medications_with_strength"] = med_with_strength

    mreq_rows = q(sconn, "SELECT encrypted_row_json FROM migration_records WHERE job_id=%s AND target_table='fhir_medication_requests'", (job_id,))
    mreq_status_counts: dict[str, int] = {}
    for r in mreq_rows:
        d = enc.decrypt_json(r["encrypted_row_json"])
        st = d.get("status") or "none"
        mreq_status_counts[st] = mreq_status_counts.get(st, 0) + 1
    out["medication_requests_by_status"] = mreq_status_counts

    # Observations: labs & vitals
    obs_rows = q(sconn, "SELECT encrypted_row_json FROM migration_records WHERE job_id=%s AND target_table='fhir_observations'", (job_id,))
    lab_total = lab_num_with_unit = lab_text = lab_with_flag = 0
    vital_total = 0
    social_total = 0
    for r in obs_rows:
        d = enc.decrypt_json(r["encrypted_row_json"])
        cat = d.get("category")
        if cat == "laboratory":
            lab_total += 1
            if d.get("value_quantity_value") is not None and d.get("value_quantity_unit"):
                lab_num_with_unit += 1
            elif d.get("value_string"):
                lab_text += 1
            if d.get("abnormal_flag"):
                lab_with_flag += 1
        elif cat == "vital-signs":
            vital_total += 1
        elif cat == "social-history":
            social_total += 1
    out["labs_total"] = lab_total
    out["labs_numeric_with_unit"] = lab_num_with_unit
    out["labs_text"] = lab_text
    out["labs_with_abnormal_flag"] = lab_with_flag
    out["vitals_observations"] = vital_total
    out["social_history_observations"] = social_total
    return out


def check_large_pdf(sconn, econn, job_id):
    """Find the ~10.5 MB inline PDF in staging blobs and verify it in Azurite (staging + enclave)."""
    storage = get_storage()
    rows = q(sconn, "SELECT target_table, source_record_key, blob_staging_path, blob_target_path, blob_content_type, blob_sha256, cutover_status FROM migration_records WHERE job_id=%s AND blob_staging_path IS NOT NULL", (job_id,))
    found = []
    for r in rows:
        try:
            data = storage.get_bytes(settings.staging_container, r["blob_staging_path"])
        except Exception as exc:  # noqa: BLE001
            found.append({"error": f"staging blob unreadable: {exc}", "path": r["blob_staging_path"]})
            continue
        if len(data) > 5_000_000:
            item = {
                "source_record_key": r["source_record_key"],
                "target_table": r["target_table"],
                "staging_bytes": len(data),
                "staging_pdf_header": data[:5] == b"%PDF-",
                "staging_pdf_eof": b"%%EOF" in data[-64:],
                "staging_sha_matches": hashlib.sha256(data).hexdigest() == r["blob_sha256"],
                "content_type": r["blob_content_type"],
                "cutover_status": r["cutover_status"],
            }
            if r["blob_target_path"] and storage.exists(settings.enclave_container, r["blob_target_path"]):
                edata = storage.get_bytes(settings.enclave_container, r["blob_target_path"])
                item["enclave_blob_bytes"] = len(edata)
                item["enclave_blob_identical"] = edata == data
            else:
                item["enclave_blob_present"] = False
            found.append(item)
    docs = q(econn, "SELECT source_record_key, content_size, content_type, document_type FROM fhir_documents WHERE migration_job_id=%s AND content_size > 5000000", (job_id,))
    return {"large_blobs": found, "enclave_documents_over_5mb": [dict(d) for d in docs]}


def enclave_counts(econn, job_id):
    res = {}
    for t in ENCLAVE_TABLES:
        try:
            res[t] = q(econn, f"SELECT count(*) cnt FROM public.{t} WHERE migration_job_id=%s", (job_id,))[0]["cnt"]
        except Exception as exc:  # noqa: BLE001
            econn.rollback()
            res[t] = f"n/a ({type(exc).__name__})"
    return res


def _wait_for_job_status(sconn, job_id, target_statuses, timeout_s=120.0):
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        sconn.commit()
        j = get_job(sconn, job_id)
        if j and j["status"] in target_statuses:
            return j
        time.sleep(0.25)
    return get_job(sconn, job_id)


def run_pack(name):
    result = {"pack": name, "errors": []}
    slug = f"{RUN_TAG}-{name.replace('_', '-')}"
    with staging_conn() as sconn, enclave_conn() as econn:
        reset_local_enclave_for_isolated_clinic_pack(econn)

        clinic_id, clinician_id = create_clinic_and_user(
            sconn, clinic_slug=slug, clinic_name=f"Stress Test {name} ({RUN_TAG})",
            enclave_identifier=f"local-enclave-{slug}", user_email=f"dr.{slug}@clinic.test",
            user_full_name=f"Dr. Stress {name}", role="clinic_clinician", password="StressTest123!",
        )
        _, uploader_id = create_clinic_and_user(
            sconn, clinic_slug=slug, clinic_name=f"Stress Test {name} ({RUN_TAG})",
            enclave_identifier=f"local-enclave-{slug}", user_email=f"staff.{slug}@clinic.test",
            user_full_name=f"Staff Stress {name}", role="clinic_uploader", password="StressTest123!",
        )
        clinician = AuthenticatedUser(id=clinician_id, clinic_id=clinic_id, email=f"dr.{slug}@clinic.test",
                                      full_name=f"Dr. Stress {name}", role="clinic_clinician")
        job = create_job(sconn, clinic_id=clinic_id, adapter_name=name, mode="initial",
                         created_by=uploader_id, actor_role="clinic_uploader")
        job_id = str(job["id"])
        result.update({"job_id": job_id, "clinic_slug": slug, "ui_url": f"http://localhost:8000/ui/jobs/{job_id}",
                       "clinician_login": f"dr.{slug}@clinic.test"})
        for role, rel in PACKS[name]:
            data = (PACKS_DIR / rel).read_bytes()
            try:
                store_original_file(sconn, job_id=job_id, clinic_id=clinic_id, file_role=role,
                                    original_filename=Path(rel).name, data=data,
                                    uploaded_by=uploader_id, actor_role="clinic_uploader")
            except Exception as exc:  # noqa: BLE001
                sconn.rollback()
                result["errors"].append({"stage": f"upload:{role}", "error": repr(exc), "tb": traceback.format_exc()})
        sconn.commit()
        result["files"] = [dict(r) for r in q(sconn, "SELECT file_role, original_filename, size_bytes, scan_status, scan_reason_code FROM migration_files WHERE job_id=%s ORDER BY created_at", (job_id,))]

        t0 = time.perf_counter()
        report = None
        try:
            report = run_dry_run_pipeline(sconn, econn, job_id=job_id, actor_id=clinician_id, actor_role="clinic_clinician")
            result["dry_run_executor"] = "direct"
        except JobAlreadyProcessingError:
            sconn.rollback()
            result["dry_run_executor"] = "worker"
            j = _wait_for_job_status(sconn, job_id, {"awaiting_signoff", "failed"})
            report = (j or {}).get("reconciliation_json")
        except Exception as exc:  # noqa: BLE001
            sconn.rollback()
            result["errors"].append({"stage": "dry_run", "error": repr(exc), "tb": traceback.format_exc()})
        result["dry_run_seconds"] = round(time.perf_counter() - t0, 2)
        result["status_after_dry_run"] = get_job(sconn, job_id)["status"]
        if report:
            result["reconciliation"] = {k: report.get(k) for k in (
                "parsed_patients", "failed_patients", "exact_duplicate_patients",
                "probable_duplicate_patients", "conflicting_patients",
                "manifest_counts", "count_discrepancies", "blocking_unresolved_warnings", "orphaned_attachments",
                "uncoded_allergies", "missing_din_active_meds", "sample_count")}
        result["staging"] = staging_stats(sconn, job_id)
        result["field_quality"] = check_field_quality(sconn, job_id)

        if result["status_after_dry_run"] == "awaiting_signoff":
            result["blocking_warnings_detail"] = [
                {"code": w["warning_code"], "cnt": w["cnt"]} for w in result["staging"]["warning_codes"] if w["severity"] == "blocking"]

            # 1. Verify sign-off IS blocked while intra-job duplicates remain unresolved
            try:
                record_cutover_signoff(sconn, job_id=job_id, user=clinician,
                                       acknowledged_scope_limits=(report or {}).get("scope_gaps", []),
                                       notes="Should be blocked by unresolved duplicates")
                sconn.rollback()
                result["signoff_blocked_by_duplicates"] = False
            except ValueError as exc:
                sconn.rollback()
                result["signoff_blocked_by_duplicates"] = (str(exc) == "unresolved_blocking_warnings")

            # 2. Clinician resolves flagged duplicate patients by skipping the duplicates
            resolved_keys = []
            for dup in result["staging"]["dedup_flagged_patients"]:
                resolve_duplicate_patient(
                    sconn,
                    job_id=job_id,
                    patient_staging_id=dup["id"],
                    action="skip_duplicate",
                    user=clinician,
                )
                resolved_keys.append(dup["source_patient_key"])
            sconn.commit()
            result["resolved_duplicate_keys"] = resolved_keys

            # 3. Clinician signs off and runs cutover
            try:
                record_cutover_signoff(sconn, job_id=job_id, user=clinician,
                                       acknowledged_scope_limits=(report or {}).get("scope_gaps", []),
                                       notes="Stress test sign-off after duplicate resolution (synthetic data, local only)")
                sconn.commit()
                result["signoff"] = "ok"
                t2 = time.perf_counter()
                try:
                    cres = execute_cutover(sconn, econn, job_id=job_id, actor_id=clinician_id, actor_role="clinic_clinician")
                    result["cutover_executor"] = "direct"
                    result["cutover_result"] = {k: v for k, v in cres.items() if k != "reconciled_counts"}
                    result["cutover_reconciled_counts"] = cres.get("reconciled_counts")
                except JobAlreadyProcessingError:
                    sconn.rollback()
                    result["cutover_executor"] = "worker"
                    _wait_for_job_status(sconn, job_id, {"cut_over", "failed"})
                result["cutover_seconds"] = round(time.perf_counter() - t2, 2)
            except Exception as exc:  # noqa: BLE001
                sconn.rollback()
                econn.rollback()
                result["errors"].append({"stage": "signoff_or_cutover", "error": repr(exc), "tb": traceback.format_exc()})
        result["final_status"] = get_job(sconn, job_id)["status"]
        after_stats = staging_stats(sconn, job_id)
        result["staging_after_cutover"] = after_stats["cutover_status_of_records"]
        result["staged_active_by_table"] = after_stats["staged_active_by_table"]
        result["enclave_rows_for_job"] = enclave_counts(econn, job_id)
        result["large_pdf_check"] = check_large_pdf(sconn, econn, job_id)
    return result


def main():
    names = sys.argv[1:] or list(PACKS)
    results = {}
    for n in names:
        print(f"=== running {n}", flush=True)
        try:
            results[n] = run_pack(n)
        except Exception as exc:  # noqa: BLE001
            results[n] = {"pack": n, "fatal": repr(exc), "tb": traceback.format_exc()}
        print(json.dumps(results[n], indent=1, default=str), flush=True)
    out = PACKS_DIR / f"results_{RUN_TAG}.json"
    out.write_text(json.dumps(results, indent=1, default=str))
    print("wrote", out)


if __name__ == "__main__":
    main()
