"""Comprehensive integration tests for all 13 local-build items against live local Docker services.

Targets strictly local Docker Postgres (staging:5433, enclave:5434), Azurite (:10000), and ClamAV (:3310).
"""

from __future__ import annotations

import csv
import hashlib
import io
import os
import signal
import subprocess
import sys
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.config import get_settings, reset_settings_cache
from app.core.auth import (
    AuthenticatedUser,
    PasswordPolicyError,
    create_clinic_and_user,
    reset_login_rate_limiter,
)
from app.core.cutover_writer import PreflightError, execute_cutover
from app.core.jobs import create_job, get_job, queue_dry_run, release_job_lock, try_acquire_job_lock
from app.core.pipeline import run_dry_run_pipeline
from app.core.staging_wipe import WipeBlockedError, confirm_staging_destruction, execute_staging_wipe
from app.core.upload import (
    EICAR_SIGNATURE,
    ClamAVMalwareScanner,
    SecurityScanError,
    get_job_scratch_dir,
    get_storage,
    store_original_file,
)
from app.core.validator import (
    accept_failed_patient,
    record_cutover_signoff,
    record_final_acceptance,
    resolve_duplicate_patient,
)
from app.db.session import enclave_conn, staging_conn
from app.main import app
from app.worker import process_next_queued_job
from tests.fixtures.synthetic.generator import (
    PHI_MARKER_HIN,
    PHI_MARKER_NAME,
    PHI_MARKER_NOTE,
    build_bulk_pdf_fallback_kit,
    build_ps_suite_export_kit,
    make_synthetic_pdf_bytes,
    make_synthetic_tiff_bytes,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _seed_clinic_user(
    slug: str,
    email: str,
    *,
    role: str = "clinic_clinician",
    password: str = "StrongPass123!",
    enclave_id: str | None = None,
) -> tuple[str, AuthenticatedUser]:
    with staging_conn() as conn:
        cid, uid = create_clinic_and_user(
            conn,
            clinic_slug=slug,
            clinic_name=f"Clinic {slug}",
            enclave_identifier=enclave_id or f"enclave-{slug}",
            user_email=email,
            user_full_name=f"User {slug}",
            role=role,
            password=password,
        )
        conn.commit()
    return str(cid), AuthenticatedUser(
        id=uid,
        clinic_id=cid,
        email=email,
        full_name=f"User {slug}",
        role=role,
    )


def _login_client(email: str, password: str = "StrongPass123!") -> tuple[TestClient, str]:
    client = TestClient(app)
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return client, res.json()["csrf_token"]


# --- Item 1: Stage 6 wipe with BOTH skipped duplicates AND quarantined .dcm/hostile files ---


def test_item1_stage6_wipe_with_skipped_duplicates_and_quarantined_files(clean_databases):
    clinic_id, clinician = _seed_clinic_user("wipe-combo", "dr.wipe@clinic.test")
    settings = get_settings()
    storage = get_storage()

    jpg_buf = io.BytesIO()
    Image.new("RGB", (64, 64), color=(30, 80, 120)).save(jpg_buf, format="JPEG")
    dcm_bytes = (b"\x00" * 128) + b"DICM" + b"\x02\x00\x00\x00UL\x04\x00\x00\x00\x00\x00"
    spoof_exe = b"MZ\x90\x00hostile_pe_header"
    xray_pdf = make_synthetic_pdf_bytes("Synthetic X-Ray", ["Clear lungs.", PHI_MARKER_NOTE])

    xml_p1 = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>WC-101</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Avery</cdsd:FirstName><cdsd:LastName>{PHI_MARKER_NAME}</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1980-05-14</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard><cdsd:Number>{PHI_MARKER_HIN}</cdsd:Number><cdsd:ProvinceCode>ON</cdsd:ProvinceCode></HealthCard>
      <Email>avery.wc@example.test</Email>
    </Demographics>
    <ClinicalNotes>
      <NoteID>N-WC-1</NoteID>
      <EventDateTime><cdsd:FullDate>2025-11-01</cdsd:FullDate></EventDateTime>
      <MyClinicalNotesContent>Routine review {PHI_MARKER_NOTE}</MyClinicalNotesContent>
    </ClinicalNotes>
    <Reports><ReportID>R-PDF</ReportID><Class>Diagnostic Imaging Report</Class><SubClass>Chest X-Ray</SubClass><Format>Binary</Format><FileExtensionAndVersion>pdf</FileExtensionAndVersion><FilePath>imaging/xray.pdf</FilePath></Reports>
    <Reports><ReportID>R-JPG</ReportID><Class>Imaging</Class><SubClass>Scan</SubClass><Format>Binary</Format><FileExtensionAndVersion>jpg</FileExtensionAndVersion><FilePath>imaging/scan.jpg</FilePath></Reports>
    <Reports><ReportID>R-DCM</ReportID><Class>Imaging</Class><SubClass>Raw DICOM</SubClass><Format>Binary</Format><FileExtensionAndVersion>dcm</FileExtensionAndVersion><FilePath>imaging/raw.dcm</FilePath></Reports>
    <Reports><ReportID>R-HOSTILE</ReportID><Class>Other</Class><SubClass>Spoofed JPG</SubClass><Format>Binary</Format><FileExtensionAndVersion>jpg</FileExtensionAndVersion><FilePath>imaging/spoof.jpg</FilePath></Reports>
  </PatientRecord>
</OmdCds>""".encode("utf-8")

    # Duplicate patient (same HIN + email) that will be resolved as skip_duplicate
    xml_p1_dup = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>WC-102</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Avery</cdsd:FirstName><cdsd:LastName>{PHI_MARKER_NAME}</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1980-05-14</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard><cdsd:Number>{PHI_MARKER_HIN}</cdsd:Number><cdsd:ProvinceCode>ON</cdsd:ProvinceCode></HealthCard>
      <Email>avery.wc@example.test</Email>
    </Demographics>
  </PatientRecord>
</OmdCds>""".encode("utf-8")

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("patients/WC-101.xml", xml_p1)
        zf.writestr("patients/WC-102.xml", xml_p1_dup)
        zf.writestr("imaging/xray.pdf", xray_pdf)
        zf.writestr("imaging/scan.jpg", jpg_buf.getvalue())
        zf.writestr("imaging/raw.dcm", dcm_bytes)
        zf.writestr("imaging/spoof.jpg", spoof_exe)

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="wipe_combo.zip", data=zbuf.getvalue(),
            uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()

        recon = run_dry_run_pipeline(
            sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role
        )
        assert recon["parsed_patients"] == 2
        assert recon["blocking_unresolved_warnings"] >= 1
        assert recon["warning_counts"].get("unsupported_attachment_format_dicom") == 1
        assert recon["warning_counts"].get("hostile_executable_payload") == 1

        # Verify quarantine blobs exist in staging before wipe
        quarantine_before = storage.list_prefix(settings.staging_container, f"jobs/{job['id']}/quarantine/")
        assert len(quarantine_before) == 2

        # Resolve duplicate WC-102 as skip_duplicate
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT id FROM public.migration_patients WHERE job_id = %s AND source_patient_key = 'WC-102'",
                (str(job["id"]),),
            )
            dup_pid = cur.fetchone()["id"]
            cur.execute(
                "SELECT id FROM public.migration_patients WHERE job_id = %s AND source_patient_key = 'WC-101'",
                (str(job["id"]),),
            )
            keep_pid = cur.fetchone()["id"]

        res_dup = resolve_duplicate_patient(
            sconn, job_id=job["id"], patient_staging_id=dup_pid, action="skip_duplicate", user=clinician
        )
        assert res_dup["skipped_records"] >= 1
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE id = %s", (str(keep_pid),))
        record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"])
        sconn.commit()

        cut_res = execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert cut_res["reconciled_counts"]["fhir_patients"]["enclave"] == 1

        # Stage 6: Final Acceptance -> Verified Staging Wipe
        record_final_acceptance(sconn, job_id=job["id"], user=clinician, notes="Verified combo wipe")
        sconn.commit()
        # Quarantined DICOM requires explicit clinic disposition confirmation before wipe
        with pytest.raises(WipeBlockedError, match="dicom_disposition_confirmation_required"):
            execute_staging_wipe(
                sconn,
                econn,
                job_id=job["id"],
                actor_id=clinician.id,
                actor_role=clinician.role,
                confirm_key_purged=True,
            )
        dest = execute_staging_wipe(
            sconn,
            econn,
            job_id=job["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            confirm_key_purged=True,
            confirm_dicom_disposition=True,
        )
        assert dest["status"] == "deletion_requested"
        assert dest["key_purged"] is True
        assert dest["backup_retention_expired"] is False
        assert dest["blobs_deleted"] >= 4
        assert dest["rows_deleted"] >= 5

        dest_confirmed = confirm_staging_destruction(
            sconn,
            econn,
            job_id=job["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            confirm_key_purged=True,
            confirm_backup_retention_expired=True,
        )
        assert dest_confirmed["status"] == "destruction_confirmed"

        # Quarantine blobs and ALL staging blobs under jobs/{job_id}/ must be gone
        assert storage.list_prefix(settings.staging_container, f"jobs/{job['id']}/") == []
        assert storage.list_prefix(settings.staging_container, f"jobs/{job['id']}/quarantine/") == []

        # Zero staging PHI rows remain
        with sconn.cursor() as cur:
            for tbl in ("migration_patients", "migration_records", "migration_warnings", "migration_files"):
                cur.execute(f"SELECT count(*) AS cnt FROM public.{tbl} WHERE job_id = %s", (str(job["id"]),))
                assert cur.fetchone()["cnt"] == 0

            # Zero-PHI check on preserved tables (audit_logs, migration_signoffs, migration_destruction_records)
            cur.execute("SELECT details::text AS txt, action, resource_id FROM public.audit_logs WHERE job_id = %s", (str(job["id"]),))
            audit_dump = " ".join(f"{r['txt']} {r['action']} {r['resource_id']}" for r in cur.fetchall())
            for marker in (PHI_MARKER_NAME, PHI_MARKER_HIN, PHI_MARKER_NOTE, "avery.wc@example.test"):
                assert marker not in audit_dump

            cur.execute("SELECT verification_json::text AS txt FROM public.migration_destruction_records WHERE job_id = %s", (str(job["id"]),))
            dest_dump = " ".join(r["txt"] for r in cur.fetchall())
            for marker in (PHI_MARKER_NAME, PHI_MARKER_HIN, PHI_MARKER_NOTE):
                assert marker not in dest_dump

    # Certificate PDF generates cleanly after wipe
    client, _ = _login_client("dr.wipe@clinic.test")
    r_cert = client.get(f"/api/jobs/{job['id']}/certificate.pdf")
    assert r_cert.status_code == 200
    assert r_cert.headers["content-type"] == "application/pdf"
    assert r_cert.content.startswith(b"%PDF")
    assert len(r_cert.content) > 500


# --- Item 2: Worker ignores 'uploaded' until explicitly queued + honours enable_ai_suggestions ---


def test_item2_worker_ignores_uploaded_and_honours_enable_ai_suggestions(clean_databases):
    clinic_id, clinician = _seed_clinic_user("worker-q", "dr.workerq@clinic.test")
    bulk_zip, pl_csv = build_bulk_pdf_fallback_kit()

    with staging_conn() as sconn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="bulk_pdf", mode="bulk_pdf",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="bulk_pdf_zip",
            original_filename="bulk.zip", data=bulk_zip,
            uploaded_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="patient_list_csv",
            original_filename="PatientList.csv", data=pl_csv,
            uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()

    # Worker MUST ignore 'uploaded' jobs so multi-file uploads are never raced
    assert process_next_queued_job() is False
    with staging_conn() as sconn:
        assert get_job(sconn, job["id"])["status"] == "uploaded"

    # Explicitly queue dry-run via API with enable_ai_suggestions=True
    client, csrf = _login_client("dr.workerq@clinic.test")
    r_q = client.post(
        f"/api/jobs/{job['id']}/queue-dry-run",
        json={"enable_ai_suggestions": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_q.status_code == 200
    assert r_q.json()["status"] == "queued_dry_run"
    assert r_q.json()["enable_ai_suggestions"] is True

    # Now worker claims and runs the queued job, honouring persisted enable_ai_suggestions=True
    assert process_next_queued_job() is True
    with staging_conn() as sconn:
        after = get_job(sconn, job["id"])
        assert after["status"] == "awaiting_signoff"
        assert after["enable_ai_suggestions"] is True
        with sconn.cursor() as cur:
            cur.execute("SELECT count(*) AS cnt FROM public.migration_ai_suggestions WHERE job_id = %s", (str(job["id"]),))
            assert cur.fetchone()["cnt"] >= 1


# --- Item 3 & Item 4: accept-failed, resolve-duplicate UI, warning pagination/filtering, sample review & audit details ---


def test_item3_and_4_accept_failed_ui_buttons_warning_pagination_and_sample_review(clean_databases):
    clinic_id, clinician = _seed_clinic_user("ui-ops", "dr.uiops@clinic.test", role="clinic_clinician")
    _, uploader = _seed_clinic_user("ui-ops", "up.uiops@clinic.test", role="clinic_uploader")

    # Build a kit with corrupt patient (failed) + duplicate patient + many warnings
    kit = build_ps_suite_export_kit(include_corrupt_patient=True, include_nkda_conflict=False)
    # Add an intra-job duplicate XML into the ZIP
    zbuf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(kit.cds_zip), "r") as zin, zipfile.ZipFile(zbuf, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr(
            "patients/Dup_Avery_PS-1001-DUP.xml",
            f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>PS-1001-DUP</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Avery</cdsd:FirstName><cdsd:LastName>{PHI_MARKER_NAME}</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1980-05-14</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard><cdsd:Number>{PHI_MARKER_HIN}</cdsd:Number><cdsd:ProvinceCode>ON</cdsd:ProvinceCode></HealthCard>
      <Email>avery.synthetic@example.test</Email>
    </Demographics>
  </PatientRecord>
</OmdCds>""".encode("utf-8"),
        )

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="ui_ops.zip", data=zbuf.getvalue(),
            uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()
        recon = run_dry_run_pipeline(
            sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role
        )
        assert recon["failed_patients"] == 1
        assert recon["blocking_unresolved_warnings"] >= 1

        with sconn.cursor() as cur:
            cur.execute(
                "SELECT id, source_patient_key, parse_status, sample_selected FROM public.migration_patients WHERE job_id = %s",
                (str(job["id"]),),
            )
            pats = cur.fetchall()
            failed_pid = [str(p["id"]) for p in pats if p["parse_status"] == "failed"][0]
            dup_pid = [str(p["id"]) for p in pats if p["source_patient_key"] == "PS-1001-DUP"][0]
            active_sample_pids = [
                str(p["id"])
                for p in pats
                if p["sample_selected"] and p["parse_status"] == "parsed" and str(p["id"]) != dup_pid
            ]
            assert len(active_sample_pids) >= 1

    # Check UI job detail renders Accept Failed, Skip Duplicate, Keep Separate buttons + warning pagination & filtering
    clin_client, clin_csrf = _login_client("dr.uiops@clinic.test")
    r_detail = clin_client.get(f"/ui/jobs/{job['id']}?warning_page=1&warning_page_size=2")
    assert r_detail.status_code == 200
    assert "Accept Failed" in r_detail.text
    assert "Skip Duplicate" in r_detail.text
    assert "Keep Separate" in r_detail.text
    assert "Page 1 of" in r_detail.text
    assert "Next &rarr;" in r_detail.text

    # Page 2 works
    r_page2 = clin_client.get(f"/ui/jobs/{job['id']}?warning_page=2&warning_page_size=2")
    assert r_page2.status_code == 200
    assert "Page 2 of" in r_page2.text
    assert "&larr; Previous" in r_page2.text

    # Severity & category filtering works
    r_block = clin_client.get(f"/ui/jobs/{job['id']}?warning_severity=blocking")
    assert r_block.status_code == 200
    assert "intra_job_duplicate" in r_block.text
    r_cat = clin_client.get(f"/ui/jobs/{job['id']}?warning_category=allergies")
    assert r_cat.status_code == 200
    assert "uncoded_allergy" in r_cat.text

    # 1. Resolve duplicate via API (skip_duplicate)
    r_res_dup = clin_client.post(
        f"/api/jobs/{job['id']}/patients/{dup_pid}/resolve-duplicate",
        json={"action": "skip_duplicate"},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_res_dup.status_code == 200
    assert r_res_dup.json()["skipped_records"] >= 1

    # Sign-off still blocked by failed patient
    r_so_blocked1 = clin_client.post(
        f"/api/jobs/{job['id']}/cutover-signoff",
        json={"acknowledged_scope_limits": recon["scope_gaps"]},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_so_blocked1.status_code == 400
    assert r_so_blocked1.json()["detail"] == "unresolved_failed_patients"

    # 2. Accept failed patient via API -> transitions parse_status to accepted_failed
    r_af = clin_client.post(
        f"/api/jobs/{job['id']}/patients/{failed_pid}/accept-failed",
        json={"reason": "Corrupt source XML verified; chart will be manually re-entered."},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_af.status_code == 200
    assert r_af.json()["parse_status"] == "accepted_failed"
    assert r_af.json()["remaining_failed_patients"] == 0

    # Sign-off STILL blocked until all selected (non-skipped) samples are reviewed by a clinician!
    r_so_blocked2 = clin_client.post(
        f"/api/jobs/{job['id']}/cutover-signoff",
        json={"acknowledged_scope_limits": recon["scope_gaps"]},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_so_blocked2.status_code == 400
    assert r_so_blocked2.json()["detail"] == "unreviewed_sample_charts"

    # Non-clinician attempting to view sample chart MUST receive 403 and MUST NOT set sample_reviewed=true
    up_client, _ = _login_client("up.uiops@clinic.test")
    assert up_client.get(f"/ui/jobs/{job['id']}/patients/{active_sample_pids[0]}").status_code == 403
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute("SELECT sample_reviewed FROM public.migration_patients WHERE id = %s", (active_sample_pids[0],))
            assert cur.fetchone()["sample_reviewed"] is False

    # Clinician viewing each selected sample chart sets sample_reviewed=true
    for pid in active_sample_pids:
        r_view = clin_client.get(f"/ui/jobs/{job['id']}/patients/{pid}")
        assert r_view.status_code == 200
        with staging_conn() as sconn:
            with sconn.cursor() as cur:
                cur.execute("SELECT sample_reviewed FROM public.migration_patients WHERE id = %s", (pid,))
                assert cur.fetchone()["sample_reviewed"] is True

    # Now sign-off AND cutover succeed cleanly!
    r_so_ok = clin_client.post(
        f"/api/jobs/{job['id']}/cutover-signoff",
        json={"acknowledged_scope_limits": recon["scope_gaps"], "notes": "All samples reviewed"},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_so_ok.status_code == 200
    r_cut = clin_client.post(f"/api/jobs/{job['id']}/cutover", headers={"X-CSRF-Token": clin_csrf})
    assert r_cut.status_code == 200
    assert r_cut.json()["reconciled_counts"]["fhir_patients"]["enclave"] == 4

    # Verify audit_logs preserved resolution, skipped_records, warnings_resolved, email_cleared, accepted_failed_count
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT event_type, details FROM public.audit_logs WHERE job_id = %s AND event_type IN ('duplicate_patient_resolved', 'failed_patient_accepted')",
                (str(job["id"]),),
            )
            by_evt = {r["event_type"]: r["details"] for r in cur.fetchall()}

    dup_det = by_evt["duplicate_patient_resolved"]
    assert dup_det["resolution"] == "skip_duplicate"
    assert dup_det["skipped_records"] >= 1
    assert dup_det["warnings_resolved"] >= 1
    assert "email_cleared" in dup_det

    af_det = by_evt["failed_patient_accepted"]
    assert af_det["previous_parse_status"] == "failed"
    assert af_det["new_parse_status"] == "accepted_failed"
    assert af_det["accepted_failed_count"] == 1


# --- Item 5: max_upload_bytes 413 enforcement & HTTP security headers ---


def test_item5_max_upload_bytes_413_and_security_headers(clean_databases, monkeypatch):
    clinic_id, _ = _seed_clinic_user("sec-hdr", "dr.sechdr@clinic.test")
    client, csrf = _login_client("dr.sechdr@clinic.test")

    # Verify security headers in local mode
    r_dash = client.get("/")
    assert r_dash.status_code == 200
    assert r_dash.headers["x-frame-options"] == "DENY"
    assert r_dash.headers["x-content-type-options"] == "nosniff"
    assert r_dash.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'self'" in r_dash.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in r_dash.headers["content-security-policy"]
    assert "no-store" in r_dash.headers["cache-control"]
    assert "strict-transport-security" not in {k.lower() for k in r_dash.headers.keys()}

    # Verify HSTS when APP_ENV != 'local'
    fake_prod = get_settings().model_copy(update={"app_env": "production"})
    monkeypatch.setattr("app.main.get_settings", lambda: fake_prod)
    r_prod = client.get("/health")
    assert r_prod.headers.get("strict-transport-security") == "max-age=31536000; includeSubDomains"
    monkeypatch.undo()

    # Create job and lower max_upload_bytes to 1024 bytes
    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": clinic_id, "adapter_name": "ps_suite", "mode": "initial"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_job.status_code == 200
    job_id = r_job.json()["id"]

    monkeypatch.setenv("MAX_UPLOAD_BYTES", "1024")
    reset_settings_cache()
    try:
        # 1. Oversized multipart upload -> 413 + scratch file cleaned up
        r_big = client.post(
            f"/api/jobs/{job_id}/upload",
            data={"file_role": "patient_list_csv"},
            files={"file": ("too_big.csv", b"x" * 2048, "text/csv")},
            headers={"X-CSRF-Token": csrf},
        )
        assert r_big.status_code == 413
        assert r_big.json()["detail"] == "payload_too_large"
        scratch_dir = get_job_scratch_dir(job_id)
        assert list(scratch_dir.glob("upload_*")) == []

        # 2. Chunked upload exceeding cumulative max_upload_bytes -> 413
        r_init = client.post(
            f"/api/jobs/{job_id}/uploads/init",
            json={"file_role": "patient_list_csv", "original_filename": "big.csv", "total_chunks": 2},
            headers={"X-CSRF-Token": csrf},
        )
        assert r_init.status_code == 200
        sid = r_init.json()["session_id"]

        r_c0 = client.put(
            f"/api/uploads/{sid}/chunks/0",
            content=b"a" * 600,
            headers={"X-CSRF-Token": csrf},
        )
        assert r_c0.status_code == 200

        r_c1 = client.put(
            f"/api/uploads/{sid}/chunks/1",
            content=b"b" * 600,
            headers={"X-CSRF-Token": csrf},
        )
        assert r_c1.status_code == 413
        assert r_c1.json()["detail"] == "payload_too_large"
        assert list(scratch_dir.glob("chunk_*")) == []

        # 3. SAS prepare exceeding max_upload_bytes -> 413
        r_sas_big = client.post(
            f"/api/jobs/{job_id}/uploads/sas",
            json={"file_role": "patient_list_csv", "original_filename": "big.csv", "expected_size_bytes": 2048},
            headers={"X-CSRF-Token": csrf},
        )
        assert r_sas_big.status_code == 413
    finally:
        reset_settings_cache()


# --- Item 7: Live ClamAV container test on localhost:3310 ---


def test_item7_live_clamav_container_clean_eicar_and_fail_closed(tmp_path):
    scanner = ClamAVMalwareScanner(host="127.0.0.1", port=3310, timeout=15.0)
    assert scanner.ping() is True

    clean_payload = b"%PDF-1.4\nSynthetic clean clinical document\n%%EOF"
    assert scanner.scan_bytes(clean_payload) == (True, None)

    is_clean, reason = scanner.scan_bytes(EICAR_SIGNATURE)
    assert is_clean is False
    assert reason is not None
    assert reason.startswith("malware_detected:")
    assert "EICAR" in reason.upper()

    # Disk streaming scan_file against live clamd
    clean_file = tmp_path / "clean.pdf"
    clean_file.write_bytes(clean_payload)
    assert scanner.scan_file(clean_file) == (True, None)

    eicar_file = tmp_path / "eicar.txt"
    eicar_file.write_bytes(EICAR_SIGNATURE)
    is_clean_f, reason_f = scanner.scan_file(eicar_file)
    assert is_clean_f is False
    assert reason_f is not None and "EICAR" in reason_f.upper()

    # Fail-closed when unreachable
    unreachable = ClamAVMalwareScanner(host="127.0.0.1", port=33999, timeout=1.0)
    assert unreachable.ping() is False
    with pytest.raises(SecurityScanError, match="malware_scanner_unavailable"):
        unreachable.scan_bytes(clean_payload)


# --- Item 8 & Item 9: TRUNCATE audit_logs blocked (even superuser) & least-privilege roles verified ---


def test_item8_and_9_truncate_audit_logs_blocked_and_least_privilege_roles_clean(clean_databases):
    # Item 8: TRUNCATE public.audit_logs raises InsufficientPrivilege on BOTH staging & enclave even as superuser
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("TRUNCATE TABLE public.audit_logs")
        sconn.rollback()

    with enclave_conn() as econn:
        with econn.cursor() as cur:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("TRUNCATE TABLE public.audit_logs")
        econn.rollback()

    # Item 9: migration_app & enclave_app exist, are non-superuser least-privilege roles, and can connect
    with psycopg.connect(
        "postgresql://migration_app:migration_app_local_password@localhost:5433/migration_staging"
    ) as mconn:
        with mconn.cursor() as cur:
            cur.execute(
                "SELECT rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = 'migration_app'"
            )
            rolsuper, rolcreatedb, rolcreaterole = cur.fetchone()
            assert (rolsuper, rolcreatedb, rolcreaterole) == (False, False, False)

    with psycopg.connect(
        "postgresql://enclave_app:enclave_app_local_password@localhost:5434/clinic_enclave"
    ) as econn:
        with econn.cursor() as cur:
            cur.execute(
                "SELECT rolsuper, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = 'enclave_app'"
            )
            rolsuper, rolcreatedb, rolcreaterole = cur.fetchone()
            assert (rolsuper, rolcreatedb, rolcreaterole) == (False, False, False)


# --- Item 10: Clinic-identity mismatch preflight failure ---


def test_item10_clinic_identity_mismatch_blocks_cutover_preflight(clean_databases):
    clinic_a_id, clin_a = _seed_clinic_user("clinic-a", "dr.a@clinic.test", enclave_id="enclave-a")
    clinic_b_id, clin_b = _seed_clinic_user("clinic-b", "dr.b@clinic.test", enclave_id="enclave-b")
    kit = build_ps_suite_export_kit()

    with staging_conn() as sconn, enclave_conn() as econn:
        # Stage & approve Clinic B's job BEFORE enclave is bound to Clinic A (so we also test Stage 5 cutover preflight)
        job_b = create_job(
            sconn, clinic_id=clinic_b_id, adapter_name="ps_suite", mode="initial",
            created_by=clin_b.id, actor_role=clin_b.role,
        )
        # Hold the advisory lock on job_b so a running background Docker worker container
        # cannot claim and cut over job_b before this test asserts preflight behavior on it.
        assert try_acquire_job_lock(sconn, job_b["id"])
        try:
            store_original_file(
                sconn, job_id=job_b["id"], clinic_id=clinic_b_id, file_role="cds_zip",
                original_filename="b.zip", data=kit.cds_zip,
                uploaded_by=clin_b.id, actor_role=clin_b.role,
            )
            sconn.commit()
            recon_b = run_dry_run_pipeline(sconn, econn, job_id=job_b["id"], actor_id=clin_b.id, actor_role=clin_b.role)
            with sconn.cursor() as cur:
                cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job_b["id"]),))
            record_cutover_signoff(sconn, job_id=job_b["id"], user=clin_b, acknowledged_scope_limits=recon_b["scope_gaps"])
            sconn.commit()

            # Clinic A cuts over into this enclave -> binds enclave_clinic_binding to Clinic A
            job_a = create_job(
                sconn, clinic_id=clinic_a_id, adapter_name="ps_suite", mode="initial",
                created_by=clin_a.id, actor_role=clin_a.role,
            )
            assert try_acquire_job_lock(sconn, job_a["id"])
            try:
                store_original_file(
                    sconn, job_id=job_a["id"], clinic_id=clinic_a_id, file_role="cds_zip",
                    original_filename="a.zip", data=kit.cds_zip,
                    uploaded_by=clin_a.id, actor_role=clin_a.role,
                )
                sconn.commit()
                recon_a = run_dry_run_pipeline(sconn, econn, job_id=job_a["id"], actor_id=clin_a.id, actor_role=clin_a.role)
                with sconn.cursor() as cur:
                    cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job_a["id"]),))
                record_cutover_signoff(sconn, job_id=job_a["id"], user=clin_a, acknowledged_scope_limits=recon_a["scope_gaps"])
                sconn.commit()
                execute_cutover(sconn, econn, job_id=job_a["id"], actor_id=clin_a.id, actor_role=clin_a.role)
            finally:
                release_job_lock(sconn, job_a["id"])

            # New Clinic B job attempting dry-run against Clinic A's bound enclave MUST also fail BEFORE querying patients
            job_b_dry = create_job(
                sconn, clinic_id=clinic_b_id, adapter_name="ps_suite", mode="initial",
                created_by=clin_b.id, actor_role=clin_b.role,
            )
            store_original_file(
                sconn, job_id=job_b_dry["id"], clinic_id=clinic_b_id, file_role="cds_zip",
                original_filename="b_dry.zip", data=kit.cds_zip,
                uploaded_by=clin_b.id, actor_role=clin_b.role,
            )
            sconn.commit()
            with pytest.raises(PreflightError, match="enclave_clinic_identity_mismatch"):
                run_dry_run_pipeline(sconn, econn, job_id=job_b_dry["id"], actor_id=clin_b.id, actor_role=clin_b.role)

            # Already-approved Clinic B job trying to cut over to Clinic A's enclave MUST fail preflight
            with pytest.raises(PreflightError, match="enclave_clinic_identity_mismatch"):
                execute_cutover(sconn, econn, job_id=job_b["id"], actor_id=clin_b.id, actor_role=clin_b.role)

            # Even if enclave_clinic_binding were empty, cross-check via fhir_patients.migration_job_id STILL blocks!
            with econn.cursor() as ecur:
                ecur.execute("DELETE FROM public.enclave_clinic_binding")
            econn.commit()
            with pytest.raises(PreflightError, match="enclave_clinic_identity_mismatch"):
                execute_cutover(sconn, econn, job_id=job_b["id"], actor_id=clin_b.id, actor_role=clin_b.role)
        finally:
            release_job_lock(sconn, job_b["id"])


# --- Item 11: Direct-to-Blob SAS upload endpoint against live local Azurite ---


def test_item11_direct_to_blob_sas_upload_against_azurite(clean_databases):
    clinic_id, _ = _seed_clinic_user("sas-clinic", "dr.sas@clinic.test")
    client, csrf = _login_client("dr.sas@clinic.test")
    kit = build_ps_suite_export_kit()

    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": clinic_id, "adapter_name": "ps_suite", "mode": "initial"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_job.status_code == 200
    job_id = r_job.json()["id"]

    # 1. Request short-lived SAS URL
    r_sas = client.post(
        f"/api/jobs/{job_id}/uploads/sas",
        json={
            "file_role": "cds_zip",
            "original_filename": "direct_export.zip",
            "expected_size_bytes": len(kit.cds_zip),
            "ttl_minutes": 15,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert r_sas.status_code == 200, r_sas.text
    sas_data = r_sas.json()
    assert sas_data["method"] == "PUT"
    assert "sig=" in sas_data["upload_url"]
    session_id = sas_data["session_id"]

    # 2. Client PUTs bytes directly to Azurite using the SAS URL
    put_res = httpx.put(
        sas_data["upload_url"],
        content=kit.cds_zip,
        headers=sas_data["required_headers"],
        timeout=30.0,
    )
    assert put_res.status_code in (201, 200), put_res.text

    # 3. Finalize SAS upload -> computes SHA-256 via disk stream & registers migration_files
    r_done = client.post(
        f"/api/jobs/{job_id}/uploads/sas/{session_id}/complete",
        headers={"X-CSRF-Token": csrf},
    )
    assert r_done.status_code == 200, r_done.text
    done_data = r_done.json()
    assert done_data["size_bytes"] == len(kit.cds_zip)
    assert done_data["sha256"] == hashlib.sha256(kit.cds_zip).hexdigest()

    # 4. Run dry-run on the SAS-uploaded ZIP -> succeeds and leaves zero scratch files
    r_dr = client.post(f"/api/jobs/{job_id}/dry-run", headers={"X-CSRF-Token": csrf})
    assert r_dr.status_code == 200, r_dr.text
    assert r_dr.json()["parsed_patients"] == kit.patient_count
    assert not get_job_scratch_dir(job_id).exists() or list(get_job_scratch_dir(job_id).iterdir()) == []


# --- Item 12: Brute-force lockout, failed-login audit log, idle timeout, and password policy ---


def test_item12_login_lockout_failed_audit_idle_timeout_and_password_policy(clean_databases, monkeypatch):
    # Password policy enforced on user creation
    with staging_conn() as sconn:
        with pytest.raises(PasswordPolicyError):
            create_clinic_and_user(
                sconn,
                clinic_slug="weak-pw",
                clinic_name="Weak PW Clinic",
                enclave_identifier="enclave-weak",
                user_email="weak@clinic.test",
                user_full_name="Weak User",
                role="clinic_clinician",
                password="weak",
            )
        sconn.rollback()

    _seed_clinic_user("auth-hard", "dr.authhard@clinic.test", password="StrongPass123!")
    monkeypatch.setenv("MAX_FAILED_LOGIN_ATTEMPTS", "3")
    monkeypatch.setenv("LOGIN_LOCKOUT_SECONDS", "120")
    monkeypatch.setenv("SESSION_IDLE_TIMEOUT_SECONDS", "60")
    reset_settings_cache()
    reset_login_rate_limiter()

    try:
        client = TestClient(app)

        # 3 failed logins -> 401 each, 3rd sets locked_until in DB
        for i in range(3):
            r = client.post(
                "/api/auth/login",
                json={"email": "dr.authhard@clinic.test", "password": f"WrongPass{i}!!"},
            )
            assert r.status_code == 401

        # 4th attempt (even with correct password!) -> 429 account_locked with Retry-After
        r_locked = client.post(
            "/api/auth/login",
            json={"email": "dr.authhard@clinic.test", "password": "StrongPass123!"},
        )
        assert r_locked.status_code == 429
        assert r_locked.json()["detail"] == "account_locked"
        assert int(r_locked.headers.get("retry-after", "0")) >= 1

        # Verify failed-login audit_logs written and strictly PHI-free
        with staging_conn() as sconn:
            with sconn.cursor() as cur:
                cur.execute(
                    """
                    SELECT action, details FROM public.audit_logs
                    WHERE event_type = 'user_login_failed'
                    ORDER BY id DESC LIMIT 4
                    """
                )
                rows = cur.fetchall()
                assert len(rows) >= 4
                actions = {r["action"] for r in rows}
                assert "login_failed" in actions
                assert "login_locked" in actions
                for r in rows:
                    assert "WrongPass" not in str(r["details"])
                    assert "dr.authhard" not in str(r["details"])

                # Unlock account to test idle session timeout
                cur.execute(
                    "UPDATE public.migration_users SET failed_login_attempts = 0, locked_until = NULL WHERE email = 'dr.authhard@clinic.test'"
                )
            sconn.commit()
        reset_login_rate_limiter()

        # Login succeeds now
        r_ok = client.post(
            "/api/auth/login",
            json={"email": "dr.authhard@clinic.test", "password": "StrongPass123!"},
        )
        assert r_ok.status_code == 200
        assert client.get("/api/jobs").status_code == 200

        # Backdate session last_activity_at beyond SESSION_IDLE_TIMEOUT_SECONDS (60s)
        with staging_conn() as sconn:
            with sconn.cursor() as cur:
                cur.execute(
                    "UPDATE public.migration_sessions SET last_activity_at = %s",
                    (datetime.now(timezone.utc) - timedelta(seconds=120),),
                )
            sconn.commit()

        r_idle = client.get("/api/jobs")
        assert r_idle.status_code == 401
        assert r_idle.json()["detail"] == "session_idle_timeout"
    finally:
        reset_settings_cache()
        reset_login_rate_limiter()


# --- Item 13: Alembic check, /ready probe (200 healthy & 503 degraded), worker SIGTERM shutdown ---


def test_item13_alembic_ready_probe_and_worker_sigterm(clean_databases, monkeypatch):
    # 1. Alembic upgrade head + current check
    env = os.environ.copy()
    env["STAGING_DATABASE_URL"] = "postgresql://migration_user:migration_local_password@localhost:5433/migration_staging"
    up = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert up.returncode == 0, up.stderr
    cur_res = subprocess.run(
        [sys.executable, "-m", "alembic", "current"],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert cur_res.returncode == 0, cur_res.stderr
    assert "0004_per_job_staging_key_purge_verification" in cur_res.stdout
    assert "(head)" in cur_res.stdout

    # 2. /ready returns 200 when healthy (including real ClamAV on localhost:3310)
    monkeypatch.setenv("MALWARE_SCANNER_BACKEND", "clamav")
    monkeypatch.setenv("CLAMAV_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMAV_PORT", "3310")
    reset_settings_cache()
    try:
        client = TestClient(app)
        r_ok = client.get("/ready")
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["status"] == "ready"
        assert body["checks"] == {"staging_db": "ok", "blob_storage": "ok", "malware_scanner": "ok"}

        # 3. /ready returns 503 when malware scanner is unreachable (degraded)
        monkeypatch.setenv("CLAMAV_PORT", "33999")
        monkeypatch.setenv("CLAMAV_TIMEOUT_SECONDS", "1.0")
        reset_settings_cache()
        r_deg = client.get("/ready")
        assert r_deg.status_code == 503
        deg_body = r_deg.json()
        assert deg_body["status"] == "degraded"
        assert deg_body["checks"]["malware_scanner"] == "unavailable"
    finally:
        reset_settings_cache()

    # 4. Worker SIGTERM graceful shutdown (real subprocess)
    w_env = os.environ.copy()
    w_env["APP_ENV"] = "local"
    w_env["STAGING_DATABASE_URL"] = "postgresql://migration_app:migration_app_local_password@localhost:5433/migration_staging"
    w_env["ENCLAVE_DATABASE_URL"] = "postgresql://enclave_app:enclave_app_local_password@localhost:5434/clinic_enclave"
    proc = subprocess.Popen(
        [sys.executable, "-m", "app.worker"],
        cwd=str(REPO_ROOT),
        env=w_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        time.sleep(1.0)
        assert proc.poll() is None, "Worker exited prematurely"
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=10)
        combined = out + err
        assert proc.returncode == 0, f"Expected clean exit 0, got {proc.returncode}: {combined}"
        assert "worker_started" in combined
        assert "worker_shutdown_signal" in combined
        assert "worker_stopped" in combined
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()


# --- Local Validation Check 2: Full 6-stage lifecycle strictly as least-privilege migration_app & enclave_app ---


def test_validation_check2_full_six_stage_lifecycle_as_least_privilege_roles(clean_databases, monkeypatch):
    from app.db.session import close_pools

    close_pools()
    monkeypatch.setenv(
        "STAGING_DATABASE_URL",
        "postgresql://migration_app:migration_app_local_password@localhost:5433/migration_staging",
    )
    monkeypatch.setenv(
        "ENCLAVE_DATABASE_URL",
        "postgresql://enclave_app:enclave_app_local_password@localhost:5434/clinic_enclave",
    )
    monkeypatch.setenv("MALWARE_SCANNER_BACKEND", "clamav")
    monkeypatch.setenv("CLAMAV_HOST", "127.0.0.1")
    monkeypatch.setenv("CLAMAV_PORT", "3310")
    reset_settings_cache()

    try:
        kit = build_ps_suite_export_kit()
        with staging_conn() as sconn, enclave_conn() as econn:
            with sconn.cursor() as cur:
                cur.execute("SELECT current_user, rolsuper FROM pg_roles WHERE rolname = current_user")
                s_role = cur.fetchone()
            with econn.cursor() as cur:
                cur.execute("SELECT current_user, rolsuper FROM pg_roles WHERE rolname = current_user")
                e_role = cur.fetchone()
            assert s_role["current_user"] == "migration_app" and s_role["rolsuper"] is False
            assert e_role["current_user"] == "enclave_app" and e_role["rolsuper"] is False

            cid, uid = create_clinic_and_user(
                sconn,
                clinic_slug="lp-check2",
                clinic_name="Least Priv Check 2",
                enclave_identifier="enclave-lp-check2",
                user_email="dr.lp2@clinic.test",
                user_full_name="Dr. LP2",
                role="clinic_clinician",
                password="StrongPass123!",
            )
            clin = AuthenticatedUser(
                id=uid, clinic_id=cid, email="dr.lp2@clinic.test", full_name="Dr. LP2", role="clinic_clinician"
            )
            job = create_job(
                sconn, clinic_id=cid, adapter_name="ps_suite", mode="initial",
                created_by=uid, actor_role=clin.role,
            )
            store_original_file(
                sconn, job_id=job["id"], clinic_id=cid, file_role="cds_zip",
                original_filename="kit.zip", data=kit.cds_zip, uploaded_by=uid, actor_role=clin.role,
            )
            store_original_file(
                sconn, job_id=job["id"], clinic_id=cid, file_role="patient_list_csv",
                original_filename="PatientList.txt", data=kit.patient_list_txt, uploaded_by=uid, actor_role=clin.role,
            )
            store_original_file(
                sconn, job_id=job["id"], clinic_id=cid, file_role="appointments_csv",
                original_filename="Appointments.csv", data=kit.appointments_csv, uploaded_by=uid, actor_role=clin.role,
            )
            store_original_file(
                sconn, job_id=job["id"], clinic_id=cid, file_role="address_book_csv",
                original_filename="AddressBook.csv", data=kit.address_book_csv, uploaded_by=uid, actor_role=clin.role,
            )
            sconn.commit()

            recon = run_dry_run_pipeline(sconn, econn, job_id=job["id"], actor_id=uid, actor_role=clin.role)
            assert recon["parsed_patients"] == kit.patient_count

            with sconn.cursor() as cur:
                cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job["id"]),))
            record_cutover_signoff(sconn, job_id=job["id"], user=clin, acknowledged_scope_limits=recon["scope_gaps"])
            sconn.commit()

            cut = execute_cutover(sconn, econn, job_id=job["id"], actor_id=uid, actor_role=clin.role)
            assert cut["reconciled_counts"]["fhir_patients"]["enclave"] == kit.patient_count

            record_final_acceptance(sconn, job_id=job["id"], user=clin, notes="LP check2 accepted")
            sconn.commit()

            dest = execute_staging_wipe(
                sconn, econn, job_id=job["id"], actor_id=uid, actor_role=clin.role, confirm_key_purged=True
            )
            assert dest["status"] == "deletion_requested"
            assert dest["backup_retention_expired"] is False
            assert dest["blobs_deleted"] >= 4
            assert dest["rows_deleted"] >= 10

            dest_confirmed = confirm_staging_destruction(
                sconn,
                econn,
                job_id=job["id"],
                actor_id=uid,
                actor_role=clin.role,
                confirm_key_purged=True,
                confirm_backup_retention_expired=True,
            )
            assert dest_confirmed["status"] == "destruction_confirmed"
    finally:
        close_pools()
        monkeypatch.undo()
        reset_settings_cache()


# --- Local Validation Check 3: End-to-end cookie + CSRF HTTP/UI workflow ---


def test_validation_check3_e2e_cookie_csrf_http_ui_workflow(clean_databases):
    clinic_id, _ = _seed_clinic_user("e2e-ui-flow", "dr.e2eui@clinic.test")
    client, csrf = _login_client("dr.e2eui@clinic.test")
    saved_cookie = client.cookies.get("migration_session")
    assert saved_cookie

    # Dashboard
    assert client.get("/").status_code == 200

    # Create job (CSRF enforced)
    assert client.post(
        "/api/jobs", json={"clinic_id": clinic_id, "adapter_name": "ps_suite", "mode": "initial"}
    ).status_code == 403
    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": clinic_id, "adapter_name": "ps_suite", "mode": "initial"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_job.status_code == 200
    job_id = r_job.json()["id"]

    # Multipart upload
    kit = build_ps_suite_export_kit()
    r_up = client.post(
        f"/api/jobs/{job_id}/upload",
        data={"file_role": "address_book_csv"},
        files={"file": ("AddressBook.csv", kit.address_book_csv, "text/csv")},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_up.status_code == 200

    # Chunked upload of ZIP containing a duplicate + quarantined DICOM/hostile files
    dcm_bytes = (b"\x00" * 128) + b"DICM" + b"\x02\x00\x00\x00UL\x04\x00\x00\x00\x00\x00"
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr(
            "patients/E2E-1.xml",
            f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>E2E-1</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Avery</cdsd:FirstName><cdsd:LastName>{PHI_MARKER_NAME}</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1980-05-14</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard><cdsd:Number>{PHI_MARKER_HIN}</cdsd:Number><cdsd:ProvinceCode>ON</cdsd:ProvinceCode></HealthCard>
    </Demographics>
    <Reports><ReportID>R-DCM</ReportID><Class>Imaging</Class><SubClass>Raw</SubClass><Format>Binary</Format><FileExtensionAndVersion>dcm</FileExtensionAndVersion><FilePath>raw.dcm</FilePath></Reports>
  </PatientRecord>
</OmdCds>""".encode("utf-8"),
        )
        zf.writestr(
            "patients/E2E-2.xml",
            f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>E2E-2</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Avery</cdsd:FirstName><cdsd:LastName>{PHI_MARKER_NAME}</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1980-05-14</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard><cdsd:Number>{PHI_MARKER_HIN}</cdsd:Number><cdsd:ProvinceCode>ON</cdsd:ProvinceCode></HealthCard>
    </Demographics>
  </PatientRecord>
</OmdCds>""".encode("utf-8"),
        )
        zf.writestr("raw.dcm", dcm_bytes)
    zip_bytes = zbuf.getvalue()
    half = len(zip_bytes) // 2

    r_init = client.post(
        f"/api/jobs/{job_id}/uploads/init",
        json={"file_role": "cds_zip", "original_filename": "e2e_chunked.zip", "total_chunks": 2},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_init.status_code == 200
    sid = r_init.json()["session_id"]
    assert client.put(f"/api/uploads/{sid}/chunks/0", content=zip_bytes[:half], headers={"X-CSRF-Token": csrf}).status_code == 200
    assert client.put(f"/api/uploads/{sid}/chunks/1", content=zip_bytes[half:], headers={"X-CSRF-Token": csrf}).status_code == 200
    r_comp = client.post(f"/api/uploads/{sid}/complete", headers={"X-CSRF-Token": csrf})
    assert r_comp.status_code == 200
    assert r_comp.json()["sha256"] == hashlib.sha256(zip_bytes).hexdigest()

    # Dry-run -> UI detail -> resolve duplicate -> sample chart review -> sign-off -> cutover -> accept -> wipe -> cert -> logout
    r_dr = client.post(f"/api/jobs/{job_id}/dry-run", headers={"X-CSRF-Token": csrf})
    assert r_dr.status_code == 200
    dr = r_dr.json()
    assert dr["parsed_patients"] == 2

    assert client.get(f"/ui/jobs/{job_id}").status_code == 200
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute("SELECT id, source_patient_key, sample_selected FROM public.migration_patients WHERE job_id = %s", (job_id,))
            rows = cur.fetchall()
    dup_id = [str(r["id"]) for r in rows if r["source_patient_key"] == "E2E-2"][0]
    sample_ids = [str(r["id"]) for r in rows if r["sample_selected"] and r["source_patient_key"] != "E2E-2"]

    assert client.post(
        f"/api/jobs/{job_id}/patients/{dup_id}/resolve-duplicate",
        json={"action": "skip_duplicate"},
        headers={"X-CSRF-Token": csrf},
    ).status_code == 200

    for spid in sample_ids:
        assert client.get(f"/ui/jobs/{job_id}/patients/{spid}").status_code == 200

    assert client.post(
        f"/api/jobs/{job_id}/cutover-signoff",
        json={"acknowledged_scope_limits": dr["scope_gaps"]},
        headers={"X-CSRF-Token": csrf},
    ).status_code == 200
    assert client.post(f"/api/jobs/{job_id}/cutover", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert client.post(f"/api/jobs/{job_id}/final-acceptance", json={"notes": "ok"}, headers={"X-CSRF-Token": csrf}).status_code == 200
    # Quarantined DICOM requires explicit clinic disposition confirmation before wipe
    assert client.post(f"/api/jobs/{job_id}/wipe?confirm_key_purged=true", headers={"X-CSRF-Token": csrf}).status_code == 409
    r_wipe = client.post(
        f"/api/jobs/{job_id}/wipe?confirm_key_purged=true&confirm_dicom_disposition=true",
        headers={"X-CSRF-Token": csrf},
    )
    assert r_wipe.status_code == 200 and r_wipe.json()["status"] == "deletion_requested"
    assert r_wipe.json()["backup_retention_expired"] is False
    r_conf = client.post(
        f"/api/jobs/{job_id}/confirm-destruction",
        json={"confirm_key_purged": True, "confirm_backup_retention_expired": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_conf.status_code == 200 and r_conf.json()["status"] == "destruction_confirmed"
    r_cert = client.get(f"/api/jobs/{job_id}/certificate.pdf")
    assert r_cert.status_code == 200 and r_cert.content.startswith(b"%PDF")

    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    replay = TestClient(app)
    replay.cookies.set("migration_session", saved_cookie)
    assert replay.get("/api/jobs").status_code == 401

