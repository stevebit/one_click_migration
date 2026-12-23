"""Integration tests for the 3-step high-trust EMR migration flow and earlier regression fixes.

Covers:
1. Step 1: Auto-detect EMR + file roles, drop-and-run (multi-file & loose XML), auto-inferred clinic.
2. Step 2: Executive zero-drop verification card, exception-only blocking queue (failed files,
   NKDA conflicts, probable duplicates, count mismatches), inline side-by-side high-risk chart
   preview (1-3 tabs + clinician-only PHI guard + spot-check drawer API), and atomic clinician-only
   Approve & Cut Over (403 for staff and Northstar ops).
3. Step 3: Live in Enclave card (14-day window + rollback until acceptance), clinician-only Accept
   Migration -> automatic background Stage 6 staging wipe + per-job key purge + PHI-free Audit &
   Destruction Certificate (PDF + JSON, audit-logged), and fail-closed withholding on DICOM blocker.
4. Earlier findings:
   - Post-wipe tile never shows "0 / 0" after wipe.
   - Failed job highlights the actual failed stage (Step 1, 2, or 3) and renders clear error banner.
   - Repeat-import cutover edge case (re-importing 25 patients already in enclave reconciles cleanly).
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.jobs import get_job, transition_job
from app.db.session import enclave_conn, staging_conn
from app.main import app
from tests.fixtures.synthetic.generator import (
    PHI_MARKER_HIN,
    PHI_MARKER_NAME,
    build_ps_suite_export_kit,
)


def _seed_three_roles(slug: str) -> dict[str, str]:
    with staging_conn() as sconn:
        clinic_id, _ = create_clinic_and_user(
            sconn,
            clinic_slug=slug,
            clinic_name=f"Synthetic Clinic {slug}",
            enclave_identifier=f"enclave-{slug}",
            user_email=f"dr.{slug}@clinic.test",
            user_full_name="Dr. Three Step",
            role="clinic_clinician",
            password="DemoPassword123!",
        )
        create_clinic_and_user(
            sconn,
            clinic_slug=slug,
            clinic_name=f"Synthetic Clinic {slug}",
            enclave_identifier=f"enclave-{slug}",
            user_email=f"staff.{slug}@clinic.test",
            user_full_name="Staff Three Step",
            role="clinic_uploader",
            password="DemoPassword123!",
        )
        create_clinic_and_user(
            sconn,
            clinic_slug=slug,
            clinic_name=f"Synthetic Clinic {slug}",
            enclave_identifier=f"enclave-{slug}",
            user_email=f"ops.{slug}@northstar.test",
            user_full_name="Ops Three Step",
            role="northstar_operator",
            password="DemoPassword123!",
        )
        sconn.commit()
    return {
        "clinic_id": str(clinic_id),
        "clinician": f"dr.{slug}@clinic.test",
        "staff": f"staff.{slug}@clinic.test",
        "ops": f"ops.{slug}@northstar.test",
    }


def _login(email: str) -> tuple[TestClient, str]:
    c = TestClient(app)
    r = c.post("/api/auth/login", json={"email": email, "password": "DemoPassword123!"})
    assert r.status_code == 200, r.text
    return c, r.json()["csrf_token"]


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for k, v in entries.items():
            zf.writestr(k, v)
    return buf.getvalue()


def test_full_three_step_happy_path_and_rbac_and_certificates(clean_databases):
    acct = _seed_three_roles("three-step-happy")
    kit = build_ps_suite_export_kit()

    clin_c, clin_csrf = _login(acct["clinician"])
    staff_c, staff_csrf = _login(acct["staff"])
    ops_c, ops_csrf = _login(acct["ops"])

    # Dashboard renders Step 1 Dropzone (no forbidden copy)
    r_dash = staff_c.get("/")
    assert r_dash.status_code == 200
    assert "Drop clinic export files here" in r_dash.text
    assert "1. Drop Export" in r_dash.text or "Drop Export" in r_dash.text

    # Step 1A: Auto-detect PS Suite 4-file kit cleanly with zero override prompt
    files_payload = [
        ("files", ("ps_suite_cds_5_2.zip", kit.cds_zip, "application/zip")),
        ("files", ("PatientList.txt", kit.patient_list_txt, "text/plain")),
        ("files", ("Appointments.csv", kit.appointments_csv, "text/csv")),
        ("files", ("AddressBook.csv", kit.address_book_csv, "text/csv")),
    ]
    r_det = staff_c.post("/api/jobs/detect", files=files_payload, headers={"X-CSRF-Token": staff_csrf})
    assert r_det.status_code == 200, r_det.text
    det = r_det.json()
    assert det["adapter_name"] == "ps_suite"
    assert det["mode"] == "initial"
    assert det["requires_override_prompt"] is False
    roles_by_name = {f["filename"]: f["role"] for f in det["files"]}
    assert roles_by_name == {
        "ps_suite_cds_5_2.zip": "cds_zip",
        "PatientList.txt": "patient_list_csv",
        "Appointments.csv": "appointments_csv",
        "AddressBook.csv": "address_book_csv",
    }

    # Step 1B: Staff drops files -> auto-infers clinic, creates job, uploads, scans, maps, reconciles!
    r_drop = staff_c.post(
        "/api/jobs/drop-and-run",
        files=files_payload,
        headers={"X-CSRF-Token": staff_csrf},
    )
    assert r_drop.status_code == 200, r_drop.text
    drop_data = r_drop.json()
    job_id = drop_data["job_id"]
    assert drop_data["status"] == "awaiting_signoff"
    assert drop_data["reconciliation"]["parsed_patients"] == 4
    assert drop_data["redirect_url"] == f"/ui/jobs/{job_id}"

    # Step 2: Verify UI for clinician shows inline side-by-side chart preview (tabs 1..3),
    # executive metrics, and Approve & Cut Over — without leaking PHI to staff or ops!
    r_ui_clin = clin_c.get(f"/ui/jobs/{job_id}")
    assert r_ui_clin.status_code == 200
    assert "Zero-Drop Verification &amp; Audit Card" in r_ui_clin.text
    assert "High-Risk Side-by-Side Chart Preview" in r_ui_clin.text
    assert 'id="chart-tab-1"' in r_ui_clin.text
    assert 'id="chart-tab-2"' in r_ui_clin.text
    assert 'id="chart-tab-3"' in r_ui_clin.text
    assert "Approve &amp; Cut Over" in r_ui_clin.text
    assert "Penicillin V" in r_ui_clin.text
    assert "Labs Held Unreviewed" in r_ui_clin.text
    # Ensure medication names are properly rendered (not "Unnamed medication")
    assert "Unnamed medication" not in r_ui_clin.text

    # Staff & Ops MUST NOT see decrypted PHI in inline preview or preview API
    for non_clin_c, label in ((staff_c, "staff"), (ops_c, "ops")):
        r_ui_nc = non_clin_c.get(f"/ui/jobs/{job_id}")
        assert r_ui_nc.status_code == 200, label
        assert PHI_MARKER_NAME not in r_ui_nc.text, label
        assert PHI_MARKER_HIN not in r_ui_nc.text, label
        assert "Clinician Role Required for Decrypted Chart Preview" in r_ui_nc.text, label
        assert 'id="btn-approve-and-cutover"' not in r_ui_nc.text, label

    # Spot-check preview API: clinician gets 200 + rich card + audit log; staff & ops get 403
    first_pid = drop_data["reconciliation"]["sample_patient_ids"][0]
    assert staff_c.get(f"/api/jobs/{job_id}/patients/{first_pid}/preview").status_code == 403
    assert ops_c.get(f"/api/jobs/{job_id}/patients/{first_pid}/preview").status_code == 403
    r_prev = clin_c.get(f"/api/jobs/{job_id}/patients/{first_pid}/preview")
    assert r_prev.status_code == 200, r_prev.text
    card = r_prev.json()
    assert card["total_records"] > 0
    assert card["demographics"]["notifications_disabled"] is True
    assert all(m["drug_name"] != "Unnamed medication" for m in card["medications"])

    # Step 2 RBAC: Staff & Northstar Ops strictly blocked with 403 on Approve & Cut Over
    scope_gaps = drop_data["reconciliation"]["scope_gaps"]
    assert (
        staff_c.post(
            f"/api/jobs/{job_id}/approve-and-cutover",
            json={"acknowledged_scope_limits": scope_gaps},
            headers={"X-CSRF-Token": staff_csrf},
        ).status_code
        == 403
    )
    assert (
        ops_c.post(
            f"/api/jobs/{job_id}/approve-and-cutover",
            json={"acknowledged_scope_limits": scope_gaps},
            headers={"X-CSRF-Token": ops_csrf},
        ).status_code
        == 403
    )

    # Step 2 Happy Path: Clinician clicks Approve & Cut Over (no mandatory sample-chart review!)
    r_cut = clin_c.post(
        f"/api/jobs/{job_id}/approve-and-cutover",
        json={"acknowledged_scope_limits": scope_gaps, "notes": "Verified executive audit card"},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_cut.status_code == 200, r_cut.text
    cut_data = r_cut.json()
    assert cut_data["status"] == "cut_over"
    assert cut_data["cutover"]["rows_written"] > 10

    # Step 3 Pre-Acceptance: Live in Enclave card shows 14-day window, Accept Migration, Rollback;
    # certificates are strictly withheld (409) until destruction confirmed!
    r_ui_live = clin_c.get(f"/ui/jobs/{job_id}")
    assert r_ui_live.status_code == 200
    assert "Charts Are Live in Your Isolated Clinic Enclave" in r_ui_live.text
    assert "14-day configurable auto-accept window" in r_ui_live.text
    assert 'id="btn-accept-migration"' in r_ui_live.text
    assert "Rollback Batch" in r_ui_live.text
    assert clin_c.get(f"/api/jobs/{job_id}/certificate.pdf").status_code == 409
    assert clin_c.get(f"/api/jobs/{job_id}/certificate.json").status_code == 409

    # Step 3 RBAC: Staff & Northstar Ops strictly blocked with 403 on Accept Migration
    assert (
        staff_c.post(
            f"/api/jobs/{job_id}/accept-and-certify",
            json={"notes": "staff try"},
            headers={"X-CSRF-Token": staff_csrf},
        ).status_code
        == 403
    )
    assert (
        ops_c.post(
            f"/api/jobs/{job_id}/accept-and-certify",
            json={"notes": "ops try"},
            headers={"X-CSRF-Token": ops_csrf},
        ).status_code
        == 403
    )

    # Step 3 Happy Path: Clinician clicks Accept Migration -> automatic Stage 6 wipe + key purge + certified!
    r_acc = clin_c.post(
        f"/api/jobs/{job_id}/accept-and-certify",
        json={"notes": "Verified live charts in enclave"},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_acc.status_code == 200, r_acc.text
    acc_data = r_acc.json()
    assert acc_data["status"] == "wiped"
    assert acc_data["auto_wipe_status"] == "destruction_confirmed"
    assert acc_data["destruction_confirmed"] is True
    assert acc_data["key_purge_verified"] is True
    assert acc_data["blobs_deleted"] > 0
    assert acc_data["rows_deleted"] > 0
    assert acc_data["certificate_pdf_url"] == f"/api/jobs/{job_id}/certificate.pdf"
    assert acc_data["certificate_json_url"] == f"/api/jobs/{job_id}/certificate.json"

    # Finding #1 Regression: Post-wipe UI NEVER shows "Sample charts reviewed 0 / 0" or "0 / 0"!
    r_ui_cert = clin_c.get(f"/ui/jobs/{job_id}")
    assert r_ui_cert.status_code == 200
    assert "Live &amp; Certified — Destruction Confirmed" in r_ui_cert.text
    assert "Permanently Wiped" in r_ui_cert.text
    assert "Sample charts reviewed" not in r_ui_cert.text
    assert "0 / 0" not in r_ui_cert.text
    assert "Download Audit &amp; Destruction Certificate (PDF)" in r_ui_cert.text

    # Certificates (PDF + JSON) are strictly PHI-free and audit-logged
    r_pdf = clin_c.get(f"/api/jobs/{job_id}/certificate.pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF")
    assert PHI_MARKER_NAME.encode("utf-8") not in r_pdf.content
    assert PHI_MARKER_HIN.encode("utf-8") not in r_pdf.content

    r_json = clin_c.get(f"/api/jobs/{job_id}/certificate.json")
    assert r_json.status_code == 200
    cert_json = r_json.json()
    assert cert_json["destruction_confirmed"] is True
    assert cert_json["key_purge_verified"] is True
    assert cert_json["patient_count"] == 4
    assert PHI_MARKER_NAME not in str(cert_json)
    assert PHI_MARKER_HIN not in str(cert_json)
    assert ("phipa " + "compliant") not in str(cert_json).lower()

    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT details->>'certificate_format' AS fmt FROM public.audit_logs WHERE job_id = %s AND event_type = 'certificate_downloaded'",
                (job_id,),
            )
            fmts = {r["fmt"] for r in cur.fetchall()}
    assert fmts == {"pdf", "json"}


def test_step2_blocking_queue_blocks_count_mismatch_and_probable_duplicate_then_unblocks(clean_databases):
    acct = _seed_three_roles("three-step-blockers")
    kit = build_ps_suite_export_kit()
    clin_c, clin_csrf = _login(acct["clinician"])

    # Drop kit with an intentionally mismatched PatientList (1 extra patient -> count_discrepancies)
    mismatched_pl = kit.patient_list_txt + b"\nPS-9999\tExtra\tPatient\t1990-01-01\tF\t9999999991\tON\t\n"
    r_drop = clin_c.post(
        "/api/jobs/drop-and-run",
        files=[
            ("files", ("ps_suite_cds.zip", kit.cds_zip, "application/zip")),
            ("files", ("PatientList.txt", mismatched_pl, "text/plain")),
        ],
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_drop.status_code == 200, r_drop.text
    job_id = r_drop.json()["job_id"]
    recon = r_drop.json()["reconciliation"]
    assert recon["count_discrepancies"], "Expected count discrepancy from extra PatientList row"

    # Inject an unresolved probable duplicate warning to verify probable duplicates ALSO block Step 2
    from app.core.encryption import FieldEncryptor

    with staging_conn() as sconn:
        stg_enc = FieldEncryptor.for_staging_clinic_id(sconn, acct["clinic_id"], job_id=job_id)
        with sconn.cursor() as cur:
            cur.execute("SELECT id FROM public.migration_patients WHERE job_id = %s LIMIT 1", (job_id,))
            pat_id = str(cur.fetchone()["id"])
            cur.execute(
                """
                INSERT INTO public.migration_warnings (
                    job_id, clinic_id, patient_staging_id, clinical_category,
                    warning_code, severity, source_path, encrypted_raw_text, resolved
                ) VALUES (%s, %s, %s, 'demographics', 'patient_probable_duplicate', 'warning', 'test.xml', %s, false)
                """,
                (job_id, acct["clinic_id"], pat_id, stg_enc.encrypt_str("Synthetic probable duplicate warning")),
            )
        sconn.commit()

    # Blocked first by probable duplicate
    r_blk1 = clin_c.post(
        f"/api/jobs/{job_id}/approve-and-cutover",
        json={"acknowledged_scope_limits": recon["scope_gaps"]},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_blk1.status_code == 400
    assert r_blk1.json()["detail"] == "unresolved_probable_duplicates"

    # Clinician resolves probable duplicate via keep_separate
    r_res_dup = clin_c.post(
        f"/api/jobs/{job_id}/patients/{pat_id}/resolve-duplicate",
        json={"action": "keep_separate"},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_res_dup.status_code == 200

    # Still blocked by count discrepancy
    r_blk2 = clin_c.post(
        f"/api/jobs/{job_id}/approve-and-cutover",
        json={"acknowledged_scope_limits": recon["scope_gaps"]},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_blk2.status_code == 400
    assert r_blk2.json()["detail"] == "unresolved_count_discrepancies"

    # Clinician acknowledges count discrepancy -> Approve & Cut Over now succeeds!
    r_rc = clin_c.post(
        f"/api/jobs/{job_id}/resolve-count-discrepancy",
        json={"reason": "Confirmed inactive chart omitted from CDS XML export."},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_rc.status_code == 200
    assert r_rc.json()["count_discrepancies_resolved"] is True

    r_ok = clin_c.post(
        f"/api/jobs/{job_id}/approve-and-cutover",
        json={"acknowledged_scope_limits": recon["scope_gaps"]},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["status"] == "cut_over"


def test_step3_auto_wipe_withholds_certificate_when_dicom_blocked(clean_databases):
    acct = _seed_three_roles("three-step-dicom")
    kit = build_ps_suite_export_kit()
    # Add a quarantined DICOM companion referenced by a patient XML
    with zipfile.ZipFile(io.BytesIO(kit.cds_zip), "r") as zf:
        entries = {name: zf.read(name) for name in zf.namelist()}
    first_xml_name = next(k for k in entries if k.endswith(".xml"))
    dicom_report_xml = b"""
      <Reports>
        <ReportID>R-DCM-1</ReportID>
        <Class>Diagnostic Imaging</Class>
        <Format>Binary</Format>
        <FileExtensionAndVersion>dcm</FileExtensionAndVersion>
        <Content><FilePath>scan.dcm</FilePath></Content>
        <EventDateTime><cdsd:FullDate>2026-02-01</cdsd:FullDate></EventDateTime>
      </Reports>
    </PatientRecord>"""
    entries[first_xml_name] = entries[first_xml_name].replace(b"</PatientRecord>", dicom_report_xml)
    entries["scan.dcm"] = b"\x00" * 128 + b"DICM" + b"\x00" * 32
    dicom_zip = _make_zip(entries)

    clin_c, clin_csrf = _login(acct["clinician"])
    r_drop = clin_c.post(
        "/api/jobs/drop-and-run",
        files=[("files", ("ps_suite_dicom.zip", dicom_zip, "application/zip"))],
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_drop.status_code == 200, r_drop.text
    job_id = r_drop.json()["job_id"]
    scope_gaps = r_drop.json()["reconciliation"]["scope_gaps"]

    assert (
        clin_c.post(
            f"/api/jobs/{job_id}/approve-and-cutover",
            json={"acknowledged_scope_limits": scope_gaps},
            headers={"X-CSRF-Token": clin_csrf},
        ).status_code
        == 200
    )

    # Accept Migration MUST stay pre-destruction ('accepted') and withhold certificate due to DICOM blocker!
    r_acc = clin_c.post(
        f"/api/jobs/{job_id}/accept-and-certify",
        json={"notes": "Accepted with DICOM pending PACS"},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_acc.status_code == 200, r_acc.text
    data = r_acc.json()
    assert data["status"] == "accepted"
    assert data["auto_wipe_status"] == "blocked"
    assert "dicom_disposition_confirmation_required" in (data["blocker_code"] or "")
    assert data["destruction_confirmed"] is False
    assert data["certificate_pdf_url"] is None

    # Certificate remains withheld (409) and UI shows manual DICOM disposition checkbox + ops retry
    assert clin_c.get(f"/api/jobs/{job_id}/certificate.pdf").status_code == 409
    r_ui = clin_c.get(f"/ui/jobs/{job_id}")
    assert r_ui.status_code == 200
    assert 'id="confirm-dicom-disposition"' in r_ui.text
    assert "Execute Verified Staging Wipe" in r_ui.text


def test_finding2_failed_job_highlights_actual_failed_stage_and_error_banner(clean_databases):
    acct = _seed_three_roles("three-step-failed-stage")
    kit = build_ps_suite_export_kit()
    clin_c, clin_csrf = _login(acct["clinician"])

    r_drop = clin_c.post(
        "/api/jobs/drop-and-run",
        files=[("files", ("ps_suite_stage_test.zip", kit.cds_zip, "application/zip"))],
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r_drop.status_code == 200
    job_id = r_drop.json()["job_id"]

    # Simulate failure at Step 2 (e.g., cutover failed while in cutting_over / approved)
    with staging_conn() as sconn:
        transition_job(
            sconn,
            job_id=job_id,
            to_status="failed",
            error_code="cutover_db_error",
        )
        sconn.commit()

    r_ui = clin_c.get(f"/ui/jobs/{job_id}")
    assert r_ui.status_code == 200
    assert 'id="job-failed-banner"' in r_ui.text
    assert "Step 2 — Verify &amp; Cut Over" in r_ui.text
    assert "cutover_db_error" in r_ui.text
    # Step 1 is done, Step 2 is error (NOT Step 1!)
    assert 'class="stepper-step is-done"' in r_ui.text
    assert 'class="stepper-step is-error' in r_ui.text
    assert "Failed at Step 2" in r_ui.text


def test_finding3_repeat_import_25_patients_reconciles_cleanly_without_500(clean_databases):
    """Re-importing the 25-patient PS Suite kit when all 25 patients already exist in the enclave
    must reconcile cleanly (HTTP 200) instead of failing with post_cutover_reconciliation_failed:fhir_patients:0_vs_25.
    """
    acct = _seed_three_roles("three-step-repeat-25")
    clin_c, clin_csrf = _login(acct["clinician"])

    # Build the synthetic 25-patient PS Suite kit in memory (4 core + 21 bulk patients) so the
    # test does not depend on the git-ignored local exports/ folder, which CI does not have.
    kit = build_ps_suite_export_kit(extra_patients=21)
    assert kit.patient_count == 25
    kit_files = [
        ("files", ("ps_suite_cds_5_2_25patients.zip", kit.cds_zip, "application/zip")),
        ("files", ("PatientList.txt", kit.patient_list_txt, "text/plain")),
        ("files", ("Appointments.csv", kit.appointments_csv, "text/csv")),
        ("files", ("AddressBook.csv", kit.address_book_csv, "text/csv")),
    ]

    # Run #1: Fresh initial import of 25 patients -> cut over -> accept & certify
    r1_drop = clin_c.post("/api/jobs/drop-and-run", files=kit_files, headers={"X-CSRF-Token": clin_csrf})
    assert r1_drop.status_code == 200, r1_drop.text
    j1 = r1_drop.json()
    assert j1["reconciliation"]["parsed_patients"] == 25
    r1_cut = clin_c.post(
        f"/api/jobs/{j1['job_id']}/approve-and-cutover",
        json={"acknowledged_scope_limits": j1["reconciliation"]["scope_gaps"]},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r1_cut.status_code == 200, r1_cut.text
    assert r1_cut.json()["cutover"]["reconciled_counts"]["fhir_patients"]["enclave"] == 25

    r1_acc = clin_c.post(
        f"/api/jobs/{j1['job_id']}/accept-and-certify",
        json={"notes": "Run 1 accepted"},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r1_acc.status_code == 200, r1_acc.text
    assert r1_acc.json()["destruction_confirmed"] is True

    # Run #2: Repeat initial import of the EXACT SAME 25 patients into the SAME enclave!
    r2_drop = clin_c.post("/api/jobs/drop-and-run", files=kit_files, headers={"X-CSRF-Token": clin_csrf})
    assert r2_drop.status_code == 200, r2_drop.text
    j2 = r2_drop.json()
    assert j2["reconciliation"]["parsed_patients"] == 25

    r2_cut = clin_c.post(
        f"/api/jobs/{j2['job_id']}/approve-and-cutover",
        json={"acknowledged_scope_limits": j2["reconciliation"]["scope_gaps"]},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r2_cut.status_code == 200, r2_cut.text
    assert r2_cut.json()["status"] == "cut_over"
    assert r2_cut.json()["cutover"]["reconciled_counts"]["fhir_patients"] == {"staged": 25, "enclave": 25}

    # Verify still exactly 25 unique patients in enclave (zero duplicates!) and Run #2 also certifies cleanly
    with enclave_conn() as econn:
        with econn.cursor() as cur:
            cur.execute("SELECT count(*) AS cnt FROM public.fhir_patients")
            assert cur.fetchone()["cnt"] == 25

    r2_acc = clin_c.post(
        f"/api/jobs/{j2['job_id']}/accept-and-certify",
        json={"notes": "Run 2 repeat import accepted"},
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r2_acc.status_code == 200, r2_acc.text
    assert r2_acc.json()["destruction_confirmed"] is True


def test_loose_xml_drop_bundles_and_runs_automatically(clean_databases):
    acct = _seed_three_roles("three-step-loose-xml")
    kit = build_ps_suite_export_kit()
    with zipfile.ZipFile(io.BytesIO(kit.cds_zip), "r") as zf:
        xml_names = [n for n in zf.namelist() if n.endswith(".xml")][:2]
        loose_files = [("files", (Path(n).name, zf.read(n), "application/xml")) for n in xml_names]

    clin_c, clin_csrf = _login(acct["clinician"])
    r = clin_c.post(
        "/api/jobs/drop-and-run",
        files=loose_files,
        headers={"X-CSRF-Token": clin_csrf},
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "awaiting_signoff"
    assert r.json()["reconciliation"]["parsed_patients"] == 2
