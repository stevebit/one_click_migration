"""Regression tests for all P0, P1, and polish fixes from /tmp/ui_test_grok/REPORT.md."""

from __future__ import annotations

import io
import zipfile
from uuid import uuid4

from fastapi.testclient import TestClient

from app.core.auth import AuthenticatedUser, hash_password
from app.core.encryption import FieldEncryptor
from app.core.jobs import create_job, get_job, queue_dry_run
from app.core.pipeline import run_dry_run_pipeline
from app.core.secrets import reset_secret_provider_cache
from app.core.upload import store_original_file
from app.core.validator import mark_sample_chart_reviewed, record_cutover_signoff
from app.db.session import enclave_conn, staging_conn
from app.main import (
    UNREADABLE_WARNING_PLACEHOLDER,
    _format_ai_suggestion_fields,
    _format_confidence_display,
    app,
)
from app.worker import process_next_queued_job
from tests.fixtures.synthetic.generator import build_ps_suite_export_kit


def _seed_users(slug: str) -> tuple[str, AuthenticatedUser, AuthenticatedUser]:
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO public.migration_clinics (slug, name, enclave_identifier)
                VALUES (%s, %s, %s)
                RETURNING id
                """,
                (slug, f"Clinic {slug}", slug),
            )
            clinic_id = str(cur.fetchone()["id"])
            pw_hash = hash_password("Password123!")
            cur.execute(
                """
                INSERT INTO public.migration_users (clinic_id, email, full_name, role, password_hash)
                VALUES (%s, %s, 'Dr. Fix Test', 'clinic_clinician', %s)
                RETURNING id, clinic_id, email, full_name, role
                """,
                (clinic_id, f"dr.{slug}@clinic.test", pw_hash),
            )
            clin = AuthenticatedUser(**dict(cur.fetchone()))
            cur.execute(
                """
                INSERT INTO public.migration_users (clinic_id, email, full_name, role, password_hash)
                VALUES (%s, %s, 'Staff Fix Test', 'clinic_uploader', %s)
                RETURNING id, clinic_id, email, full_name, role
                """,
                (clinic_id, f"staff.{slug}@clinic.test", pw_hash),
            )
            staff = AuthenticatedUser(**dict(cur.fetchone()))
        sconn.commit()
    return clinic_id, clin, staff


def _login(email: str) -> tuple[TestClient, str]:
    client = TestClient(app)
    r = client.post("/api/auth/login", json={"email": email, "password": "Password123!"})
    assert r.status_code == 200, r.text
    return client, r.json()["csrf_token"]


def _make_valid_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_p0_1_worker_written_warning_decrypts_across_processes_and_corrupt_warning_never_500s(clean_databases):
    clinic_id, clin, _ = _seed_users("p0-chr-decrypt")
    kit = build_ps_suite_export_kit()

    with staging_conn() as sconn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="telus_chr",
            mode="initial",
            created_by=clin.id,
            actor_role=clin.role,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="telus_chr_test.zip",
            data=kit.cds_zip,
            uploaded_by=clin.id,
            actor_role=clin.role,
        )
        queue_dry_run(sconn, job_id=job["id"], actor_id=clin.id, actor_role=clin.role)
        sconn.commit()
        job_id = str(job["id"])

    # Run worker dry-run (populates worker's LocalEnvSecretProvider cache)
    assert process_next_queued_job() is True

    # Simulate separate web process with fresh, empty LocalEnvSecretProvider in-memory cache
    reset_secret_provider_cache()

    client, _ = _login(clin.email)
    resp = client.get(f"/ui/jobs/{job_id}")
    assert resp.status_code == 200, resp.text
    assert "awaiting_signoff" in resp.text
    assert UNREADABLE_WARNING_PLACEHOLDER not in resp.text

    # Now inject a genuinely corrupted ciphertext warning and verify /ui/jobs/{id} still returns 200
    wrong_enc = FieldEncryptor(key_material="X" * 32, blind_key_material="Y" * 32)
    bad_ct = wrong_enc.encrypt_str("corrupted-ciphertext-test")
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO public.migration_warnings (
                    job_id, clinic_id, clinical_category, warning_code,
                    severity, source_path, encrypted_raw_text, resolved
                ) VALUES (%s, %s, 'allergies', 'corrupt_warning_test', 'warning', 'test.xml', %s, false)
                """,
                (job_id, clinic_id, bad_ct),
            )
        sconn.commit()

    resp2 = client.get(f"/ui/jobs/{job_id}?warning_severity=warning")
    assert resp2.status_code == 200, resp2.text
    assert UNREADABLE_WARNING_PLACEHOLDER in resp2.text


def test_p0_2_worker_does_not_auto_cutover_approved_job_until_explicitly_requested(clean_databases):
    clinic_id, clin, _ = _seed_users("p0-cutover-gate")
    kit = build_ps_suite_export_kit()

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clin.id,
            actor_role=clin.role,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="ps.zip",
            data=kit.cds_zip,
            uploaded_by=clin.id,
            actor_role=clin.role,
        )
        sconn.commit()
        recon = run_dry_run_pipeline(
            sconn, econn, job_id=job["id"], actor_id=clin.id, actor_role=clin.role
        )
        with sconn.cursor() as cur:
            cur.execute(
                "UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s",
                (str(job["id"]),),
            )
            cur.execute(
                "UPDATE public.migration_warnings SET resolved = true WHERE job_id = %s AND severity = 'blocking'",
                (str(job["id"]),),
            )
        record_cutover_signoff(
            sconn,
            job_id=job["id"],
            user=clin,
            acknowledged_scope_limits=recon["scope_gaps"],
        )
        sconn.commit()
        job_id = str(job["id"])

    # Sign-Off 1 left job in 'approved' with cutover_requested=False -> worker MUST NOT claim it!
    assert process_next_queued_job() is False
    with staging_conn() as sconn:
        j = get_job(sconn, job_id)
        assert j["status"] == "approved"
        assert j["cutover_requested"] is False

    # Explicit user request via API (?background=true) sets cutover_requested=True
    client, csrf = _login(clin.email)
    r_req = client.post(
        f"/api/jobs/{job_id}/cutover?background=true",
        headers={"X-CSRF-Token": csrf},
    )
    assert r_req.status_code == 200, r_req.text
    assert r_req.json()["cutover_requested"] is True
    assert r_req.json()["status"] == "approved"

    # Now worker claims and executes cutover to cut_over!
    assert process_next_queued_job() is True
    with staging_conn() as sconn:
        j_after = get_job(sconn, job_id)
        assert j_after["status"] == "cut_over"
        assert j_after["cutover_requested"] is False


def test_p1_3_upload_validation_and_ps_suite_checklist_next_role(clean_databases):
    clinic_id, clin, _ = _seed_users("p1-upload-ux")
    client, csrf = _login(clin.email)

    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": clinic_id, "adapter_name": "ps_suite", "mode": "initial"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_job.status_code == 200
    job_id = r_job.json()["id"]

    # Initial page shows checklist, selects cds_zip, and hides certificate link on uploaded status
    r_page0 = client.get(f"/ui/jobs/{job_id}")
    assert r_page0.status_code == 200
    assert '<option value="cds_zip" selected>' in r_page0.text
    assert "Completion Certificate PDF" not in r_page0.text

    # 1. Wrong extension for role (.csv uploaded as cds_zip) -> 400 naming the file
    r_wrong = client.post(
        f"/api/jobs/{job_id}/upload",
        data={"file_role": "cds_zip"},
        files={"file": ("Appointments.csv", b"patient_id,date\n1,2025-01-01\n", "text/csv")},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_wrong.status_code == 400
    assert "Appointments.csv" in r_wrong.json()["detail"]

    # 2. Fake ZIP (text renamed to .zip) -> 400 naming the file
    r_fake = client.post(
        f"/api/jobs/{job_id}/upload",
        data={"file_role": "cds_zip"},
        files={"file": ("fake_export.zip", b"not actually a zip archive", "application/zip")},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_fake.status_code == 400
    assert "fake_export.zip" in r_fake.json()["detail"]

    # 3. Disallowed extension (.bin) -> 400 naming the file
    r_bin = client.post(
        f"/api/jobs/{job_id}/upload",
        data={"file_role": "other"},
        files={"file": ("random_payload.bin", b"\x00\x01\x02", "application/octet-stream")},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_bin.status_code == 400
    assert "random_payload.bin" in r_bin.json()["detail"]

    # 4. Valid ZIP succeeds, then duplicate upload of same ZIP -> 409 naming the file
    valid_zip = _make_valid_zip({"sample.xml": b"<OmdCds/>"})
    r_ok = client.post(
        f"/api/jobs/{job_id}/upload",
        data={"file_role": "cds_zip"},
        files={"file": ("ps_suite_cds.zip", valid_zip, "application/zip")},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_ok.status_code == 200

    r_dup = client.post(
        f"/api/jobs/{job_id}/upload",
        data={"file_role": "cds_zip"},
        files={"file": ("ps_suite_cds.zip", valid_zip, "application/zip")},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_dup.status_code == 409
    assert "ps_suite_cds.zip" in r_dup.json()["detail"]

    # After uploading cds_zip, dropdown auto-advances to patient_list_csv & status says "Uploaded — scanned at dry-run"
    r_page1 = client.get(f"/ui/jobs/{job_id}")
    assert r_page1.status_code == 200
    assert '<option value="patient_list_csv" selected>' in r_page1.text
    assert "Uploaded — scanned at dry-run" in r_page1.text


def test_p1_4_and_5_empty_signoff_rejected_and_duplicate_decision_locked(clean_databases):
    clinic_id, clin, _ = _seed_users("p1-signoff-dup")
    kit = build_ps_suite_export_kit()

    # Build a 2-patient ZIP with duplicate HIN/DOB to trigger intra-job duplicate
    with zipfile.ZipFile(io.BytesIO(kit.cds_zip), "r") as zf:
        xml_names = [n for n in zf.namelist() if n.lower().endswith(".xml")]
        first_xml = zf.read(xml_names[0])
    dup_zip = _make_valid_zip({"patient_1.xml": first_xml, "patient_2.xml": first_xml})

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clin.id,
            actor_role=clin.role,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="dup.zip",
            data=dup_zip,
            uploaded_by=clin.id,
            actor_role=clin.role,
        )
        sconn.commit()
        recon = run_dry_run_pipeline(
            sconn, econn, job_id=job["id"], actor_id=clin.id, actor_role=clin.role
        )
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT id, source_patient_key, dedup_status FROM public.migration_patients WHERE job_id = %s ORDER BY source_patient_key",
                (str(job["id"]),),
            )
            pats = cur.fetchall()
            dup_pat = [p for p in pats if p["dedup_status"] != "new"][0]
            for p in pats:
                mark_sample_chart_reviewed(sconn, job_id=job["id"], patient_staging_id=p["id"], user=clin)
        sconn.commit()
        job_id = str(job["id"])
        dup_pid = str(dup_pat["id"])

    client, csrf = _login(clin.email)

    # First duplicate decision succeeds (200)
    r1 = client.post(
        f"/api/jobs/{job_id}/patients/{dup_pid}/resolve-duplicate",
        json={"action": "keep_separate"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r1.status_code == 200, r1.text

    # Second duplicate decision MUST be rejected with 409 and must not overwrite!
    r2 = client.post(
        f"/api/jobs/{job_id}/patients/{dup_pid}/resolve-duplicate",
        json={"action": "skip_duplicate"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r2.status_code == 409, r2.text
    assert r2.json()["detail"] == "duplicate_already_resolved:keep_separate"

    # UI shows locked decision instead of active Skip/Keep buttons
    r_ui = client.get(f"/ui/jobs/{job_id}")
    assert r_ui.status_code == 200
    assert "Locked: Kept Separate" in r_ui.text

    # Clear any remaining non-duplicate blocking warnings so we test scope-acknowledgement validation directly
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "UPDATE public.migration_warnings SET resolved = true WHERE job_id = %s AND severity = 'blocking'",
                (job_id,),
            )
        sconn.commit()

    # Empty acknowledged_scope_limits MUST be rejected (400)
    r_empty = client.post(
        f"/api/jobs/{job_id}/cutover-signoff",
        json={"acknowledged_scope_limits": []},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_empty.status_code == 400
    assert r_empty.json()["detail"] == "scope_acknowledgements_required"

    # Missing required scope gaps MUST be rejected (400)
    r_partial = client.post(
        f"/api/jobs/{job_id}/cutover-signoff",
        json={"acknowledged_scope_limits": ["Only one arbitrary string"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_partial.status_code == 400
    assert r_partial.json()["detail"] == "missing_required_scope_acknowledgements"

    # Full scope_gaps succeeds (200)
    r_ok = client.post(
        f"/api/jobs/{job_id}/cutover-signoff",
        json={"acknowledged_scope_limits": recon["scope_gaps"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_ok.status_code == 200, r_ok.text


def test_p1_6_staff_hides_lifecycle_buttons_and_ui_auth_errors_are_friendly(clean_databases):
    clinic_id, clin, staff = _seed_users("p1-rbac-ui")
    kit = build_ps_suite_export_kit()

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clin.id,
            actor_role=clin.role,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="ps.zip",
            data=kit.cds_zip,
            uploaded_by=clin.id,
            actor_role=clin.role,
        )
        sconn.commit()
        run_dry_run_pipeline(sconn, econn, job_id=job["id"], actor_id=clin.id, actor_role=clin.role)
        with sconn.cursor() as cur:
            cur.execute("SELECT id FROM public.migration_patients WHERE job_id = %s LIMIT 1", (str(job["id"]),))
            pat_id = str(cur.fetchone()["id"])
        sconn.commit()
        job_id = str(job["id"])

    # 1. Unauthenticated /ui/jobs/{id} redirects to /ui/login (303), while /api/jobs returns 401 JSON
    anon = TestClient(app)
    r_anon_ui = anon.get(f"/ui/jobs/{job_id}", follow_redirects=False)
    assert r_anon_ui.status_code == 303
    assert r_anon_ui.headers["location"].startswith("/ui/login")

    r_anon_api = anon.get("/api/jobs")
    assert r_anon_api.status_code == 401
    assert r_anon_api.headers["content-type"].startswith("application/json")

    # 2. Staff accessing /ui/jobs/{id}/patients/{pid} receives 403 HTML page (never raw JSON)
    staff_client, _ = _login(staff.email)
    r_staff_chart = staff_client.get(f"/ui/jobs/{job_id}/patients/{pat_id}")
    assert r_staff_chart.status_code == 403
    assert "text/html" in r_staff_chart.headers["content-type"]
    assert "Clinician Role Required" in r_staff_chart.text

    # 3. Staff job page hides Cutover, Rollback, Wipe, and Phase 2 buttons across lifecycle statuses
    for st, forbidden_btn in [
        ("approved", "One-Click Cutover to Enclave"),
        ("cut_over", "Rollback Batch"),
        ("accepted", "Execute Verified Staging Wipe"),
    ]:
        with staging_conn() as sconn:
            with sconn.cursor() as cur:
                cur.execute("UPDATE public.migration_jobs SET status = %s WHERE id = %s", (st, job_id))
            sconn.commit()
        r_st = staff_client.get(f"/ui/jobs/{job_id}")
        assert r_st.status_code == 200
        assert forbidden_btn not in r_st.text

    # Phase 2 button hidden from staff on wiped + deletion_requested
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_jobs SET status = 'wiped' WHERE id = %s", (job_id,))
            cur.execute(
                """
                INSERT INTO public.migration_destruction_records (
                    job_id, clinic_id, status, requested_by
                ) VALUES (%s, %s, 'deletion_requested', %s)
                """,
                (job_id, clinic_id, str(clin.id)),
            )
        sconn.commit()
    r_wiped_staff = staff_client.get(f"/ui/jobs/{job_id}")
    assert r_wiped_staff.status_code == 200
    assert "Phase 2: Confirm Destruction" not in r_wiped_staff.text


def test_p1_7_ai_suggestion_formatting_and_confidence_display():
    fields = _format_ai_suggestion_fields(
        {
            "suggestion_type": "screening_recall_date",
            "screening_kind": "pap_smear",
            "suggested_date": "2026-04-01",
            "source_page": 1,
            "confidence": 0.78,
        }
    )
    assert ("Screening Kind", "pap_smear") in fields
    assert ("Suggested Date", "2026-04-01") in fields
    # Redundant columns omitted from details list
    assert all(k not in {"Suggestion Type", "Source Page", "Confidence"} for k, _ in fields)

    assert _format_confidence_display(0.0) == "Not scored"
    assert _format_confidence_display(None) == "Not scored"
    assert _format_confidence_display(0.78) == "78% (0.78)"
    assert _format_confidence_display(0.9) == "90% (0.90)"
