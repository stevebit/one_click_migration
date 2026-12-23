"""Milestone 1 end-to-end integration tests: full 6-stage pipeline, safety overrides, rollback, wipe, zero-PHI audit."""

from __future__ import annotations

import json
import logging

import pytest
from fastapi.testclient import TestClient

from app.core.auth import create_clinic_and_user
from app.core.cutover_writer import RollbackBlockedError, execute_cutover, rollback_batch
from app.core.encryption import ENC_PREFIX, FieldEncryptor
from app.core.jobs import transition_job
from app.db.session import enclave_conn, staging_conn
from app.main import app
from tests.fixtures.synthetic.generator import (
    PHI_MARKER_HIN,
    PHI_MARKER_NAME,
    PHI_MARKER_NOTE,
    build_ps_suite_export_kit,
)


def _seed_clinic_users():
    with staging_conn() as conn:
        clinic_id, clinician_id = create_clinic_and_user(
            conn,
            clinic_slug="ontario-synth-clinic",
            clinic_name="Ontario Synthetic Clinic",
            enclave_identifier="enclave-local-1",
            user_email="dr.synth@clinic.test",
            user_full_name="Dr. Synthetic Clinician",
            role="clinic_clinician",
            password="ClinicPassword123!",
        )
        _, uploader_id = create_clinic_and_user(
            conn,
            clinic_slug="ontario-synth-clinic",
            clinic_name="Ontario Synthetic Clinic",
            enclave_identifier="enclave-local-1",
            user_email="staff@clinic.test",
            user_full_name="Clinic Uploader",
            role="clinic_uploader",
            password="StaffPassword123!",
        )
        _, op_id = create_clinic_and_user(
            conn,
            clinic_slug="ontario-synth-clinic",
            clinic_name="Ontario Synthetic Clinic",
            enclave_identifier="enclave-local-1",
            user_email="ops@northstar.test",
            user_full_name="Northstar Operator",
            role="northstar_operator",
            password="OpsPassword123!",
        )
        conn.commit()
    return str(clinic_id), str(clinician_id), str(uploader_id), str(op_id)


def _auth_header(client: TestClient, email: str, password: str) -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_full_six_stage_ps_suite_lifecycle(clean_databases, caplog):
    caplog.set_level(logging.INFO)
    clinic_id, _, _, _ = _seed_clinic_users()
    client = TestClient(app)

    clinician_h = _auth_header(client, "dr.synth@clinic.test", "ClinicPassword123!")
    uploader_h = _auth_header(client, "staff@clinic.test", "StaffPassword123!")
    ops_h = _auth_header(client, "ops@northstar.test", "OpsPassword123!")

    # Dashboard & adapters list
    assert client.get("/").status_code == 200
    assert len(client.get("/api/adapters").json()) == 6

    # Create job
    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": clinic_id, "adapter_name": "ps_suite", "mode": "initial"},
        headers=uploader_h,
    )
    assert r_job.status_code == 200
    job_id = r_job.json()["id"]

    kit = build_ps_suite_export_kit()

    # Stage 1: Chunked upload for CDS ZIP + direct upload for supplements
    mid = len(kit.cds_zip) // 2
    r_init = client.post(
        f"/api/jobs/{job_id}/uploads/init",
        json={"file_role": "cds_zip", "original_filename": "ps_suite_export.zip", "total_chunks": 2},
        headers=uploader_h,
    )
    assert r_init.status_code == 200
    sess_id = r_init.json()["session_id"]
    assert client.put(f"/api/uploads/{sess_id}/chunks/0", content=kit.cds_zip[:mid], headers=uploader_h).status_code == 200
    assert client.put(f"/api/uploads/{sess_id}/chunks/1", content=kit.cds_zip[mid:], headers=uploader_h).status_code == 200
    assert client.post(f"/api/uploads/{sess_id}/complete", headers=uploader_h).status_code == 200

    for role, fname, payload in [
        ("patient_list_csv", "PatientList.txt", kit.patient_list_txt),
        ("appointments_csv", "Appointments.csv", kit.appointments_csv),
        ("address_book_csv", "AddressBook.csv", kit.address_book_csv),
    ]:
        ru = client.post(
            f"/api/jobs/{job_id}/upload",
            data={"file_role": role},
            files={"file": (fname, payload, "text/plain")},
            headers=uploader_h,
        )
        assert ru.status_code == 200

    # Stages 1-4: Dry-run
    r_dry = client.post(f"/api/jobs/{job_id}/dry-run", headers=ops_h)
    assert r_dry.status_code == 200
    recon = r_dry.json()
    assert recon["parsed_patients"] == 4
    assert recon["failed_patients"] == 0
    assert recon["count_discrepancies"] == []
    assert recon["sample_count"] == 4  # Small clinic (<5) reviews all charts
    assert recon["uncoded_allergies"] >= 1
    assert recon["missing_din_active_meds"] >= 1
    assert "attachments/orphan_unreferenced.pdf" in recon["orphaned_attachments"]
    assert any("PAP" in g for g in recon["scope_gaps"])

    # Side-by-side clinician validation UI works and audits view (and marks sample_reviewed=true)
    assert client.get(f"/ui/jobs/{job_id}", headers=clinician_h).status_code == 200
    first_sample_id = recon["sample_patient_ids"][0]
    r_side = client.get(f"/ui/jobs/{job_id}/patients/{first_sample_id}", headers=clinician_h)
    assert r_side.status_code == 200
    assert "Side-by-Side Clinician Validation" in r_side.text

    # Acceptance Criterion 7: Cutover CANNOT run without Sign-off 1
    assert client.post(f"/api/jobs/{job_id}/cutover", headers=ops_h).status_code == 400

    # Sign-off 1 MUST be blocked until ALL selected sample charts have been reviewed by a clinician
    r_so1_unreviewed = client.post(
        f"/api/jobs/{job_id}/cutover-signoff",
        json={"acknowledged_scope_limits": recon["scope_gaps"], "notes": "Premature sign-off"},
        headers=clinician_h,
    )
    assert r_so1_unreviewed.status_code == 400
    assert r_so1_unreviewed.json()["detail"] == "unreviewed_sample_charts"

    # Clinician reviews remaining sample charts
    for pid in recon["sample_patient_ids"][1:]:
        assert client.get(f"/ui/jobs/{job_id}/patients/{pid}", headers=clinician_h).status_code == 200

    # Northstar operator CANNOT sign for clinic
    assert (
        client.post(
            f"/api/jobs/{job_id}/cutover-signoff",
            json={"acknowledged_scope_limits": recon["scope_gaps"]},
            headers=ops_h,
        ).status_code
        == 403
    )

    # Clinician signs Sign-off 1 (Cutover Authorization) after reviewing all sample charts
    r_so1 = client.post(
        f"/api/jobs/{job_id}/cutover-signoff",
        json={"acknowledged_scope_limits": recon["scope_gaps"], "notes": "Reviewed all 4 sample charts."},
        headers=clinician_h,
    )
    assert r_so1.status_code == 200

    # Stage 5: Execute Cutover
    r_cut = client.post(f"/api/jobs/{job_id}/cutover", headers=ops_h)
    assert r_cut.status_code == 200
    cut_res = r_cut.json()
    assert cut_res["rows_written"] > 15
    assert cut_res["blobs_written"] >= 7  # 4 legacy archives + inline PDF + TIFF original + TIFF->PDF + eForm PDF

    # Verify clinical safety overrides & encryption in enclave DB
    encryptor = FieldEncryptor()
    with enclave_conn() as econn:
        with econn.cursor() as cur:
            cur.execute("SELECT * FROM public.fhir_patients ORDER BY source_record_key")
            pats = cur.fetchall()
            assert len(pats) == 4
            p1 = [p for p in pats if p["source_record_key"] == "patient:PS-1001"][0]
            assert p1["health_card_number"].startswith(ENC_PREFIX)
            assert encryptor.decrypt_str(p1["health_card_number"]) == PHI_MARKER_HIN
            assert p1["health_card_blind_index"] == encryptor.health_card_blind_index(PHI_MARKER_HIN)
            assert p1["phone"].startswith(ENC_PREFIX)
            assert p1["password_hash"] is None
            assert p1["sms_notifications"] is False
            assert p1["email_notifications"] is False
            assert p1["push_notifications"] is False

            # Allergy LT -> severe + criticality=high
            cur.execute("SELECT * FROM public.fhir_allergies WHERE substance_text = 'Penicillin V'")
            alg = cur.fetchone()
            assert alg["severity"] == "severe" and alg["criticality"] == "high"

            # Conditions hidden from patient
            cur.execute("SELECT visible_to_patient FROM public.fhir_conditions")
            assert all(r["visible_to_patient"] is False for r in cur.fetchall())

            # Encounters historical & AI-triage suppressed
            cur.execute("SELECT * FROM public.fhir_encounters")
            encs = cur.fetchall()
            assert len(encs) >= 1
            for e in encs:
                assert e["is_historical_import"] is True
                assert e["status"] == "finished"
                assert e["can_resume"] is False
                assert e["physician_review_required"] is False
                assert e["expires_at"] is None

            # Diagnostic reports hidden & unreviewed
            cur.execute("SELECT visible_to_patient, review_status FROM public.fhir_diagnostic_reports")
            drs = cur.fetchall()
            assert len(drs) >= 2
            assert all(r["visible_to_patient"] is False and r["review_status"] == "unreviewed" for r in drs)

            # Documents hidden, notify_patient_on_release=False, TIFF derivative + legacy archive present
            cur.execute("SELECT document_type, visible_to_patient, notify_patient_on_release, content_data FROM public.fhir_documents")
            docs = cur.fetchall()
            assert all(d["visible_to_patient"] is False and d["notify_patient_on_release"] is False and d["content_data"] is None for d in docs)
            doc_types = {d["document_type"] for d in docs}
            assert "legacy_chart_archive" in doc_types
            assert "tiff_pdf_viewing_derivative" in doc_types

            # Appointments: requires_payment=False, auto_assigned_doctor=False
            cur.execute("SELECT requires_payment, auto_assigned_doctor FROM public.fhir_appointments")
            apts = cur.fetchall()
            assert len(apts) >= 3  # 1 CDS + 2 CSV
            assert all(a["requires_payment"] is False and a["auto_assigned_doctor"] is False for a in apts)

            # Address book organizations & locations
            cur.execute("SELECT count(*) AS cnt FROM public.fhir_organizations")
            assert cur.fetchone()["cnt"] == 2

            # Encrypted migration_warnings copied to enclave
            cur.execute("SELECT count(*) AS cnt FROM public.migration_warnings WHERE migration_job_id = %s", (job_id,))
            assert cur.fetchone()["cnt"] > 0

    # Acceptance Criterion 2: Running cutover twice changes nothing
    with staging_conn() as sconn, enclave_conn() as econn:
        transition_job(sconn, job_id=job_id, to_status="failed", error_code="idempotency_retest")
        transition_job(sconn, job_id=job_id, to_status="approved")
        sconn.commit()
        second = execute_cutover(sconn, econn, job_id=job_id, actor_role="northstar_operator")
        assert second["rows_written"] == 0

    # Acceptance Criterion 7: Wipe CANNOT run before Final Acceptance
    assert client.post(f"/api/jobs/{job_id}/wipe", headers=ops_h).status_code == 409

    # Clinician-edit rollback guard: simulate a clinician edit in enclave -> rollback MUST refuse
    with enclave_conn() as econn:
        with econn.cursor() as cur:
            cur.execute("UPDATE public.fhir_patients SET meta_version_id = 2 WHERE source_record_key = 'patient:PS-1001'")
        econn.commit()
    assert client.post(f"/api/jobs/{job_id}/rollback", headers=ops_h).status_code == 409

    # Reset simulated edit and test clean Rollback (Acceptance Criterion 3)
    with enclave_conn() as econn:
        with econn.cursor() as cur:
            cur.execute("UPDATE public.fhir_patients SET meta_version_id = 1 WHERE source_record_key = 'patient:PS-1001'")
        econn.commit()
    r_rb = client.post(f"/api/jobs/{job_id}/rollback", headers=ops_h)
    assert r_rb.status_code == 200
    with enclave_conn() as econn:
        with econn.cursor() as cur:
            cur.execute("SELECT count(*) AS cnt FROM public.fhir_patients")
            assert cur.fetchone()["cnt"] == 0
            cur.execute("SELECT count(*) AS cnt FROM public.audit_logs")
            assert cur.fetchone()["cnt"] >= 2  # Audit rows survive rollback

    # Re-cutover -> Sign-off 2 (Final Acceptance) -> Stage 6 Verified Staging Wipe
    with staging_conn() as sconn:
        transition_job(sconn, job_id=job_id, to_status="approved")
        sconn.commit()
    assert client.post(f"/api/jobs/{job_id}/cutover", headers=ops_h).status_code == 200

    r_acc = client.post(
        f"/api/jobs/{job_id}/final-acceptance",
        json={"notes": "Verified live enclave charts."},
        headers=clinician_h,
    )
    assert r_acc.status_code == 200

    # Rollback is now closed after Final Acceptance
    assert client.post(f"/api/jobs/{job_id}/rollback", headers=ops_h).status_code == 409

    # Execute verified staging wipe (Phase 1 records deletion_requested; backup retention expiry is confirmed separately in Phase 2)
    r_wipe = client.post(f"/api/jobs/{job_id}/wipe?confirm_key_purged=true", headers=ops_h)
    assert r_wipe.status_code == 200
    assert r_wipe.json()["status"] == "deletion_requested"
    assert r_wipe.json()["key_purged"] is True
    assert r_wipe.json()["backup_retention_expired"] is False
    assert r_wipe.json()["destruction_confirmed"] is False
    assert r_wipe.json()["blobs_deleted"] > 0

    r_confirm = client.post(
        f"/api/jobs/{job_id}/confirm-destruction",
        json={"confirm_key_purged": True, "confirm_backup_retention_expired": True},
        headers=ops_h,
    )
    assert r_confirm.status_code == 200
    assert r_confirm.json()["status"] == "destruction_confirmed"
    assert r_confirm.json()["backup_retention_expired"] is True

    # Download PHI-free Completion Certificate PDF
    r_cert = client.get(f"/api/jobs/{job_id}/certificate.pdf", headers=clinician_h)
    assert r_cert.status_code == 200
    assert r_cert.content.startswith(b"%PDF")

    # Acceptance Criterion 4: ZERO planted PHI markers in logs or audit_logs (staging & enclave)
    markers = (PHI_MARKER_NAME, PHI_MARKER_HIN, PHI_MARKER_NOTE)
    log_text = "\n".join(rec.getMessage() for rec in caplog.records)
    for m in markers:
        assert m not in log_text, f"PHI marker leaked to application logs: {m}"

    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute("SELECT details::text AS d, resource_id FROM public.audit_logs")
            for row in cur.fetchall():
                for m in markers:
                    assert m not in (row["d"] or "") and m not in (row["resource_id"] or "")

    with enclave_conn() as econn:
        with econn.cursor() as cur:
            cur.execute("SELECT details::text AS d, description, resource_id FROM public.audit_logs")
            for row in cur.fetchall():
                for m in markers:
                    assert m not in (row["d"] or "") and m not in (row["description"] or "")
