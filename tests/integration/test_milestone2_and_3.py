"""Milestones 2 & 3 integration tests: delta cutover with prior-version rollback, Accuro/OSCAR/CHR/Avaros adapters, Bulk PDF & AI suggestions."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.cutover_writer import execute_cutover, rollback_batch
from app.core.jobs import create_job
from app.core.pipeline import run_dry_run_pipeline
from app.core.upload import store_original_file
from app.core.validator import record_cutover_signoff
from app.db.session import enclave_conn, staging_conn
from app.main import app
from tests.fixtures.synthetic.generator import build_bulk_pdf_fallback_kit, build_ps_suite_export_kit


def _seed_user(slug: str, email: str):
    with staging_conn() as conn:
        cid, uid = create_clinic_and_user(
            conn,
            clinic_slug=slug,
            clinic_name=f"Clinic {slug}",
            enclave_identifier=f"enclave-{slug}",
            user_email=email,
            user_full_name="Dr. Multi EMR",
            role="clinic_clinician",
            password="Password123!",
        )
        conn.commit()
    return cid, AuthenticatedUser(id=uid, clinic_id=cid, email=email, full_name="Dr. Multi EMR", role="clinic_clinician")


def test_milestone2_delta_cutover_and_prior_version_rollback(clean_databases):
    clinic_id, clinician = _seed_user("delta-clinic", "dr.delta@clinic.test")
    kit_v1 = build_ps_suite_export_kit(delta_edit_note=False)
    kit_v2 = build_ps_suite_export_kit(delta_edit_note=True)

    with staging_conn() as sconn, enclave_conn() as econn:
        # 1. Initial cutover
        job1 = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job1["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="v1.zip", data=kit_v1.cds_zip, uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()
        r1 = run_dry_run_pipeline(sconn, econn, job_id=job1["id"], actor_id=clinician.id, actor_role=clinician.role)
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job1["id"]),))
        record_cutover_signoff(sconn, job_id=job1["id"], user=clinician, acknowledged_scope_limits=r1["scope_gaps"])
        sconn.commit()
        execute_cutover(sconn, econn, job_id=job1["id"], actor_id=clinician.id, actor_role=clinician.role)

        with econn.cursor() as cur:
            cur.execute("SELECT reason_code_text FROM public.fhir_encounters WHERE source_record_key = 'encounter:PS-1001:NOTE-1001-1'")
            original_note = cur.fetchone()["reason_code_text"]
            assert "Delta addendum added." not in original_note

        # 2. Delta cutover with edited note
        job2 = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="delta",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job2["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="v2.zip", data=kit_v2.cds_zip, uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()
        r2 = run_dry_run_pipeline(sconn, econn, job_id=job2["id"], actor_id=clinician.id, actor_role=clinician.role)
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job2["id"]),))
        record_cutover_signoff(sconn, job_id=job2["id"], user=clinician, acknowledged_scope_limits=r2["scope_gaps"])
        sconn.commit()
        delta_res = execute_cutover(sconn, econn, job_id=job2["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert delta_res["rows_updated"] >= 1

        with econn.cursor() as cur:
            cur.execute("SELECT count(*) AS cnt FROM public.fhir_encounters WHERE source_record_key = 'encounter:PS-1001:NOTE-1001-1'")
            assert cur.fetchone()["cnt"] == 1  # Updated in place, never duplicated
            cur.execute("SELECT reason_code_text FROM public.fhir_encounters WHERE source_record_key = 'encounter:PS-1001:NOTE-1001-1'")
            assert "Delta addendum added." in cur.fetchone()["reason_code_text"]

        # 3. Rollback delta batch -> restores prior version of the edited note!
        rb = rollback_batch(sconn, econn, job_id=job2["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert rb["rows_restored"] >= 1
        with econn.cursor() as cur:
            cur.execute("SELECT reason_code_text FROM public.fhir_encounters WHERE source_record_key = 'encounter:PS-1001:NOTE-1001-1'")
            restored_note = cur.fetchone()["reason_code_text"]
            assert restored_note == original_note


@pytest.mark.parametrize("adapter_name", ["accuro", "oscar", "telus_chr", "avaros"])
def test_milestone2_and_3_emr_adapters_end_to_end(clean_databases, adapter_name):
    clinic_id, clinician = _seed_user(f"clinic-{adapter_name}", f"dr.{adapter_name}@clinic.test")
    kit = build_ps_suite_export_kit()

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name=adapter_name, mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename=f"{adapter_name}.zip", data=kit.cds_zip, uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()
        recon = run_dry_run_pipeline(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert recon["parsed_patients"] == 4
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job["id"]),))
        record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"])
        sconn.commit()
        res = execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert res["reconciled_counts"]["fhir_patients"]["enclave"] == 4


def test_milestone3_bulk_pdf_fallback_and_clinician_gated_ai_suggestions(clean_databases):
    clinic_id, clinician = _seed_user("bulk-pdf-clinic", "dr.bulk@clinic.test")
    pdf_zip, pl_csv = build_bulk_pdf_fallback_kit()

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="bulk_pdf", mode="bulk_pdf",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="bulk_pdf_zip",
            original_filename="bulk_charts.zip", data=pdf_zip, uploaded_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="patient_list_csv",
            original_filename="PatientList.csv", data=pl_csv, uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()

        recon = run_dry_run_pipeline(
            sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role,
            enable_ai_suggestions=True,
        )
        assert recon["parsed_patients"] == 2

        # Verify AI suggestions are strictly 'unverified' and never written directly to clinical tables
        with sconn.cursor() as cur:
            cur.execute("SELECT id, status FROM public.migration_ai_suggestions WHERE job_id = %s", (str(job["id"]),))
            sugs = cur.fetchall()
            assert len(sugs) >= 2
            assert all(s["status"] == "unverified" for s in sugs)
            first_sug_id = str(sugs[0]["id"])

        # Clinician reviews and approves one AI suggestion via API
        client = TestClient(app)
        tok = client.post("/api/auth/login", json={"email": "dr.bulk@clinic.test", "password": "Password123!"}).json()["access_token"]
        r_rev = client.post(
            f"/api/jobs/{job['id']}/ai-suggestions/{first_sug_id}/review",
            json={"decision": "approved"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert r_rev.status_code == 200
        assert r_rev.json()["status"] == "approved"

        # Cutover writes patients & clinic-supplied Legacy PDF Chart Archives (and 0 unverified clinical observations)
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job["id"]),))
        record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"])
        sconn.commit()
        res = execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert res["reconciled_counts"]["fhir_patients"]["enclave"] == 2
        assert res["reconciled_counts"]["fhir_documents"]["enclave"] == 2
        assert res["reconciled_counts"]["fhir_observations"]["enclave"] == 0
