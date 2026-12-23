"""Integration regression tests for Bug 1 (intra-job dedup + safe cutover) and Bug 10 (worker locking)."""

from __future__ import annotations

import concurrent.futures
import io
import zipfile

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.cutover_writer import PreflightError, execute_cutover
from app.core.jobs import (
    JobAlreadyProcessingError,
    create_job,
    get_job,
    queue_dry_run,
    release_job_lock,
    try_acquire_job_lock,
)
from app.core.pipeline import run_dry_run_pipeline
from app.core.upload import store_original_file
from app.core.validator import record_cutover_signoff, resolve_duplicate_patient
from app.db.session import enclave_conn, staging_conn
from app.main import app
from app.worker import process_next_queued_job
from tests.fixtures.synthetic.generator import build_ps_suite_export_kit


def _seed_clinician(slug: str, email: str):
    with staging_conn() as conn:
        cid, uid = create_clinic_and_user(
            conn,
            clinic_slug=slug,
            clinic_name=f"Clinic {slug}",
            enclave_identifier=f"enclave-{slug}",
            user_email=email,
            user_full_name="Dr. Regression",
            role="clinic_clinician",
            password="Password123!",
        )
        conn.commit()
    return cid, AuthenticatedUser(
        id=uid, clinic_id=cid, email=email, full_name="Dr. Regression", role="clinic_clinician"
    )


def _patient_xml(vid: str, first: str, last: str, dob: str, gender: str, hin: str | None, email: str | None) -> bytes:
    hc = (
        f"<HealthCard><cds_dt:Number>{hin}</cds_dt:Number><cds_dt:ProvinceCode>ON</cds_dt:ProvinceCode></HealthCard>"
        if hin
        else ""
    )
    em = f"<Email>{email}</Email>" if email else ""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{vid}</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName><cds_dt:Part>{first}</cds_dt:Part><cds_dt:PartType>GIV</cds_dt:PartType></cds_dt:FirstName>
          <cds_dt:LastName><cds_dt:Part>{last}</cds_dt:Part><cds_dt:PartType>FAMC</cds_dt:PartType></cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>{dob}</DateOfBirth>
      <Gender>{gender}</Gender>
      {hc}
      {em}
    </Demographics>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")


def _build_duplicate_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("01_1002.xml", _patient_xml("1002", "Carola", "Lindgren", "2021-09-17", "F", "8553461396", "carola.dup@example.test"))
        zf.writestr("02_1015.xml", _patient_xml("1015", "Stacee", "Thiel", "1991-01-08", "F", "3787745672", None))
        zf.writestr("03_1034.xml", _patient_xml("1034", "Willard", "Erdman", "1982-03-05", "M", "4350938330", "willard.dup@example.test"))
        zf.writestr("04_5000.xml", _patient_xml("5000", "Car", "Lindgren", "2021-09-17", "F", "8553461396", "carola.dup@example.test"))
        zf.writestr("05_5001.xml", _patient_xml("5001", "Stacee", "Thiel", "1991-01-08", "F", None, None))
        zf.writestr("06_5002.xml", _patient_xml("5002", "Willard", "Erdman", "1982-03-05", "M", "4350938330", "willard.dup@example.test"))
    return buf.getvalue()


def test_bug_1_intra_job_duplicates_block_signoff_preflight_and_resolve_cleanly(clean_databases):
    clinic_id, clinician = _seed_clinician("dup-clinic", "dr.dup@clinic.test")
    zip_bytes = _build_duplicate_zip()

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="dups.zip", data=zip_bytes, uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()

        recon = run_dry_run_pipeline(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert recon["parsed_patients"] == 6
        assert recon["blocking_unresolved_warnings"] == 3

        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT id, source_patient_key, dedup_status, matched_enclave_patient_id
                FROM public.migration_patients
                WHERE job_id = %s
                ORDER BY source_patient_key
                """,
                (str(job["id"]),),
            )
            pats = {r["source_patient_key"]: r for r in cur.fetchall()}

        assert pats["5000"]["dedup_status"] == "conflict"
        assert pats["5001"]["dedup_status"] == "probable_match"
        assert pats["5002"]["dedup_status"] == "exact_match"
        assert pats["5000"]["matched_enclave_patient_id"] is None
        assert pats["5002"]["matched_enclave_patient_id"] is None

        # Sign-off MUST be blocked while intra-job duplicates are unresolved
        with pytest.raises(ValueError, match="unresolved_blocking_warnings"):
            record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=[])

        # Test preflight duplicate email protection: manually clear blocking warnings WITHOUT deduplicating emails
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_warnings SET resolved = true WHERE job_id = %s", (str(job["id"]),))
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job["id"]),))
        record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"])
        sconn.commit()

        with pytest.raises(PreflightError, match="duplicate_patient_email_in_staging"):
            execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)

        # Job MUST NOT be stuck in cutting_over and no batch stuck in running; 0 rows in enclave
        assert get_job(sconn, job["id"])["status"] == "approved"
        with sconn.cursor() as cur:
            cur.execute("SELECT count(*) AS cnt FROM public.migration_batches WHERE job_id = %s AND status = 'running'", (str(job["id"]),))
            assert cur.fetchone()["cnt"] == 0
        with econn.cursor() as cur:
            cur.execute("SELECT count(*) AS cnt FROM public.fhir_patients")
            assert cur.fetchone()["cnt"] == 0

        # Now restore awaiting_signoff and properly resolve duplicates: skip 5000 & 5001, keep_separate 5002 (clears dup email with warning)
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_jobs SET status = 'awaiting_signoff' WHERE id = %s", (str(job["id"]),))
            cur.execute(
                "UPDATE public.migration_warnings SET resolved = false WHERE job_id = %s AND severity = 'blocking'",
                (str(job["id"]),),
            )
        sconn.commit()

        r_5000 = resolve_duplicate_patient(
            sconn, job_id=job["id"], patient_staging_id=pats["5000"]["id"], action="skip_duplicate", user=clinician
        )
        assert r_5000["skipped_records"] >= 1
        r_5001 = resolve_duplicate_patient(
            sconn, job_id=job["id"], patient_staging_id=pats["5001"]["id"], action="skip_duplicate", user=clinician
        )
        assert r_5001["skipped_records"] >= 1
        r_5002 = resolve_duplicate_patient(
            sconn, job_id=job["id"], patient_staging_id=pats["5002"]["id"], action="keep_separate", user=clinician
        )
        assert r_5002["email_cleared"] is True
        sconn.commit()

        record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"])
        sconn.commit()
        cres = execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)

        assert get_job(sconn, job["id"])["status"] == "cut_over"
        assert cres["reconciled_counts"]["fhir_patients"]["staged"] == 4
        assert cres["reconciled_counts"]["fhir_patients"]["enclave"] == 4


def test_bug_1_mid_cutover_unique_violation_fails_safely_without_stuck_job(clean_databases):
    """If an unexpected UniqueViolation occurs after preflight, cutover rolls back and transitions job & batch to failed."""
    clinic_id, clinician = _seed_clinician("safe-fail-clinic", "dr.safefail@clinic.test")
    kit = build_ps_suite_export_kit()

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="ps.zip", data=kit.cds_zip, uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()
        recon = run_dry_run_pipeline(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job["id"]),))
        record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"])
        sconn.commit()

        # Simulate a concurrent write creating an email conflict AFTER preflight via a trigger/direct insert hook:
        # Insert a patient with conflicting email into enclave inside on_batch_progress? Even simpler:
        # verify preflight catches enclave email conflict directly first:
        with econn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO public.fhir_patients (display_id, family_name, given_name, email)
                VALUES ('PAT-OTHER', 'Other', 'Person', 'avery.synthetic@example.test')
                """
            )
        econn.commit()

        with pytest.raises(PreflightError, match="duplicate_patient_email_in_enclave"):
            execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)

        # Now delete the preflight-blocking row and inject a mid-cutover constraint error by dropping/altering?
        # Instead, insert a conflicting email during chunk 1 by mocking run_cutover_preflight to simulate a race.
        from unittest.mock import patch

        with patch(
            "app.core.cutover_writer.run_cutover_preflight",
            return_value={"ok": True, "staged_data_hash": recon["staged_data_hash"], "signoff_id": "test"},
        ):
            with pytest.raises(psycopg.errors.UniqueViolation):
                execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)

        final_job = get_job(sconn, job["id"])
        assert final_job["status"] == "failed"
        assert final_job["error_code"] == "cutover_unique_violation"
        assert "avery.synthetic@example.test" not in (final_job["error_code"] or "")
        with sconn.cursor() as cur:
            cur.execute("SELECT status FROM public.migration_batches WHERE job_id = %s", (str(job["id"]),))
            statuses = [r["status"] for r in cur.fetchall()]
            assert statuses == ["failed"]


def test_bug_10_worker_and_direct_dry_run_never_deadlock(clean_databases):
    clinic_id, clinician = _seed_clinician("race-clinic", "dr.race@clinic.test")
    kit = build_ps_suite_export_kit()

    with staging_conn() as sconn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="ps.zip", data=kit.cds_zip, uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()
        job_id = job["id"]

    # Worker MUST NOT claim an 'uploaded' job before explicit queue_dry_run
    assert process_next_queued_job() is False

    with staging_conn() as sconn:
        queue_dry_run(sconn, job_id=job_id, actor_id=clinician.id, actor_role=clinician.role)
        sconn.commit()

    def _run_direct():
        with staging_conn() as sc, enclave_conn() as ec:
            return run_dry_run_pipeline(sc, ec, job_id=job_id, actor_id=clinician.id, actor_role=clinician.role)

    def _run_worker():
        return process_next_queued_job()

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f_worker = pool.submit(_run_worker)
        f_direct = pool.submit(_run_direct)

        worker_exc = None
        direct_exc = None
        try:
            f_worker.result()
        except Exception as exc:  # noqa: BLE001
            worker_exc = exc
        try:
            f_direct.result()
        except Exception as exc:  # noqa: BLE001
            direct_exc = exc

    assert not isinstance(worker_exc, psycopg.errors.DeadlockDetected)
    assert not isinstance(direct_exc, psycopg.errors.DeadlockDetected)
    if direct_exc is not None:
        assert isinstance(direct_exc, JobAlreadyProcessingError)
    assert worker_exc is None

    with staging_conn() as sconn:
        final_job = get_job(sconn, job_id)
        assert final_job["status"] == "awaiting_signoff"
        with sconn.cursor() as cur:
            cur.execute("SELECT count(*) AS cnt FROM public.migration_patients WHERE job_id = %s", (str(job_id),))
            assert cur.fetchone()["cnt"] == 4


def test_bug_10_api_dry_run_returns_409_when_job_claimed(clean_databases):
    clinic_id, clinician = _seed_clinician("api-lock-clinic", "dr.apilock@clinic.test")
    kit = build_ps_suite_export_kit()

    with staging_conn() as sconn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="ps.zip", data=kit.cds_zip, uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()
        job_id = job["id"]

    # Worker MUST NOT claim an 'uploaded' job before explicit queue_dry_run
    assert process_next_queued_job() is False

    with staging_conn() as sconn:
        queue_dry_run(sconn, job_id=job_id, actor_id=clinician.id, actor_role=clinician.role)
        sconn.commit()

        # Hold advisory lock on this connection to simulate worker actively processing the job
        assert try_acquire_job_lock(sconn, job_id) is True
        try:
            client = TestClient(app)
            tok = client.post(
                "/api/auth/login", json={"email": "dr.apilock@clinic.test", "password": "Password123!"}
            ).json()["access_token"]
            resp = client.post(f"/api/jobs/{job_id}/dry-run", headers={"Authorization": f"Bearer {tok}"})
            assert resp.status_code == 409
            assert resp.json()["detail"] == "job_already_processing"
        finally:
            release_job_lock(sconn, job_id)
