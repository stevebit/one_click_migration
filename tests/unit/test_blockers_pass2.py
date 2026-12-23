"""Pass 2 targeted regression tests for cutover, rollback & duplicate warning integrity.

Covers:
4. app/main.py api_resolve_warning & app/core/validator.py:
   Plain Resolve must reject duplicate-patient warnings (HTTP 409); those may only be
   cleared through the explicit Skip Duplicate / duplicate-resolution workflow.
5. app/core/cutover_writer.py rollback_batch & app/core/jobs.py:
   Acquire the same per-job advisory lock used by execute_cutover() before rollback,
   and atomically reject rollback while job status is 'cutting_over'.
6. app/core/cutover_writer.py rollback_batch, _detect_clinician_edit, _serialize_val:
   Include physician-approved/reviewed/signed records in the post-cutover modification
   safety check; restore PostgreSQL TEXT[]/ARRAY columns as native Python lists.

All tests use strictly synthetic data (zero real PHI).
"""

from __future__ import annotations

import io
import zipfile
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.cutover_writer import (
    RollbackBlockedError,
    _detect_clinician_edit,
    _serialize_val,
    execute_cutover,
    rollback_batch,
)
from app.core.encryption import FieldEncryptor
from app.core.jobs import (
    ALLOWED_TRANSITIONS,
    IllegalStateTransitionError,
    JobAlreadyProcessingError,
    create_job,
    get_job,
    release_job_lock,
    transition_job,
    try_acquire_job_lock,
)
from app.core.pipeline import run_dry_run_pipeline
from app.core.upload import LocalFSStorageBackend, store_original_file
from app.core.validator import (
    is_duplicate_patient_warning_code,
    mark_sample_chart_reviewed,
    record_cutover_signoff,
)
from app.db.session import enclave_conn, staging_conn
from app.main import app


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _seed_clinician(slug: str, email: str, password: str = "SyntheticPass2!23") -> tuple[str, AuthenticatedUser]:
    with staging_conn() as sconn:
        clinic_id, user_id = create_clinic_and_user(
            sconn,
            clinic_name=f"Synthetic Clinic {slug}",
            clinic_slug=slug,
            enclave_identifier=f"enclave-{slug}",
            user_email=email,
            user_full_name="Dr. Synthetic Pass2",
            role="clinic_clinician",
            password=password,
        )
        sconn.commit()
    return clinic_id, AuthenticatedUser(
        id=user_id,
        clinic_id=clinic_id,
        email=email,
        full_name="Dr. Synthetic Pass2",
        role="clinic_clinician",
    )


def _login(email: str, password: str = "SyntheticPass2!23") -> tuple[TestClient, dict[str, str]]:
    client = TestClient(app)
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    csrf = resp.json()["csrf_token"]
    return client, {"X-CSRF-Token": csrf}


def _patient_xml(
    *,
    vendor_id: str,
    first: str,
    last: str,
    dob: str,
    hin: str,
    gender: str = "F",
    email: str | None = None,
    phone: str = "416-555-0100",
    extra_sections: str = "",
) -> bytes:
    email_xml = f"<Email>{email}</Email>" if email else ""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{vendor_id}</UniqueVendorIdSequence>
      <Names>
        <cdsd:LegalName>
          <cdsd:FirstName>{first}</cdsd:FirstName>
          <cdsd:LastName>{last}</cdsd:LastName>
        </cdsd:LegalName>
      </Names>
      <DateOfBirth>{dob}</DateOfBirth>
      <Gender>{gender}</Gender>
      <HealthCard>
        <cdsd:Number>{hin}</cdsd:Number>
        <cdsd:ProvinceCode>ON</cdsd:ProvinceCode>
      </HealthCard>
      <PhoneNumber>
        <cdsd:phoneNumber>{phone}</cdsd:phoneNumber>
        <cdsd:phoneNumberType>R</cdsd:phoneNumberType>
      </PhoneNumber>
      {email_xml}
    </Demographics>{extra_sections}
  </PatientRecord>
</OmdCds>""".encode("utf-8")


def _stage_and_dry_run(
    *,
    clinic_id: str,
    user: AuthenticatedUser,
    zip_bytes: bytes,
    tmp_path,
    mode: str = "initial",
    filename: str = "cds_export.zip",
) -> tuple[dict[str, Any], LocalFSStorageBackend]:
    storage = LocalFSStorageBackend(tmp_path / f"storage_{mode}_{filename}")
    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode=mode,
            created_by=user.id,
            actor_role=user.role,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename=filename,
            data=zip_bytes,
            storage=storage,
            uploaded_by=user.id,
            actor_role=user.role,
        )
        sconn.commit()
        run_dry_run_pipeline(
            sconn,
            econn,
            job_id=job["id"],
            storage=storage,
            actor_id=user.id,
            actor_role=user.role,
        )
        sconn.commit()
        refreshed = get_job(sconn, job["id"])
        assert refreshed is not None
        assert refreshed["status"] == "awaiting_signoff"
        return refreshed, storage


def _review_all_samples_and_signoff(job_id: str, user: AuthenticatedUser) -> None:
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT id FROM public.migration_patients WHERE job_id = %s AND sample_selected = true",
                (str(job_id),),
            )
            sample_ids = [str(r["id"]) for r in cur.fetchall()]
        for pid in sample_ids:
            mark_sample_chart_reviewed(sconn, job_id=job_id, patient_staging_id=pid, user=user)
        scope_gaps = (get_job(sconn, job_id)["reconciliation_json"] or {}).get("scope_gaps") or [
            "Scope acknowledged for synthetic test."
        ]
        record_cutover_signoff(
            sconn,
            job_id=job_id,
            user=user,
            acknowledged_scope_limits=scope_gaps,
            notes="Pass 2 synthetic sign-off",
        )
        sconn.commit()


# =============================================================================
# FIX 4: Plain Resolve must NOT clear duplicate-patient warnings
# =============================================================================


def test_fix4_plain_resolve_rejects_duplicate_patient_warnings_and_requires_skip_duplicate(
    clean_databases, tmp_path
):
    clinic_id, clinician = _seed_clinician("p2-fix4", "clinician.p2fix4@clinic.test")
    # Two patient XMLs sharing the exact same HIN + DOB -> intra_job_duplicate_hin (blocking),
    # plus an unmapped XML tag so we also test resolving a normal non-duplicate warning.
    xml_a = _patient_xml(
        vendor_id="P2-DUP-A",
        first="Alex",
        last="SyntheticDup",
        dob="1982-04-12",
        hin="7711223344",
        extra_sections="<CustomVendorExtra>Unmapped synthetic element</CustomVendorExtra>",
    )
    xml_b = _patient_xml(
        vendor_id="P2-DUP-B",
        first="Alex",
        last="SyntheticDup",
        dob="1982-04-12",
        hin="7711223344",
    )
    zbytes = _make_zip({"patient_a.xml": xml_a, "patient_b.xml": xml_b})
    job, storage = _stage_and_dry_run(clinic_id=clinic_id, user=clinician, zip_bytes=zbytes, tmp_path=tmp_path)
    job_id = str(job["id"])

    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT id, patient_staging_id, warning_code, severity, resolved
                FROM public.migration_warnings
                WHERE job_id = %s
                """,
                (job_id,),
            )
            warnings = cur.fetchall()
            dup_warns = [w for w in warnings if w["warning_code"].startswith("intra_job_duplicate")]
            non_dup_warns = [w for w in warnings if not is_duplicate_patient_warning_code(w["warning_code"])]
            assert len(dup_warns) == 1
            assert dup_warns[0]["severity"] == "blocking"
            assert dup_warns[0]["resolved"] is False
            assert len(non_dup_warns) >= 1
            dup_warn_id = str(dup_warns[0]["id"])
            dup_patient_id = str(dup_warns[0]["patient_staging_id"])
            non_dup_warn_id = str(non_dup_warns[0]["id"])

    client, headers = _login("clinician.p2fix4@clinic.test")

    # 1. Job detail UI must NOT render a plain Resolve button for duplicate-patient warnings
    ui_resp = client.get(f"/ui/jobs/{job_id}")
    assert ui_resp.status_code == 200
    assert "Use Skip Duplicate / Keep Separate" in ui_resp.text
    assert f"resolveWarning('{dup_warn_id}')" not in ui_resp.text
    assert f"resolveDuplicate('{dup_patient_id}', 'skip_duplicate')" in ui_resp.text

    # 2. Direct API plain Resolve on duplicate-patient warning MUST fail with 409
    r_block = client.post(f"/api/jobs/{job_id}/warnings/{dup_warn_id}/resolve", headers=headers)
    assert r_block.status_code == 409, r_block.text
    assert r_block.json()["detail"] == "duplicate_warning_requires_duplicate_resolution"

    # Confirm DB warning is still unresolved and sign-off is still blocked
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute("SELECT resolved FROM public.migration_warnings WHERE id = %s", (dup_warn_id,))
            assert cur.fetchone()["resolved"] is False
            cur.execute(
                "SELECT id FROM public.migration_patients WHERE job_id = %s AND sample_selected = true",
                (job_id,),
            )
            for row in cur.fetchall():
                mark_sample_chart_reviewed(sconn, job_id=job_id, patient_staging_id=row["id"], user=clinician)
        sconn.commit()
        with pytest.raises(ValueError, match="unresolved_blocking_warnings"):
            record_cutover_signoff(
                sconn,
                job_id=job_id,
                user=clinician,
                acknowledged_scope_limits=["Scope acknowledged."],
            )
        sconn.rollback()

    # 3. Plain Resolve on a non-duplicate warning still works and updates reconciliation_json
    r_ok = client.post(f"/api/jobs/{job_id}/warnings/{non_dup_warn_id}/resolve", headers=headers)
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["resolved"] is True

    # 4. Explicit Skip Duplicate workflow clears the duplicate warning and skips duplicate records
    r_skip = client.post(
        f"/api/jobs/{job_id}/patients/{dup_patient_id}/resolve-duplicate",
        json={"action": "skip_duplicate"},
        headers=headers,
    )
    assert r_skip.status_code == 200, r_skip.text
    body = r_skip.json()
    assert body["action"] == "skip_duplicate"
    assert body["warnings_resolved"] >= 1
    assert body["skipped_records"] >= 1
    with staging_conn() as sconn:
        refreshed_job = get_job(sconn, job_id)
        assert refreshed_job["reconciliation_json"]["blocking_unresolved_warnings"] == 0

    # 5. Sign-off and cutover now succeed and write ONLY 1 patient (no duplicate patient row in enclave)
    with staging_conn() as sconn, enclave_conn() as econn:
        scope_gaps = (get_job(sconn, job_id)["reconciliation_json"] or {}).get("scope_gaps") or [
            "Scope acknowledged."
        ]
        record_cutover_signoff(
            sconn,
            job_id=job_id,
            user=clinician,
            acknowledged_scope_limits=scope_gaps,
        )
        sconn.commit()
        execute_cutover(
            sconn,
            econn,
            job_id=job_id,
            storage=storage,
            enclave_storage=storage,
            actor_id=clinician.id,
            actor_role=clinician.role,
        )
        with econn.cursor() as ecur:
            ecur.execute("SELECT count(*) AS cnt FROM public.fhir_patients")
            assert ecur.fetchone()["cnt"] == 1


def test_fix4_plain_resolve_blocks_all_duplicate_codes_and_non_signoff_statuses(clean_databases, tmp_path):
    # Unit checks for warning-code classifier
    for code in [
        "intra_job_duplicate_hin",
        "intra_job_duplicate_hin_conflict",
        "intra_job_duplicate_demographics",
        "intra_job_duplicate_email",
        "intra_job_duplicate_patient",
        "patient_hin_dob_conflict",
        "patient_probable_duplicate",
        "INTRA_JOB_DUPLICATE_HIN",
    ]:
        assert is_duplicate_patient_warning_code(code) is True, code

    for non_dup in [
        None,
        "",
        "unmapped_xml_node",
        "missing_din_active_medication",
        "uncoded_allergy",
        "duplicate_source_patient_key",
    ]:
        assert is_duplicate_patient_warning_code(non_dup) is False, non_dup

    clinic_id, clinician = _seed_clinician("p2-fix4b", "clinician.p2fix4b@clinic.test")
    zbytes = _make_zip(
        {
            "p1.xml": _patient_xml(
                vendor_id="P2-4B-1",
                first="Sam",
                last="SyntheticConflict",
                dob="1979-08-21",
                hin="8812345670",
                extra_sections="<VendorNote>Unmapped</VendorNote>",
            )
        }
    )
    job, _ = _stage_and_dry_run(clinic_id=clinic_id, user=clinician, zip_bytes=zbytes, tmp_path=tmp_path)
    job_id = str(job["id"])

    stg_enc = FieldEncryptor.for_staging(clinic_slug="p2-fix4b", job_id=job_id)
    inserted_dup_ids: list[str] = []
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute("SELECT id FROM public.migration_patients WHERE job_id = %s LIMIT 1", (job_id,))
            patient_staging_id = str(cur.fetchone()["id"])
            for code in ("patient_hin_dob_conflict", "patient_probable_duplicate", "intra_job_duplicate_email"):
                cur.execute(
                    """
                    INSERT INTO public.migration_warnings (
                        job_id, clinic_id, patient_staging_id, clinical_category,
                        warning_code, severity, source_path, encrypted_raw_text, resolved
                    ) VALUES (%s, %s, %s, 'demographics', %s, 'blocking', 'p1.xml', %s, false)
                    RETURNING id
                    """,
                    (job_id, clinic_id, patient_staging_id, code, stg_enc.encrypt_str(f"Synthetic {code}")),
                )
                inserted_dup_ids.append(str(cur.fetchone()["id"]))
            cur.execute(
                """
                SELECT id FROM public.migration_warnings
                WHERE job_id = %s AND warning_code NOT LIKE 'intra_job_duplicate%%'
                  AND warning_code NOT IN ('patient_hin_dob_conflict', 'patient_probable_duplicate')
                LIMIT 1
                """,
                (job_id,),
            )
            normal_warn_id = str(cur.fetchone()["id"])
        sconn.commit()

    client, headers = _login("clinician.p2fix4b@clinic.test")

    # Every duplicate-patient warning code must be rejected by plain Resolve with 409
    for wid in inserted_dup_ids:
        r = client.post(f"/api/jobs/{job_id}/warnings/{wid}/resolve", headers=headers)
        assert r.status_code == 409
        assert r.json()["detail"] == "duplicate_warning_requires_duplicate_resolution"

    # Explicit duplicate resolution clears all three duplicate warnings
    r_keep = client.post(
        f"/api/jobs/{job_id}/patients/{patient_staging_id}/resolve-duplicate",
        json={"action": "keep_separate"},
        headers=headers,
    )
    assert r_keep.status_code == 200, r_keep.text
    assert r_keep.json()["warnings_resolved"] == 3

    # Once job moves to 'approved', plain Resolve even on a normal warning is rejected with 409
    _review_all_samples_and_signoff(job_id, clinician)
    r_after = client.post(f"/api/jobs/{job_id}/warnings/{normal_warn_id}/resolve", headers=headers)
    assert r_after.status_code == 409
    assert "invalid_job_status_for_warning_resolution:approved" in r_after.json()["detail"]


# =============================================================================
# FIX 5: Rollback acquires per-job advisory lock & rejects while cutting_over
# =============================================================================


def test_fix5_rollback_acquires_job_advisory_lock_and_blocks_concurrent_cutover(clean_databases, tmp_path):
    clinic_id, clinician = _seed_clinician("p2-fix5a", "clinician.p2fix5a@clinic.test")
    zbytes = _make_zip(
        {
            "p1.xml": _patient_xml(
                vendor_id="P2-LOCK-1",
                first="Taylor",
                last="SyntheticLock",
                dob="1990-01-15",
                hin="6612345678",
                extra_sections="""
    <ProblemList>
      <DiagnosisDescription>Essential hypertension</DiagnosisDescription>
      <DiagnosisCode><cdsd:CodingSystem>ICD-10-CA</cdsd:CodingSystem><cdsd:Code>I10</cdsd:Code></DiagnosisCode>
      <LifeStage>A</LifeStage>
      <ProblemStatus>Active</ProblemStatus>
    </ProblemList>""",
            )
        }
    )
    job, storage = _stage_and_dry_run(clinic_id=clinic_id, user=clinician, zip_bytes=zbytes, tmp_path=tmp_path)
    job_id = str(job["id"])
    _review_all_samples_and_signoff(job_id, clinician)

    client, headers = _login("clinician.p2fix5a@clinic.test")

    # 1. During active execute_cutover (inside on_batch_progress callback, while cutover holds
    #    the per-job advisory lock and job status is 'cutting_over'), concurrent rollback MUST be rejected.
    concurrent_checks: dict[str, Any] = {}

    def _attempt_concurrent_rollback(_processed: int) -> None:
        if concurrent_checks:
            return
        with staging_conn() as sconn2, enclave_conn() as econn2:
            with pytest.raises(JobAlreadyProcessingError, match="job_already_processing"):
                rollback_batch(
                    sconn2,
                    econn2,
                    job_id=job_id,
                    storage=storage,
                    enclave_storage=storage,
                    actor_id=clinician.id,
                    actor_role=clinician.role,
                )
            concurrent_checks["direct_blocked"] = True
        api_resp = client.post(f"/api/jobs/{job_id}/rollback", headers=headers)
        concurrent_checks["api_status"] = api_resp.status_code
        concurrent_checks["api_detail"] = api_resp.json().get("detail")

    with staging_conn() as sconn, enclave_conn() as econn:
        res = execute_cutover(
            sconn,
            econn,
            job_id=job_id,
            storage=storage,
            enclave_storage=storage,
            actor_id=clinician.id,
            actor_role=clinician.role,
            on_batch_progress=_attempt_concurrent_rollback,
        )
        assert res["rows_written"] >= 2

    assert concurrent_checks == {
        "direct_blocked": True,
        "api_status": 409,
        "api_detail": "job_already_processing",
    }

    # 2. Even when status is 'cut_over', holding the same per-job advisory lock blocks rollback
    with staging_conn() as lock_conn:
        assert try_acquire_job_lock(lock_conn, job_id) is True
        try:
            with staging_conn() as sconn2, enclave_conn() as econn2:
                with pytest.raises(JobAlreadyProcessingError, match="job_already_processing"):
                    rollback_batch(
                        sconn2,
                        econn2,
                        job_id=job_id,
                        storage=storage,
                        enclave_storage=storage,
                        actor_id=clinician.id,
                        actor_role=clinician.role,
                    )
            r_locked = client.post(f"/api/jobs/{job_id}/rollback", headers=headers)
            assert r_locked.status_code == 409
            assert r_locked.json()["detail"] == "job_already_processing"
        finally:
            release_job_lock(lock_conn, job_id)

    # Confirm enclave rows are still intact after all rejected rollback attempts
    with enclave_conn() as econn:
        with econn.cursor() as ecur:
            ecur.execute("SELECT count(*) AS cnt FROM public.fhir_patients")
            assert ecur.fetchone()["cnt"] == 1

    # 3. Once lock is released and job is 'cut_over', rollback succeeds cleanly
    with staging_conn() as sconn, enclave_conn() as econn:
        rb = rollback_batch(
            sconn,
            econn,
            job_id=job_id,
            storage=storage,
            enclave_storage=storage,
            actor_id=clinician.id,
            actor_role=clinician.role,
        )
        assert rb["rows_deleted"] >= 2
        assert get_job(sconn, job_id)["status"] == "rolled_back"


def test_fix5_rollback_rejects_cutting_over_status_without_lock_and_disallows_transition(
    clean_databases, tmp_path
):
    assert "rolled_back" not in ALLOWED_TRANSITIONS["cutting_over"]

    clinic_id, clinician = _seed_clinician("p2-fix5b", "clinician.p2fix5b@clinic.test")
    zbytes = _make_zip(
        {
            "p1.xml": _patient_xml(
                vendor_id="P2-CUTOVER-STATUS",
                first="Morgan",
                last="SyntheticCutting",
                dob="1985-05-05",
                hin="5512345678",
            )
        }
    )
    job, storage = _stage_and_dry_run(clinic_id=clinic_id, user=clinician, zip_bytes=zbytes, tmp_path=tmp_path)
    job_id = str(job["id"])
    _review_all_samples_and_signoff(job_id, clinician)

    with staging_conn() as sconn, enclave_conn() as econn:
        execute_cutover(
            sconn,
            econn,
            job_id=job_id,
            storage=storage,
            enclave_storage=storage,
            actor_id=clinician.id,
            actor_role=clinician.role,
        )
        # Simulate an orphaned job stuck in 'cutting_over' with no advisory lock currently held
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_jobs SET status = 'cutting_over' WHERE id = %s", (job_id,))
        sconn.commit()

        # State machine must disallow cutting_over -> rolled_back
        with pytest.raises(IllegalStateTransitionError):
            transition_job(sconn, job_id=job_id, to_status="rolled_back", actor_id=clinician.id, actor_role=clinician.role)
        sconn.rollback()

        # Direct rollback_batch must atomically check status and reject with RollbackBlockedError
        with pytest.raises(RollbackBlockedError, match="rollback_blocked_while_cutting_over"):
            rollback_batch(
                sconn,
                econn,
                job_id=job_id,
                storage=storage,
                enclave_storage=storage,
                actor_id=clinician.id,
                actor_role=clinician.role,
            )
        sconn.rollback()

    # Verify the advisory lock was cleanly released in finally:
    with staging_conn() as check_conn:
        assert try_acquire_job_lock(check_conn, job_id) is True
        release_job_lock(check_conn, job_id)

    # HTTP API must also return 409 rollback_blocked_while_cutting_over
    client, headers = _login("clinician.p2fix5b@clinic.test")
    r = client.post(f"/api/jobs/{job_id}/rollback", headers=headers)
    assert r.status_code == 409
    assert r.json()["detail"] == "rollback_blocked_while_cutting_over"

    # Enclave patient row must NOT have been deleted
    with enclave_conn() as econn:
        with econn.cursor() as ecur:
            ecur.execute("SELECT count(*) AS cnt FROM public.fhir_patients")
            assert ecur.fetchone()["cnt"] == 1


# =============================================================================
# FIX 6: Physician-approved/signed rollback safety check & TEXT[] array restore
# =============================================================================


def test_fix6_detect_clinician_edit_and_rollback_block_physician_approved_and_signed_records(
    clean_databases, tmp_path
):
    # 1. Unit checks for _detect_clinician_edit()
    assert _detect_clinician_edit({"physician_approved": False, "physician_review_status": "not_applicable"}) == []
    assert _detect_clinician_edit({"physician_review_status": "pending", "review_status": "unreviewed"}) == []
    assert "physician_approved" in _detect_clinician_edit({"physician_approved": True})
    assert "physician_approved" in _detect_clinician_edit({"physician_approved_at": "2026-12-23T00:00:00Z"})
    assert "physician_approved" in _detect_clinician_edit({"physician_approved_by": "00000000-0000-0000-0000-000000000001"})
    assert "physician_review_completed" in _detect_clinician_edit({"physician_review_completed_at": "2026-12-23T00:00:00Z"})
    assert "physician_review_completed" in _detect_clinician_edit({"physician_review_started_at": "2026-12-23T00:00:00Z"})
    assert "physician_review_completed" in _detect_clinician_edit({"physician_reviewer_id": "00000000-0000-0000-0000-000000000001"})
    assert "physician_review_completed" in _detect_clinician_edit({"sign_and_send_opened_at": "2026-12-23T00:00:00Z"})
    assert any("physician_review_status=completed" in r for r in _detect_clinician_edit({"physician_review_status": "completed"}))
    assert "reviewed_by_set" in _detect_clinician_edit({"reviewed_by": "00000000-0000-0000-0000-000000000001"})
    assert "signed" in _detect_clinician_edit({"signed_at": "2026-12-23T00:00:00Z"})
    assert "signed" in _detect_clinician_edit({"signed_by": "00000000-0000-0000-0000-000000000001"})

    # 2. Live enclave Postgres rollback safety checks across conditions, encounters, documents
    #    Explicitly WITHOUT bumping updated_at or meta_version_id!
    clinic_id, clinician = _seed_clinician("p2-fix6a", "clinician.p2fix6a@clinic.test")
    zbytes = _make_zip(
        {
            "p1.xml": _patient_xml(
                vendor_id="P2-APPROVAL-1",
                first="Casey",
                last="SyntheticApproval",
                dob="1977-03-10",
                hin="4412345678",
                extra_sections="""
    <ProblemList>
      <DiagnosisDescription>Type 2 diabetes mellitus</DiagnosisDescription>
      <DiagnosisCode><cdsd:CodingSystem>ICD-10-CA</cdsd:CodingSystem><cdsd:Code>E11</cdsd:Code></DiagnosisCode>
      <LifeStage>A</LifeStage>
      <ProblemStatus>Active</ProblemStatus>
    </ProblemList>
    <ClinicalNotes>
      <NoteType>Progress Note</NoteType>
      <EventDateTime><cdsd:FullDate>2025-11-10</cdsd:FullDate></EventDateTime>
      <MyClinicalNotesContent>Synthetic follow-up note for approval guard test.</MyClinicalNotesContent>
    </ClinicalNotes>""",
            )
        }
    )
    job, storage = _stage_and_dry_run(clinic_id=clinic_id, user=clinician, zip_bytes=zbytes, tmp_path=tmp_path)
    job_id = str(job["id"])
    _review_all_samples_and_signoff(job_id, clinician)

    with staging_conn() as sconn, enclave_conn() as econn:
        execute_cutover(
            sconn,
            econn,
            job_id=job_id,
            storage=storage,
            enclave_storage=storage,
            actor_id=clinician.id,
            actor_role=clinician.role,
        )

    # Insert a synthetic practitioner row so FK-constrained physician_approved_by / physician_reviewer_id / reviewed_by can be tested
    with enclave_conn() as econn:
        with econn.cursor() as ecur:
            ecur.execute(
                """
                INSERT INTO public.fhir_practitioners (email, password_hash, family_name, given_name, display_id)
                VALUES ('dr.synth.p2@clinic.test', 'not-a-real-hash', 'SyntheticMD', 'Pat', 'PRAC-P2-SYNTH-1')
                RETURNING id
                """
            )
            practitioner_id = str(ecur.fetchone()["id"])
        econn.commit()

    approval_mutations = [
        # (apply_sql, params, revert_sql) — all preserve updated_at = created_at and meta_version_id = 1
        (
            "UPDATE public.fhir_conditions SET physician_approved = true WHERE updated_at = created_at",
            None,
            "UPDATE public.fhir_conditions SET physician_approved = false",
        ),
        (
            "UPDATE public.fhir_conditions SET physician_approved_at = CURRENT_TIMESTAMP WHERE updated_at = created_at",
            None,
            "UPDATE public.fhir_conditions SET physician_approved_at = NULL",
        ),
        (
            "UPDATE public.fhir_conditions SET physician_approved_by = %s WHERE updated_at = created_at",
            (practitioner_id,),
            "UPDATE public.fhir_conditions SET physician_approved_by = NULL",
        ),
        (
            "UPDATE public.fhir_encounters SET physician_review_completed_at = CURRENT_TIMESTAMP WHERE updated_at = created_at",
            None,
            "UPDATE public.fhir_encounters SET physician_review_completed_at = NULL",
        ),
        (
            "UPDATE public.fhir_encounters SET physician_reviewer_id = %s WHERE updated_at = created_at",
            (practitioner_id,),
            "UPDATE public.fhir_encounters SET physician_reviewer_id = NULL",
        ),
        (
            "UPDATE public.fhir_encounters SET physician_review_status = 'completed' WHERE updated_at = created_at",
            None,
            "UPDATE public.fhir_encounters SET physician_review_status = 'not_applicable'",
        ),
        (
            "UPDATE public.fhir_encounters SET sign_and_send_opened_at = CURRENT_TIMESTAMP WHERE updated_at = created_at",
            None,
            "UPDATE public.fhir_encounters SET sign_and_send_opened_at = NULL",
        ),
        (
            "UPDATE public.fhir_documents SET reviewed_by = %s WHERE updated_at = created_at",
            (practitioner_id,),
            "UPDATE public.fhir_documents SET reviewed_by = NULL",
        ),
    ]

    client, headers = _login("clinician.p2fix6a@clinic.test")

    try:
        for idx, (apply_sql, params, revert_sql) in enumerate(approval_mutations):
            with enclave_conn() as econn:
                with econn.cursor() as ecur:
                    ecur.execute(apply_sql, params)
                    assert ecur.rowcount >= 1, f"Mutation did not match any enclave row: {apply_sql}"
                econn.commit()

            with staging_conn() as sconn, enclave_conn() as econn:
                with pytest.raises(RollbackBlockedError, match="clinician_edited_rows_detected"):
                    rollback_batch(
                        sconn,
                        econn,
                        job_id=job_id,
                        storage=storage,
                        enclave_storage=storage,
                        actor_id=clinician.id,
                        actor_role=clinician.role,
                    )
                sconn.rollback()

            if idx == 0:
                r_api = client.post(f"/api/jobs/{job_id}/rollback", headers=headers)
                assert r_api.status_code == 409
                assert "clinician_edited_rows_detected" in r_api.json()["detail"]

            # Verify rows were NOT deleted
            with enclave_conn() as econn:
                with econn.cursor() as ecur:
                    ecur.execute("SELECT count(*) AS cnt FROM public.fhir_conditions")
                    assert ecur.fetchone()["cnt"] == 1
                    ecur.execute(revert_sql)
                econn.commit()

        # Once reverted to unedited/unapproved imported state, rollback succeeds cleanly
        with staging_conn() as sconn, enclave_conn() as econn:
            rb = rollback_batch(
                sconn,
                econn,
                job_id=job_id,
                storage=storage,
                enclave_storage=storage,
                actor_id=clinician.id,
                actor_role=clinician.role,
            )
            assert rb["rows_deleted"] >= 3
            with econn.cursor() as ecur:
                ecur.execute("SELECT count(*) AS cnt FROM public.fhir_patients")
                assert ecur.fetchone()["cnt"] == 0
    finally:
        with enclave_conn() as econn:
            with econn.cursor() as ecur:
                ecur.execute("DELETE FROM public.fhir_practitioners WHERE id = %s", (practitioner_id,))
            econn.commit()


def test_fix6_serialize_val_and_delta_rollback_restores_postgres_text_array_columns(clean_databases, tmp_path):
    # 1. Unit checks for _serialize_val()
    assert _serialize_val(["she", "her"], "ARRAY") == ["she", "her"]
    assert isinstance(_serialize_val(["she", "her"], "ARRAY"), list)
    assert _serialize_val(["they", "them"], "text[]") == ["they", "them"]
    assert _serialize_val(("he", "him"), "ARRAY") == ["he", "him"]
    assert _serialize_val([], "ARRAY") == []
    assert _serialize_val('["she", "her"]', "ARRAY") == ["she", "her"]
    assert _serialize_val(None, "ARRAY") is None
    # Non-ARRAY (e.g. jsonb) still serializes lists/dicts to JSON strings
    assert _serialize_val(["a", "b"], "jsonb") == '["a", "b"]'
    assert _serialize_val({"key": "val"}, "jsonb") == '{"key": "val"}'

    # 2. End-to-end Delta Cutover + Rollback restoring PostgreSQL text[] array columns
    clinic_id, clinician = _seed_clinician("p2-fix6b", "clinician.p2fix6b@clinic.test")
    sections_v1 = """
    <MedicationsAndTreatments>
      <PrescriptionIdentifier>RX-ARR-1</PrescriptionIdentifier>
      <DrugName>Metformin 500mg</DrugName>
      <DrugIdentificationNumber>02242974</DrugIdentificationNumber>
      <Dosage>500</Dosage>
      <DosageUnitOfMeasure>mg</DosageUnitOfMeasure>
      <Frequency>BID</Frequency>
      <Route>PO</Route>
      <Quantity>60</Quantity>
      <PrescriptionWrittenDate><cdsd:FullDate>2024-01-10</cdsd:FullDate></PrescriptionWrittenDate>
      <StartDate><cdsd:FullDate>2024-01-10</cdsd:FullDate></StartDate>
    </MedicationsAndTreatments>
    <Immunizations>
      <ImmunizationName>Influenza Quadrivalent</ImmunizationName>
      <ImmunizationCode><cdsd:CodingSystem>SNOMED-CT</cdsd:CodingSystem><cdsd:Code>1181000221105</cdsd:Code></ImmunizationCode>
      <Date><cdsd:FullDate>2025-10-15</cdsd:FullDate></Date>
      <LotNumber>LOT-V1</LotNumber>
    </Immunizations>"""

    z_initial = _make_zip(
        {
            "p1.xml": _patient_xml(
                vendor_id="P2-ARR-1",
                first="Riley",
                last="SyntheticArray",
                dob="1988-07-19",
                hin="3312345678",
                phone="416-555-0111",
                extra_sections=sections_v1,
            )
        }
    )
    job1, storage1 = _stage_and_dry_run(
        clinic_id=clinic_id, user=clinician, zip_bytes=z_initial, tmp_path=tmp_path, mode="initial", filename="init.zip"
    )
    _review_all_samples_and_signoff(str(job1["id"]), clinician)
    with staging_conn() as sconn, enclave_conn() as econn:
        execute_cutover(
            sconn,
            econn,
            job_id=job1["id"],
            storage=storage1,
            enclave_storage=storage1,
            actor_id=clinician.id,
            actor_role=clinician.role,
        )

    # Populate PostgreSQL text[] columns on the existing enclave rows (without bumping updated_at/meta_version_id)
    with enclave_conn() as econn:
        with econn.cursor() as ecur:
            ecur.execute(
                """
                UPDATE public.fhir_patients
                SET pronouns_subject = ARRAY['she', 'her']::text[],
                    pronouns_object = ARRAY[]::text[]
                """
            )
            assert ecur.rowcount == 1
            ecur.execute(
                """
                UPDATE public.fhir_immunizations
                SET curated_vaccine_ids = ARRAY['cvx-141', 'cvx-150']::text[]
                """
            )
            assert ecur.rowcount == 1
            ecur.execute(
                """
                UPDATE public.fhir_medication_requests
                SET curated_vaccine_ids = ARRAY['vac-alpha', 'vac-beta']::text[]
                """
            )
            assert ecur.rowcount == 1
        econn.commit()

    # Delta export modifies patient phone, medication dosage, and immunization lot number
    # so execute_cutover() snapshots prior versions (containing text[] arrays) and updates the enclave rows.
    sections_v2 = """
    <MedicationsAndTreatments>
      <PrescriptionIdentifier>RX-ARR-1</PrescriptionIdentifier>
      <DrugName>Metformin 850mg</DrugName>
      <DrugIdentificationNumber>02242974</DrugIdentificationNumber>
      <Dosage>850</Dosage>
      <DosageUnitOfMeasure>mg</DosageUnitOfMeasure>
      <Frequency>BID</Frequency>
      <Route>PO</Route>
      <Quantity>60</Quantity>
      <PrescriptionWrittenDate><cdsd:FullDate>2024-01-10</cdsd:FullDate></PrescriptionWrittenDate>
      <StartDate><cdsd:FullDate>2024-01-10</cdsd:FullDate></StartDate>
    </MedicationsAndTreatments>
    <Immunizations>
      <ImmunizationName>Influenza Quadrivalent</ImmunizationName>
      <ImmunizationCode><cdsd:CodingSystem>SNOMED-CT</cdsd:CodingSystem><cdsd:Code>1181000221105</cdsd:Code></ImmunizationCode>
      <Date><cdsd:FullDate>2025-10-15</cdsd:FullDate></Date>
      <LotNumber>LOT-V2-DELTA</LotNumber>
    </Immunizations>"""

    z_delta = _make_zip(
        {
            "p1.xml": _patient_xml(
                vendor_id="P2-ARR-1",
                first="Riley",
                last="SyntheticArray",
                dob="1988-07-19",
                hin="3312345678",
                phone="416-555-0222",
                extra_sections=sections_v2,
            )
        }
    )
    job2, storage2 = _stage_and_dry_run(
        clinic_id=clinic_id, user=clinician, zip_bytes=z_delta, tmp_path=tmp_path, mode="delta", filename="delta.zip"
    )
    _review_all_samples_and_signoff(str(job2["id"]), clinician)

    with staging_conn() as sconn, enclave_conn() as econn:
        delta_res = execute_cutover(
            sconn,
            econn,
            job_id=job2["id"],
            storage=storage2,
            enclave_storage=storage2,
            actor_id=clinician.id,
            actor_role=clinician.role,
        )
        assert delta_res["rows_updated"] >= 3

        with sconn.cursor() as scur:
            scur.execute(
                "SELECT target_table FROM public.migration_prior_versions WHERE batch_id = %s",
                (delta_res["batch_id"],),
            )
            prior_tables = {r["target_table"] for r in scur.fetchall()}
            assert {"fhir_patients", "fhir_immunizations", "fhir_medication_requests"} <= prior_tables

        # Rollback delta batch: MUST restore all text[] columns as native lists without InvalidTextRepresentation
        rb = rollback_batch(
            sconn,
            econn,
            job_id=job2["id"],
            storage=storage2,
            enclave_storage=storage2,
            actor_id=clinician.id,
            actor_role=clinician.role,
        )
        assert rb["rows_restored"] >= 3
        assert get_job(sconn, job2["id"])["status"] == "rolled_back"

        with econn.cursor() as ecur:
            ecur.execute("SELECT pronouns_subject, pronouns_object FROM public.fhir_patients")
            pat_row = ecur.fetchone()
            assert pat_row["pronouns_subject"] == ["she", "her"]
            assert pat_row["pronouns_object"] == []

            ecur.execute("SELECT lot_number, curated_vaccine_ids FROM public.fhir_immunizations")
            imm_row = ecur.fetchone()
            assert imm_row["lot_number"] == "LOT-V1"
            assert imm_row["curated_vaccine_ids"] == ["cvx-141", "cvx-150"]

            ecur.execute("SELECT medication_name, curated_vaccine_ids FROM public.fhir_medication_requests")
            rx_row = ecur.fetchone()
            assert rx_row["medication_name"] == "Metformin 500mg"
            assert rx_row["curated_vaccine_ids"] == ["vac-alpha", "vac-beta"]
