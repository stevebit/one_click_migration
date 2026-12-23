"""Slice 1E Hardening & Acceptance Criteria tests: crash recovery, hostile files, >10MB attachment, conflicts, dedup."""

from __future__ import annotations

import io
import tracemalloc
import zipfile

import pytest

from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.cds_parser import UnsafeXMLError, parse_cds_patient_xml
from app.core.cutover_writer import execute_cutover
from app.core.deduplicator import match_patient_in_enclave
from app.core.encryption import FieldEncryptor
from app.core.jobs import create_job
from app.core.pipeline import run_dry_run_pipeline
from app.core.upload import EICAR_SIGNATURE, SecurityScanError, get_storage, scan_zip_bytes, store_original_file
from app.core.validator import record_cutover_signoff
from app.db.session import enclave_conn, staging_conn
from tests.fixtures.synthetic.generator import build_ps_suite_export_kit


def _make_clinic_and_clinician():
    with staging_conn() as conn:
        cid, uid = create_clinic_and_user(
            conn,
            clinic_slug="hardening-clinic",
            clinic_name="Hardening Clinic",
            enclave_identifier="enclave-hardening",
            user_email="dr.hardening@clinic.test",
            user_full_name="Dr. Hardening",
            role="clinic_clinician",
            password="Password123!",
        )
        conn.commit()
    return cid, AuthenticatedUser(
        id=uid, clinic_id=cid, email="dr.hardening@clinic.test", full_name="Dr. Hardening", role="clinic_clinician"
    )


def test_acceptance_5_hostile_files_rejected():
    # 1. Zip-slip traversal
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../etc/evil.xml", b"<OmdCds/>")
    with pytest.raises(SecurityScanError, match="zip_slip"):
        scan_zip_bytes(buf.getvalue())

    # 2. Zip-bomb compression ratio
    buf2 = io.BytesIO()
    with zipfile.ZipFile(buf2, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.txt", b"A" * (5 * 1024 * 1024))  # Compresses > 1000x
    with pytest.raises(SecurityScanError, match="zip_bomb_ratio_exceeded"):
        scan_zip_bytes(buf2.getvalue())

    # 3. EICAR malware signature
    buf3 = io.BytesIO()
    with zipfile.ZipFile(buf3, "w") as zf:
        zf.writestr("patients/infected.xml", EICAR_SIGNATURE)
    with pytest.raises(SecurityScanError, match="malware_eicar_detected"):
        scan_zip_bytes(buf3.getvalue())

    # 4. XML DTD / XXE entity attack
    xxe_xml = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><OmdCds><PatientRecord/></OmdCds>'
    with pytest.raises(UnsafeXMLError, match="xml_dtd_or_entity_forbidden"):
        parse_cds_patient_xml(xxe_xml, source_file="xxe.xml", job_id="test-xxe", storage=get_storage())


def test_acceptance_1_crash_recovery_mid_cutover(clean_databases):
    clinic_id, clinician = _make_clinic_and_clinician()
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

        # Simulate worker crash after 6 records
        with pytest.raises(RuntimeError, match="simulated_worker_crash_mid_cutover"):
            execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role, crash_after_records=6)
        sconn.rollback()
        econn.rollback()

        # Resume cutover -> zero duplicates, zero missing rows
        res = execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert res["reconciled_counts"]["fhir_patients"]["enclave"] == 4
        assert res["reconciled_counts"]["fhir_allergies"]["enclave"] == res["reconciled_counts"]["fhir_allergies"]["staged"]


def test_acceptance_6_large_attachment_over_10mb_and_bounded_memory(clean_databases):
    clinic_id, clinician = _make_clinic_and_clinician()
    kit = build_ps_suite_export_kit(include_large_attachment=True)

    tracemalloc.start()
    try:
        with staging_conn() as sconn, enclave_conn() as econn:
            job = create_job(
                sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
                created_by=clinician.id, actor_role=clinician.role,
            )
            store_original_file(
                sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
                original_filename="ps_large.zip", data=kit.cds_zip, uploaded_by=clinician.id, actor_role=clinician.role,
            )
            sconn.commit()
            recon = run_dry_run_pipeline(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
            assert recon["parsed_patients"] == 4
            assert recon["failed_patients"] == 0
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    # Peak traced Python heap stays bounded well under 250 MB even with a >10 MB inline base64 PDF
    assert peak_bytes < 250 * 1024 * 1024


def test_blocking_conflicts_and_corrupt_patient_block_signoff(clean_databases):
    clinic_id, clinician = _make_clinic_and_clinician()
    kit = build_ps_suite_export_kit(include_nkda_conflict=True, include_corrupt_patient=True)

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="ps_conflict.zip", data=kit.cds_zip, uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()
        recon = run_dry_run_pipeline(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        # Corrupt patient did NOT stop the job
        assert recon["parsed_patients"] == 5
        assert recon["failed_patients"] == 1
        assert recon["blocking_unresolved_warnings"] >= 1

        # Sign-off MUST be blocked
        with pytest.raises(ValueError, match="unresolved_blocking_warnings"):
            record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=[])


def test_tiered_patient_deduplication(clean_databases):
    enc = FieldEncryptor()
    hin = "1234567890"
    with enclave_conn() as econn:
        with econn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO public.fhir_patients (
                    display_id, family_name, given_name, birth_date, gender,
                    health_card_number, health_card_blind_index
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                ("PAT-EXIST-1", "Doe", "Jane", "1985-04-10", "F", enc.encrypt_str(hin), enc.health_card_blind_index(hin)),
            )
        econn.commit()

        # Exact HIN+DOB + matching name/sex -> exact_match
        r1 = match_patient_in_enclave(
            econn, hin=hin, birth_date="1985-04-10", family_name="Doe", given_name="Jane", gender="F", encryptor=enc
        )
        assert r1.status == "exact_match"

        # Exact HIN+DOB + conflicting name -> conflict
        r2 = match_patient_in_enclave(
            econn, hin=hin, birth_date="1985-04-10", family_name="Different", given_name="Jane", gender="F", encryptor=enc
        )
        assert r2.status == "conflict"

        # Name+DOB+Sex without HIN -> probable_match (never auto-merged)
        r3 = match_patient_in_enclave(
            econn, hin=None, birth_date="1985-04-10", family_name="Doe", given_name="Jane", gender="F", encryptor=enc
        )
        assert r3.status == "probable_match"
