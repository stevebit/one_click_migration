"""Regression tests for QA MEDIUM items 3, 4, 5, and 6:
- Item 3: Multi-patient XML files fail closed with explicit actionable error & zero cross-patient media leak.
- Item 4: Delta cutover commits staging prior-version snapshots BEFORE enclave commit; crash between commits rolls back cleanly without deleting pre-existing live rows.
- Item 5: Bulk PDF exact enclave patient match remaps generated patient UUID (and all documents/FKs/blob URLs) without creating duplicate patients; fuzzy/probable matches keep review behaviour.
- Item 6: Missing vital units (CareElements Weight/Height/WaistCircumference/Temperature and unlabelled A1C) never silently assume units; warnings surface into job reconciliation; labelled units convert cleanly.

All fixtures use synthetic data only (zero real PHI).
"""

from __future__ import annotations

import base64
import io
import uuid
import zipfile
from pathlib import Path
from typing import Any

import pytest
from PIL import Image

from app.core.auth import AuthenticatedUser, hash_password
from app.core.cds_parser import MultiPatientXMLError, parse_cds_patient_xml
from app.core.cutover_writer import execute_cutover, rollback_batch
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import map_patient_chart
from app.core.jobs import create_job, get_job, release_job_lock, try_acquire_job_lock
from app.core.normalizer import normalize_vital_to_si
from app.core.pipeline import run_dry_run_pipeline
from app.core.upload import LocalFSStorageBackend, get_enclave_storage, store_original_file
from app.core.validator import mark_sample_chart_reviewed, record_cutover_signoff
from app.db.session import enclave_conn, staging_conn

SYNTH_PDF_A = b"%PDF-1.4\n% Synthetic Chart A\n1 0 obj <<>> endobj\ntrailer <<>>\n%%EOF\n"
SYNTH_PDF_B = b"%PDF-1.4\n% Synthetic Chart B\n1 0 obj <<>> endobj\ntrailer <<>>\n%%EOF\n"
SYNTH_PDF_C = b"%PDF-1.4\n% Synthetic Chart C\n1 0 obj <<>> endobj\ntrailer <<>>\n%%EOF\n"


def _make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_tiff_bytes() -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (16, 16), color=(240, 240, 240))
    img.save(buf, format="TIFF")
    return buf.getvalue()


def _seed_clinician(slug: str, email: str) -> tuple[str, AuthenticatedUser]:
    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO public.migration_clinics (slug, name, enclave_identifier)
                VALUES (%s, %s, %s) RETURNING id
                """,
                (slug, f"Synthetic QA Clinic {slug}", f"enclave-{slug}"),
            )
            clinic_id = str(cur.fetchone()["id"])
            cur.execute(
                """
                INSERT INTO public.migration_users (clinic_id, email, full_name, role, password_hash)
                VALUES (%s, %s, %s, 'clinic_clinician', %s)
                RETURNING id, clinic_id, email, full_name, role
                """,
                (clinic_id, email, f"Dr. {slug}", hash_password("TestPass123!")),
            )
            u = cur.fetchone()
        conn.commit()
    return clinic_id, AuthenticatedUser(
        id=u["id"],
        clinic_id=u["clinic_id"],
        email=u["email"],
        full_name=u["full_name"],
        role=u["role"],
    )


def _patient_record_block(
    *,
    vendor_id: str,
    first: str,
    last: str,
    dob: str = "1982-05-11",
    hin: str = "4412345678",
    gender: str = "F",
    phone: str = "416-555-0101",
    email: str | None = None,
    body_xml: str = "",
) -> str:
    email_xml = f"<Email>{email}</Email>" if email else ""
    return f"""  <PatientRecord>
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
      <PhoneNumber phoneNumberType="R"><cdsd:phoneNumber>{phone}</cdsd:phoneNumber></PhoneNumber>
      {email_xml}
    </Demographics>
    {body_xml}
  </PatientRecord>"""


def _single_patient_xml(**kwargs: Any) -> bytes:
    block = _patient_record_block(**kwargs)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
{block}
</OmdCds>
""".encode("utf-8")


def _review_and_approve_on_conn(sconn: Any, job_id: str, clinician: AuthenticatedUser) -> None:
    with sconn.cursor() as cur:
        cur.execute(
            "SELECT id FROM public.migration_patients WHERE job_id = %s AND sample_selected = true",
            (job_id,),
        )
        for row in cur.fetchall():
            mark_sample_chart_reviewed(sconn, job_id=job_id, patient_staging_id=row["id"], user=clinician)
    scope_gaps = (get_job(sconn, job_id)["reconciliation_json"] or {}).get("scope_gaps") or [
        "Synthetic QA test acknowledgement"
    ]
    record_cutover_signoff(
        sconn,
        job_id=job_id,
        user=clinician,
        acknowledged_scope_limits=scope_gaps,
        notes="QA regression signoff",
    )
    sconn.commit()


# ===========================================================================
# ITEM 3: Multi-patient XML files fail closed with explicit actionable error
# ===========================================================================


def test_item3_multi_patient_xml_rejected_with_actionable_error_and_no_media_leak(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    b64_p1 = base64.b64encode(SYNTH_PDF_A).decode("ascii")
    b64_p2 = base64.b64encode(SYNTH_PDF_B).decode("ascii")

    p1 = _patient_record_block(
        vendor_id="MP-1",
        first="Alice",
        last="SyntheticOne",
        hin="5100000001",
        body_xml=f"""
        <Reports>
          <ReportID>R-MP-1</ReportID>
          <Class>Consult</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><Media>{b64_p1}</Media></Content>
        </Reports>""",
    )
    p2 = _patient_record_block(
        vendor_id="MP-2",
        first="Bob",
        last="SyntheticTwo",
        hin="5100000002",
        body_xml=f"""
        <Reports>
          <ReportID>R-MP-2</ReportID>
          <Class>Consult</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><Media>{b64_p2}</Media></Content>
        </Reports>""",
    )
    multi_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
{p1}
{p2}
</OmdCds>
""".encode("utf-8")

    with pytest.raises(MultiPatientXMLError) as exc_info:
        parse_cds_patient_xml(
            multi_xml,
            source_file="patients/combined_two.xml",
            job_id="unit-mp-job",
            storage=storage,
        )

    err = exc_info.value
    assert err.code == "multi_patient_xml_not_supported"
    assert err.patient_count == 2
    assert err.source_file == "patients/combined_two.xml"
    assert "patients/combined_two.xml" in str(err)
    assert "2" in str(err)
    assert "one patient per" in str(err).lower()

    # Pre-extracted inline <Media> blobs must be cleaned up so nothing leaks or attaches across patients
    leftover_blobs = storage.list_prefix("migration-staging", "jobs/unit-mp-job/extracted/")
    assert leftover_blobs == []

    # Single-patient XML with inline <Media> still parses cleanly
    single_xml = _single_patient_xml(
        vendor_id="SP-1",
        first="Clara",
        last="SyntheticSingle",
        hin="5100000003",
        body_xml=f"""
        <Reports>
          <ReportID>R-SP-1</ReportID>
          <Class>Consult</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><Media>{b64_p1}</Media></Content>
        </Reports>""",
    )
    chart = parse_cds_patient_xml(
        single_xml,
        source_file="patients/single_p1.xml",
        job_id="unit-sp-job",
        storage=storage,
    )
    assert chart.demographics["vendor_patient_id"] == "SP-1"
    assert len(chart.reports) == 1
    assert len(chart.extracted_media) == 1


def test_item3_multi_patient_xml_surfaces_in_reconciliation_without_crashing_job(clean_databases, tmp_path: Path):
    clinic_id, clinician = _seed_clinician("qa-item3", "clinician.item3@example.test")
    storage = LocalFSStorageBackend(str(tmp_path))

    b64_p1 = base64.b64encode(SYNTH_PDF_A).decode("ascii")
    b64_p2 = base64.b64encode(SYNTH_PDF_B).decode("ascii")

    valid_xml = _single_patient_xml(
        vendor_id="VALID-100",
        first="Elena",
        last="SyntheticValid",
        hin="5200000001",
    )
    two_patient_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
{_patient_record_block(
    vendor_id="COMBINED-A",
    first="First",
    last="CombinedPatient",
    hin="5200000002",
    body_xml=f"<Reports><ReportID>R-A</ReportID><Class>Consult</Class><Format>Binary</Format><FileExtensionAndVersion>pdf</FileExtensionAndVersion><Content><Media>{b64_p1}</Media></Content></Reports>",
)}
{_patient_record_block(
    vendor_id="COMBINED-B",
    first="Second",
    last="CombinedPatient",
    hin="5200000003",
    body_xml=f"<Reports><ReportID>R-B</ReportID><Class>Consult</Class><Format>Binary</Format><FileExtensionAndVersion>pdf</FileExtensionAndVersion><Content><Media>{b64_p2}</Media></Content></Reports>",
)}
</OmdCds>
""".encode("utf-8")

    zip_bytes = _make_zip(
        {
            "patients/valid_100.xml": valid_xml,
            "patients/combined_export.xml": two_patient_xml,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clinician.id,
            actor_role=clinician.role,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="mixed_export.zip",
            data=zip_bytes,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        sconn.commit()

        report = run_dry_run_pipeline(
            sconn,
            econn,
            job_id=job["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )

        # Job must NOT crash: valid patient is parsed, multi-patient file is failed & surfaced
        assert get_job(sconn, job["id"])["status"] == "awaiting_signoff"
        assert report["parsed_patients"] == 1
        assert report["failed_patients"] == 1
        assert report["warning_counts"].get("multi_patient_xml_not_supported") == 1

        file_errors = report.get("file_errors") or []
        mp_errors = [e for e in file_errors if e["source_file"] == "patients/combined_export.xml"]
        assert len(mp_errors) == 1
        assert mp_errors[0]["error_code"] == "multi_patient_xml_not_supported"
        assert mp_errors[0]["patient_count"] == 2
        assert "patients/combined_export.xml" in mp_errors[0]["message"]
        assert "2" in mp_errors[0]["message"]
        assert "one patient per" in mp_errors[0]["message"].lower()

        stg_enc = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job["id"])
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT id, source_file, parse_status, error_code FROM public.migration_patients WHERE job_id = %s",
                (str(job["id"]),),
            )
            pats = {r["source_file"]: r for r in cur.fetchall()}
            assert pats["patients/valid_100.xml"]["parse_status"] == "parsed"
            assert pats["patients/combined_export.xml"]["parse_status"] == "failed"
            assert pats["patients/combined_export.xml"]["error_code"] == "multi_patient_xml_not_supported"

            # Zero staged records for the rejected 2-patient XML (neither patient nor media misattributed)
            cur.execute(
                "SELECT count(*) AS cnt FROM public.migration_records WHERE job_id = %s AND patient_staging_id = %s",
                (str(job["id"]), str(pats["patients/combined_export.xml"]["id"])),
            )
            assert cur.fetchone()["cnt"] == 0

            # Explicit actionable warning stored encrypted in migration_warnings
            cur.execute(
                """
                SELECT source_path, encrypted_raw_text
                FROM public.migration_warnings
                WHERE job_id = %s AND warning_code = 'multi_patient_xml_not_supported'
                """,
                (str(job["id"]),),
            )
            wrow = cur.fetchone()
            assert wrow is not None
            assert wrow["source_path"] == "patients/combined_export.xml"
            wtext = stg_enc.decrypt_str(wrow["encrypted_raw_text"]) or ""
            assert "patients/combined_export.xml" in wtext
            assert "2" in wtext
            assert "one patient per" in wtext.lower()

        # No leftover extracted media from the rejected 2-patient XML
        extracted = storage.list_prefix("migration-staging", f"jobs/{job['id']}/extracted/combined_export/")
        assert extracted == []


# ===========================================================================
# ITEM 4: Delta cutover commit order (staging snapshot BEFORE enclave commit)
# ===========================================================================


class _CommitOrderProxy:
    """Thin proxy around a psycopg connection that records commit order and can fail on a target commit."""

    def __init__(self, conn: Any, label: str, log: list[str], *, fail_on_commit_number: int | None = None) -> None:
        self._conn = conn
        self._label = label
        self._log = log
        self._fail_on_commit_number = fail_on_commit_number
        self._commit_count = 0

    def commit(self) -> None:
        self._commit_count += 1
        self._log.append(f"{self._label}:{self._commit_count}")
        if self._fail_on_commit_number is not None and self._commit_count == self._fail_on_commit_number:
            raise RuntimeError("simulated_crash_between_staging_and_enclave_commit")
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def cursor(self, *args: Any, **kwargs: Any) -> Any:
        return self._conn.cursor(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)


def test_item4_delta_cutover_crash_between_commits_preserves_live_rows_on_rollback(clean_databases, tmp_path: Path):
    clinic_id, clinician = _seed_clinician("qa-item4", "clinician.item4@example.test")
    storage = LocalFSStorageBackend(str(tmp_path))

    # 1. Initial cutover: write a pre-existing live patient + immunization into the enclave
    init_body = """
    <Immunizations>
      <ImmunizationID>IMM-1</ImmunizationID>
      <ImmunizationName>Influenza Quadrivalent</ImmunizationName>
      <Date><cdsd:FullDate>2025-10-01</cdsd:FullDate></Date>
      <LotNumber>LOT-LIVE-V1</LotNumber>
    </Immunizations>"""
    z_init = _make_zip(
        {
            "p1.xml": _single_patient_xml(
                vendor_id="DELTA-P1",
                first="Morgan",
                last="SyntheticDelta",
                dob="1985-03-22",
                hin="6100000001",
                phone="416-555-0100",
                body_xml=init_body,
            )
        }
    )
    with staging_conn() as sconn, enclave_conn() as econn:
        job1 = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clinician.id,
            actor_role=clinician.role,
        )
        store_original_file(
            sconn,
            job_id=job1["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="init.zip",
            data=z_init,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        sconn.commit()
        run_dry_run_pipeline(
            sconn, econn, job_id=job1["id"], actor_id=clinician.id, actor_role=clinician.role, storage=storage
        )
        # Hold advisory lock across signoff + cutover so the Docker worker container cannot race this test
        assert try_acquire_job_lock(sconn, job1["id"])
        try:
            _review_and_approve_on_conn(sconn, str(job1["id"]), clinician)
            init_res = execute_cutover(
                sconn,
                econn,
                job_id=job1["id"],
                actor_id=clinician.id,
                actor_role=clinician.role,
                storage=storage,
                enclave_storage=storage,
                _lock_held=True,
            )
        finally:
            release_job_lock(sconn, job1["id"])
        initial_batch_id = init_res["batch_id"]

    # Capture initial live enclave state before delta cutover
    with enclave_conn() as econn:
        with econn.cursor() as ecur:
            ecur.execute("SELECT id, migration_batch_id, phone FROM public.fhir_patients")
            live_pat_before = dict(ecur.fetchone())
            ecur.execute("SELECT id, migration_batch_id, lot_number FROM public.fhir_immunizations")
            live_imm_before = dict(ecur.fetchone())
    assert live_imm_before["lot_number"] == "LOT-LIVE-V1"
    assert str(live_pat_before["migration_batch_id"]) == initial_batch_id

    # 2. Delta export: updates patient phone & existing immunization lot_number, AND adds a brand-new immunization
    delta_body = """
    <Immunizations>
      <ImmunizationID>IMM-1</ImmunizationID>
      <ImmunizationName>Influenza Quadrivalent</ImmunizationName>
      <Date><cdsd:FullDate>2025-10-01</cdsd:FullDate></Date>
      <LotNumber>LOT-DELTA-V2</LotNumber>
    </Immunizations>
    <Immunizations>
      <ImmunizationID>IMM-2-NEW</ImmunizationID>
      <ImmunizationName>Tdap</ImmunizationName>
      <Date><cdsd:FullDate>2026-01-12</cdsd:FullDate></Date>
      <LotNumber>LOT-NEW-ONLY</LotNumber>
    </Immunizations>"""
    z_delta = _make_zip(
        {
            "p1.xml": _single_patient_xml(
                vendor_id="DELTA-P1",
                first="Morgan",
                last="SyntheticDelta",
                dob="1985-03-22",
                hin="6100000001",
                phone="416-555-0299",
                body_xml=delta_body,
            )
        }
    )
    with staging_conn() as sconn, enclave_conn() as econn:
        job2 = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="delta",
            created_by=clinician.id,
            actor_role=clinician.role,
        )
        store_original_file(
            sconn,
            job_id=job2["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="delta.zip",
            data=z_delta,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        sconn.commit()
        run_dry_run_pipeline(
            sconn, econn, job_id=job2["id"], actor_id=clinician.id, actor_role=clinician.role, storage=storage
        )

    # 3. Simulate a crash AFTER staging commits the prior-version snapshot for fhir_immunizations
    #    (enclave commit #1 = binding, #2 = fhir_patients chunk commits, #3 = fhir_immunizations chunk FAILS!)
    #    This exercises BOTH:
    #      - a prior-version snapshot whose enclave update DID commit (fhir_patients), AND
    #      - a prior-version snapshot whose enclave update NEVER committed (fhir_immunizations)!
    commit_log: list[str] = []
    with staging_conn() as real_sconn, enclave_conn() as real_econn:
        assert try_acquire_job_lock(real_sconn, job2["id"])
        try:
            _review_and_approve_on_conn(real_sconn, str(job2["id"]), clinician)
            s_proxy = _CommitOrderProxy(real_sconn, "staging", commit_log)
            e_proxy = _CommitOrderProxy(real_econn, "enclave", commit_log, fail_on_commit_number=3)
            with pytest.raises(RuntimeError, match="simulated_crash_between_staging_and_enclave_commit"):
                execute_cutover(
                    s_proxy,
                    e_proxy,
                    job_id=job2["id"],
                    actor_id=clinician.id,
                    actor_role=clinician.role,
                    storage=storage,
                    enclave_storage=storage,
                    _lock_held=True,
                )
        finally:
            release_job_lock(real_sconn, job2["id"])

    # Verify staging commit happened BEFORE enclave commit for the chunk that crashed!
    enclave_3_idx = commit_log.index("enclave:3")
    assert commit_log[enclave_3_idx - 1].startswith("staging:"), f"Expected staging commit before enclave:3, got {commit_log}"

    # Verify BOTH prior-version snapshots are durably committed in staging even though enclave:3 failed!
    with staging_conn() as sconn:
        j2 = get_job(sconn, job2["id"])
        assert j2["status"] == "failed"
        delta_batch_id = str(j2["current_batch_id"])
        with sconn.cursor() as scur:
            scur.execute(
                "SELECT target_table FROM public.migration_prior_versions WHERE batch_id = %s",
                (delta_batch_id,),
            )
            snap_tables = {r["target_table"] for r in scur.fetchall()}
            assert {"fhir_patients", "fhir_immunizations"} <= snap_tables

    # 4. Rollback the failed delta batch -> MUST restore fhir_patients AND leave pre-existing
    #    fhir_immunizations intact (NOT deleted!) while leaving no uncommitted new delta rows.
    with staging_conn() as sconn, enclave_conn() as econn:
        rb = rollback_batch(
            sconn,
            econn,
            job_id=job2["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=storage,
            enclave_storage=storage,
        )
        assert get_job(sconn, job2["id"])["status"] == "rolled_back"
        # fhir_patients was updated in chunk 1 so it is restored; fhir_immunizations never committed in enclave
        assert rb["rows_restored"] == 1

    with enclave_conn() as econn:
        with econn.cursor() as ecur:
            ecur.execute("SELECT id, migration_batch_id, phone FROM public.fhir_patients")
            pats_after = ecur.fetchall()
            assert len(pats_after) == 1
            assert pats_after[0]["id"] == live_pat_before["id"]
            assert str(pats_after[0]["migration_batch_id"]) == initial_batch_id
            assert pats_after[0]["phone"] == live_pat_before["phone"]

            ecur.execute("SELECT id, migration_batch_id, lot_number FROM public.fhir_immunizations")
            imms_after = ecur.fetchall()
            assert len(imms_after) == 1
            assert imms_after[0]["id"] == live_imm_before["id"]
            assert str(imms_after[0]["migration_batch_id"]) == initial_batch_id
            assert imms_after[0]["lot_number"] == "LOT-LIVE-V1"


# ===========================================================================
# ITEM 5: Bulk PDF exact patient match remap (no duplicate patients)
# ===========================================================================


def test_item5_bulk_pdf_exact_match_remaps_patient_and_docs_no_duplicate(clean_databases, tmp_path: Path):
    clinic_id, clinician = _seed_clinician("qa-item5", "clinician.item5@example.test")
    storage = LocalFSStorageBackend(str(tmp_path))
    enclave_enc = FieldEncryptor.for_clinic(clinic_slug="qa-item5")

    # 1. Pre-populate two live patients in the enclave (one to exact-match, one to probable-match without HIN)
    existing_exact_id = str(uuid.uuid4())
    existing_prob_id = str(uuid.uuid4())
    with enclave_conn() as econn:
        with econn.cursor() as ecur:
            ecur.execute(
                """
                INSERT INTO public.fhir_patients (
                    id, display_id, given_name, family_name, birth_date, gender,
                    email, health_card_number, health_card_blind_index,
                    sms_notifications, email_notifications, push_notifications,
                    source_system, source_record_key, source_content_hash
                ) VALUES
                (%s, 'PAT-LIVE-EXACT', 'Jordan', 'SyntheticMatch', '1980-06-15', 'female',
                 'jordan.match@example.test', %s, %s, false, false, false,
                 'ps_suite_cds', 'patient:LIVE-EXACT', 'hash-live-exact'),
                (%s, 'PAT-LIVE-PROB', 'Taylor', 'SyntheticProbable', '1975-09-20', 'male',
                 NULL, %s, %s, false, false, false,
                 'ps_suite_cds', 'patient:LIVE-PROB', 'hash-live-prob')
                """,
                (
                    existing_exact_id,
                    enclave_enc.encrypt_str("7700112233"),
                    enclave_enc.health_card_blind_index("7700112233"),
                    existing_prob_id,
                    enclave_enc.encrypt_str("7700998877"),
                    enclave_enc.health_card_blind_index("7700998877"),
                ),
            )
        econn.commit()

    # 2. Build a Bulk PDF package with:
    #    - BP-EXACT: exact match on HIN + DOB + Name + Gender (plus same email!), with 2 PDFs + 1 TIFF
    #    - BP-NEW: brand-new patient (no match in enclave)
    #    - BP-PROB: same Name + DOB + Gender as LIVE-PROB, NO HIN -> probable_match (must NOT auto-remap!)
    patient_list_csv = (
        "PatientID,FirstName,LastName,DOB,Gender,HIN,Email,Phone\n"
        "BP-EXACT,Jordan,SyntheticMatch,1980-06-15,female,7700112233,jordan.match@example.test,416-555-0301\n"
        "BP-NEW,Casey,SyntheticNew,1992-11-03,male,7700445566,casey.new@example.test,416-555-0302\n"
        "BP-PROB,Taylor,SyntheticProbable,1975-09-20,male,,taylor.prob@example.test,416-555-0303\n"
    ).encode("utf-8")

    appointments_csv = (
        "AppointmentID,PatientID,Date,Time,Duration,Purpose,Status\n"
        "APT-BP-1,BP-EXACT,2026-04-10,10:30,20,Follow-up,booked\n"
    ).encode("utf-8")

    bulk_zip = _make_zip(
        {
            "Jordan_SyntheticMatch_BP-EXACT.pdf": SYNTH_PDF_A,
            "Jordan_SyntheticMatch_BP-EXACT_extra.pdf": SYNTH_PDF_B,
            "Jordan_SyntheticMatch_BP-EXACT_scan.tif": _make_tiff_bytes(),
            "Casey_SyntheticNew_BP-NEW.pdf": SYNTH_PDF_C,
            "Taylor_SyntheticProbable_BP-PROB.pdf": SYNTH_PDF_A,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="bulk_pdf",
            mode="bulk_pdf",
            created_by=clinician.id,
            actor_role=clinician.role,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="bulk_pdf_zip",
            original_filename="bulk_charts.zip",
            data=bulk_zip,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="patient_list_csv",
            original_filename="PatientList.csv",
            data=patient_list_csv,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="appointments_csv",
            original_filename="Appointments.csv",
            data=appointments_csv,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        sconn.commit()

        report = run_dry_run_pipeline(
            sconn,
            econn,
            job_id=job["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        assert report["parsed_patients"] == 3
        assert report["exact_duplicate_patients"] == 1
        assert report["probable_duplicate_patients"] == 1
        assert report["warning_counts"].get("patient_probable_duplicate") == 1

        # Verify staging records: BP-EXACT is remapped to existing_exact_id; BP-PROB is NOT remapped
        stg_enc = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job["id"])
        with sconn.cursor() as scur:
            scur.execute(
                "SELECT source_patient_key, dedup_status, matched_enclave_patient_id FROM public.migration_patients WHERE job_id = %s",
                (str(job["id"]),),
            )
            pmap = {r["source_patient_key"]: r for r in scur.fetchall()}
            assert pmap["BP-EXACT"]["dedup_status"] == "exact_match"
            assert str(pmap["BP-EXACT"]["matched_enclave_patient_id"]) == existing_exact_id
            assert pmap["BP-NEW"]["dedup_status"] == "new"
            assert pmap["BP-PROB"]["dedup_status"] == "probable_match"

            scur.execute(
                "SELECT target_table, source_record_key, encrypted_row_json, blob_target_path FROM public.migration_records WHERE job_id = %s",
                (str(job["id"]),),
            )
            recs = scur.fetchall()
            for r in recs:
                data = stg_enc.decrypt_json(r["encrypted_row_json"])
                if "BP-EXACT" in r["source_record_key"] or r["target_table"] == "fhir_appointments":
                    if r["target_table"] == "fhir_patients":
                        assert data["id"] == existing_exact_id
                    else:
                        assert data["patient_id"] == existing_exact_id
                    if r["blob_target_path"]:
                        assert r["blob_target_path"].startswith(f"patient/{existing_exact_id}/migrated/{job['id']}/")
                    if data.get("content_url"):
                        assert data["content_url"].startswith(f"patient/{existing_exact_id}/migrated/{job['id']}/")
                elif "BP-PROB" in r["source_record_key"]:
                    # Non-exact probable match must NOT auto-remap to existing_prob_id
                    pid_val = data["id"] if r["target_table"] == "fhir_patients" else data["patient_id"]
                    assert pid_val != existing_prob_id

    # 3. Sign off & execute cutover -> verify ZERO duplicate patient row for BP-EXACT,
    #    all documents + TIFF derivative + appointment linked to existing_exact_id,
    #    and BP-NEW created as a new patient row!
    with staging_conn() as sconn, enclave_conn() as econn:
        assert try_acquire_job_lock(sconn, job["id"])
        try:
            _review_and_approve_on_conn(sconn, str(job["id"]), clinician)
            execute_cutover(
                sconn,
                econn,
                job_id=job["id"],
                actor_id=clinician.id,
                actor_role=clinician.role,
                storage=storage,
                enclave_storage=storage,
                _lock_held=True,
            )
        finally:
            release_job_lock(sconn, job["id"])

    _, enclave_container = get_enclave_storage("enclave-qa-item5", clinic_slug="qa-item5")
    with enclave_conn() as econn:
        with econn.cursor() as ecur:
            # Exact match: STILL only 1 patient row with that HIN blind index, same existing_exact_id
            ecur.execute(
                "SELECT id FROM public.fhir_patients WHERE health_card_blind_index = %s",
                (enclave_enc.health_card_blind_index("7700112233"),),
            )
            exact_rows = ecur.fetchall()
            assert len(exact_rows) == 1
            assert str(exact_rows[0]["id"]) == existing_exact_id

            # All 4 documents for BP-EXACT (primary PDF, extra PDF, original TIFF, TIFF->PDF derivative)
            # are linked to existing_exact_id and their blobs live under patient/{existing_exact_id}/...
            ecur.execute(
                "SELECT source_record_key, patient_id, content_url FROM public.fhir_documents WHERE patient_id = %s",
                (existing_exact_id,),
            )
            exact_docs = ecur.fetchall()
            assert len(exact_docs) == 4
            for doc in exact_docs:
                assert str(doc["patient_id"]) == existing_exact_id
                assert doc["content_url"].startswith(f"patient/{existing_exact_id}/migrated/{job['id']}/")
                assert storage.exists(enclave_container, doc["content_url"])

            # Supplemental appointment FK also points to existing_exact_id
            ecur.execute(
                "SELECT patient_id FROM public.fhir_appointments WHERE migration_job_id = %s",
                (str(job["id"]),),
            )
            apts = ecur.fetchall()
            assert len(apts) == 1
            assert str(apts[0]["patient_id"]) == existing_exact_id

            # Unmatched BP-NEW created a brand-new patient row with its document linked to it
            ecur.execute(
                "SELECT id FROM public.fhir_patients WHERE health_card_blind_index = %s",
                (enclave_enc.health_card_blind_index("7700445566"),),
            )
            new_rows = ecur.fetchall()
            assert len(new_rows) == 1
            new_pat_id = str(new_rows[0]["id"])
            assert new_pat_id not in {existing_exact_id, existing_prob_id}
            ecur.execute(
                "SELECT count(*) AS cnt FROM public.fhir_documents WHERE patient_id = %s",
                (new_pat_id,),
            )
            assert ecur.fetchone()["cnt"] == 1


# ===========================================================================
# ITEM 6: Missing vital units (CareElements & unlabelled A1C)
# ===========================================================================


def test_item6_care_elements_missing_units_warn_and_labelled_units_convert(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()

    # 1. CareElements with MISSING units for Weight, Height, WaistCircumference, and Temperature
    missing_units_body = """
    <CareElements>
      <Weight>
        <cdsd:Weight>165</cdsd:Weight>
        <cdsd:Date>2026-02-10</cdsd:Date>
      </Weight>
      <Height>
        <cdsd:Height>68</cdsd:Height>
        <cdsd:Date>2026-02-10</cdsd:Date>
      </Height>
      <WaistCircumference>
        <cdsd:WaistCircumference>34</cdsd:WaistCircumference>
        <cdsd:Date>2026-02-10</cdsd:Date>
      </WaistCircumference>
      <Temperature>
        <cdsd:Temperature>98.6</cdsd:Temperature>
        <cdsd:Date>2026-02-10</cdsd:Date>
      </Temperature>
    </CareElements>"""
    xml_missing = _single_patient_xml(
        vendor_id="CE-MISS-1",
        first="Sam",
        last="SyntheticNoUnits",
        hin="8100000001",
        body_xml=missing_units_body,
    )
    chart_missing = parse_cds_patient_xml(
        xml_missing, source_file="ce_missing.xml", job_id="unit-ce-miss", storage=storage
    )
    msr_by_type = {m["type"]: m for m in chart_missing.measurements}
    assert msr_by_type["WT"]["unit"] is None
    assert msr_by_type["HT"]["unit"] is None
    assert msr_by_type["WAIST"]["unit"] is None
    assert msr_by_type["TEMP"]["unit"] is None

    bundle_missing = map_patient_chart(
        chart_missing,
        job_id="unit-ce-miss",
        source_system="ps_suite_cds",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    vitals = {
        r.row["code_value"]: r.row
        for r in bundle_missing.records
        if r.target_table == "fhir_observations" and r.row["category"] == "vital-signs"
    }
    # Raw values preserved with unit=None and explicit unitMissing=True (NEVER silently kg/cm/Cel)
    assert vitals["29463-7"]["value_quantity_value"] == 165.0
    assert vitals["29463-7"]["value_quantity_unit"] is None
    assert vitals["29463-7"]["fhir_resource"]["unitMissing"] is True

    assert vitals["8302-2"]["value_quantity_value"] == 68.0
    assert vitals["8302-2"]["value_quantity_unit"] is None
    assert vitals["8302-2"]["fhir_resource"]["unitMissing"] is True

    assert vitals["8280-0"]["value_quantity_value"] == 34.0
    assert vitals["8280-0"]["value_quantity_unit"] is None
    assert vitals["8280-0"]["fhir_resource"]["unitMissing"] is True

    assert vitals["8310-5"]["value_quantity_value"] == 98.6
    assert vitals["8310-5"]["value_quantity_unit"] is None
    assert vitals["8310-5"]["fhir_resource"]["unitMissing"] is True

    vital_warnings = [w for w in bundle_missing.warnings if w["category"] == "vitals"]
    assert len(vital_warnings) == 4
    assert all(w["code"] == "unrecognized_vital_unit" for w in vital_warnings)

    # 2. Labelled imperial CareElements still convert cleanly to SI with ZERO vital warnings
    labelled_body = """
    <CareElements>
      <Weight>
        <cdsd:Weight>165</cdsd:Weight>
        <cdsd:WeightUnit>lb</cdsd:WeightUnit>
        <cdsd:Date>2026-02-10</cdsd:Date>
      </Weight>
      <Height>
        <cdsd:Height>68</cdsd:Height>
        <cdsd:HeightUnit>in</cdsd:HeightUnit>
        <cdsd:Date>2026-02-10</cdsd:Date>
      </Height>
      <WaistCircumference>
        <cdsd:WaistCircumference>34</cdsd:WaistCircumference>
        <cdsd:WaistCircumferenceUnit>in</cdsd:WaistCircumferenceUnit>
        <cdsd:Date>2026-02-10</cdsd:Date>
      </WaistCircumference>
      <Temperature>
        <cdsd:Temperature>98.6</cdsd:Temperature>
        <cdsd:TemperatureUnit>F</cdsd:TemperatureUnit>
        <cdsd:Date>2026-02-10</cdsd:Date>
      </Temperature>
    </CareElements>"""
    xml_labelled = _single_patient_xml(
        vendor_id="CE-LAB-1",
        first="Sam",
        last="SyntheticLabelled",
        hin="8100000002",
        body_xml=labelled_body,
    )
    chart_labelled = parse_cds_patient_xml(
        xml_labelled, source_file="ce_labelled.xml", job_id="unit-ce-lab", storage=storage
    )
    bundle_labelled = map_patient_chart(
        chart_labelled,
        job_id="unit-ce-lab",
        source_system="ps_suite_cds",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    lab_vitals = {
        r.row["code_value"]: r.row
        for r in bundle_labelled.records
        if r.target_table == "fhir_observations" and r.row["category"] == "vital-signs"
    }
    assert lab_vitals["29463-7"]["value_quantity_value"] == 74.84
    assert lab_vitals["29463-7"]["value_quantity_unit"] == "kg"
    assert lab_vitals["8302-2"]["value_quantity_value"] == 172.72
    assert lab_vitals["8302-2"]["value_quantity_unit"] == "cm"
    assert lab_vitals["8280-0"]["value_quantity_value"] == 86.36
    assert lab_vitals["8280-0"]["value_quantity_unit"] == "cm"
    assert lab_vitals["8310-5"]["value_quantity_value"] == 37.0
    assert lab_vitals["8310-5"]["value_quantity_unit"] == "Cel"
    assert [w for w in bundle_labelled.warnings if w["category"] == "vitals"] == []


def test_item6_unlabelled_a1c_never_assumed_percent_and_labelled_a1c_works():
    # Unlabelled A1C plausibly mmol/mol (> 20) MUST NOT be stored as '%'
    a1c_mmol_unlabelled = normalize_vital_to_si("A1C", "53", None)[0]
    assert a1c_mmol_unlabelled["value_numeric"] == 53.0
    assert a1c_mmol_unlabelled["unit"] is None
    assert a1c_mmol_unlabelled["unit"] != "%"
    assert a1c_mmol_unlabelled["unit_missing"] is True
    assert a1c_mmol_unlabelled["warning"]["code"] == "missing_vital_unit"
    assert "mmol/mol" in a1c_mmol_unlabelled["warning"]["raw_text"]

    # Unlabelled A1C <= 20 must also NOT silently assume '%'
    a1c_low_unlabelled = normalize_vital_to_si("HBA1C", "7.1", "")[0]
    assert a1c_low_unlabelled["value_numeric"] == 7.1
    assert a1c_low_unlabelled["unit"] is None
    assert a1c_low_unlabelled["unit_missing"] is True
    assert a1c_low_unlabelled["warning"]["code"] == "missing_vital_unit"

    # Labelled '%' A1C converts/stores cleanly without warnings
    a1c_pct = normalize_vital_to_si("A1C", "6.8", "%")[0]
    assert a1c_pct["value_numeric"] == 6.8
    assert a1c_pct["unit"] == "%"
    assert a1c_pct["code_value"] == "4548-4"
    assert "warning" not in a1c_pct

    # Labelled 'mmol/mol' A1C stores cleanly with IFCC LOINC 59261-8 and no warnings
    a1c_ifcc = normalize_vital_to_si("HBA1C", "53", "mmol/mol")[0]
    assert a1c_ifcc["value_numeric"] == 53.0
    assert a1c_ifcc["unit"] == "mmol/mol"
    assert a1c_ifcc["code_value"] == "59261-8"
    assert "warning" not in a1c_ifcc


def test_item6_missing_vital_units_surface_in_job_warnings_and_reconciliation(clean_databases, tmp_path: Path):
    clinic_id, clinician = _seed_clinician("qa-item6", "clinician.item6@example.test")
    storage = LocalFSStorageBackend(str(tmp_path))

    body_xml = """
    <CareElements>
      <Weight><cdsd:Weight>180</cdsd:Weight><cdsd:Date>2026-02-15</cdsd:Date></Weight>
      <Height><cdsd:Height>70</cdsd:Height><cdsd:Date>2026-02-15</cdsd:Date></Height>
      <WaistCircumference><cdsd:WaistCircumference>36</cdsd:WaistCircumference><cdsd:Date>2026-02-15</cdsd:Date></WaistCircumference>
      <Temperature><cdsd:Temperature>99.1</cdsd:Temperature><cdsd:Date>2026-02-15</cdsd:Date></Temperature>
    </CareElements>
    <Measurements>
      <MeasurementID>MSR-A1C-MMOL</MeasurementID>
      <Type>A1C</Type>
      <Value>58</Value>
      <Date><cdsd:FullDate>2026-02-15</cdsd:FullDate></Date>
    </Measurements>
    <Measurements>
      <MeasurementID>MSR-A1C-LOW</MeasurementID>
      <Type>HBA1C</Type>
      <Value>6.9</Value>
      <Date><cdsd:FullDate>2026-02-15</cdsd:FullDate></Date>
    </Measurements>"""

    z_bytes = _make_zip(
        {
            "p1.xml": _single_patient_xml(
                vendor_id="VIT-RECON-1",
                first="Alex",
                last="SyntheticVitals",
                hin="8200000001",
                body_xml=body_xml,
            )
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clinician.id,
            actor_role=clinician.role,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="vitals_missing_units.zip",
            data=z_bytes,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        sconn.commit()

        report = run_dry_run_pipeline(
            sconn,
            econn,
            job_id=job["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        assert report["warning_counts"].get("unrecognized_vital_unit") == 4
        assert report["warning_counts"].get("missing_vital_unit") == 2
        assert report["missing_or_unrecognized_vital_units"] == 6

        # Confirm staged A1C observation for 58 is NOT stored as '%'
        stg_enc = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job["id"])
        with sconn.cursor() as scur:
            scur.execute(
                """
                SELECT source_record_key, encrypted_row_json
                FROM public.migration_records
                WHERE job_id = %s AND target_table = 'fhir_observations'
                  AND source_record_key LIKE 'vital:VIT-RECON-1:MSR-A1C%%'
                """,
                (str(job["id"]),),
            )
            a1c_rows = {r["source_record_key"]: stg_enc.decrypt_json(r["encrypted_row_json"]) for r in scur.fetchall()}
            assert len(a1c_rows) == 2
            for row in a1c_rows.values():
                assert row["value_quantity_unit"] is None
                assert row["fhir_resource"]["unitMissing"] is True
