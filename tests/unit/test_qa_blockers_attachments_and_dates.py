"""Regression tests for confirmed QA blockers:
- Blocker 1: Cross-patient attachment leak in ClinicExport/P001.xml + ClinicExport/P002.xml + ClinicExport/P002/lab.pdf
- Blocker 2: Clinical dates & times (FullDateTime preservation, Ontario-midnight UTC convention, 12h/24h & missing appointment times)

All fixtures use synthetic data only (zero real PHI).
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from datetime import date, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from app.adapters.base import parse_appointments_csv
from app.core.attachments import resolve_companion_file
from app.core.auth import AuthenticatedUser, hash_password
from app.core.cds_parser import parse_cds_patient_xml
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import map_patient_chart
from app.core.jobs import create_job
from app.core.normalizer import (
    ONTARIO_TZ,
    clinic_day_start_utc,
    localize_appointment_timestamp,
    localize_ontario_timestamp,
    parse_partial_date,
    to_ontario_utc_timestamp,
)
from app.core.pipeline import run_dry_run_pipeline
from app.core.upload import LocalFSStorageBackend, store_original_file
from app.db.session import enclave_conn, staging_conn

VALID_PDF_P002 = b"%PDF-1.4\n% Synthetic P002 Lab Report\n1 0 obj <<>> endobj\ntrailer <<>>\n%%EOF\n"
VALID_PDF_SHARED = b"%PDF-1.4\n% Synthetic Shared Consent Form\n1 0 obj <<>> endobj\ntrailer <<>>\n%%EOF\n"


def _make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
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
        id=str(u["id"]),
        clinic_id=str(u["clinic_id"]),
        email=u["email"],
        full_name=u["full_name"],
        role=u["role"],
    )


def _patient_xml(
    *,
    vendor_id: str,
    first: str,
    last: str,
    dob: str = "1981-04-12",
    hin: str = "1234567890",
    gender: str = "F",
    extra_demo_xml: str = "",
    body_xml: str = "",
) -> bytes:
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
      {extra_demo_xml}
    </Demographics>
    {body_xml}
  </PatientRecord>
</OmdCds>""".encode("utf-8")


# ===========================================================================
# BLOCKER 1: Cross-patient attachment leak (sibling XML stem subfolders)
# ===========================================================================


def test_blocker1_sibling_xml_stem_subfolder_isolation_unit():
    # Exact layout reported in QA blocker: ClinicExport/P001.xml, ClinicExport/P002.xml, ClinicExport/P002/lab.pdf
    members = [
        "ClinicExport/P001.xml",
        "ClinicExport/P002.xml",
        "ClinicExport/P002/lab.pdf",
    ]
    index = {m.lower(): m for m in members}

    # P001 MUST NOT resolve P002's lab.pdf (with or without explicit source_stem)
    assert resolve_companion_file("lab.pdf", index, patient_id="P001", source_dir="ClinicExport", source_stem="P001") is None
    assert resolve_companion_file("lab.pdf", index, patient_id="P001", source_dir="ClinicExport") is None
    # P001 MUST NOT reach P002's folder even via explicit path or traversal
    assert resolve_companion_file("P002/lab.pdf", index, patient_id="P001", source_dir="ClinicExport", source_stem="P001") is None
    assert resolve_companion_file("ClinicExport/P002/lab.pdf", index, patient_id="P001", source_dir="ClinicExport", source_stem="P001") is None
    assert resolve_companion_file("../ClinicExport/P002/lab.pdf", index, patient_id="P001", source_dir="ClinicExport", source_stem="P001") is None

    # P002 MUST still resolve its own ClinicExport/P002/lab.pdf
    assert (
        resolve_companion_file("lab.pdf", index, patient_id="P002", source_dir="ClinicExport", source_stem="P002")
        == "ClinicExport/P002/lab.pdf"
    )
    assert (
        resolve_companion_file("lab.pdf", index, patient_id="P002", source_dir="ClinicExport")
        == "ClinicExport/P002/lab.pdf"
    )
    assert (
        resolve_companion_file("P002/lab.pdf", index, patient_id="P002", source_dir="ClinicExport", source_stem="P002")
        == "ClinicExport/P002/lab.pdf"
    )

    # Also works when vendor patient_id differs from XML filename stem
    assert resolve_companion_file("lab.pdf", index, patient_id="1001", source_dir="ClinicExport", source_stem="P001") is None
    assert (
        resolve_companion_file("lab.pdf", index, patient_id="1002", source_dir="ClinicExport", source_stem="P002")
        == "ClinicExport/P002/lab.pdf"
    )

    # Same isolation at ZIP root (no ClinicExport/ wrapper)
    root_members = ["P001.xml", "P002.xml", "P002/lab.pdf"]
    root_index = {m.lower(): m for m in root_members}
    assert resolve_companion_file("lab.pdf", root_index, patient_id="P001", source_dir=None, source_stem="P001") is None
    assert resolve_companion_file("P002/lab.pdf", root_index, patient_id="P001", source_dir=None, source_stem="P001") is None
    assert (
        resolve_companion_file("lab.pdf", root_index, patient_id="P002", source_dir=None, source_stem="P002")
        == "P002/lab.pdf"
    )

    # Folder named after another patient's numeric ID (before sibling XML is even parsed)
    id_folder_members = ["ClinicExport/P001.xml", "ClinicExport/P002.xml", "ClinicExport/1002/lab.pdf"]
    id_folder_index = {m.lower(): m for m in id_folder_members}
    assert resolve_companion_file("lab.pdf", id_folder_index, patient_id="1001", source_dir="ClinicExport", source_stem="P001") is None
    assert (
        resolve_companion_file("lab.pdf", id_folder_index, patient_id="1002", source_dir="ClinicExport", source_stem="P002")
        == "ClinicExport/1002/lab.pdf"
    )

    # Genuinely unowned shared asset folder resolves unambiguously when no collision exists
    shared_members = [
        "ClinicExport/P001.xml",
        "ClinicExport/P002.xml",
        "ClinicExport/P002/lab.pdf",
        "ClinicExport/shared_assets/consent.pdf",
    ]
    shared_index = {m.lower(): m for m in shared_members}
    assert (
        resolve_companion_file("consent.pdf", shared_index, patient_id="P001", source_dir="ClinicExport", source_stem="P001")
        == "ClinicExport/shared_assets/consent.pdf"
    )
    assert resolve_companion_file("lab.pdf", shared_index, patient_id="P001", source_dir="ClinicExport", source_stem="P001") is None


def test_blocker1_ambiguity_and_collision_fail_closed(tmp_path: Path):
    # 1. Two candidates in unowned shared folders -> ambiguous -> fail closed
    ambig_shared = [
        "ClinicExport/P001.xml",
        "ClinicExport/P002.xml",
        "ClinicExport/shared_a/lab.pdf",
        "ClinicExport/shared_b/lab.pdf",
    ]
    idx_shared = {m.lower(): m for m in ambig_shared}
    assert resolve_companion_file("lab.pdf", idx_shared, patient_id="P001", source_dir="ClinicExport", source_stem="P001") is None

    # 2. Two candidates inside patient's own dedicated folder -> ambiguous -> fail closed
    ambig_own = [
        "ClinicExport/P001.xml",
        "ClinicExport/P002.xml",
        "ClinicExport/P001/dir_a/lab.pdf",
        "ClinicExport/P001/dir_b/lab.pdf",
    ]
    idx_own = {m.lower(): m for m in ambig_own}
    assert resolve_companion_file("lab.pdf", idx_own, patient_id="P001", source_dir="ClinicExport", source_stem="P001") is None

    # 3. Collision between unowned shared folder and another patient's folder
    collide_other = [
        "ClinicExport/P001.xml",
        "ClinicExport/P002.xml",
        "ClinicExport/shared_assets/lab.pdf",
        "ClinicExport/P002/lab.pdf",
    ]
    idx_collide = {m.lower(): m for m in collide_other}
    # P001 gets None (refuses ambiguous bare basename colliding with P002's lab.pdf)
    assert resolve_companion_file("lab.pdf", idx_collide, patient_id="P001", source_dir="ClinicExport", source_stem="P001") is None
    # P002 still resolves unambiguously inside its own dedicated folder
    assert (
        resolve_companion_file("lab.pdf", idx_collide, patient_id="P002", source_dir="ClinicExport", source_stem="P002")
        == "ClinicExport/P002/lab.pdf"
    )

    # 4. Mapper emits explicit blocking warning on ambiguous collision and attaches nothing
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    xml_bytes = _patient_xml(
        vendor_id="P001",
        first="Alice",
        last="Ambiguous",
        body_xml="""
        <Reports>
          <ReportID>RPT-AMB-1</ReportID>
          <Class>Lab</Class>
          <SubClass>Chemistry</SubClass>
          <Format>Binary</Format>
          <FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion>
          <Content><MediaPath>lab.pdf</MediaPath></Content>
        </Reports>""",
    )
    chart = parse_cds_patient_xml(xml_bytes, source_file="ClinicExport/P001.xml", job_id="qa-ambig", storage=storage)
    bundle = map_patient_chart(
        chart,
        job_id="qa-ambig",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index=idx_shared,
        companion_loader=lambda _: VALID_PDF_SHARED,
    )
    docs = [r for r in bundle.records if r.target_table == "fhir_documents"]
    assert len(docs) == 1
    assert docs[0].blob_sha256 is None
    assert docs[0].blob_target_path is None
    assert docs[0].row["fhir_resource"].get("missingCompanionAttachment") is True
    assert any(
        w["code"] == "missing_companion_attachment" and w["severity"] == "blocking"
        for w in bundle.warnings
    )


def test_blocker1_sibling_stem_pipeline_no_cross_patient_leak(clean_databases, tmp_path: Path):
    clinic_id, clinician = _seed_clinician("qa-blocker1", "dr.qa.blocker1@clinic.test")
    storage = LocalFSStorageBackend(str(tmp_path / "staging"))

    report_xml = """
    <Reports>
      <ReportID>RPT-LAB-1</ReportID>
      <Class>Lab</Class>
      <SubClass>CBC</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion>
      <Content><MediaPath>lab.pdf</MediaPath></Content>
    </Reports>"""

    zip_bytes = _make_zip(
        {
            "ClinicExport/P001.xml": _patient_xml(
                vendor_id="P001",
                first="PatOne",
                last="Synthetic",
                dob="1980-01-15",
                hin="1112223334",
                body_xml=report_xml,
            ),
            "ClinicExport/P002.xml": _patient_xml(
                vendor_id="P002",
                first="PatTwo",
                last="Synthetic",
                dob="1985-07-15",
                hin="5556667778",
                gender="M",
                body_xml=report_xml,
            ),
            # Only P002 has a lab.pdf in its own subfolder; P001's lab.pdf is missing
            "ClinicExport/P002/lab.pdf": VALID_PDF_P002,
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
            original_filename="clinic_export.zip",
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
        assert report["blocking_unresolved_warnings"] >= 1

        expected_p002_sha = hashlib.sha256(VALID_PDF_P002).hexdigest()
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT id, source_patient_key FROM public.migration_patients WHERE job_id = %s",
                (str(job["id"]),),
            )
            pats = {r["source_patient_key"]: str(r["id"]) for r in cur.fetchall()}
            assert set(pats.keys()) == {"P001", "P002"}

            # P001 MUST NOT have P002's PDF attached
            cur.execute(
                """
                SELECT target_table, blob_sha256, blob_target_path
                FROM public.migration_records
                WHERE job_id = %s AND patient_staging_id = %s
                  AND target_table = 'fhir_documents'
                  AND source_record_key NOT LIKE 'archive:%%'
                """,
                (str(job["id"]), pats["P001"]),
            )
            p1_docs = cur.fetchall()
            assert len(p1_docs) == 1
            assert p1_docs[0]["blob_sha256"] is None
            assert p1_docs[0]["blob_target_path"] is None

            # P001 MUST have a blocking missing_companion_attachment warning
            cur.execute(
                """
                SELECT warning_code, severity
                FROM public.migration_warnings
                WHERE job_id = %s AND patient_staging_id = %s
                """,
                (str(job["id"]), pats["P001"]),
            )
            p1_warns = cur.fetchall()
            assert any(
                w["warning_code"] == "missing_companion_attachment" and w["severity"] == "blocking"
                for w in p1_warns
            )

            # P002 MUST receive its own ClinicExport/P002/lab.pdf with no missing warning
            cur.execute(
                """
                SELECT target_table, blob_sha256, blob_target_path
                FROM public.migration_records
                WHERE job_id = %s AND patient_staging_id = %s
                  AND target_table = 'fhir_documents'
                  AND source_record_key NOT LIKE 'archive:%%'
                """,
                (str(job["id"]), pats["P002"]),
            )
            p2_docs = cur.fetchall()
            assert len(p2_docs) == 1
            assert p2_docs[0]["blob_sha256"] == expected_p002_sha
            assert p2_docs[0]["blob_target_path"] is not None

            cur.execute(
                """
                SELECT warning_code FROM public.migration_warnings
                WHERE job_id = %s AND patient_staging_id = %s AND warning_code = 'missing_companion_attachment'
                """,
                (str(job["id"]), pats["P002"]),
            )
            assert cur.fetchall() == []


# ===========================================================================
# BLOCKER 2(a): FullDateTime time preservation & same-day chronological order
# ===========================================================================


def test_blocker2a_parse_partial_date_preserves_full_datetime_and_partials():
    # Naive FullDateTime (local Ontario time)
    p_naive = parse_partial_date("2026-01-15T08:15:30")
    assert p_naive is not None
    assert p_naive.precision == "datetime"
    assert p_naive.date_precision == "day"
    assert p_naive.full_date == date(2026, 1, 15)
    assert p_naive.full_datetime == datetime(2026, 1, 15, 8, 15, 30)
    assert p_naive.has_explicit_tz is False
    assert to_ontario_utc_timestamp(p_naive) == "2026-01-15T13:15:30+00:00"

    # Offset-bearing and Z FullDateTime preserved unchanged
    p_z = parse_partial_date("2026-01-15T13:15:30Z")
    assert p_z is not None
    assert p_z.precision == "datetime"
    assert p_z.has_explicit_tz is True
    assert to_ontario_utc_timestamp(p_z) == "2026-01-15T13:15:30+00:00"

    p_off = parse_partial_date("2026-07-15T14:20:00+02:00")
    assert p_off is not None
    assert p_off.precision == "datetime"
    assert p_off.has_explicit_tz is True
    assert to_ontario_utc_timestamp(p_off) == "2026-07-15T12:20:00+00:00"

    # Bare date, year-month, and year-only retain exact partial behavior
    p_day = parse_partial_date("2026-01-15")
    assert p_day is not None
    assert p_day.precision == "day"
    assert p_day.full_date == date(2026, 1, 15)
    assert p_day.full_datetime is None

    p_month = parse_partial_date(year_month_str="2025-06")
    assert p_month is not None
    assert p_month.precision == "month"
    assert p_month.full_date is None
    assert p_month.full_datetime is None
    assert p_month.raw_text == "2025-06"
    assert to_ontario_utc_timestamp(p_month) is None

    p_year = parse_partial_date(year_only_str="2024")
    assert p_year is not None
    assert p_year.precision == "year"
    assert p_year.full_date is None
    assert p_year.full_datetime is None
    assert p_year.raw_text == "2024"
    assert to_ontario_utc_timestamp(p_year) is None


def test_blocker2a_same_day_serial_labs_and_encounters_preserve_order(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()

    xml_bytes = _patient_xml(
        vendor_id="P-SERIAL-1",
        first="Serial",
        last="Synthetic",
        body_xml="""
        <LaboratoryResults>
          <LabID>LAB-AM</LabID>
          <AccessionNumber>ACC-SERIAL</AccessionNumber>
          <LaboratoryName>LifeLabs</LaboratoryName>
          <TestName>Troponin I</TestName>
          <LOINC>10839-9</LOINC>
          <Result><Value>12</Value><UnitOfMeasure>ng/L</UnitOfMeasure></Result>
          <CollectionDateTime><cdsd:FullDateTime>2026-01-15T08:15:00</cdsd:FullDateTime></CollectionDateTime>
          <ResultDateTime><cdsd:FullDateTime>2026-01-15T09:05:00</cdsd:FullDateTime></ResultDateTime>
        </LaboratoryResults>
        <LaboratoryResults>
          <LabID>LAB-PM</LabID>
          <AccessionNumber>ACC-SERIAL</AccessionNumber>
          <LaboratoryName>LifeLabs</LaboratoryName>
          <TestName>Troponin I</TestName>
          <LOINC>10839-9</LOINC>
          <Result><Value>48</Value><UnitOfMeasure>ng/L</UnitOfMeasure></Result>
          <CollectionDateTime><cdsd:FullDateTime>2026-01-15T14:45:00</cdsd:FullDateTime></CollectionDateTime>
          <ResultDateTime><cdsd:FullDateTime>2026-01-15T15:30:00</cdsd:FullDateTime></ResultDateTime>
        </LaboratoryResults>
        <ClinicalNotes>
          <NoteID>NOTE-AM</NoteID>
          <EventDateTime><cdsd:FullDateTime>2026-07-15T09:10:00</cdsd:FullDateTime></EventDateTime>
          <MyClinicalNotesContent>Morning assessment synthetic note.</MyClinicalNotesContent>
        </ClinicalNotes>
        <ClinicalNotes>
          <NoteID>NOTE-PM</NoteID>
          <EventDateTime><cdsd:FullDateTime>2026-07-15T16:40:00</cdsd:FullDateTime></EventDateTime>
          <MyClinicalNotesContent>Afternoon follow-up synthetic note.</MyClinicalNotesContent>
        </ClinicalNotes>""",
    )
    chart = parse_cds_patient_xml(xml_bytes, source_file="P-SERIAL-1.xml", job_id="qa-serial", storage=storage)
    bundle = map_patient_chart(
        chart,
        job_id="qa-serial",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )

    obs = {
        r.source_record_key: r.row
        for r in bundle.records
        if r.target_table == "fhir_observations" and r.row["category"] == "laboratory"
    }
    am_lab = obs["lab_obs:P-SERIAL-1:LAB-AM"]["effective_datetime"]
    pm_lab = obs["lab_obs:P-SERIAL-1:LAB-PM"]["effective_datetime"]
    assert am_lab == "2026-01-15T13:15:00+00:00"
    assert pm_lab == "2026-01-15T19:45:00+00:00"
    assert datetime.fromisoformat(am_lab) < datetime.fromisoformat(pm_lab)

    drs = [r.row for r in bundle.records if r.target_table == "fhir_diagnostic_reports"]
    assert drs[0]["collection_datetime"] == "2026-01-15T13:15:00+00:00"
    assert drs[0]["issued_date"] == "2026-01-15T14:05:00+00:00"

    encs = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_encounters"}
    am_enc = encs["encounter:P-SERIAL-1:NOTE-AM"]["period_start"]
    pm_enc = encs["encounter:P-SERIAL-1:NOTE-PM"]["period_start"]
    assert am_enc == "2026-07-15T13:10:00+00:00"
    assert pm_enc == "2026-07-15T20:40:00+00:00"
    assert datetime.fromisoformat(am_enc) < datetime.fromisoformat(pm_enc)


# ===========================================================================
# BLOCKER 2(b): Ontario-midnight UTC convention (EST/EDT) & plain DATE unshifted
# ===========================================================================


def test_blocker2b_ontario_midnight_winter_summer_dst_and_offset_preservation():
    # Winter (EST, UTC-5): 2026-01-15 -> 2026-01-15T05:00:00+00:00
    assert clinic_day_start_utc(date(2026, 1, 15)).isoformat() == "2026-01-15T05:00:00+00:00"
    assert to_ontario_utc_timestamp("2026-01-15") == "2026-01-15T05:00:00+00:00"

    # Summer (EDT, UTC-4): 2026-07-15 -> 2026-07-15T04:00:00+00:00
    assert clinic_day_start_utc(date(2026, 7, 15)).isoformat() == "2026-07-15T04:00:00+00:00"
    assert to_ontario_utc_timestamp("2026-07-15") == "2026-07-15T04:00:00+00:00"

    # DST transition boundary dates in 2026 (spring forward Mar 8, fall back Nov 1)
    assert to_ontario_utc_timestamp("2026-03-08") == "2026-03-08T05:00:00+00:00"
    assert to_ontario_utc_timestamp("2026-03-09") == "2026-03-09T04:00:00+00:00"
    assert to_ontario_utc_timestamp("2026-11-01") == "2026-11-01T04:00:00+00:00"
    assert to_ontario_utc_timestamp("2026-11-02") == "2026-11-02T05:00:00+00:00"

    # Round-trip display invariant: NEVER displays as the previous day in America/Toronto
    toronto = ZoneInfo("America/Toronto")
    for civil_str in ("2026-01-15", "2026-03-08", "2026-03-09", "2026-07-15", "2026-11-01", "2026-11-02"):
        utc_iso = to_ontario_utc_timestamp(civil_str)
        assert utc_iso is not None
        displayed_local = datetime.fromisoformat(utc_iso).astimezone(toronto)
        assert displayed_local.date().isoformat() == civil_str
        assert (displayed_local.hour, displayed_local.minute, displayed_local.second) == (0, 0, 0)

    # Offset-bearing / Z values MUST remain the exact same instant (unchanged, never double-shifted)
    assert to_ontario_utc_timestamp("2026-01-15T12:00:00Z") == "2026-01-15T12:00:00+00:00"
    assert to_ontario_utc_timestamp("2026-01-15T10:30:00-05:00") == "2026-01-15T15:30:00+00:00"
    assert to_ontario_utc_timestamp("2026-07-15T10:30:00+02:00") == "2026-07-15T08:30:00+00:00"


def test_blocker2b_mapper_uses_ontario_midnight_for_timestamptz_and_keeps_plain_date_columns(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()

    xml_bytes = _patient_xml(
        vendor_id="P-DATE-1",
        first="DateTest",
        last="Synthetic",
        dob="1975-01-15",
        extra_demo_xml="""
        <HealthCard>
          <cdsd:Number>8889990001</cdsd:Number>
          <cdsd:Expirydate>2029-07-15</cdsd:Expirydate>
          <cdsd:ProvinceCode>ON</cdsd:ProvinceCode>
        </HealthCard>
        <Enrolment>
          <EnrolmentStatus>1</EnrolmentStatus>
          <EnrolmentDate>2024-01-15</EnrolmentDate>
          <TerminationDate>2026-07-15</TerminationDate>
        </Enrolment>
        <Deceased><cdsd:ynIndicatorsimple>Y</cdsd:ynIndicatorsimple></Deceased>
        <DeceasedDate><cdsd:FullDate>2026-07-15</cdsd:FullDate></DeceasedDate>""",
        body_xml="""
        <AllergiesAndAdverseReactions>
          <AllergyID>ALG-1</AllergyID>
          <OffendingAgentDescription>Penicillin</OffendingAgentDescription>
          <Severity>MO</Severity>
          <StartDate><cdsd:FullDate>2026-01-15</cdsd:FullDate></StartDate>
          <RecordedDate><cdsd:FullDate>2026-07-15</cdsd:FullDate></RecordedDate>
        </AllergiesAndAdverseReactions>
        <MedicationsAndTreatments>
          <MedicationID>MED-1</MedicationID>
          <DrugName>Metformin 500mg</DrugName>
          <LongTermMedication><cdsd:ynIndicatorsimple>Y</cdsd:ynIndicatorsimple></LongTermMedication>
          <StartDate><cdsd:FullDate>2026-01-15</cdsd:FullDate></StartDate>
          <PrescriptionWrittenDate><cdsd:FullDate>2026-07-15</cdsd:FullDate></PrescriptionWrittenDate>
        </MedicationsAndTreatments>
        <ProblemList>
          <ProblemID>PROB-1</ProblemID>
          <ProblemDescription>Hypertension</ProblemDescription>
          <OnsetDate><cdsd:FullDate>2026-01-15</cdsd:FullDate></OnsetDate>
          <ResolutionDate><cdsd:FullDate>2026-07-15</cdsd:FullDate></ResolutionDate>
        </ProblemList>
        <Immunizations>
          <ImmunizationID>IMM-1</ImmunizationID>
          <ImmunizationName>Influenza</ImmunizationName>
          <Date><cdsd:FullDateTime>2026-01-15T10:30:00</cdsd:FullDateTime></Date>
          <ExpirationDate><cdsd:FullDate>2027-07-15</cdsd:FullDate></ExpirationDate>
        </Immunizations>
        <ClinicalNotes>
          <NoteID>NOTE-DATEONLY</NoteID>
          <EventDateTime><cdsd:FullDate>2026-01-15</cdsd:FullDate></EventDateTime>
          <MyClinicalNotesContent>Date-only synthetic note.</MyClinicalNotesContent>
        </ClinicalNotes>
        <Measurements>
          <MeasurementID>MSR-1</MeasurementID>
          <Type>HR</Type>
          <Value>72</Value>
          <Unit>bpm</Unit>
          <Date><cdsd:FullDate>2026-07-15</cdsd:FullDate></Date>
        </Measurements>""",
    )
    chart = parse_cds_patient_xml(xml_bytes, source_file="P-DATE-1.xml", job_id="qa-dates", storage=storage)
    bundle = map_patient_chart(
        chart,
        job_id="qa-dates",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    by_table: dict[str, list[dict]] = {}
    for rec in bundle.records:
        by_table.setdefault(rec.target_table, []).append(rec.row)

    # Plain SQL DATE columns MUST stay plain YYYY-MM-DD (never shifted)
    pat = by_table["fhir_patients"][0]
    assert pat["birth_date"] == "1975-01-15"
    assert pat["enrollment_termination_date"] == "2026-07-15"
    cov = by_table["fhir_coverage"][0]
    assert cov["period_start"] == "2024-01-15"
    assert cov["period_end"] == "2026-07-15"
    imm = by_table["fhir_immunizations"][0]
    assert imm["administered_date"] == "2026-01-15"
    assert imm["administered_date_precision"] == "day"  # Compatible with SQL CHECK constraint
    assert imm["expiration_date"] == "2027-07-15"

    # timestamptz columns MUST use Ontario-midnight UTC (05:00Z in EST, 04:00Z in EDT)
    assert pat["deceased_datetime"] == "2026-07-15T04:00:00+00:00"
    alg = by_table["fhir_allergies"][0]
    assert alg["onset_datetime"] == "2026-01-15T05:00:00+00:00"
    assert alg["recorded_date"] == "2026-07-15T04:00:00+00:00"
    med = by_table["fhir_medications"][0]
    assert med["effective_start"] == "2026-01-15T05:00:00+00:00"
    med_req = by_table["fhir_medication_requests"][0]
    assert med_req["authored_on"] == "2026-07-15T04:00:00+00:00"
    cond = by_table["fhir_conditions"][0]
    assert cond["onset_datetime"] == "2026-01-15T05:00:00+00:00"
    assert cond["resolution_date"] == "2026-07-15T04:00:00+00:00"
    enc = by_table["fhir_encounters"][0]
    assert enc["period_start"] == "2026-01-15T05:00:00+00:00"
    assert enc["period_end"] == "2026-01-15T05:00:00+00:00"
    obs = by_table["fhir_observations"][0]
    assert obs["effective_datetime"] == "2026-07-15T04:00:00+00:00"
    cdm = by_table["cdm_flowsheet_entries"][0]
    assert cdm["entry_date"] == "2026-07-15T04:00:00+00:00"


# ===========================================================================
# BLOCKER 2(c): 12-hour AM/PM appointment parsing & no 09:00 fabrication
# ===========================================================================


def test_blocker2c_12hour_and_24hour_appointment_time_parsing_unit():
    # 12-hour PM variants (winter EST UTC-5, summer EDT UTC-4)
    r_pm = localize_appointment_timestamp("2026-01-15", "2:30 PM")
    assert r_pm.start_iso == "2026-01-15T19:30:00+00:00"
    assert r_pm.time_unknown is False

    r_pm_compact = localize_appointment_timestamp("2026-07-15", "02:30pm")
    assert r_pm_compact.start_iso == "2026-07-15T18:30:00+00:00"
    assert r_pm_compact.time_unknown is False

    # Critical 12 AM (midnight = 00:00) and 12 PM (noon = 12:00) edge cases
    r_12am = localize_appointment_timestamp("2026-01-15", "12:00 AM")
    assert r_12am.start_iso == "2026-01-15T05:00:00+00:00"
    assert r_12am.time_unknown is False

    r_1215am = localize_appointment_timestamp("2026-07-15", "12:15 a.m.")
    assert r_1215am.start_iso == "2026-07-15T04:15:00+00:00"
    assert r_1215am.time_unknown is False

    r_12pm = localize_appointment_timestamp("2026-01-15", "12:00 PM")
    assert r_12pm.start_iso == "2026-01-15T17:00:00+00:00"
    assert r_12pm.time_unknown is False

    r_1215pm = localize_appointment_timestamp("2026-07-15", "12:15 PM")
    assert r_1215pm.start_iso == "2026-07-15T16:15:00+00:00"
    assert r_1215pm.time_unknown is False

    # 24-hour times
    assert localize_ontario_timestamp("2026-01-15", "14:30") == "2026-01-15T19:30:00+00:00"
    assert localize_ontario_timestamp("2026-01-15", "2:30 PM") == "2026-01-15T19:30:00+00:00"
    assert localize_ontario_timestamp("2026-01-15", "12:00 AM") == "2026-01-15T05:00:00+00:00"
    assert localize_ontario_timestamp("2026-01-15", "12:15 PM") == "2026-01-15T17:15:00+00:00"

    # Missing time MUST NOT fabricate 09:00 (14:00Z in EST / 13:00Z in EDT)
    r_missing_win = localize_appointment_timestamp("2026-01-15", "")
    assert r_missing_win.start_iso == "2026-01-15T05:00:00+00:00"
    assert r_missing_win.time_unknown is True
    assert r_missing_win.reason == "missing_appointment_time"
    assert datetime.fromisoformat(r_missing_win.start_iso).astimezone(ONTARIO_TZ).hour == 0

    r_missing_sum = localize_appointment_timestamp("2026-07-15", None)
    assert r_missing_sum.start_iso == "2026-07-15T04:00:00+00:00"
    assert r_missing_sum.time_unknown is True
    assert r_missing_sum.reason == "missing_appointment_time"

    # Unparseable time (or invalid 12-hour like "13:00 PM") MUST NOT fabricate 09:00
    for bad_time in ("TBD", "13:00 PM", "00:30 AM", "25:00"):
        r_bad = localize_appointment_timestamp("2026-01-15", bad_time)
        assert r_bad.start_iso == "2026-01-15T05:00:00+00:00"
        assert r_bad.time_unknown is True
        assert r_bad.reason == "unparseable_appointment_time"
        assert r_bad.raw_time == bad_time
        assert localize_ontario_timestamp("2026-01-15", bad_time) is None


def test_blocker2c_cds_xml_and_csv_appointments_missing_time_warns_and_no_0900(
    clean_databases, tmp_path: Path
):
    # 1. Direct CDS XML mapper test
    storage = LocalFSStorageBackend(str(tmp_path / "unit"))
    encryptor = FieldEncryptor()
    xml_bytes = _patient_xml(
        vendor_id="P-APT-1",
        first="Appt",
        last="Synthetic",
        hin="4445556667",
        body_xml="""
        <Appointments>
          <AppointmentID>XML-PM</AppointmentID>
          <AppointmentDate>2026-01-15</AppointmentDate>
          <AppointmentTime>2:30 PM</AppointmentTime>
          <AppointmentPurpose>Afternoon Visit</AppointmentPurpose>
        </Appointments>
        <Appointments>
          <AppointmentID>XML-NOON</AppointmentID>
          <AppointmentDate>2026-07-15</AppointmentDate>
          <AppointmentTime>12:15 PM</AppointmentTime>
          <AppointmentPurpose>Midday Visit</AppointmentPurpose>
        </Appointments>
        <Appointments>
          <AppointmentID>XML-MISSING</AppointmentID>
          <AppointmentDate>2026-01-15</AppointmentDate>
          <AppointmentPurpose>Missing Time Visit</AppointmentPurpose>
        </Appointments>
        <Appointments>
          <AppointmentID>XML-BAD</AppointmentID>
          <AppointmentDate>2026-07-15</AppointmentDate>
          <AppointmentTime>TBD</AppointmentTime>
          <AppointmentPurpose>Unparseable Time Visit</AppointmentPurpose>
        </Appointments>""",
    )
    chart = parse_cds_patient_xml(xml_bytes, source_file="P-APT-1.xml", job_id="qa-apt", storage=storage)
    bundle = map_patient_chart(
        chart,
        job_id="qa-apt",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    apts = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_appointments"}
    assert apts["appointment:P-APT-1:XML-PM"]["start_datetime"] == "2026-01-15T19:30:00+00:00"
    assert "timeUnknown" not in apts["appointment:P-APT-1:XML-PM"]["fhir_resource"]

    assert apts["appointment:P-APT-1:XML-NOON"]["start_datetime"] == "2026-07-15T16:15:00+00:00"
    assert "timeUnknown" not in apts["appointment:P-APT-1:XML-NOON"]["fhir_resource"]

    # Missing time -> Ontario midnight (05:00Z EST), NOT 09:00 EST (14:00Z), flagged + warned
    assert apts["appointment:P-APT-1:XML-MISSING"]["start_datetime"] == "2026-01-15T05:00:00+00:00"
    assert apts["appointment:P-APT-1:XML-MISSING"]["fhir_resource"]["timeUnknown"] is True
    assert apts["appointment:P-APT-1:XML-MISSING"]["fhir_resource"]["timeUnknownReason"] == "missing_appointment_time"

    # Unparseable time -> Ontario midnight (04:00Z EDT), NOT 09:00 EDT (13:00Z), flagged + warned
    assert apts["appointment:P-APT-1:XML-BAD"]["start_datetime"] == "2026-07-15T04:00:00+00:00"
    assert apts["appointment:P-APT-1:XML-BAD"]["fhir_resource"]["timeUnknown"] is True
    assert apts["appointment:P-APT-1:XML-BAD"]["fhir_resource"]["timeUnknownReason"] == "unparseable_appointment_time"
    assert apts["appointment:P-APT-1:XML-BAD"]["fhir_resource"]["rawAppointmentTime"] == "TBD"

    warn_codes = [w["code"] for w in bundle.warnings]
    assert "missing_appointment_time" in warn_codes
    assert "unparseable_appointment_time" in warn_codes

    # 2. Direct CSV parser + full dry-run pipeline reconciliation check
    csv_bytes = (
        "PatientID,AppointmentID,Date,StartTime,Duration,Reason\n"
        "P-APT-1,CSV-12H-PM,2026-01-15,02:30pm,20,Afternoon Follow-up\n"
        "P-APT-1,CSV-12AM,2026-01-15,12:00 AM,15,Midnight Slot\n"
        "P-APT-1,CSV-1215PM,2026-07-15,12:15 PM,15,Lunch Slot\n"
        "P-APT-1,CSV-MISSING,2026-01-15,,15,No Time Provided\n"
        "P-APT-1,CSV-UNPARSEABLE,2026-07-15,morning,15,Text Time\n"
    ).encode("utf-8")
    csv_warnings: list[dict] = []
    csv_recs = parse_appointments_csv(
        csv_bytes,
        source_system="ps_suite",
        patient_key_to_uuid={"P-APT-1": "00000000-0000-0000-0000-000000000009"},
        warnings_out=csv_warnings,
    )
    csv_by_key = {r.source_record_key: r for r in csv_recs}
    assert csv_by_key["appointment_csv:P-APT-1:CSV-12H-PM"].row["start_datetime"] == "2026-01-15T19:30:00+00:00"
    assert csv_by_key["appointment_csv:P-APT-1:CSV-12AM"].row["start_datetime"] == "2026-01-15T05:00:00+00:00"
    assert csv_by_key["appointment_csv:P-APT-1:CSV-1215PM"].row["start_datetime"] == "2026-07-15T16:15:00+00:00"

    assert csv_by_key["appointment_csv:P-APT-1:CSV-MISSING"].row["start_datetime"] == "2026-01-15T05:00:00+00:00"
    assert csv_by_key["appointment_csv:P-APT-1:CSV-MISSING"].row["fhir_resource"]["timeUnknown"] is True
    assert csv_by_key["appointment_csv:P-APT-1:CSV-UNPARSEABLE"].row["start_datetime"] == "2026-07-15T04:00:00+00:00"
    assert csv_by_key["appointment_csv:P-APT-1:CSV-UNPARSEABLE"].row["fhir_resource"]["timeUnknown"] is True
    assert {w["code"] for w in csv_warnings} == {"missing_appointment_time", "unparseable_appointment_time"}

    # Full dry-run pipeline surfaces both XML and CSV unknown-time warnings in migration_warnings & reconciliation
    clinic_id, clinician = _seed_clinician("qa-blocker2c", "dr.qa.blocker2c@clinic.test")
    pipe_storage = LocalFSStorageBackend(str(tmp_path / "pipe"))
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
            original_filename="apts.zip",
            data=_make_zip({"P-APT-1.xml": xml_bytes}),
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=pipe_storage,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="appointments_csv",
            original_filename="appointments.csv",
            data=csv_bytes,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=pipe_storage,
        )
        sconn.commit()

        report = run_dry_run_pipeline(
            sconn,
            econn,
            job_id=job["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=pipe_storage,
        )
        assert report["warning_counts"].get("missing_appointment_time") == 2  # 1 XML + 1 CSV
        assert report["warning_counts"].get("unparseable_appointment_time") == 2  # 1 XML + 1 CSV
        assert report["unknown_time_appointments"] == 4
