"""Pass 1 targeted regression tests for clinical & data integrity blockers.

Covers:
1. app/core/attachments.py resolve_companion_file() & fhir_mapper.py caller:
   No cross-patient global basename fallback; loud blocking warning on missing attachment.
2. app/core/pipeline.py & bulk_pdf/adapter.py duplicate patient keys:
   Same-named XMLs in different folders, duplicate vendor IDs, failed XML stem collisions,
   and colliding Bulk PDF filenames never silently overwrite; unique keys + blocking warnings.
3. app/core/pipeline.py & adapters/base.py multiple uploaded files per file_role:
   Keep and process ALL uploaded files per role (multiple appointment CSVs, CDS ZIPs, address books).
7. app/adapters/base.py & app/core/fhir_mapper.py Ontario timezone localization:
   Naive Ontario clinic timestamps localized with ZoneInfo("America/Toronto") (EST/EDT) then UTC.
8. app/core/normalizer.py & app/core/fhir_mapper.py vital unit conversion:
   Proper conversions (g->kg, lb->kg, oz->kg, in->cm, ft->cm, mm->cm, m->cm, degF->Cel, etc.);
   never relabel unknown/unconvertible/missing units as the target SI unit; emit warning.
"""

from __future__ import annotations

import csv
import io
import zipfile
from pathlib import Path

from app.adapters.base import parse_appointments_csv
from app.adapters.bulk_pdf.adapter import BulkPDFAdapter
from app.core.attachments import resolve_companion_file
from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.cds_parser import parse_cds_patient_xml
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import map_patient_chart
from app.core.jobs import create_job
from app.core.normalizer import localize_ontario_timestamp, normalize_vital_to_si
from app.core.pipeline import run_dry_run_pipeline
from app.core.upload import LocalFSStorageBackend, store_original_file
from app.db.session import enclave_conn, staging_conn


VALID_PDF_A = (
    b"%PDF-1.4\n"
    b"% Patient A Lab Report\n"
    b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
    b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
    b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n"
    b"trailer << /Root 1 0 R >>\n%%EOF\n"
)

VALID_PDF_B = (
    b"%PDF-1.4\n"
    b"% Patient B Chart File\n"
    b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
    b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
    b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n"
    b"trailer << /Root 1 0 R >>\n%%EOF\n"
)


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _seed_clinician(slug: str, email: str) -> tuple[str, AuthenticatedUser]:
    with staging_conn() as sconn:
        clinic_id, user_id = create_clinic_and_user(
            sconn,
            clinic_name=f"Synthetic Clinic {slug}",
            clinic_slug=slug,
            enclave_identifier=f"enclave-{slug}",
            user_email=email,
            user_full_name="Dr. Synthetic Pass1",
            role="clinic_clinician",
            password="SyntheticPassword123!",
        )
        sconn.commit()
    return clinic_id, AuthenticatedUser(
        id=user_id,
        clinic_id=clinic_id,
        email=email,
        full_name="Dr. Synthetic Pass1",
        role="clinic_clinician",
    )


def _patient_xml(
    *,
    vendor_id: str | None,
    first: str,
    last: str,
    dob: str,
    hin: str,
    gender: str = "F",
    reports_xml: str = "",
    measurements_xml: str = "",
    appointments_xml: str = "",
) -> bytes:
    vid_el = f"<UniqueVendorIdSequence>{vendor_id}</UniqueVendorIdSequence>" if vendor_id else ""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      {vid_el}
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
    </Demographics>{reports_xml}{measurements_xml}{appointments_xml}
  </PatientRecord>
</OmdCds>""".encode("utf-8")


# ===========================================================================
# FIX 1: Companion file resolution — no cross-patient basename fallback
# ===========================================================================


def test_fix1_resolve_companion_file_blocks_cross_patient_basename_fallback():
    zip_members = [
        "patient_A/patient_A.xml",
        "patient_A/lab.pdf",
        "patient_B/patient_B.xml",
        "imaging/shared_xray.pdf",
        "shared_consent.pdf",
    ]
    index = {m.lower(): m for m in zip_members}

    # Patient A resolves its own lab.pdf
    assert resolve_companion_file("lab.pdf", index, patient_id="PAT-A", source_dir="patient_A") == "patient_A/lab.pdf"

    # Patient B MUST NOT receive Patient A's lab.pdf via global basename fallback
    assert resolve_companion_file("lab.pdf", index, patient_id="PAT-B", source_dir="patient_B") is None

    # Patient B MUST NOT access Patient A's folder even via explicit path or traversal
    assert resolve_companion_file("patient_A/lab.pdf", index, patient_id="PAT-B", source_dir="patient_B") is None
    assert resolve_companion_file("../patient_A/lab.pdf", index, patient_id="PAT-B", source_dir="patient_B") is None

    # Explicitly shared root file (not inside another patient's folder and unambiguous) still resolves
    assert (
        resolve_companion_file("shared_consent.pdf", index, patient_id="PAT-B", source_dir="patient_B")
        == "shared_consent.pdf"
    )
    assert (
        resolve_companion_file("imaging/shared_xray.pdf", index, patient_id="PAT-B", source_dir="patient_B")
        == "imaging/shared_xray.pdf"
    )

    # Ambiguous root file colliding with a file of the same basename in another patient's folder is refused
    ambiguous_index = dict(index)
    ambiguous_index["lab.pdf"] = "lab.pdf"
    assert resolve_companion_file("lab.pdf", ambiguous_index, patient_id="PAT-B", source_dir="patient_B") is None


def test_fix1_pipeline_missing_companion_raises_blocking_warning_no_cross_patient_leak(
    clean_databases, tmp_path: Path
):
    clinic_id, clinician = _seed_clinician("pass1-fix1", "dr.pass1.fix1@clinic.test")
    storage = LocalFSStorageBackend(str(tmp_path / "staging"))

    lab_report_xml = """
    <Reports>
      <ReportID>RPT-LAB-1</ReportID>
      <Class>Lab</Class>
      <SubClass>Chemistry</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion>
      <Content><MediaPath>lab.pdf</MediaPath></Content>
    </Reports>"""

    zip_bytes = _make_zip(
        {
            "patient_A/patient_A.xml": _patient_xml(
                vendor_id="PAT-A",
                first="Alice",
                last="Alpha",
                dob="1980-01-10",
                hin="1111111111",
                reports_xml=lab_report_xml,
            ),
            "patient_A/lab.pdf": VALID_PDF_A,
            "patient_B/patient_B.xml": _patient_xml(
                vendor_id="PAT-B",
                first="Bob",
                last="Beta",
                dob="1982-02-20",
                hin="2222222222",
                gender="M",
                reports_xml=lab_report_xml,
            ),
            # Note: patient_B/lab.pdf is intentionally missing!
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
            original_filename="two_patients.zip",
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

        # Patient B must trigger a loud blocking warning instead of attaching Patient A's lab.pdf
        assert report["blocking_unresolved_warnings"] >= 1

        with sconn.cursor() as cur:
            cur.execute(
                "SELECT id, source_patient_key FROM public.migration_patients WHERE job_id = %s",
                (str(job["id"]),),
            )
            pats = {r["source_patient_key"]: str(r["id"]) for r in cur.fetchall()}
            assert set(pats.keys()) == {"PAT-A", "PAT-B"}

            # Patient A has the PDF document and diagnostic report with blob_sha256 set
            cur.execute(
                """
                SELECT target_table, blob_sha256, blob_target_path
                FROM public.migration_records
                WHERE job_id = %s AND patient_staging_id = %s
                  AND target_table IN ('fhir_documents', 'fhir_diagnostic_reports')
                  AND source_record_key NOT LIKE 'archive:%%'
                """,
                (str(job["id"]), pats["PAT-A"]),
            )
            pat_a_recs = cur.fetchall()
            assert any(r["target_table"] == "fhir_documents" and r["blob_sha256"] is not None for r in pat_a_recs)
            assert any(r["target_table"] == "fhir_diagnostic_reports" and r["blob_sha256"] is not None for r in pat_a_recs)

            # Patient B MUST NOT have any blob from Patient A attached
            cur.execute(
                """
                SELECT target_table, blob_sha256, blob_target_path
                FROM public.migration_records
                WHERE job_id = %s AND patient_staging_id = %s
                  AND target_table IN ('fhir_documents', 'fhir_diagnostic_reports')
                  AND source_record_key NOT LIKE 'archive:%%'
                """,
                (str(job["id"]), pats["PAT-B"]),
            )
            pat_b_recs = cur.fetchall()
            assert all(r["blob_sha256"] is None and r["blob_target_path"] is None for r in pat_b_recs)
            assert not any(r["target_table"] == "fhir_diagnostic_reports" for r in pat_b_recs)

            # Loud blocking warning recorded on Patient B
            cur.execute(
                """
                SELECT warning_code, severity
                FROM public.migration_warnings
                WHERE job_id = %s AND patient_staging_id = %s
                """,
                (str(job["id"]), pats["PAT-B"]),
            )
            pat_b_warns = cur.fetchall()
            assert any(
                w["warning_code"] == "missing_companion_attachment" and w["severity"] == "blocking"
                for w in pat_b_warns
            )


# ===========================================================================
# FIX 2: Duplicate patient keys never silently overwrite
# ===========================================================================


def test_fix2_cds_duplicate_patient_keys_same_stem_and_failed_xml_never_overwrite(
    clean_databases, tmp_path: Path
):
    clinic_id, clinician = _seed_clinician("pass1-fix2-cds", "dr.pass1.fix2@clinic.test")
    storage = LocalFSStorageBackend(str(tmp_path / "staging"))

    # Three XMLs sharing the same filename stem '1001' across different folders:
    # - folder_a/1001.xml: valid Patient Alpha (no UniqueVendorIdSequence)
    # - folder_b/1001.xml: valid Patient Beta (no UniqueVendorIdSequence)
    # - folder_c/1001.xml: malformed XML (fails to parse)
    zip_bytes = _make_zip(
        {
            "folder_a/1001.xml": _patient_xml(
                vendor_id=None,
                first="Alpha",
                last="One",
                dob="1975-03-01",
                hin="3333333331",
            ),
            "folder_b/1001.xml": _patient_xml(
                vendor_id=None,
                first="Beta",
                last="Two",
                dob="1985-06-02",
                hin="3333333332",
                gender="M",
            ),
            "folder_c/1001.xml": b"<OmdCds><PatientRecord><UNCLOSED",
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
            original_filename="colliding_stems.zip",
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

        assert report["parsed_patients"] == 2
        assert report["failed_patients"] == 1
        assert report["blocking_unresolved_warnings"] >= 2

        encryptor = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job["id"])
        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT source_file, source_patient_key, parse_status, archive_blob_path, encrypted_raw_xml_path
                FROM public.migration_patients
                WHERE job_id = %s
                ORDER BY source_file
                """,
                (str(job["id"]),),
            )
            prows = cur.fetchall()
            assert len(prows) == 3
            # All 3 have distinct source_patient_key values
            assert len({r["source_patient_key"] for r in prows}) == 3
            by_file = {r["source_file"]: r for r in prows}
            assert by_file["folder_a/1001.xml"]["parse_status"] == "parsed"
            assert by_file["folder_b/1001.xml"]["parse_status"] == "parsed"
            assert by_file["folder_c/1001.xml"]["parse_status"] == "failed"
            # Distinct staging blob paths (no silent archive/raw_xml overwrite)
            assert by_file["folder_a/1001.xml"]["archive_blob_path"] != by_file["folder_b/1001.xml"]["archive_blob_path"]
            assert by_file["folder_a/1001.xml"]["encrypted_raw_xml_path"] != by_file["folder_b/1001.xml"]["encrypted_raw_xml_path"]

            # Both parsed patients have distinct fhir_patients rows with intact demographics
            cur.execute(
                """
                SELECT source_record_key, encrypted_row_json
                FROM public.migration_records
                WHERE job_id = %s AND target_table = 'fhir_patients'
                """,
                (str(job["id"]),),
            )
            fpat_rows = [encryptor.decrypt_json(r["encrypted_row_json"]) for r in cur.fetchall()]
            assert len(fpat_rows) == 2
            names = {(r["given_name"], r["family_name"]) for r in fpat_rows}
            assert names == {("Alpha", "One"), ("Beta", "Two")}
            assert len({r["id"] for r in fpat_rows}) == 2

            # Loud blocking duplicate_source_patient_key warnings emitted for both collisions
            cur.execute(
                """
                SELECT warning_code, severity, source_path
                FROM public.migration_warnings
                WHERE job_id = %s AND warning_code = 'duplicate_source_patient_key'
                """,
                (str(job["id"]),),
            )
            dup_warns = cur.fetchall()
            assert len(dup_warns) == 2
            assert all(w["severity"] == "blocking" for w in dup_warns)


def test_fix2_cds_duplicate_vendor_id_disambiguated_with_blocking_warning(
    clean_databases, tmp_path: Path
):
    clinic_id, clinician = _seed_clinician("pass1-fix2-vid", "dr.pass1.fix2vid@clinic.test")
    storage = LocalFSStorageBackend(str(tmp_path / "staging"))

    zip_bytes = _make_zip(
        {
            "p1.xml": _patient_xml(
                vendor_id="DUP-500", first="Clara", last="First", dob="1970-04-04", hin="4444444441"
            ),
            "p2.xml": _patient_xml(
                vendor_id="DUP-500", first="David", last="Second", dob="1971-05-05", hin="4444444442", gender="M"
            ),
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
            original_filename="dup_vendor_id.zip",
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
        assert report["parsed_patients"] == 2
        assert report["blocking_unresolved_warnings"] >= 1

        with sconn.cursor() as cur:
            cur.execute(
                "SELECT source_patient_key FROM public.migration_patients WHERE job_id = %s",
                (str(job["id"]),),
            )
            keys = [r["source_patient_key"] for r in cur.fetchall()]
            assert len(keys) == 2 and len(set(keys)) == 2


def test_fix2_bulk_pdf_colliding_names_never_merge_or_overwrite(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()

    pl_buf = io.StringIO()
    w = csv.writer(pl_buf)
    w.writerow(["PatientID", "LastName", "FirstName", "DOB", "Gender", "HealthCardNumber", "Email"])
    w.writerow(["BP-1", "Alpha", "Alex", "1980-01-01", "M", "5551112221", "alex@example.test"])

    pdf_zip = _make_zip(
        {
            "dr_a/chart1.pdf": VALID_PDF_A,
            "dr_b/chart1.pdf": VALID_PDF_B,
            "dr_a/Alex_Alpha_BP-1.pdf": VALID_PDF_A,
            "dr_b/Alex_Alpha_BP-1.pdf": VALID_PDF_B,
        }
    )

    pmeta, recs, _, warns = BulkPDFAdapter().process_bulk_pdf_package(
        job_id="bulk-dup-1",
        pdf_zip_bytes=pdf_zip,
        patient_list_bytes=pl_buf.getvalue().encode("utf-8"),
        encryptor=encryptor,
        storage=storage,
    )

    # 3 distinct patients: BP-1 + TWO separate patients for dr_a/chart1.pdf and dr_b/chart1.pdf
    assert len(pmeta) == 3
    pkeys = [p["source_patient_key"] for p in pmeta]
    assert len(set(pkeys)) == 3
    uuids = [p["patient_uuid"] for p in pmeta]
    assert len(set(uuids)) == 3

    pat_recs = [r for r in recs if r.target_table == "fhir_patients"]
    assert len(pat_recs) == 3

    # Blocking warnings raised for both the unmatched stem collision and the identical-filename matched collision
    assert any(
        w["code"] == "duplicate_source_patient_key" and w["severity"] == "blocking"
        for w in warns
    )
    assert any(
        w["code"] == "duplicate_bulk_pdf_filename" and w["severity"] == "blocking"
        for w in warns
    )


# ===========================================================================
# FIX 3: Keep ALL uploaded files per file_role and process each
# ===========================================================================


def test_fix3_multiple_files_per_role_all_processed(clean_databases, tmp_path: Path):
    clinic_id, clinician = _seed_clinician("pass1-fix3", "dr.pass1.fix3@clinic.test")
    storage = LocalFSStorageBackend(str(tmp_path / "staging"))

    cds_zip_part1 = _make_zip(
        {
            "P1.xml": _patient_xml(
                vendor_id="P-101", first="Emma", last="PartOne", dob="1981-01-11", hin="6661112221"
            ),
        }
    )
    cds_zip_part2 = _make_zip(
        {
            "P2.xml": _patient_xml(
                vendor_id="P-102", first="Noah", last="PartTwo", dob="1982-02-12", hin="6661112222", gender="M"
            ),
        }
    )

    # Two per-provider appointment CSVs WITHOUT AppointmentID (row 0 in both must NOT collide!)
    apt_dra = (
        "PatientID,Date,StartTime,Duration,Reason,Provider,Status\n"
        "P-101,2026-01-15,09:30,20,Dr A Annual Physical,Dr. A,booked\n"
    ).encode("utf-8")
    apt_drb = (
        "PatientID,Date,StartTime,Duration,Reason,Provider,Status\n"
        "P-101,2026-07-15,10:00,15,Dr B Follow-up,Dr. B,booked\n"
        "P-102,2026-07-20,14:00,30,Dr B Consult,Dr. B,booked\n"
    ).encode("utf-8")

    ab_1 = (
        "Name,Type,Phone,Fax,City,Province\n"
        "Northstar Lab One,laboratory,416-555-0101,416-555-0102,Toronto,ON\n"
    ).encode("utf-8")
    ab_2 = (
        "Name,Type,Phone,Fax,City,Province\n"
        "Northstar Imaging Two,imaging,416-555-0201,416-555-0202,Ottawa,ON\n"
    ).encode("utf-8")

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clinician.id,
            actor_role=clinician.role,
        )
        for role, fname, data in [
            ("cds_zip", "export_part1.zip", cds_zip_part1),
            ("cds_zip", "export_part2.zip", cds_zip_part2),
            ("appointments_csv", "Appointments_DrA.csv", apt_dra),
            ("appointments_csv", "Appointments_DrB.csv", apt_drb),
            ("address_book_csv", "AddressBook_1.csv", ab_1),
            ("address_book_csv", "AddressBook_2.csv", ab_2),
        ]:
            store_original_file(
                sconn,
                job_id=job["id"],
                clinic_id=clinic_id,
                file_role=role,
                original_filename=fname,
                data=data,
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

        # Both CDS ZIP parts processed
        assert report["parsed_patients"] == 2

        encryptor = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job["id"])
        with sconn.cursor() as cur:
            # All 3 appointments across BOTH per-provider CSVs preserved
            cur.execute(
                """
                SELECT source_record_key, encrypted_row_json
                FROM public.migration_records
                WHERE job_id = %s AND target_table = 'fhir_appointments'
                """,
                (str(job["id"]),),
            )
            apts = [encryptor.decrypt_json(r["encrypted_row_json"]) for r in cur.fetchall()]
            assert len(apts) == 3
            reasons = {a["reason_code_text"] for a in apts}
            assert reasons == {"Dr A Annual Physical", "Dr B Follow-up", "Dr B Consult"}

            # Both address book CSVs processed
            cur.execute(
                """
                SELECT encrypted_row_json
                FROM public.migration_records
                WHERE job_id = %s AND target_table = 'fhir_organizations'
                """,
                (str(job["id"]),),
            )
            org_names = {encryptor.decrypt_json(r["encrypted_row_json"])["name"] for r in cur.fetchall()}
            assert org_names == {"Northstar Lab One", "Northstar Imaging Two"}


# ===========================================================================
# FIX 7: Ontario timezone localization (America/Toronto EST & EDT -> UTC)
# ===========================================================================


def test_fix7_ontario_timezone_localization_january_est_and_july_edt(tmp_path: Path):
    # Direct helper checks: January is EST (UTC-5), July is EDT (UTC-4)
    assert localize_ontario_timestamp("2026-01-15", "09:30") == "2026-01-15T14:30:00+00:00"
    assert localize_ontario_timestamp("2026-07-15", "09:30") == "2026-07-15T13:30:00+00:00"
    # Evening times crossing UTC midnight
    assert localize_ontario_timestamp("2026-01-15", "22:15") == "2026-01-16T03:15:00+00:00"
    assert localize_ontario_timestamp("2026-07-15", "22:15") == "2026-07-16T02:15:00+00:00"

    # Supplemental Appointments CSV (app/adapters/base.py)
    csv_bytes = (
        "PatientID,AppointmentID,Date,StartTime,Duration,Reason\n"
        "P-TZ-1,APT-JAN,2026-01-15,09:30,15,Winter Visit\n"
        "P-TZ-1,APT-JUL,2026-07-15,09:30,15,Summer Visit\n"
    ).encode("utf-8")
    csv_recs = parse_appointments_csv(
        csv_bytes,
        source_system="ps_suite",
        patient_key_to_uuid={"P-TZ-1": "00000000-0000-0000-0000-000000000001"},
    )
    by_key = {r.source_record_key: r.row["start_datetime"] for r in csv_recs}
    assert by_key["appointment_csv:P-TZ-1:APT-JAN"] == "2026-01-15T14:30:00+00:00"
    assert by_key["appointment_csv:P-TZ-1:APT-JUL"] == "2026-07-15T13:30:00+00:00"

    # CDS XML <Appointments> (app/core/fhir_mapper.py)
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    apts_xml = """
    <Appointments>
      <AppointmentID>XML-JAN</AppointmentID>
      <AppointmentDate>2026-01-15</AppointmentDate>
      <AppointmentTime>09:30</AppointmentTime>
      <Duration>15</Duration>
      <AppointmentPurpose>Winter Clinic Visit</AppointmentPurpose>
    </Appointments>
    <Appointments>
      <AppointmentID>XML-JUL</AppointmentID>
      <AppointmentDate>2026-07-15</AppointmentDate>
      <AppointmentTime>09:30</AppointmentTime>
      <Duration>15</Duration>
      <AppointmentPurpose>Summer Clinic Visit</AppointmentPurpose>
    </Appointments>"""
    xml_bytes = _patient_xml(
        vendor_id="P-TZ-2",
        first="Maya",
        last="Toronto",
        dob="1990-05-05",
        hin="7771112223",
        appointments_xml=apts_xml,
    )
    chart = parse_cds_patient_xml(xml_bytes, source_file="P-TZ-2.xml", job_id="tz-job-1", storage=storage)
    bundle = map_patient_chart(
        chart,
        job_id="tz-job-1",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    xml_apts = {
        r.source_record_key: r.row["start_datetime"]
        for r in bundle.records
        if r.target_table == "fhir_appointments"
    }
    assert xml_apts["appointment:P-TZ-2:XML-JAN"] == "2026-01-15T14:30:00+00:00"
    assert xml_apts["appointment:P-TZ-2:XML-JUL"] == "2026-07-15T13:30:00+00:00"


# ===========================================================================
# FIX 8: Vital unit conversion & no silent relabeling of unknown units
# ===========================================================================


def test_fix8_vital_unit_conversions_known_units():
    # Weight: g -> kg (infant weight!), lb -> kg, oz -> kg, kg -> kg, st -> kg
    wt_g = normalize_vital_to_si("WT", "3450", "g")[0]
    assert wt_g["value_numeric"] == 3.45 and wt_g["unit"] == "kg" and "warning" not in wt_g

    wt_lb = normalize_vital_to_si("WEIGHT", "165", "lb")[0]
    assert wt_lb["value_numeric"] == 74.84 and wt_lb["unit"] == "kg" and "warning" not in wt_lb

    wt_oz = normalize_vital_to_si("WT", "16", "oz")[0]
    assert wt_oz["value_numeric"] == 0.4536 and wt_oz["unit"] == "kg" and "warning" not in wt_oz

    wt_kg = normalize_vital_to_si("WT", "76.8", "kg")[0]
    assert wt_kg["value_numeric"] == 76.8 and wt_kg["unit"] == "kg" and "warning" not in wt_kg

    # Height: in -> cm, ft -> cm, mm -> cm, m -> cm, cm -> cm
    ht_in = normalize_vital_to_si("HT", "66", "in")[0]
    assert ht_in["value_numeric"] == 167.64 and ht_in["unit"] == "cm" and "warning" not in ht_in

    ht_ft = normalize_vital_to_si("HEIGHT", "5.5", "ft")[0]
    assert ht_ft["value_numeric"] == 167.64 and ht_ft["unit"] == "cm" and "warning" not in ht_ft

    ht_mm = normalize_vital_to_si("HT", "1725", "mm")[0]
    assert ht_mm["value_numeric"] == 172.5 and ht_mm["unit"] == "cm" and "warning" not in ht_mm

    ht_m = normalize_vital_to_si("HT", "1.72", "m")[0]
    assert ht_m["value_numeric"] == 172.0 and ht_m["unit"] == "cm" and "warning" not in ht_m

    ht_cm = normalize_vital_to_si("HT", "167.1", "cm")[0]
    assert ht_cm["value_numeric"] == 167.1 and ht_cm["unit"] == "cm" and "warning" not in ht_cm

    # Temperature: degF -> Cel, degC -> Cel, K -> Cel
    t_f = normalize_vital_to_si("TEMP", "98.6", "degF")[0]
    assert t_f["value_numeric"] == 37.0 and t_f["unit"] == "Cel" and "warning" not in t_f

    t_c = normalize_vital_to_si("TEMP", "37.2", "degC")[0]
    assert t_c["value_numeric"] == 37.2 and t_c["unit"] == "Cel" and "warning" not in t_c

    t_k = normalize_vital_to_si("TEMP", "310.15", "K")[0]
    assert t_k["value_numeric"] == 37.0 and t_k["unit"] == "Cel" and "warning" not in t_k


def test_fix8_unknown_or_missing_vital_units_never_relabeled_and_emit_warning(tmp_path: Path):
    # Unknown weight unit -> preserved as-is, NOT relabeled 'kg', warning emitted
    wt_unk = normalize_vital_to_si("WT", "42", "cubits")[0]
    assert wt_unk["value_numeric"] == 42.0
    assert wt_unk["unit"] == "cubits"
    assert wt_unk["warning"]["code"] == "unrecognized_vital_unit"

    # Missing weight unit -> preserved as None, NOT relabeled 'kg', warning emitted
    wt_missing = normalize_vital_to_si("WT", "150", None)[0]
    assert wt_missing["value_numeric"] == 150.0
    assert wt_missing["unit"] is None
    assert wt_missing["warning"]["code"] == "unrecognized_vital_unit"

    # Unknown height unit -> preserved as-is, NOT relabeled 'cm', warning emitted
    ht_unk = normalize_vital_to_si("HT", "15", "hands")[0]
    assert ht_unk["value_numeric"] == 15.0
    assert ht_unk["unit"] == "hands"
    assert ht_unk["warning"]["code"] == "unrecognized_vital_unit"

    # Unknown temperature unit -> preserved as-is, NOT relabeled 'Cel', warning emitted
    t_unk = normalize_vital_to_si("TEMP", "558", "rankine")[0]
    assert t_unk["value_numeric"] == 558.0
    assert t_unk["unit"] == "rankine"
    assert t_unk["warning"]["code"] == "unrecognized_vital_unit"

    # End-to-end through map_patient_chart: infant weight in grams converts to kg,
    # while unknown unit preserves original value/unit and emits warning into bundle.warnings
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    msr_xml = """
    <Measurements>
      <MeasurementID>M-INFANT-G</MeasurementID>
      <Type>WT</Type>
      <Value>3450</Value>
      <Unit>g</Unit>
      <Date><cdsd:FullDate>2026-02-01</cdsd:FullDate></Date>
    </Measurements>
    <Measurements>
      <MeasurementID>M-UNKNOWN-UNIT</MeasurementID>
      <Type>WT</Type>
      <Value>88</Value>
      <Unit>weird_unit</Unit>
      <Date><cdsd:FullDate>2026-02-01</cdsd:FullDate></Date>
    </Measurements>"""
    xml_bytes = _patient_xml(
        vendor_id="P-UNIT-1",
        first="Baby",
        last="Synthetic",
        dob="2026-01-20",
        hin="8881112224",
        measurements_xml=msr_xml,
    )
    chart = parse_cds_patient_xml(xml_bytes, source_file="P-UNIT-1.xml", job_id="unit-job-1", storage=storage)
    bundle = map_patient_chart(
        chart,
        job_id="unit-job-1",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    obs = {
        r.source_record_key: r.row
        for r in bundle.records
        if r.target_table == "fhir_observations" and r.row["category"] == "vital-signs"
    }
    assert obs["vital:P-UNIT-1:M-INFANT-G:0"]["value_quantity_value"] == 3.45
    assert obs["vital:P-UNIT-1:M-INFANT-G:0"]["value_quantity_unit"] == "kg"

    assert obs["vital:P-UNIT-1:M-UNKNOWN-UNIT:0"]["value_quantity_value"] == 88.0
    assert obs["vital:P-UNIT-1:M-UNKNOWN-UNIT:0"]["value_quantity_unit"] == "weird_unit"
    assert any(w["code"] == "unrecognized_vital_unit" for w in bundle.warnings)
