"""Unit regression tests for attachments validation/quarantine, imaging handling, parser fixes, and adapters."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import zipfile

import pytest
from PIL import Image

from app.adapters.avaros.adapter import AvarosAdapter
from app.adapters.bulk_pdf.adapter import BulkPDFAdapter
from app.adapters.telus_chr.adapter import TelusCHRAdapter
from app.core.attachments import (
    convert_tiff_to_pdf,
    guess_content_type,
    normalize_file_extension,
    validate_attachment_bytes,
)
from app.core.cds_parser import parse_cds_patient_xml
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import map_patient_chart
from app.core.upload import EICAR_SIGNATURE, LocalFSStorageBackend
from tests.fixtures.synthetic.generator import make_synthetic_pdf_bytes, make_synthetic_tiff_bytes


def _make_jpeg_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), color=(30, 40, 50)).save(buf, format="JPEG")
    return buf.getvalue()


def _make_png_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), color=(100, 120, 140)).save(buf, format="PNG")
    return buf.getvalue()


def _make_16bit_medical_tiff() -> bytes:
    im = Image.new("I;16", (64, 64), color=20480)
    buf = io.BytesIO()
    im.save(buf, format="TIFF")
    return buf.getvalue()


def _make_synthetic_dicom_bytes() -> bytes:
    # Standard Part 10 DICOM preamble (128 zero bytes) + 'DICM' magic + minimal header tags
    return (b"\x00" * 128) + b"DICM" + b"\x02\x00\x00\x00UL\x04\x00\x00\x00\x00\x00"


def test_normalize_file_extension_and_content_types():
    assert normalize_file_extension("PDF 1.4") == "pdf"
    assert normalize_file_extension("PDF/A") == "pdf"
    assert normalize_file_extension("TIFF 6.0") == "tiff"
    assert normalize_file_extension("JPEG 1.02") == "jpeg"
    assert normalize_file_extension("", "scans/chest_xray.JPG") == "jpg"
    assert normalize_file_extension(None, "pacs/study01.dcm") == "dcm"
    assert normalize_file_extension("application/dicom") == "dcm"
    assert guess_content_type("PDF 1.4") == "application/pdf"
    assert guess_content_type("TIFF 6.0") == "image/tiff"
    assert guess_content_type("study.dcm") == "application/dicom"


def test_validate_attachment_bytes_accepts_valid_and_quarantines_hostile_or_dicom():
    pdf = make_synthetic_pdf_bytes("Chest X-Ray", ["Lungs clear."])
    jpg = _make_jpeg_bytes()
    png = _make_png_bytes()
    tif = make_synthetic_tiff_bytes(pages=2)
    tif16 = _make_16bit_medical_tiff()
    dcm = _make_synthetic_dicom_bytes()

    assert validate_attachment_bytes(pdf, declared_ext="PDF 1.4").accepted is True
    assert validate_attachment_bytes(jpg, declared_ext="JPEG 1.02").accepted is True
    assert validate_attachment_bytes(png, filename="knee_mri.png").accepted is True
    assert validate_attachment_bytes(tif, declared_ext="TIFF 6.0").accepted is True
    assert validate_attachment_bytes(tif16, filename="cr_chest_16bit.tiff").accepted is True

    # 16-bit medical grayscale TIFF converts cleanly to PDF
    pdf_from_16 = convert_tiff_to_pdf(tif16)
    assert pdf_from_16.startswith(b"%PDF-")

    # Synthetic DICOM -> quarantined cleanly with application/dicom
    res_dcm = validate_attachment_bytes(dcm, filename="brain_mri.dcm")
    assert res_dcm.accepted is False
    assert res_dcm.quarantine is True
    assert res_dcm.content_type == "application/dicom"
    assert res_dcm.reason_code == "unsupported_attachment_format_dicom"

    # Hostile executable extension
    res_exe = validate_attachment_bytes(b"MZ\x90\x00fakepe", filename="viewer.exe")
    assert res_exe.accepted is False and res_exe.quarantine is True
    assert res_exe.reason_code == "hostile_executable_payload"

    # Spoofed .jpg carrying PE executable header
    res_spoof_exe = validate_attachment_bytes(b"MZ\x90\x00notajpeg", filename="xray_spoof.jpg")
    assert res_spoof_exe.accepted is False and res_spoof_exe.quarantine is True
    assert res_spoof_exe.reason_code == "hostile_executable_payload"

    # Spoofed .png carrying non-PNG text
    res_spoof_png = validate_attachment_bytes(b"not really a png", filename="fake.png")
    assert res_spoof_png.accepted is False and res_spoof_png.quarantine is True
    assert res_spoof_png.reason_code == "invalid_or_spoofed_image"

    # HTML / script payload
    res_html = validate_attachment_bytes(b"<html><script>alert(1)</script></html>", filename="report.html")
    assert res_html.accepted is False and res_html.quarantine is True
    assert res_html.reason_code == "disallowed_attachment_extension"

    # Corrupt PDF missing %PDF- header
    res_bad_pdf = validate_attachment_bytes(b"corrupt pdf payload", filename="bad.pdf")
    assert res_bad_pdf.accepted is False and res_bad_pdf.quarantine is True
    assert res_bad_pdf.reason_code == "invalid_pdf_header"

    # EICAR inside attachment bytes
    res_eicar = validate_attachment_bytes(b"%PDF-1.4\n" + EICAR_SIGNATURE, filename="eicar.pdf")
    assert res_eicar.accepted is False and res_eicar.quarantine is True
    assert res_eicar.reason_code == "hostile_malware_signature"


def test_parser_residual_info_reference_range_and_inline_tiff_plus_quarantine(tmp_path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    inline_tiff_b64 = base64.b64encode(make_synthetic_tiff_bytes(pages=2)).decode("ascii")
    rad_pdf = make_synthetic_pdf_bytes("MRI Lumbar Spine", ["No disc herniation."])
    jpg_bytes = _make_jpeg_bytes()
    dcm_bytes = _make_synthetic_dicom_bytes()
    exe_bytes = b"MZ\x90\x00hostile"

    xml_bytes = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>AV-2001</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Nadia</cdsd:FirstName><cdsd:LastName>Patel</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1979-03-15</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard><cdsd:Number>4123456789</cdsd:Number><cdsd:ProvinceCode>ON</cdsd:ProvinceCode></HealthCard>
    </Demographics>
    <FamilyHistory>
      <ResidualInfo>
        <cdsd:DataElement>
          <cdsd:Name>ProblemDiagnosisProcedureDescription</cdsd:Name>
          <cdsd:DataType>string</cdsd:DataType>
          <cdsd:Content>Full untruncated maternal history of hypertension and Type 2 diabetes mellitus.</cdsd:Content>
        </cdsd:DataElement>
      </ResidualInfo>
      <Relationship>Mother</Relationship>
      <ProblemDiagnosisProcedureDescription>Full untruncated maternal... (see residual)</ProblemDiagnosisProcedureDescription>
    </FamilyHistory>
    <LaboratoryResults>
      <LaboratoryName>LifeLabs</LaboratoryName>
      <TestName>Potassium</TestName>
      <LabTestCode>2823-3</LabTestCode>
      <Result><Value>4.2</Value><UnitOfMeasure>mmol/L</UnitOfMeasure></Result>
      <ReferenceRange><LowLimit>3.5</LowLimit><HighLimit>5.1</HighLimit></ReferenceRange>
      <CollectionDateTime><cdsd:FullDate>2026-01-10</cdsd:FullDate></CollectionDateTime>
    </LaboratoryResults>
    <Reports>
      <ReportID>RPT-INLINE-TIF</ReportID>
      <Class>Diagnostic Imaging Report</Class>
      <SubClass>Chest X-Ray TIFF</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>TIFF 6.0</FileExtensionAndVersion>
      <Content><Media>{inline_tiff_b64}</Media></Content>
    </Reports>
    <Reports>
      <ReportID>RPT-RAD-PDF</ReportID>
      <Class>Diagnostic Imaging Report</Class>
      <SubClass>MRI Lumbar Spine</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion>
      <FilePath>imaging/mri_lumbar.pdf</FilePath>
    </Reports>
    <Reports>
      <ReportID>RPT-RAD-JPG</ReportID>
      <Class>Imaging</Class>
      <SubClass>X-Ray Scan</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>JPEG</FileExtensionAndVersion>
      <FilePath>imaging/chest_xray.jpg</FilePath>
    </Reports>
    <Reports>
      <ReportID>RPT-RAD-DCM</ReportID>
      <Class>Diagnostic Imaging Report</Class>
      <SubClass>Raw DICOM Study</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>DCM</FileExtensionAndVersion>
      <FilePath>imaging/study.dcm</FilePath>
    </Reports>
    <Reports>
      <ReportID>RPT-SPOOF-EXE</ReportID>
      <Class>Other</Class>
      <SubClass>Spoofed Image</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>jpg</FileExtensionAndVersion>
      <FilePath>imaging/spoof.jpg</FilePath>
    </Reports>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")

    chart = parse_cds_patient_xml(xml_bytes, source_file="AV-2001.xml", job_id="job-img-1", storage=storage)
    # Full ResidualInfo text restored (never truncated)
    assert "Type 2 diabetes mellitus" in chart.family_history[0]["description"]
    assert "(see residual)" not in chart.family_history[0]["description"]
    # Nested ReferenceRange parsed cleanly with 0 unmapped_xml_element warnings
    assert chart.lab_results[0]["ref_low"] == "3.5"
    assert chart.lab_results[0]["ref_high"] == "5.1"
    assert all(w["code"] != "unmapped_xml_element" for w in chart.warnings)

    companions = {
        "imaging/mri_lumbar.pdf": rad_pdf,
        "imaging/chest_xray.jpg": jpg_bytes,
        "imaging/study.dcm": dcm_bytes,
        "imaging/spoof.jpg": exe_bytes,
    }
    zip_idx = {k.lower(): k for k in companions}
    bundle = map_patient_chart(
        chart,
        job_id="job-img-1",
        source_system="avaros_cds",
        encryptor=encryptor,
        storage=storage,
        zip_member_index=zip_idx,
        companion_loader=lambda name: companions[name],
    )

    docs = {r.source_record_key: r for r in bundle.records if r.target_table == "fhir_documents"}
    # Valid attachments have enclave target blobs
    assert docs["document:AV-2001:RPT-INLINE-TIF"].blob_target_path is not None
    assert "document:AV-2001:RPT-INLINE-TIF:pdf_derivative" in docs
    assert docs["document:AV-2001:RPT-RAD-PDF"].blob_target_path is not None
    assert docs["document:AV-2001:RPT-RAD-JPG"].blob_target_path is not None

    # Quarantined DICOM and spoofed EXE have NO enclave target blob & preserve metadata
    assert docs["document:AV-2001:RPT-RAD-DCM"].blob_target_path is None
    assert docs["document:AV-2001:RPT-RAD-DCM"].row["content_url"] is None
    assert docs["document:AV-2001:RPT-RAD-DCM"].row["fhir_resource"]["quarantined"] is True
    assert docs["document:AV-2001:RPT-SPOOF-EXE"].blob_target_path is None
    assert docs["document:AV-2001:RPT-SPOOF-EXE"].row["fhir_resource"]["quarantined"] is True

    warn_codes = {w["code"] for w in bundle.warnings}
    assert "unsupported_attachment_format_dicom" in warn_codes
    assert "hostile_executable_payload" in warn_codes

    # Accepted radiology reports also stage unreviewed, patient-hidden RAD fhir_diagnostic_reports
    rad_drs = [
        r for r in bundle.records
        if r.target_table == "fhir_diagnostic_reports" and r.row["category"] == "RAD"
    ]
    assert len(rad_drs) == 3  # inline TIFF, MRI PDF, X-ray JPG (NOT quarantined DICOM/EXE)
    assert all(r.row["visible_to_patient"] is False and r.row["review_status"] == "unreviewed" for r in rad_drs)


def test_avaros_and_telus_chr_adapter_quirk_normalizers(tmp_path):
    storage = LocalFSStorageBackend(str(tmp_path))
    xml_bytes = b"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>P-90</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Sam</cdsd:FirstName><cdsd:LastName>Lee</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1985-02-02</DateOfBirth>
      <Gender>M</Gender>
    </Demographics>
    <MedicationsAndTreatments>
      <DrugName>Metformin 500mg</DrugName>
      <Status>Current</Status>
    </MedicationsAndTreatments>
    <MedicationsAndTreatments>
      <DrugName>Amoxicillin 500mg</DrugName>
      <Status>Archived</Status>
    </MedicationsAndTreatments>
    <Measurements><Type>NOSK</Type><Value>Never smoker</Value></Measurements>
    <Measurements><Type>WAIS</Type><Value>88</Value><Unit>cm</Unit></Measurements>
    <Measurements><Type>Body Weight</Type><Value>75</Value><Unit>kg</Unit></Measurements>
    <Reports><Class>Qnaire</Class><Format>Text</Format><Content><TextContent>PHQ-9: 2</TextContent></Content></Reports>
    <Reports><Class>DI</Class><SubClass>Chest X-Ray</SubClass><Format>Text</Format><Content><TextContent>Normal</TextContent></Content></Reports>
  </PatientRecord>
</OmdCds>"""

    chart_av = AvarosAdapter().normalize_chart_quirks(
        parse_cds_patient_xml(xml_bytes, source_file="av.xml", job_id="j1", storage=storage)
    )
    assert any("Smoking (NOSK)" in rf["risk_factor"] for rf in chart_av.risk_factors)
    assert any(m["type"] == "WAIST" for m in chart_av.measurements)
    assert any(m.get("past_med") == "Y" for m in chart_av.medications if "Amoxicillin" in m["drug_name"])
    assert any(r["report_class"] == "Diagnostic Imaging Report" for r in chart_av.reports)

    chart_chr = TelusCHRAdapter().normalize_chart_quirks(
        parse_cds_patient_xml(xml_bytes, source_file="chr.xml", job_id="j2", storage=storage)
    )
    assert any(r["report_class"] == "eForm" and r["sub_class"] == "CHR Qnaire" for r in chart_chr.reports)
    assert any(m["type"] == "WT" for m in chart_chr.measurements)
    assert any(m["status"] == "active" for m in chart_chr.medications if "Metformin" in m["drug_name"])


def test_bulk_pdf_adapter_multi_file_imaging_and_quarantine(tmp_path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    pl_buf = io.StringIO()
    w = csv.writer(pl_buf)
    w.writerow(["PatientID", "LastName", "FirstName", "DOB", "Gender", "HealthCardNumber", "Email"])
    w.writerow(["BP-1", "Alpha", "Alex", "1980-01-01", "M", "1112223334", "alex@example.test"])
    w.writerow(["BP-2", "Missing", "NoPdf", "1990-02-02", "F", "2223334445", "missing@example.test"])

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("Alex_Alpha_BP-1.pdf", make_synthetic_pdf_bytes("Chart 1", ["PAP 2025-01-01"]))
        zf.writestr("Alex_Alpha_BP-1_xray.jpg", _make_jpeg_bytes())
        zf.writestr("Alex_Alpha_BP-1_scan.tiff", make_synthetic_tiff_bytes(pages=2))
        zf.writestr("Unmatched_Person_BP-999.pdf", make_synthetic_pdf_bytes("Unmatched", ["Note"]))
        zf.writestr("study.dcm", _make_synthetic_dicom_bytes())
        zf.writestr("evil.exe", b"MZ\x90\x00bad")

    pmeta, recs, sugs, warns = BulkPDFAdapter().process_bulk_pdf_package(
        job_id="bulk-unit-1",
        pdf_zip_bytes=zbuf.getvalue(),
        patient_list_bytes=pl_buf.getvalue().encode("utf-8"),
        encryptor=encryptor,
        storage=storage,
        enable_ai_suggestions=True,
    )
    # 2 unique patients staged (BP-1 with 3 files + BP-999 unmatched); NO crash on multi-file BP-1
    assert len(pmeta) == 2
    pat_recs = [r for r in recs if r.target_table == "fhir_patients"]
    doc_recs = [r for r in recs if r.target_table == "fhir_documents"]
    assert len(pat_recs) == 2
    # BP-1 PDF + BP-1 JPG + BP-1 TIFF + BP-1 TIFF->PDF derivative + BP-999 PDF = 5 documents
    assert len(doc_recs) == 5
    warn_codes = {w["code"] for w in warns}
    assert "unsupported_attachment_format_dicom" in warn_codes
    assert "hostile_executable_payload" in warn_codes
    assert "bulk_pdf_patient_not_in_csv" in warn_codes
    assert "bulk_pdf_missing_chart_pdf" in warn_codes
    assert len(sugs) >= 2
