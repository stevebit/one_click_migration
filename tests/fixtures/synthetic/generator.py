"""Deterministic synthetic EMR export fixture generator (ZERO REAL PHI)."""

from __future__ import annotations

import base64
import csv
import io
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PIL import Image
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

PHI_MARKER_NAME = "SYNTH_PHI_MARKER_FAMILY_9981"
PHI_MARKER_HIN = "9981234567"
PHI_MARKER_NOTE = "SYNTH_PHI_MARKER_NOTE_TEXT_7742"


def make_synthetic_pdf_bytes(title: str, lines: list[str]) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.setFont("Helvetica-Bold", 13)
    c.drawString(50, 750, title)
    c.setFont("Helvetica", 10)
    y = 720
    for line in lines:
        c.drawString(50, y, line[:95])
        y -= 16
        if y < 60:
            c.showPage()
            c.setFont("Helvetica", 10)
            y = 750
    c.save()
    return buf.getvalue()


def make_synthetic_tiff_bytes(pages: int = 2) -> bytes:
    imgs = []
    for idx in range(pages):
        color = (240 - idx * 20, 245, 250)
        imgs.append(Image.new("RGB", (320, 240), color=color))
    buf = io.BytesIO()
    imgs[0].save(buf, format="TIFF", save_all=True, append_images=imgs[1:])
    return buf.getvalue()


def _patient_xml_1_complex(include_large_attachment: bool = False) -> bytes:
    """Complex adult patient with all domains, CP1252/control chars, LT allergy, missing-DIN med,
    imperial vitals, partial dates, discrete & PDF labs, and planted unknown elements."""
    inline_pdf = make_synthetic_pdf_bytes(
        "Synthetic Inline Consult Report",
        ["Patient: Synthetic One", "Findings: Normal synthetic ECG", PHI_MARKER_NOTE],
    )
    inline_b64 = base64.b64encode(inline_pdf).decode("ascii")

    large_report_xml = ""
    if include_large_attachment:
        # > 10 MB base64 text node (exceeds default lxml ~10 MB text node limit) using realistic incompressible bytes
        import random

        raw_blob = b"%PDF-1.4\n" + random.Random(42).randbytes(8_500_000) + b"\n%%EOF"
        large_b64 = base64.b64encode(raw_blob).decode("ascii")
        large_report_xml = f"""
    <Reports>
      <ReportID>RPT-LARGE-001</ReportID>
      <Class>Imaging</Class>
      <SubClass>MRI</SubClass>
      <EventDateTime><cdsd:FullDate>2025-11-10</cdsd:FullDate></EventDateTime>
      <Format>Binary</Format>
      <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
      <Content><Media>{large_b64}</Media></Content>
      <SourceAuthorName>Dr. Synthetic Radiologist</SourceAuthorName>
    </Reports>"""

    # Note: deliberately includes Windows-1252 smart quote (\x92) and XML 1.0 control char (\x0b)
    xml_str = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>PS-1001</UniqueVendorIdSequence>
      <Names>
        <cdsd:LegalName>
          <cdsd:NamePrefix>Ms.</cdsd:NamePrefix>
          <cdsd:FirstName>Avery</cdsd:FirstName>
          <cdsd:MiddleName>Jordan</cdsd:MiddleName>
          <cdsd:LastName>{PHI_MARKER_NAME}</cdsd:LastName>
        </cdsd:LegalName>
      </Names>
      <DateOfBirth>1980-05-14</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard>
        <cdsd:Number>{PHI_MARKER_HIN}</cdsd:Number>
        <cdsd:Version>AB</cdsd:Version>
        <cdsd:Expirydate>2029-05-14</cdsd:Expirydate>
        <cdsd:ProvinceCode>ON</cdsd:ProvinceCode>
      </HealthCard>
      <Email>avery.synthetic@example.test</Email>
      <PhoneNumber phoneNumberType="C"><cdsd:phoneNumber>416-555-0101</cdsd:phoneNumber></PhoneNumber>
      <PhoneNumber phoneNumberType="R"><cdsd:phoneNumber>416-555-0102</cdsd:phoneNumber></PhoneNumber>
      <Address addressType="R">
        <cdsd:Structured>
          <cdsd:Line1>100 Synthetic Way</cdsd:Line1>
          <cdsd:City>Toronto</cdsd:City>
          <cdsd:CountrySubdivisionCode>ON</cdsd:CountrySubdivisionCode>
          <cdsd:PostalZipCode>M5V 2T6</cdsd:PostalZipCode>
        </cdsd:Structured>
      </Address>
      <Enrolment>
        <EnrolmentStatus>RO</EnrolmentStatus>
        <EnrolmentDate>2021-01-15</EnrolmentDate>
      </Enrolment>
      <CustomClinicTag>LegacyChartFlag-Alpha</CustomClinicTag>
    </Demographics>
    <AllergiesAndAdverseReactions>
      <AllergyID>ALG-1001-1</AllergyID>
      <OffendingAgentDescription>Penicillin V</OffendingAgentDescription>
      <PropertyOfOffendingAgent>DR</PropertyOfOffendingAgent>
      <ReactionType>AR</ReactionType>
      <Reaction>Anaphylaxis and hives</Reaction>
      <Severity>LT</Severity>
      <StartDate><cdsd:YearOnly>2012</cdsd:YearOnly></StartDate>
    </AllergiesAndAdverseReactions>
    <AllergiesAndAdverseReactions>
      <AllergyID>ALG-1001-2</AllergyID>
      <OffendingAgentDescription>Unknown herbal tea blend</OffendingAgentDescription>
      <Reaction>Mild rash</Reaction>
      <Severity>MI</Severity>
    </AllergiesAndAdverseReactions>
    <MedicationsAndTreatments>
      <MedicationID>MED-1001-1</MedicationID>
      <DrugName>Metformin 500mg Tablet</DrugName>
      <DrugIdentificationNumber>2242589</DrugIdentificationNumber>
      <Strength>500 mg</Strength>
      <Form>Tablet</Form>
      <Dosage>1 tab PO BID with meals</Dosage>
      <Route>PO</Route>
      <Frequency>BID</Frequency>
      <Quantity>180</Quantity>
      <NumberOfRefills>3</NumberOfRefills>
      <LongTermMedication>Y</LongTermMedication>
      <StartDate><cdsd:FullDate>2023-03-01</cdsd:FullDate></StartDate>
      <PrescriptionWrittenDate><cdsd:FullDate>2025-09-01</cdsd:FullDate></PrescriptionWrittenDate>
    </MedicationsAndTreatments>
    <MedicationsAndTreatments>
      <MedicationID>MED-1001-2</MedicationID>
      <DrugName>Compounded Topical Cream 2%</DrugName>
      <Dosage>Apply thin layer PRN</Dosage>
      <Status>active</Status>
      <StartDate><cdsd:YearMonth>2024-06</cdsd:YearMonth></StartDate>
    </MedicationsAndTreatments>
    <MedicationsAndTreatments>
      <MedicationID>MED-1001-3</MedicationID>
      <DrugName>Amoxicillin 500mg</DrugName>
      <DrugIdentificationNumber>00406716</DrugIdentificationNumber>
      <PastMed>Y</PastMed>
      <StartDate><cdsd:FullDate>2022-02-01</cdsd:FullDate></StartDate>
      <EndDate><cdsd:FullDate>2022-02-10</cdsd:FullDate></EndDate>
    </MedicationsAndTreatments>
    <ProblemList>
      <ProblemID>PRB-1001-1</ProblemID>
      <DiagnosisCode>
        <cdsd:StandardCodingSystem>ICD9</cdsd:StandardCodingSystem>
        <cdsd:StandardCode>250</cdsd:StandardCode>
        <cdsd:StandardCodeDescription>Type 2 Diabetes Mellitus</cdsd:StandardCodeDescription>
      </DiagnosisCode>
      <ProblemDescription>Type 2 Diabetes Mellitus</ProblemDescription>
      <ProblemStatus>Active</ProblemStatus>
      <OnsetDate><cdsd:YearMonth>2019-08</cdsd:YearMonth></OnsetDate>
      <UnmappedProblemMeta>PS-Custom-Tag</UnmappedProblemMeta>
    </ProblemList>
    <PastHealth>
      <PastHealthID>PH-1001-1</PastHealthID>
      <PastHealthProblemDescriptionOrProcedures>Laparoscopic Appendectomy</PastHealthProblemDescriptionOrProcedures>
      <Category>Surgical</Category>
      <OnsetOrEventDate><cdsd:YearOnly>2008</cdsd:YearOnly></OnsetOrEventDate>
    </PastHealth>
    <FamilyHistory>
      <FamilyHistoryID>FH-1001-1</FamilyHistoryID>
      <Relationship>Father</Relationship>
      <ProblemDiagnosisProcedureDescription>Hypertension</ProblemDiagnosisProcedureDescription>
      <StartDate><cdsd:YearOnly>1999</cdsd:YearOnly></StartDate>
      <AgeAtOnset>54</AgeAtOnset>
    </FamilyHistory>
    <RiskFactors>
      <RiskFactorID>RF-1001-1</RiskFactorID>
      <RiskFactor>Non-smoker</RiskFactor>
      <StartDate><cdsd:YearOnly>2015</cdsd:YearOnly></StartDate>
    </RiskFactors>
    <Immunizations>
      <ImmunizationID>IMM-1001-1</ImmunizationID>
      <ImmunizationName>Influenza Quadrivalent</ImmunizationName>
      <ImmunizationType>Flu</ImmunizationType>
      <Date><cdsd:FullDate>2025-10-20</cdsd:FullDate></Date>
      <LotNumber>SYN-LOT-44</LotNumber>
      <Route>IM</Route>
      <Site>Left Deltoid</Site>
    </Immunizations>
    <ClinicalNotes>
      <NoteID>NOTE-1001-1</NoteID>
      <EventDateTime><cdsd:FullDate>2025-11-15</cdsd:FullDate></EventDateTime>
      <AuthorName>Dr. Synthetic Physician</AuthorName>
      <MyClinicalNotesContent>Patient doing well on Metformin. {PHI_MARKER_NOTE}</MyClinicalNotesContent>
    </ClinicalNotes>
    <LaboratoryResults>
      <LabID>LAB-1001-1</LabID>
      <AccessionNumber>ACC-2025-001</AccessionNumber>
      <LabName>Synthetic LifeLabs</LabName>
      <TestName>Hemoglobin A1c</TestName>
      <TestNameReportedByLab>HbA1c</TestNameReportedByLab>
      <LOINC>4548-4</LOINC>
      <Result>6.4</Result>
      <Unit>%</Unit>
      <ReferenceRangeLow>4.0</ReferenceRangeLow>
      <ReferenceRangeHigh>6.0</ReferenceRangeHigh>
      <ReferenceRangeText>&lt; 6.0%</ReferenceRangeText>
      <AbnormalFlag>H</AbnormalFlag>
      <CollectionDateTime><cdsd:FullDate>2025-11-01</cdsd:FullDate></CollectionDateTime>
    </LaboratoryResults>
    <Reports>
      <ReportID>RPT-1001-1</ReportID>
      <Class>Consult</Class>
      <SubClass>Cardiology</SubClass>
      <EventDateTime><cdsd:FullDate>2025-10-05</cdsd:FullDate></EventDateTime>
      <Format>Binary</Format>
      <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
      <Content><Media>{inline_b64}</Media></Content>
      <SourceAuthorName>Dr. Synthetic Cardio</SourceAuthorName>
    </Reports>
    <Reports>
      <ReportID>RPT-1001-2</ReportID>
      <Class>Lab</Class>
      <SubClass>PDF Lab</SubClass>
      <EventDateTime><cdsd:FullDate>2025-09-12</cdsd:FullDate></EventDateTime>
      <Format>Binary</Format>
      <FileExtensionAndVersion>tif</FileExtensionAndVersion>
      <Content><MediaPath>attachments\\PS-1001_scan.tif</MediaPath></Content>
      <SourceAuthorName>Synthetic Diagnostics</SourceAuthorName>
    </Reports>{large_report_xml}
    <Measurements>
      <MeasurementID>MSR-1001-1</MeasurementID>
      <Type>WT</Type>
      <Value>165</Value>
      <Unit>lbs</Unit>
      <Date><cdsd:FullDate>2025-11-15</cdsd:FullDate></Date>
    </Measurements>
    <Measurements>
      <MeasurementID>MSR-1001-2</MeasurementID>
      <Type>HT</Type>
      <Value>66</Value>
      <Unit>in</Unit>
      <Date><cdsd:FullDate>2025-11-15</cdsd:FullDate></Date>
    </Measurements>
    <Measurements>
      <MeasurementID>MSR-1001-3</MeasurementID>
      <Type>BP</Type>
      <Value>134/86</Value>
      <Unit>mmHg</Unit>
      <Date><cdsd:FullDate>2025-11-15</cdsd:FullDate></Date>
    </Measurements>
    <Measurements>
      <MeasurementID>MSR-1001-4</MeasurementID>
      <Type>TEMP</Type>
      <Value>98.6</Value>
      <Unit>F</Unit>
      <Date><cdsd:FullDate>2025-11-15</cdsd:FullDate></Date>
    </Measurements>
    <Appointments>
      <AppointmentID>APT-1001-1</AppointmentID>
      <AppointmentDate>2025-11-15</AppointmentDate>
      <AppointmentTime>09:30</AppointmentTime>
      <Duration>15</Duration>
      <AppointmentPurpose>Diabetes Follow-up</AppointmentPurpose>
      <AppointmentStatus>Completed</AppointmentStatus>
    </Appointments>
    <UnknownSectionFromPSSuite>Unmapped Custom Stamp Data</UnknownSectionFromPSSuite>
  </PatientRecord>
</OmdCds>
"""
    raw = xml_str.encode("utf-8")
    # Inject a CP1252 smart apostrophe (0x92) and XML 1.0 illegal control char (0x0B)
    raw = raw.replace(b"Patient doing well", b"Patient\x92s doing\x0b well")
    return raw


def _patient_xml_2_minor_nkda() -> bytes:
    """Minor patient with NKDA, missing email, partial immunization date."""
    return """<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.1">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>PS-1002</UniqueVendorIdSequence>
      <Names>
        <cdsd:LegalName>
          <cdsd:FirstName>Liam</cdsd:FirstName>
          <cdsd:LastName>SyntheticTwo</cdsd:LastName>
        </cdsd:LegalName>
      </Names>
      <DateOfBirth>2016-09-22</DateOfBirth>
      <Gender>M</Gender>
      <HealthCard>
        <cdsd:Number>8876543210</cdsd:Number>
        <cdsd:Version>CD</cdsd:Version>
        <cdsd:ProvinceCode>ON</cdsd:ProvinceCode>
      </HealthCard>
      <PhoneNumber phoneNumberType="R"><cdsd:phoneNumber>416-555-0201</cdsd:phoneNumber></PhoneNumber>
    </Demographics>
    <AllergiesAndAdverseReactions>
      <AllergyID>ALG-1002-1</AllergyID>
      <OffendingAgentDescription>NKDA</OffendingAgentDescription>
      <Severity>NO</Severity>
    </AllergiesAndAdverseReactions>
    <Immunizations>
      <ImmunizationID>IMM-1002-1</ImmunizationID>
      <ImmunizationName>MMR</ImmunizationName>
      <Date><cdsd:YearMonth>2017-09</cdsd:YearMonth></Date>
    </Immunizations>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")


def _patient_xml_3_no_hin_probable_dup() -> bytes:
    """Patient without HIN (tests probable-match handling) and ambiguous med status."""
    return """<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>PS-1003</UniqueVendorIdSequence>
      <Names>
        <cdsd:LegalName>
          <cdsd:FirstName>Morgan</cdsd:FirstName>
          <cdsd:LastName>SyntheticThree</cdsd:LastName>
        </cdsd:LegalName>
      </Names>
      <DateOfBirth>1975-03-11</DateOfBirth>
      <Gender>M</Gender>
      <PhoneNumber phoneNumberType="C"><cdsd:phoneNumber>647-555-0301</cdsd:phoneNumber></PhoneNumber>
    </Demographics>
    <MedicationsAndTreatments>
      <MedicationID>MED-1003-1</MedicationID>
      <DrugName>Atorvastatin 20mg</DrugName>
      <DrugIdentificationNumber>02230711</DrugIdentificationNumber>
      <Dosage>1 tab daily</Dosage>
    </MedicationsAndTreatments>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")


def _patient_xml_4_blank_allergy_companion_pdf() -> bytes:
    """Patient with blank allergy section (distinct from NKDA) and companion PDF."""
    return """<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>PS-1004</UniqueVendorIdSequence>
      <Names>
        <cdsd:LegalName>
          <cdsd:FirstName>Priya</cdsd:FirstName>
          <cdsd:LastName>SyntheticFour</cdsd:LastName>
        </cdsd:LegalName>
      </Names>
      <DateOfBirth>1990-12-01</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard>
        <cdsd:Number>7765432109</cdsd:Number>
        <cdsd:Version>EF</cdsd:Version>
        <cdsd:ProvinceCode>ON</cdsd:ProvinceCode>
      </HealthCard>
      <Email>priya.synthetic@example.test</Email>
    </Demographics>
    <Reports>
      <ReportID>RPT-1004-1</ReportID>
      <Class>eForm</Class>
      <SubClass>Completed Form</SubClass>
      <EventDateTime><cdsd:FullDate>2025-08-19</cdsd:FullDate></EventDateTime>
      <Format>Binary</Format>
      <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
      <Content><MediaPath>attachments/PS-1004_eform.pdf</MediaPath></Content>
    </Reports>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")


def _patient_xml_5_nkda_conflict() -> bytes:
    """Optional patient with NKDA alongside a recorded allergy (blocking conflict)."""
    return """<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>PS-1005</UniqueVendorIdSequence>
      <Names>
        <cdsd:LegalName>
          <cdsd:FirstName>Casey</cdsd:FirstName>
          <cdsd:LastName>SyntheticConflict</cdsd:LastName>
        </cdsd:LegalName>
      </Names>
      <DateOfBirth>1985-07-07</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard>
        <cdsd:Number>6654321098</cdsd:Number>
        <cdsd:Version>GH</cdsd:Version>
        <cdsd:ProvinceCode>ON</cdsd:ProvinceCode>
      </HealthCard>
    </Demographics>
    <AllergiesAndAdverseReactions>
      <AllergyID>ALG-1005-1</AllergyID>
      <OffendingAgentDescription>No Known Drug Allergies</OffendingAgentDescription>
      <Severity>NO</Severity>
    </AllergiesAndAdverseReactions>
    <AllergiesAndAdverseReactions>
      <AllergyID>ALG-1005-2</AllergyID>
      <OffendingAgentDescription>Sulfa Drugs</OffendingAgentDescription>
      <Reaction>Hives</Reaction>
      <Severity>MO</Severity>
    </AllergiesAndAdverseReactions>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")


@dataclass
class SyntheticExportKit:
    cds_zip: bytes
    patient_list_txt: bytes
    appointments_csv: bytes
    address_book_csv: bytes
    patient_count: int


def build_ps_suite_export_kit(
    *,
    include_large_attachment: bool = False,
    include_nkda_conflict: bool = False,
    include_corrupt_patient: bool = False,
    extra_patients: int = 0,
    delta_edit_note: bool = False,
) -> SyntheticExportKit:
    """Deterministically build a synthetic PS Suite CDS 5.2 export ZIP + native CSV/TXT supplements."""
    patients: list[tuple[str, bytes, dict[str, str]]] = [
        (
            "Avery_Synthetic_PS-1001_19800514.xml",
            _patient_xml_1_complex(include_large_attachment=include_large_attachment),
            {"id": "PS-1001", "first": "Avery", "last": PHI_MARKER_NAME, "dob": "1980-05-14", "hin": PHI_MARKER_HIN},
        ),
        (
            "Liam_SyntheticTwo_PS-1002_20160922.xml",
            _patient_xml_2_minor_nkda(),
            {"id": "PS-1002", "first": "Liam", "last": "SyntheticTwo", "dob": "2016-09-22", "hin": "8876543210"},
        ),
        (
            "Morgan_SyntheticThree_PS-1003_19750311.xml",
            _patient_xml_3_no_hin_probable_dup(),
            {"id": "PS-1003", "first": "Morgan", "last": "SyntheticThree", "dob": "1975-03-11", "hin": ""},
        ),
        (
            "Priya_SyntheticFour_PS-1004_19901201.xml",
            _patient_xml_4_blank_allergy_companion_pdf(),
            {"id": "PS-1004", "first": "Priya", "last": "SyntheticFour", "dob": "1990-12-01", "hin": "7765432109"},
        ),
    ]

    if delta_edit_note:
        fn, raw, meta = patients[0]
        raw = raw.replace(b"doing\x0b well on Metformin.", b"doing\x0b well on Metformin. Delta addendum added.")
        patients[0] = (fn, raw, meta)

    if include_nkda_conflict:
        patients.append(
            (
                "Casey_SyntheticConflict_PS-1005_19850707.xml",
                _patient_xml_5_nkda_conflict(),
                {"id": "PS-1005", "first": "Casey", "last": "SyntheticConflict", "dob": "1985-07-07", "hin": "6654321098"},
            )
        )

    for i in range(extra_patients):
        pid = f"PS-{2000 + i}"
        hin = f"{5000000000 + i}"
        xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{pid}</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Synth{i}</cdsd:FirstName><cdsd:LastName>Bulk{i}</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1982-01-{(i % 28) + 1:02d}</DateOfBirth>
      <Gender>{"F" if i % 2 == 0 else "M"}</Gender>
      <HealthCard><cdsd:Number>{hin}</cdsd:Number><cdsd:ProvinceCode>ON</cdsd:ProvinceCode></HealthCard>
    </Demographics>
    <ClinicalNotes>
      <NoteID>NOTE-{pid}-1</NoteID>
      <EventDateTime><cdsd:FullDate>2025-11-01</cdsd:FullDate></EventDateTime>
      <MyClinicalNotesContent>Routine synthetic visit {i}.</MyClinicalNotesContent>
    </ClinicalNotes>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")
        patients.append(
            (
                f"Synth{i}_Bulk{i}_{pid}_19820101.xml",
                xml,
                {"id": pid, "first": f"Synth{i}", "last": f"Bulk{i}", "dob": f"1982-01-{(i % 28) + 1:02d}", "hin": hin},
            )
        )

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        total_xml = len(patients) + (1 if include_corrupt_patient else 0)
        readme = (
            "Clinic: Synthetic Ontario Family Health Team\n"
            "Vendor: TELUS Health PS Suite EMR\n"
            "Version: 5.20.1\n"
            "ExportDate: 2026-12-22T09:00:00Z\n"
            f"TotalPatients: {total_xml}\n"
        )
        zf.writestr("ReadMe.txt", readme)
        for filename, content, _ in patients:
            zf.writestr(f"patients/{filename}", content)
        if include_corrupt_patient:
            zf.writestr("patients/Corrupt_Patient_PS-9999.xml", b"<OmdCds><PatientRecord><Broken")

        zf.writestr("attachments/PS-1001_scan.tif", make_synthetic_tiff_bytes(pages=2))
        zf.writestr(
            "attachments/PS-1004_eform.pdf",
            make_synthetic_pdf_bytes("Synthetic eForm", ["Completed referral intake form"]),
        )
        zf.writestr(
            "attachments/orphan_unreferenced.pdf",
            make_synthetic_pdf_bytes("Orphan PDF", ["Not referenced in any XML"]),
        )

    # PS Suite Patient List (.txt CSV quirk)
    pl_buf = io.StringIO()
    writer = csv.writer(pl_buf)
    writer.writerow(["PatientID", "LastName", "FirstName", "DOB", "HealthCardNumber"])
    for _, _, meta in patients:
        writer.writerow([meta["id"], meta["last"], meta["first"], meta["dob"], meta["hin"]])

    # PS Suite Appointments CSV (future visit supersedes stale CDS)
    apt_buf = io.StringIO()
    aw = csv.writer(apt_buf)
    aw.writerow(["AppointmentID", "PatientID", "Date", "StartTime", "Duration", "Reason", "Status", "Provider"])
    aw.writerow(["APT-CSV-1001", "PS-1001", "2027-01-15", "10:00", "20", "Annual Physical", "Booked", "Dr. Synthetic Physician"])
    aw.writerow(["APT-CSV-1002", "PS-1002", "2027-01-16", "14:30", "15", "Well Child Visit", "Booked", "Dr. Synthetic Physician"])

    # PS Suite Address Book CSV
    ab_buf = io.StringIO()
    abw = csv.writer(ab_buf)
    abw.writerow(["Name", "OrganizationType", "Phone", "Fax", "Email", "Address", "City", "Province", "PostalCode", "CPSO"])
    abw.writerow(["Toronto Synthetic Cardiology", "specialist", "416-555-8000", "416-555-8001", "cardio@example.test", "200 University Ave", "Toronto", "ON", "M5H 3C6", "99123"])
    abw.writerow(["Synthetic Community Pharmacy", "pharmacy", "416-555-8100", "416-555-8101", "rx@example.test", "50 King St W", "Toronto", "ON", "M5H 3T9", ""])

    return SyntheticExportKit(
        cds_zip=zip_buf.getvalue(),
        patient_list_txt=pl_buf.getvalue().encode("utf-8"),
        appointments_csv=apt_buf.getvalue().encode("utf-8"),
        address_book_csv=ab_buf.getvalue().encode("utf-8"),
        patient_count=len(patients),
    )


def build_bulk_pdf_fallback_kit() -> tuple[bytes, bytes]:
    """Milestone 3: Synthetic Bulk PDF Chart Fallback (Patient List CSV + ZIP of First_Last_ID.pdf)."""
    pl_buf = io.StringIO()
    w = csv.writer(pl_buf)
    w.writerow(["PatientID", "LastName", "FirstName", "DOB", "HealthCardNumber"])
    w.writerow(["BP-101", "FallbackOne", "Taylor", "1978-04-12", "4432109876"])
    w.writerow(["BP-102", "FallbackTwo", "Jordan", "1965-11-30", "4432109877"])

    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "Taylor_FallbackOne_BP-101.pdf",
            make_synthetic_pdf_bytes(
                "Legacy Chart Archive - Taylor FallbackOne",
                ["PAP smear completed 2024-05-10 normal.", "Mammogram recall due 2026-05-10."],
            ),
        )
        zf.writestr(
            "Jordan_FallbackTwo_BP-102.pdf",
            make_synthetic_pdf_bytes(
                "Legacy Chart Archive - Jordan FallbackTwo",
                ["FIT screening negative 2025-02-14.", "Colonoscopy due 2027-02-14."],
            ),
        )
    return zip_buf.getvalue(), pl_buf.getvalue().encode("utf-8")


def write_synthetic_fixtures_to_disk(output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    kit = build_ps_suite_export_kit()
    (output_dir / "ps_suite_cds_5_2.zip").write_bytes(kit.cds_zip)
    (output_dir / "PatientList.txt").write_bytes(kit.patient_list_txt)
    (output_dir / "Appointments.csv").write_bytes(kit.appointments_csv)
    (output_dir / "AddressBook.csv").write_bytes(kit.address_book_csv)
