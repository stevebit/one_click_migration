"""Regression unit tests for Bugs 1-9 (CDS parser, FHIR mapper, XSDs, attachments, intra-job dedup)."""

from __future__ import annotations

import hashlib

import pytest

from app.core.cds_parser import _load_compiled_xsd, parse_cds_patient_xml
from app.core.deduplicator import IntraJobPatientIndex
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import map_patient_chart
from app.core.upload import LocalFSStorageBackend


def _sample_nested_cds_xml(prefix: str = "cds_dt", include_vendor_ext: bool = False) -> bytes:
    vendor_section = (
        '<ns0:PSSuiteCustomFields xmlns:ns0="urn:pssuite:custom">'
        "<ns0:RecallStamp>Pap due 2027-03</ns0:RecallStamp>"
        "</ns0:PSSuiteCustomFields>"
        if include_vendor_ext
        else ""
    )
    sticky_note = (
        '<ns1:StickyNote xmlns:ns1="urn:pssuite:custom">Front desk note</ns1:StickyNote>'
        if include_vendor_ext
        else ""
    )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:{prefix}="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <Names>
        <{prefix}:NamePrefix>Mrs</{prefix}:NamePrefix>
        <{prefix}:LegalName namePurpose="L">
          <{prefix}:FirstName>
            <{prefix}:Part>Abby</{prefix}:Part>
            <{prefix}:PartType>GIV</{prefix}:PartType>
          </{prefix}:FirstName>
          <{prefix}:LastName>
            <{prefix}:Part>Weber</{prefix}:Part>
            <{prefix}:PartType>FAMC</{prefix}:PartType>
          </{prefix}:LastName>
        </{prefix}:LegalName>
        <{prefix}:OtherNames namePurpose="AL">
          <{prefix}:OtherName>
            <{prefix}:Part>Marilee</{prefix}:Part>
            <{prefix}:PartType>GIV</{prefix}:PartType>
          </{prefix}:OtherName>
        </{prefix}:OtherNames>
      </Names>
      <DateOfBirth>1952-03-02</DateOfBirth>
      <HealthCard>
        <{prefix}:Number>9026899659</{prefix}:Number>
        <{prefix}:Version>YT</{prefix}:Version>
        <{prefix}:Expirydate>2029-10-20</{prefix}:Expirydate>
        <{prefix}:ProvinceCode>CA-ON</{prefix}:ProvinceCode>
      </HealthCard>
      <ChartNumber>C1063</ChartNumber>
      <Gender>F</Gender>
      <UniqueVendorIdSequence>1063</UniqueVendorIdSequence>
      <Address addressType="R">
        <{prefix}:Structured>
          <{prefix}:Line1>1724 Front St Unit 22</{prefix}:Line1>
          <{prefix}:City>Brampton</{prefix}:City>
          <{prefix}:CountrySubdivisionCode>CA-ON</{prefix}:CountrySubdivisionCode>
          <{prefix}:PostalZipCode>
            <{prefix}:PostalCode>L5M3X7</{prefix}:PostalCode>
          </{prefix}:PostalZipCode>
        </{prefix}:Structured>
      </Address>
      <Contact>
        <ContactPurpose><{prefix}:PurposeAsEnum>EC</{prefix}:PurposeAsEnum></ContactPurpose>
        <Name><{prefix}:FirstName>Marie</{prefix}:FirstName><{prefix}:LastName>ContactLast</{prefix}:LastName></Name>
      </Contact>
      <PrimaryPhysician>
        <Name><{prefix}:FirstName>Amrita</{prefix}:FirstName><{prefix}:LastName>Grewal</{prefix}:LastName></Name>
        <OHIPPhysicianId>612345</OHIPPhysicianId>
        <PrimaryPhysicianCPSO>71234</PrimaryPhysicianCPSO>
      </PrimaryPhysician>
      <Email>abby.weber63@example.test</Email>
      {sticky_note}
    </Demographics>
    <MedicationsAndTreatments>
      <DrugName>lisinopril 10 MG Oral Tablet</DrugName>
      <Strength>
        <{prefix}:Amount>10</{prefix}:Amount>
        <{prefix}:UnitOfMeasure>MG</{prefix}:UnitOfMeasure>
      </Strength>
      <Dosage>1</Dosage>
      <Form>Oral Tablet</Form>
      <Frequency>daily</Frequency>
      <LongTermMedication><{prefix}:ynIndicatorsimple>Y</{prefix}:ynIndicatorsimple></LongTermMedication>
      <PastMedications><{prefix}:ynIndicatorsimple>N</{prefix}:ynIndicatorsimple></PastMedications>
      <PrescriptionWrittenDate><{prefix}:FullDateTime>2026-04-12T14:57:47</{prefix}:FullDateTime></PrescriptionWrittenDate>
      <StartDate><{prefix}:FullDate>2026-04-12</{prefix}:FullDate></StartDate>
    </MedicationsAndTreatments>
    <MedicationsAndTreatments>
      <DrugName>amoxicillin 500 MG Capsule</DrugName>
      <Strength>
        <{prefix}:Amount>500</{prefix}:Amount>
        <{prefix}:UnitOfMeasure>MG</{prefix}:UnitOfMeasure>
      </Strength>
      <LongTermMedication><{prefix}:ynIndicatorsimple>N</{prefix}:ynIndicatorsimple></LongTermMedication>
      <PastMedications><{prefix}:ynIndicatorsimple>Y</{prefix}:ynIndicatorsimple></PastMedications>
      <PrescriptionWrittenDate><{prefix}:FullDateTime>2025-01-10T09:00:00</{prefix}:FullDateTime></PrescriptionWrittenDate>
    </MedicationsAndTreatments>
    <LaboratoryResults>
      <LaboratoryName>LifeLabs</LaboratoryName>
      <TestNameReportedByLab>Creatinine [Mass/volume] in Blood</TestNameReportedByLab>
      <LabTestCode>38483-4</LabTestCode>
      <TestName>Creatinine [Mass/volume] in Blood</TestName>
      <Result>
        <Value>3.24</Value>
        <UnitOfMeasure>mg/dL</UnitOfMeasure>
      </Result>
      <CollectionDateTime><{prefix}:FullDateTime>2025-02-06T06:39:03</{prefix}:FullDateTime></CollectionDateTime>
      <ResultNormalAbnormalFlag>
        <{prefix}:resultNormalAbnormalFlagAsEnum>H</{prefix}:resultNormalAbnormalFlagAsEnum>
      </ResultNormalAbnormalFlag>
    </LaboratoryResults>
    <LaboratoryResults>
      <LaboratoryName>LifeLabs</LaboratoryName>
      <TestName>Glucose [Presence] in Urine</TestName>
      <LabTestCode>25428-4</LabTestCode>
      <Result>
        <Value>Urine glucose test = ++</Value>
      </Result>
      <CollectionDateTime><{prefix}:FullDateTime>2025-02-06T06:39:03</{prefix}:FullDateTime></CollectionDateTime>
      <ResultNormalAbnormalFlag>
        <{prefix}:resultNormalAbnormalFlagAsEnum>N</{prefix}:resultNormalAbnormalFlagAsEnum>
      </ResultNormalAbnormalFlag>
    </LaboratoryResults>
    <Reports>
      <Format>Binary</Format>
      <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
      <FilePath>Weber_Abby_1063_chart_summary.pdf</FilePath>
      <Class>Medical Records Report</Class>
      <SubClass>Chart Summary</SubClass>
      <EventDateTime><{prefix}:FullDate>2026-12-01</{prefix}:FullDate></EventDateTime>
    </Reports>
    <CareElements>
      <Weight>
        <{prefix}:Weight>76.8</{prefix}:Weight>
        <{prefix}:WeightUnit>kg</{prefix}:WeightUnit>
        <{prefix}:Date>2026-03-29</{prefix}:Date>
      </Weight>
      <Height>
        <{prefix}:Height>167.1</{prefix}:Height>
        <{prefix}:HeightUnit>cm</{prefix}:HeightUnit>
        <{prefix}:Date>2026-03-29</{prefix}:Date>
      </Height>
      <BloodPressure>
        <{prefix}:SystolicBP>113</{prefix}:SystolicBP>
        <{prefix}:DiastolicBP>90</{prefix}:DiastolicBP>
        <{prefix}:BPUnit>mmHg</{prefix}:BPUnit>
        <{prefix}:Date>2026-03-29</{prefix}:Date>
      </BloodPressure>
    </CareElements>
    <CareElements/>
    {vendor_section}
  </PatientRecord>
</OmdCds>
""".encode("utf-8")


@pytest.mark.parametrize("prefix", ["cds_dt", "cdsd"])
def test_bugs_2_through_9_nested_cds_parsing_and_mapping(tmp_path, prefix):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    xml_bytes = _sample_nested_cds_xml(prefix=prefix, include_vendor_ext=False)

    chart = parse_cds_patient_xml(
        xml_bytes,
        source_file="Weber_Abby_1063/Abby_Weber_1063_02031952.xml",
        job_id="unit-job-1",
        storage=storage,
    )

    # Bug 2: nested FirstName/Part and LastName/Part, ignoring Contact/PrimaryPhysician/OtherNames
    assert chart.demographics["name_prefix"] == "Mrs"
    assert chart.demographics["given_name"] == "Abby"
    assert chart.demographics["family_name"] == "Weber"
    assert encryptor.demographic_match_key(
        chart.demographics["family_name"],
        chart.demographics["given_name"],
        chart.demographics["birth_date"],
        chart.demographics["gender"],
    ) is not None

    # Bug 3: nested PostalZipCode/PostalCode
    assert chart.demographics["address_postal_code"] == "L5M3X7"

    # Bug 8 & 9: XSD compiles with 0 skipped warnings, and standard nested tags produce 0 unmapped warnings
    warn_codes = [w["code"] for w in chart.warnings]
    assert "xsd_validation_skipped" not in warn_codes
    assert "unmapped_xml_element" not in warn_codes
    assert "unmapped_xml_section" not in warn_codes
    assert "unmapped_xml_attribute" not in warn_codes

    # Zero-drop accounting invariant holds
    acc = chart.accounting
    assert acc["mapped"] + acc["preserved_unmapped"] + acc["structural"] == acc["total_parsed"]

    # Bug 7: Accuro FilePath companion PDF resolved relative to patient folder first
    pdf_bytes = b"%PDF-1.4\nSynthetic Chart Summary\n%%EOF"
    member_path = "Weber_Abby_1063/Weber_Abby_1063_chart_summary.pdf"
    other_folder_same_name = "Other_Patient_9999/Weber_Abby_1063_chart_summary.pdf"
    zip_member_index = {
        other_folder_same_name.lower(): other_folder_same_name,
        member_path.lower(): member_path,
    }
    bundle = map_patient_chart(
        chart,
        job_id="unit-job-1",
        source_system="accuro_cds",
        encryptor=encryptor,
        storage=storage,
        zip_member_index=zip_member_index,
        companion_loader=lambda name: pdf_bytes if name == member_path else b"WRONG",
    )

    # Bug 7 assertions
    assert member_path in bundle.referenced_companions
    docs = [r for r in bundle.records if r.target_table == "fhir_documents"]
    assert len(docs) == 1
    assert docs[0].blob_sha256 == hashlib.sha256(pdf_bytes).hexdigest()
    assert docs[0].row["content_size"] == len(pdf_bytes)

    # Bug 4 assertions: numeric lab with unit + abnormal flag, and text lab without unit
    lab_obs = [r for r in bundle.records if r.target_table == "fhir_observations" and r.row["category"] == "laboratory"]
    assert len(lab_obs) == 2
    creat = [o for o in lab_obs if o.row["code_value"] == "38483-4"][0]
    assert creat.row["value_quantity_value"] == 3.24
    assert creat.row["value_quantity_unit"] == "mg/dL"
    assert creat.row["abnormal_flag"] == "H"
    assert creat.row["value_string"] is None
    urine = [o for o in lab_obs if o.row["code_value"] == "25428-4"][0]
    assert urine.row["value_quantity_value"] is None
    assert urine.row["value_string"] == "Urine glucose test = ++"
    assert urine.row["abnormal_flag"] == "N"

    # Bug 5 assertions: CareElements mapped to vital-sign observations (Weight, Height, Systolic BP, Diastolic BP)
    vitals = [r for r in bundle.records if r.target_table == "fhir_observations" and r.row["category"] == "vital-signs"]
    assert len(vitals) == 4
    by_code = {v.row["code_value"]: v.row for v in vitals}
    assert by_code["29463-7"]["value_quantity_value"] == 76.8
    assert by_code["29463-7"]["value_quantity_unit"] == "kg"
    assert by_code["8302-2"]["value_quantity_value"] == 167.1
    assert by_code["8302-2"]["value_quantity_unit"] == "cm"
    assert by_code["8480-6"]["value_quantity_value"] == 113.0
    assert by_code["8462-4"]["value_quantity_value"] == 90.0
    assert by_code["8480-6"]["effective_datetime"].startswith("2026-03-29")

    # Bug 6 assertions: medication status, strength, and fhir_medication_requests status alignment
    meds = [r for r in bundle.records if r.target_table == "fhir_medications"]
    med_reqs = [r for r in bundle.records if r.target_table == "fhir_medication_requests"]
    assert len(meds) == 2
    assert len(med_reqs) == 2
    assert meds[0].row["status"] == "active"
    assert meds[0].row["drug_strength"] == "10 MG"
    assert med_reqs[0].row["status"] == "active"
    assert meds[1].row["status"] == "completed"
    assert meds[1].row["drug_strength"] == "500 MG"
    assert med_reqs[1].row["status"] == "completed"
    assert all(w["code"] != "ambiguous_medication_status" for w in bundle.warnings)


def test_bug_8_and_9_vendor_extensions_warn_without_rejecting(tmp_path):
    storage = LocalFSStorageBackend(str(tmp_path))
    xml_bytes = _sample_nested_cds_xml(prefix="cds_dt", include_vendor_ext=True)
    chart = parse_cds_patient_xml(
        xml_bytes,
        source_file="Abby_Weber_1063.xml",
        job_id="unit-job-ext",
        storage=storage,
    )
    codes = [w["code"] for w in chart.warnings]
    assert "xsd_validation_skipped" not in codes
    assert "xsd_soft_validation_warning" in codes
    assert "unmapped_xml_section" in codes
    assert codes.count("unmapped_xml_element") == 1  # Only StickyNote
    acc = chart.accounting
    assert acc["mapped"] + acc["preserved_unmapped"] + acc["structural"] == acc["total_parsed"]


def test_bug_8_both_xsds_compile():
    from app.config import get_settings

    s = get_settings()
    assert _load_compiled_xsd(str((s.schemas_dir / "ontariomd_cds_5_1.xsd").resolve())) is not None
    assert _load_compiled_xsd(str((s.schemas_dir / "ontariomd_cds_5_2.xsd").resolve())) is not None


def test_bug_1_intra_job_patient_index_all_four_duplicate_types():
    enc = FieldEncryptor()
    idx = IntraJobPatientIndex()

    idx.register(
        patient_key="1002",
        staging_id="stg-1002",
        hin_blind_index=enc.health_card_blind_index("8553461396"),
        birth_date="2021-09-17",
        family_name="Lindgren",
        given_name="Carola",
        gender="F",
        email="carola.lindgren2@example.test",
    )
    idx.register(
        patient_key="1015",
        staging_id="stg-1015",
        hin_blind_index=enc.health_card_blind_index("3787745672"),
        birth_date="1991-01-08",
        family_name="Thiel",
        given_name="Stacee",
        gender="F",
        email=None,
    )
    idx.register(
        patient_key="1034",
        staging_id="stg-1034",
        hin_blind_index=enc.health_card_blind_index("4350938330"),
        birth_date="1982-03-05",
        family_name="Erdman",
        given_name="Willard",
        gender="M",
        email="willard.erdman34@example.test",
    )
    idx.register(
        patient_key="1060",
        staging_id="stg-1060",
        hin_blind_index=enc.health_card_blind_index("8365214876"),
        birth_date="1976-07-30",
        family_name="Johns",
        given_name="Cristopher",
        gender="M",
        email=None,
    )

    # 5000: same HIN + DOB, nickname first name + same email -> conflict
    m5000 = idx.match(
        hin_blind_index=enc.health_card_blind_index("8553461396"),
        birth_date="2021-09-17",
        family_name="Lindgren",
        given_name="Car",
        gender="F",
        email="carola.lindgren2@example.test",
    )
    assert m5000.status == "conflict"
    assert m5000.matched_patient_key == "1002"
    assert m5000.duplicate_email is True

    # 5001: same name + DOB, missing HIN -> probable_match
    m5001 = idx.match(
        hin_blind_index=None,
        birth_date="1991-01-08",
        family_name="Thiel",
        given_name="Stacee",
        gender="F",
        email=None,
    )
    assert m5001.status == "probable_match"
    assert m5001.matched_patient_key == "1015"

    # 5002: same HIN + DOB + name + email -> exact_match
    m5002 = idx.match(
        hin_blind_index=enc.health_card_blind_index("4350938330"),
        birth_date="1982-03-05",
        family_name="Erdman",
        given_name="Willard",
        gender="M",
        email="willard.erdman34@example.test",
    )
    assert m5002.status == "exact_match"
    assert m5002.matched_patient_key == "1034"
    assert m5002.duplicate_email is True

    # 5003: same HIN + DOB + name (different version code) -> exact_match
    m5003 = idx.match(
        hin_blind_index=enc.health_card_blind_index("8365214876"),
        birth_date="1976-07-30",
        family_name="Johns",
        given_name="Cristopher",
        gender="M",
        email=None,
    )
    assert m5003.status == "exact_match"
    assert m5003.matched_patient_key == "1060"

    # Email-only duplicate -> probable_match
    m_email = idx.match(
        hin_blind_index=None,
        birth_date="1999-01-01",
        family_name="Different",
        given_name="Person",
        gender="F",
        email="willard.erdman34@example.test",
    )
    assert m_email.status == "probable_match"
    assert m_email.reason == "intra_job_duplicate_email"
