"""Targeted unit & local-enclave regression tests for Clinical Safety Fixes (Bugs 1, 2, and 3)."""

from __future__ import annotations

import hashlib
import io
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from app.config import get_settings
from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.cds_parser import parse_cds_patient_xml
from app.core.cutover_writer import (
    CLINICAL_DATE_COLS_NO_DEFAULT_NOW,
    _detect_clinician_edit,
    execute_cutover,
)
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import map_patient_chart
from app.core.jobs import create_job, get_job
from app.core.normalizer import to_ontario_utc_timestamp
from app.core.pipeline import run_dry_run_pipeline
from app.core.staging_wipe import execute_staging_wipe
from app.core.upload import LocalFSStorageBackend, store_original_file
from app.core.validator import record_cutover_signoff, record_final_acceptance
from app.db.session import enclave_conn, staging_conn


# ---------------------------------------------------------------------------
# Helpers (100% synthetic data — zero real PHI)
# ---------------------------------------------------------------------------


class _SpyLocalStorage(LocalFSStorageBackend):
    """Local filesystem storage wrapper that records every put_bytes call."""

    def __init__(self, root: str) -> None:
        super().__init__(root)
        self.put_calls: list[tuple[str, str]] = []

    def put_bytes(
        self,
        container: str,
        blob_path: str,
        data: bytes,
        content_type: str = "application/octet-stream",
    ) -> str:
        self.put_calls.append((container, blob_path))
        return super().put_bytes(container, blob_path, data, content_type=content_type)


def _seed_clinician(slug: str, email: str) -> tuple[Any, AuthenticatedUser]:
    with staging_conn() as conn:
        cid, uid = create_clinic_and_user(
            conn,
            clinic_slug=slug,
            clinic_name=f"Synthetic Clinic {slug}",
            enclave_identifier=f"enclave-{slug}",
            user_email=email,
            user_full_name="Dr. Safety Test",
            role="clinic_clinician",
            password="StrongSafetyPassword1!",
        )
        conn.commit()
    return cid, AuthenticatedUser(
        id=uid,
        clinic_id=cid,
        email=email,
        full_name="Dr. Safety Test",
        role="clinic_clinician",
    )


def _make_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _run_staged_to_cutover(
    sconn,
    econn,
    *,
    clinic_id,
    clinician: AuthenticatedUser,
    zip_bytes: bytes,
    filename: str,
    mode: str,
    storage: LocalFSStorageBackend,
    enclave_storage: LocalFSStorageBackend,
):
    job = create_job(
        sconn,
        clinic_id=clinic_id,
        adapter_name="ps_suite",
        mode=mode,
        created_by=clinician.id,
        actor_role=clinician.role,
    )
    store_original_file(
        sconn,
        job_id=job["id"],
        clinic_id=clinic_id,
        file_role="cds_zip",
        original_filename=filename,
        data=zip_bytes,
        uploaded_by=clinician.id,
        actor_role=clinician.role,
        storage=storage,
    )
    sconn.commit()
    recon = run_dry_run_pipeline(
        sconn,
        econn,
        job_id=job["id"],
        actor_id=clinician.id,
        actor_role=clinician.role,
        storage=storage,
    )
    with sconn.cursor() as cur:
        cur.execute(
            "UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s",
            (str(job["id"]),),
        )
    record_cutover_signoff(
        sconn,
        job_id=job["id"],
        user=clinician,
        acknowledged_scope_limits=recon["scope_gaps"],
    )
    sconn.commit()
    res = execute_cutover(
        sconn,
        econn,
        job_id=job["id"],
        actor_id=clinician.id,
        actor_role=clinician.role,
        storage=storage,
        enclave_storage=enclave_storage,
    )
    return job, recon, res


# ===========================================================================
# BUG 1: Deceased status, Emergency Contact, PreferredLanguage, PRN,
#        Allergy OffendingAgentCode/StandardCode, & unmapped field warnings
# ===========================================================================


def test_bug1_deceased_emergency_contact_language_and_unmapped_warnings(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    xml_bytes = b"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>SYN-DEC-01</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName><cds_dt:Part>Jordan</cds_dt:Part><cds_dt:PartType>GIV</cds_dt:PartType></cds_dt:FirstName>
          <cds_dt:LastName><cds_dt:Part>Synthetic</cds_dt:Part><cds_dt:PartType>FAMC</cds_dt:PartType></cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>1945-07-12</DateOfBirth>
      <Gender>M</Gender>
      <Deceased><cds_dt:ynIndicatorsimple>Y</cds_dt:ynIndicatorsimple></Deceased>
      <DeceasedDate><cds_dt:FullDate>2025-11-14</cds_dt:FullDate></DeceasedDate>
      <PreferredLanguage>fr-CA</PreferredLanguage>
      <PreferredOfficialLanguage>fr</PreferredOfficialLanguage>
      <Contact>
        <ContactPurpose><cds_dt:PurposeAsEnum>NOK</cds_dt:PurposeAsEnum></ContactPurpose>
        <Relationship>Sibling</Relationship>
        <Name><cds_dt:FirstName>Alex</cds_dt:FirstName><cds_dt:LastName>Kin</cds_dt:LastName></Name>
        <PhoneNumber phoneNumberType="R"><cds_dt:phoneNumber>416-555-0100</cds_dt:phoneNumber></PhoneNumber>
      </Contact>
      <Contact>
        <ContactPurpose><cds_dt:PurposeAsEnum>EC</cds_dt:PurposeAsEnum></ContactPurpose>
        <Relationship>Spouse</Relationship>
        <Name>
          <cds_dt:FirstName><cds_dt:Part>Taylor</cds_dt:Part></cds_dt:FirstName>
          <cds_dt:LastName><cds_dt:Part>Synthetic</cds_dt:Part></cds_dt:LastName>
        </Name>
        <PhoneNumber phoneNumberType="C"><cds_dt:phoneNumber>416-555-0191</cds_dt:phoneNumber></PhoneNumber>
        <PhoneNumber phoneNumberType="W">
          <cds_dt:phoneNumber>416-555-0192</cds_dt:phoneNumber>
          <cds_dt:extension>402</cds_dt:extension>
        </PhoneNumber>
        <Email>taylor.ec@example.test</Email>
      </Contact>
      <PrimaryPhysician>
        <Name><cds_dt:FirstName>Amrita</cds_dt:FirstName><cds_dt:LastName>Grewal</cds_dt:LastName></Name>
        <OHIPPhysicianId>612345</OHIPPhysicianId>
        <PrimaryPhysicianCPSO>71234</PrimaryPhysicianCPSO>
      </PrimaryPhysician>
      <VendorCustomBanner>Unmapped vendor flag text</VendorCustomBanner>
    </Demographics>
    <Appointments>
      <AppointmentID>APT-1</AppointmentID>
      <AppointmentDate><cds_dt:FullDate>2025-10-01</cds_dt:FullDate></AppointmentDate>
      <AppointmentTime>10:30</AppointmentTime>
      <AppointmentPurpose>Follow-up</AppointmentPurpose>
      <Provider>
        <Name><cds_dt:FirstName>Amrita</cds_dt:FirstName><cds_dt:LastName>Grewal</cds_dt:LastName></Name>
        <OHIPPhysicianId>612345</OHIPPhysicianId>
      </Provider>
      <VendorRoomTag>Room-B</VendorRoomTag>
    </Appointments>
  </PatientRecord>
</OmdCds>
"""
    chart = parse_cds_patient_xml(
        xml_bytes,
        source_file="SYN-DEC-01.xml",
        job_id="unit-bug1-1",
        storage=storage,
    )
    bundle = map_patient_chart(
        chart,
        job_id="unit-bug1-1",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )

    pat = next(r.row for r in bundle.records if r.target_table == "fhir_patients")
    assert pat["deceased_boolean"] is True
    assert pat["active"] is False
    assert pat["deceased_datetime"] == "2025-11-14T05:00:00+00:00"
    assert pat["birth_date"] == "1945-07-12"

    # PreferredLanguage extracted & secondary official language preserved
    assert pat["preferred_language"] == "fr-CA"
    assert pat["fhir_resource"]["preferredOfficialLanguage"] == "fr"

    # Emergency contact (EC) prioritized over NOK contact; phones encrypted
    assert pat["emergency_contact_name"] == "Taylor Synthetic"
    assert pat["emergency_contact_relationship"] == "Spouse"
    assert encryptor.decrypt_str(pat["emergency_contact_phone"]) == "416-555-0191"
    assert encryptor.decrypt_str(pat["emergency_contact_cell"]) == "416-555-0191"
    assert encryptor.decrypt_str(pat["emergency_contact_work"]) == "416-555-0192"
    assert pat["emergency_contact_work_ext"] == "402"
    assert pat["emergency_contact_email"] == "taylor.ec@example.test"

    # Secondary contact & PrimaryPhysician preserved in fhir_resource
    assert len(pat["fhir_resource"]["additionalContacts"]) == 1
    assert pat["fhir_resource"]["additionalContacts"][0]["name"] == "Alex Kin"
    assert pat["fhir_resource"]["primaryPhysician"]["ohip_id"] == "612345"
    assert pat["fhir_resource"]["primaryPhysician"]["cpso"] == "71234"

    # Explicit unmapped_clinical_field warnings (never silently dropped)
    unmapped_fields = [w for w in bundle.warnings if w["code"] == "unmapped_clinical_field"]
    unmapped_field_paths = {w["source_path"] for w in unmapped_fields}
    assert "SYN-DEC-01.xml/Demographics/Contact" in unmapped_field_paths
    assert "SYN-DEC-01.xml/Demographics/PrimaryPhysician" in unmapped_field_paths
    assert "SYN-DEC-01.xml/Appointments[0]/Provider" in unmapped_field_paths

    # Explicit unmapped_xml_element warnings for unknown XML tags + zero-drop accounting
    unmapped_xml = [w for w in bundle.warnings if w["code"] == "unmapped_xml_element"]
    unmapped_xml_paths = {w["source_path"] for w in unmapped_xml}
    assert "/PatientRecord/Demographics/VendorCustomBanner" in unmapped_xml_paths
    assert "/PatientRecord/Appointments/VendorRoomTag" in unmapped_xml_paths
    acc = chart.accounting
    assert acc["mapped"] + acc["preserved_unmapped"] + acc["structural"] == acc["total_parsed"]
    assert acc["preserved_unmapped"] >= 2


def test_bug1_person_status_deceased_and_language_fallback(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    xml_bytes = b"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>SYN-DEC-02</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName>Morgan</cds_dt:FirstName>
          <cds_dt:LastName>DeceasedStatus</cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>1940-01-01</DateOfBirth>
      <Gender>F</Gender>
      <PersonStatusCode><cds_dt:PersonStatusAsEnum>D</cds_dt:PersonStatusAsEnum></PersonStatusCode>
      <PreferredSpokenLanguage>yue</PreferredSpokenLanguage>
    </Demographics>
  </PatientRecord>
</OmdCds>
"""
    chart = parse_cds_patient_xml(
        xml_bytes, source_file="SYN-DEC-02.xml", job_id="unit-bug1-2", storage=storage
    )
    bundle = map_patient_chart(
        chart,
        job_id="unit-bug1-2",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    pat = next(r.row for r in bundle.records if r.target_table == "fhir_patients")
    assert pat["deceased_boolean"] is True
    assert pat["active"] is False
    assert pat["preferred_language"] == "yue"
    assert pat["fhir_resource"]["personStatus"] == "D"


def test_bug1_medication_prn_and_allergy_offending_agent_code(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    xml_bytes = b"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>SYN-MEDALG-01</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName>Casey</cds_dt:FirstName>
          <cds_dt:LastName>Clinical</cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>1980-05-15</DateOfBirth>
      <Gender>F</Gender>
    </Demographics>
    <AllergiesAndAdverseReactions>
      <AllergyID>ALG-CODED</AllergyID>
      <OffendingAgentDescription>Penicillin V</OffendingAgentDescription>
      <OffendingAgentCode>
        <StandardCodingSystem>SNOMED-CT</StandardCodingSystem>
        <StandardCode>764146007</StandardCode>
        <StandardCodeDescription>Penicillin (substance)</StandardCodeDescription>
      </OffendingAgentCode>
      <PropertyOfOffendingAgent>DR</PropertyOfOffendingAgent>
      <Reaction>Anaphylaxis</Reaction>
      <Severity>LT</Severity>
    </AllergiesAndAdverseReactions>
    <AllergiesAndAdverseReactions>
      <AllergyID>ALG-UNCODED</AllergyID>
      <OffendingAgentDescription>Latex gloves</OffendingAgentDescription>
      <Reaction>Rash</Reaction>
      <Severity>MI</Severity>
    </AllergiesAndAdverseReactions>
    <MedicationsAndTreatments>
      <MedicationID>MED-PRN</MedicationID>
      <DrugName>Salbutamol 100mcg Inhaler</DrugName>
      <DrugIdentificationNumber>02241497</DrugIdentificationNumber>
      <PRN><cds_dt:ynIndicatorsimple>Y</cds_dt:ynIndicatorsimple></PRN>
      <LongTermMedication><cds_dt:ynIndicatorsimple>Y</cds_dt:ynIndicatorsimple></LongTermMedication>
      <PastMed><cds_dt:ynIndicatorsimple>N</cds_dt:ynIndicatorsimple></PastMed>
      <Quantity>1</Quantity>
    </MedicationsAndTreatments>
    <MedicationsAndTreatments>
      <MedicationID>MED-REG</MedicationID>
      <DrugName>Metformin 500mg Tablet</DrugName>
      <DrugIdentificationNumber>02242783</DrugIdentificationNumber>
      <PRN><cds_dt:ynIndicatorsimple>N</cds_dt:ynIndicatorsimple></PRN>
      <LongTermMedication><cds_dt:ynIndicatorsimple>Y</cds_dt:ynIndicatorsimple></LongTermMedication>
      <PastMed><cds_dt:ynIndicatorsimple>N</cds_dt:ynIndicatorsimple></PastMed>
      <Quantity>60</Quantity>
    </MedicationsAndTreatments>
  </PatientRecord>
</OmdCds>
"""
    chart = parse_cds_patient_xml(
        xml_bytes, source_file="SYN-MEDALG-01.xml", job_id="unit-bug1-3", storage=storage
    )
    bundle = map_patient_chart(
        chart,
        job_id="unit-bug1-3",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )

    allergies = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_allergies"}
    coded = allergies["allergy:SYN-MEDALG-01:ALG-CODED"]
    assert coded["substance_code_system"] == "SNOMED-CT"
    assert coded["substance_code_value"] == "764146007"
    assert coded["substance_code_display"] == "Penicillin (substance)"
    assert coded["coded_display"] == "Penicillin (substance)"
    assert coded["needs_reconciliation"] is False
    assert coded["fhir_resource"]["allergyState"] == "coded"

    uncoded = allergies["allergy:SYN-MEDALG-01:ALG-UNCODED"]
    assert uncoded["substance_code_value"] is None
    assert uncoded["needs_reconciliation"] is True
    assert uncoded["fhir_resource"]["allergyState"] == "uncoded"
    uncoded_warns = [w for w in bundle.warnings if w["code"] == "uncoded_allergy"]
    assert len(uncoded_warns) == 1
    assert "Latex" in uncoded_warns[0]["raw_text"]

    meds = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_medications"}
    med_reqs = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_medication_requests"}
    assert meds["medication:SYN-MEDALG-01:MED-PRN"]["is_prn"] is True
    assert med_reqs["med_request:SYN-MEDALG-01:MED-PRN"]["is_prn"] is True
    assert meds["medication:SYN-MEDALG-01:MED-REG"]["is_prn"] is False
    assert med_reqs["med_request:SYN-MEDALG-01:MED-REG"]["is_prn"] is False


# ===========================================================================
# BUG 2: Medication future vs past EndDate & undated/partial-date preservation
# ===========================================================================


def test_bug2_medication_future_end_date_stays_active_and_past_end_date_completed(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    today = date.today()
    future_iso = (today + timedelta(days=90)).isoformat()
    today_iso = today.isoformat()
    past_iso = (today - timedelta(days=30)).isoformat()
    future_year = str(today.year + 1)
    past_year = str(today.year - 1)

    xml_bytes = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>SYN-MEDDATE-01</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName>Riley</cds_dt:FirstName>
          <cds_dt:LastName>Dates</cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>1975-03-10</DateOfBirth>
      <Gender>M</Gender>
    </Demographics>
    <MedicationsAndTreatments>
      <MedicationID>MED-FUTURE</MedicationID>
      <DrugName>Atorvastatin 20mg</DrugName>
      <DrugIdentificationNumber>02230712</DrugIdentificationNumber>
      <LongTermMedication><cds_dt:ynIndicatorsimple>N</cds_dt:ynIndicatorsimple></LongTermMedication>
      <PastMed><cds_dt:ynIndicatorsimple>N</cds_dt:ynIndicatorsimple></PastMed>
      <EndDate><cds_dt:FullDate>{future_iso}</cds_dt:FullDate></EndDate>
      <Quantity>90</Quantity>
    </MedicationsAndTreatments>
    <MedicationsAndTreatments>
      <MedicationID>MED-TODAY</MedicationID>
      <DrugName>Ramipril 5mg</DrugName>
      <DrugIdentificationNumber>02221837</DrugIdentificationNumber>
      <PastMed><cds_dt:ynIndicatorsimple>N</cds_dt:ynIndicatorsimple></PastMed>
      <EndDate><cds_dt:FullDate>{today_iso}</cds_dt:FullDate></EndDate>
    </MedicationsAndTreatments>
    <MedicationsAndTreatments>
      <MedicationID>MED-PAST</MedicationID>
      <DrugName>Amoxicillin 500mg</DrugName>
      <DrugIdentificationNumber>00406716</DrugIdentificationNumber>
      <LongTermMedication><cds_dt:ynIndicatorsimple>Y</cds_dt:ynIndicatorsimple></LongTermMedication>
      <PastMed><cds_dt:ynIndicatorsimple>N</cds_dt:ynIndicatorsimple></PastMed>
      <EndDate><cds_dt:FullDate>{past_iso}</cds_dt:FullDate></EndDate>
      <Quantity>21</Quantity>
    </MedicationsAndTreatments>
    <MedicationsAndTreatments>
      <MedicationID>MED-FUTURE-YEAR</MedicationID>
      <DrugName>Levothyroxine 50mcg</DrugName>
      <DrugIdentificationNumber>02172070</DrugIdentificationNumber>
      <PastMed><cds_dt:ynIndicatorsimple>N</cds_dt:ynIndicatorsimple></PastMed>
      <EndDate><cds_dt:YearOnly>{future_year}</cds_dt:YearOnly></EndDate>
    </MedicationsAndTreatments>
    <MedicationsAndTreatments>
      <MedicationID>MED-PAST-YEAR</MedicationID>
      <DrugName>Cephalexin 500mg</DrugName>
      <DrugIdentificationNumber>00244392</DrugIdentificationNumber>
      <PastMed><cds_dt:ynIndicatorsimple>N</cds_dt:ynIndicatorsimple></PastMed>
      <EndDate><cds_dt:YearOnly>{past_year}</cds_dt:YearOnly></EndDate>
    </MedicationsAndTreatments>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")

    chart = parse_cds_patient_xml(
        xml_bytes, source_file="SYN-MEDDATE-01.xml", job_id="unit-bug2-1", storage=storage
    )
    bundle = map_patient_chart(
        chart,
        job_id="unit-bug2-1",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )

    meds = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_medications"}
    med_reqs = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_medication_requests"}

    # Future EndDate -> active (NOT completed)
    assert meds["medication:SYN-MEDDATE-01:MED-FUTURE"]["status"] == "active"
    assert meds["medication:SYN-MEDDATE-01:MED-FUTURE"]["is_past_medication"] is False
    assert meds["medication:SYN-MEDDATE-01:MED-FUTURE"]["effective_end"] == to_ontario_utc_timestamp(future_iso)
    assert med_reqs["med_request:SYN-MEDDATE-01:MED-FUTURE"]["status"] == "active"
    assert med_reqs["med_request:SYN-MEDDATE-01:MED-FUTURE"]["is_past_medication"] is False

    # Today EndDate -> active
    assert meds["medication:SYN-MEDDATE-01:MED-TODAY"]["status"] == "active"
    assert meds["medication:SYN-MEDDATE-01:MED-TODAY"]["is_past_medication"] is False

    # Past EndDate -> completed
    assert meds["medication:SYN-MEDDATE-01:MED-PAST"]["status"] == "completed"
    assert meds["medication:SYN-MEDDATE-01:MED-PAST"]["is_past_medication"] is True
    assert meds["medication:SYN-MEDDATE-01:MED-PAST"]["effective_end"] == to_ontario_utc_timestamp(past_iso)
    assert med_reqs["med_request:SYN-MEDDATE-01:MED-PAST"]["status"] == "completed"
    assert med_reqs["med_request:SYN-MEDDATE-01:MED-PAST"]["is_past_medication"] is True

    # Future partial year -> active, partial precision preserved without fabricating day
    assert meds["medication:SYN-MEDDATE-01:MED-FUTURE-YEAR"]["status"] == "active"
    assert meds["medication:SYN-MEDDATE-01:MED-FUTURE-YEAR"]["effective_end"] is None
    assert meds["medication:SYN-MEDDATE-01:MED-FUTURE-YEAR"]["fhir_resource"]["effectiveEndPartial"] == future_year
    assert meds["medication:SYN-MEDDATE-01:MED-FUTURE-YEAR"]["fhir_resource"]["effectiveEndPrecision"] == "year"

    # Past partial year -> completed, partial precision preserved without fabricating day
    assert meds["medication:SYN-MEDDATE-01:MED-PAST-YEAR"]["status"] == "completed"
    assert meds["medication:SYN-MEDDATE-01:MED-PAST-YEAR"]["is_past_medication"] is True
    assert meds["medication:SYN-MEDDATE-01:MED-PAST-YEAR"]["effective_end"] is None
    assert meds["medication:SYN-MEDDATE-01:MED-PAST-YEAR"]["fhir_resource"]["effectiveEndPartial"] == past_year


def _undated_and_partial_chart_xml(patient_key: str = "SYN-NODATE-01") -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{patient_key}</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName>Pat</cds_dt:FirstName>
          <cds_dt:LastName>Undated</cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>1988-09-20</DateOfBirth>
      <Gender>F</Gender>
    </Demographics>
    <ClinicalNotes>
      <NoteID>NOTE-UNDATED</NoteID>
      <AuthorName>Dr. Synthetic</AuthorName>
      <MyClinicalNotesContent>Legacy undated chart note.</MyClinicalNotesContent>
    </ClinicalNotes>
    <ClinicalNotes>
      <NoteID>NOTE-PARTIAL</NoteID>
      <EventDateTime><cds_dt:YearMonth>2021-06</cds_dt:YearMonth></EventDateTime>
      <AuthorName>Dr. Synthetic</AuthorName>
      <MyClinicalNotesContent>Month-only dated note.</MyClinicalNotesContent>
    </ClinicalNotes>
    <LaboratoryResults>
      <LabID>LAB-UNDATED</LabID>
      <AccessionNumber>ACC-UNDATED</AccessionNumber>
      <TestName>Hemoglobin</TestName>
      <LOINC>718-7</LOINC>
      <Result><Value>135</Value><UnitOfMeasure>g/L</UnitOfMeasure></Result>
    </LaboratoryResults>
    <LaboratoryResults>
      <LabID>LAB-PARTIAL</LabID>
      <AccessionNumber>ACC-PARTIAL</AccessionNumber>
      <TestName>Ferritin</TestName>
      <LOINC>2276-4</LOINC>
      <Result><Value>48</Value><UnitOfMeasure>ug/L</UnitOfMeasure></Result>
      <CollectionDateTime><cds_dt:YearOnly>2020</cds_dt:YearOnly></CollectionDateTime>
    </LaboratoryResults>
    <Reports>
      <ReportID>RPT-UNDATED</ReportID>
      <Class>Consult</Class>
      <SubClass>Cardiology</SubClass>
      <Format>Text</Format>
      <Content><TextContent>Undated consult text.</TextContent></Content>
    </Reports>
    <Reports>
      <ReportID>RPT-PARTIAL</ReportID>
      <Class>Consult</Class>
      <SubClass>Dermatology</SubClass>
      <EventDateTime><cds_dt:YearMonth>2022-04</cds_dt:YearMonth></EventDateTime>
      <Format>Text</Format>
      <Content><TextContent>Partial-date consult text.</TextContent></Content>
    </Reports>
    <Measurements>
      <MeasurementID>MSR-UNDATED</MeasurementID>
      <Type>WT</Type>
      <Value>70.5</Value>
      <Unit>kg</Unit>
    </Measurements>
    <Measurements>
      <MeasurementID>MSR-PARTIAL</MeasurementID>
      <Type>HR</Type>
      <Value>72</Value>
      <Unit>bpm</Unit>
      <Date><cds_dt:YearMonth>2023-08</cds_dt:YearMonth></Date>
    </Measurements>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")


def test_bug2_undated_and_partial_dates_never_fabricate_now_in_mapper(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    chart = parse_cds_patient_xml(
        _undated_and_partial_chart_xml(),
        source_file="SYN-NODATE-01.xml",
        job_id="unit-bug2-2",
        storage=storage,
    )
    bundle = map_patient_chart(
        chart,
        job_id="unit-bug2-2",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )

    # Encounters
    encs = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_encounters"}
    assert encs["encounter:SYN-NODATE-01:NOTE-UNDATED"]["period_start"] is None
    assert encs["encounter:SYN-NODATE-01:NOTE-UNDATED"]["period_end"] is None
    assert "periodStartPartial" not in encs["encounter:SYN-NODATE-01:NOTE-UNDATED"]["fhir_resource"]

    enc_partial = encs["encounter:SYN-NODATE-01:NOTE-PARTIAL"]
    assert enc_partial["period_start"] is None
    assert enc_partial["period_end"] is None
    assert enc_partial["fhir_resource"]["periodStartPartial"] == "2021-06"
    assert enc_partial["fhir_resource"]["periodStartPrecision"] == "month"

    # Diagnostic Reports & Lab Observations
    drs = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_diagnostic_reports"}
    assert drs["diag_report:SYN-NODATE-01:ACC-UNDATED"]["collection_datetime"] is None
    assert drs["diag_report:SYN-NODATE-01:ACC-UNDATED"]["effective_date"] is None
    assert drs["diag_report:SYN-NODATE-01:ACC-UNDATED"]["date_entered_in_emr"] is None

    dr_partial = drs["diag_report:SYN-NODATE-01:ACC-PARTIAL"]
    assert dr_partial["collection_datetime"] is None
    assert dr_partial["effective_date"] is None
    assert dr_partial["fhir_resource"]["collectionDatePartial"] == "2020"
    assert dr_partial["fhir_resource"]["collectionDatePrecision"] == "year"

    obs = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_observations"}
    assert obs["lab_obs:SYN-NODATE-01:LAB-UNDATED"]["effective_datetime"] is None
    assert obs["lab_obs:SYN-NODATE-01:LAB-PARTIAL"]["effective_datetime"] is None
    assert obs["lab_obs:SYN-NODATE-01:LAB-PARTIAL"]["fhir_resource"]["effectiveDateTimePartial"] == "2020"
    assert obs["lab_obs:SYN-NODATE-01:LAB-PARTIAL"]["fhir_resource"]["effectiveDateTimePrecision"] == "year"

    # Documents
    docs = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_documents"}
    assert docs["document:SYN-NODATE-01:RPT-UNDATED"]["document_date"] is None
    assert docs["document:SYN-NODATE-01:RPT-UNDATED"]["receive_date"] is None
    assert docs["document:SYN-NODATE-01:RPT-UNDATED"]["date_entered_in_emr"] is None

    doc_partial = docs["document:SYN-NODATE-01:RPT-PARTIAL"]
    assert doc_partial["document_date"] is None
    assert doc_partial["fhir_resource"]["documentDatePartial"] == "2022-04"
    assert doc_partial["fhir_resource"]["documentDatePrecision"] == "month"

    # Vitals & Flowsheets
    assert obs["vital:SYN-NODATE-01:MSR-UNDATED:0"]["effective_datetime"] is None
    vital_partial = obs["vital:SYN-NODATE-01:MSR-PARTIAL:0"]
    assert vital_partial["effective_datetime"] is None
    assert vital_partial["fhir_resource"]["effectiveDateTimePartial"] == "2023-08"
    assert vital_partial["fhir_resource"]["effectiveDateTimePrecision"] == "month"

    flows = {r.source_record_key: r.row for r in bundle.records if r.target_table == "cdm_flowsheet_entries"}
    assert flows["cdm:vital:SYN-NODATE-01:MSR-UNDATED:0"]["entry_date"] is None
    flow_partial = flows["cdm:vital:SYN-NODATE-01:MSR-PARTIAL:0"]
    assert flow_partial["entry_date"] is None
    assert "Partial date: 2023-08" in (flow_partial["notes"] or "")

    # Cutover writer explicitly guards all nullable DEFAULT CURRENT_TIMESTAMP clinical date columns
    assert "period_start" in CLINICAL_DATE_COLS_NO_DEFAULT_NOW["fhir_encounters"]
    assert "effective_datetime" in CLINICAL_DATE_COLS_NO_DEFAULT_NOW["fhir_observations"]
    assert "document_date" in CLINICAL_DATE_COLS_NO_DEFAULT_NOW["fhir_documents"]
    assert "date_entered_in_emr" in CLINICAL_DATE_COLS_NO_DEFAULT_NOW["fhir_documents"]
    assert "date_entered_in_emr" in CLINICAL_DATE_COLS_NO_DEFAULT_NOW["fhir_diagnostic_reports"]
    assert "entry_date" in CLINICAL_DATE_COLS_NO_DEFAULT_NOW["cdm_flowsheet_entries"]


def test_bug2_enclave_cutover_persists_null_dates_instead_of_default_now(clean_databases, tmp_path: Path):
    """End-to-end DB check: Postgres DEFAULT CURRENT_TIMESTAMP must NOT fabricate dates for undated records."""
    clinic_id, clinician = _seed_clinician("bug2-nodate", "dr.bug2@clinic.test")
    staging_store = LocalFSStorageBackend(str(tmp_path / "staging"))
    enclave_store = LocalFSStorageBackend(str(tmp_path / "enclave"))
    zip_bytes = _make_zip({"SYN-NODATE-01.xml": _undated_and_partial_chart_xml("SYN-NODATE-01")})

    with staging_conn() as sconn, enclave_conn() as econn:
        _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_bytes,
            filename="undated.zip",
            mode="initial",
            storage=staging_store,
            enclave_storage=enclave_store,
        )

        with econn.cursor() as cur:
            cur.execute(
                "SELECT source_record_key, period_start, period_end FROM public.fhir_encounters"
            )
            encs = {r["source_record_key"]: r for r in cur.fetchall()}
            assert encs["encounter:SYN-NODATE-01:NOTE-UNDATED"]["period_start"] is None
            assert encs["encounter:SYN-NODATE-01:NOTE-PARTIAL"]["period_start"] is None

            cur.execute(
                "SELECT source_record_key, effective_date, date_entered_in_emr FROM public.fhir_diagnostic_reports"
            )
            drs = {r["source_record_key"]: r for r in cur.fetchall()}
            assert drs["diag_report:SYN-NODATE-01:ACC-UNDATED"]["effective_date"] is None
            assert drs["diag_report:SYN-NODATE-01:ACC-UNDATED"]["date_entered_in_emr"] is None
            assert drs["diag_report:SYN-NODATE-01:ACC-PARTIAL"]["effective_date"] is None

            cur.execute(
                "SELECT source_record_key, effective_datetime FROM public.fhir_observations"
            )
            obs = {r["source_record_key"]: r for r in cur.fetchall()}
            assert obs["lab_obs:SYN-NODATE-01:LAB-UNDATED"]["effective_datetime"] is None
            assert obs["lab_obs:SYN-NODATE-01:LAB-PARTIAL"]["effective_datetime"] is None
            assert obs["vital:SYN-NODATE-01:MSR-UNDATED:0"]["effective_datetime"] is None
            assert obs["vital:SYN-NODATE-01:MSR-PARTIAL:0"]["effective_datetime"] is None

            cur.execute(
                "SELECT source_record_key, document_date, date_entered_in_emr FROM public.fhir_documents"
            )
            docs = {r["source_record_key"]: r for r in cur.fetchall()}
            assert docs["document:SYN-NODATE-01:RPT-UNDATED"]["document_date"] is None
            assert docs["document:SYN-NODATE-01:RPT-UNDATED"]["date_entered_in_emr"] is None
            assert docs["document:SYN-NODATE-01:RPT-PARTIAL"]["document_date"] is None

            cur.execute(
                "SELECT source_record_key, entry_date FROM public.cdm_flowsheet_entries"
            )
            flows = {r["source_record_key"]: r for r in cur.fetchall()}
            assert flows["cdm:vital:SYN-NODATE-01:MSR-UNDATED:0"]["entry_date"] is None
            assert flows["cdm:vital:SYN-NODATE-01:MSR-PARTIAL:0"]["entry_date"] is None


# ===========================================================================
# BUG 3: _detect_clinician_edit, delta clinician-edit conflict protection,
#        no duplicate blobs on unchanged delta rows, & delta Stage 6 wipe
# ===========================================================================


def test_bug3_detect_clinician_edit_signals():
    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(minutes=5)

    # Freshly imported row with zero clinician modifications -> empty reasons
    clean_row = {
        "meta_version_id": 1,
        "created_at": t0,
        "updated_at": t0,
        "reviewed_at": None,
        "review_datetime": None,
        "review_status": "unreviewed",
        "physician_approved": False,
        "physician_approved_at": None,
        "physician_review_completed_at": None,
    }
    assert _detect_clinician_edit(clean_row) == []

    # meta_version_id > 1
    assert "meta_version_id=2" in _detect_clinician_edit({**clean_row, "meta_version_id": 2})

    # updated_at > created_at
    assert "updated_at_after_created_at" in _detect_clinician_edit({**clean_row, "updated_at": t1})

    # reviewed_at set
    assert "reviewed_at_set" in _detect_clinician_edit({**clean_row, "reviewed_at": t1})

    # review_datetime set
    assert "review_datetime_set" in _detect_clinician_edit({**clean_row, "review_datetime": t1})

    # review_status transitioned away from unreviewed
    assert "review_status=reviewed" in _detect_clinician_edit({**clean_row, "review_status": "reviewed"})

    # physician_approved / physician_approved_at / physician_review_completed_at
    assert "physician_approved" in _detect_clinician_edit({**clean_row, "physician_approved": True})
    assert "physician_approved" in _detect_clinician_edit({**clean_row, "physician_approved_at": t1})
    assert "physician_review_completed" in _detect_clinician_edit(
        {**clean_row, "physician_review_completed_at": t1}
    )

    # Multiple concurrent signals all reported
    multi = _detect_clinician_edit(
        {**clean_row, "meta_version_id": 3, "updated_at": t1, "reviewed_at": t1}
    )
    assert set(multi) == {"meta_version_id=3", "updated_at_after_created_at", "reviewed_at_set"}


def _delta_patient_xml(
    patient_key: str,
    first: str,
    last: str,
    note1_text: str,
    note2_text: str,
    report_filename: str,
    report_notes: str = "Original report notes",
) -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{patient_key}</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName>{first}</cds_dt:FirstName>
          <cds_dt:LastName>{last}</cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>1982-04-19</DateOfBirth>
      <Gender>F</Gender>
    </Demographics>
    <ClinicalNotes>
      <NoteID>NOTE-1</NoteID>
      <EventDateTime><cds_dt:FullDate>2025-05-01</cds_dt:FullDate></EventDateTime>
      <AuthorName>Dr. Synthetic</AuthorName>
      <MyClinicalNotesContent>{note1_text}</MyClinicalNotesContent>
    </ClinicalNotes>
    <ClinicalNotes>
      <NoteID>NOTE-2</NoteID>
      <EventDateTime><cds_dt:FullDate>2025-05-02</cds_dt:FullDate></EventDateTime>
      <AuthorName>Dr. Synthetic</AuthorName>
      <MyClinicalNotesContent>{note2_text}</MyClinicalNotesContent>
    </ClinicalNotes>
    <Reports>
      <ReportID>RPT-1</ReportID>
      <Class>Consult</Class>
      <SubClass>Endocrinology</SubClass>
      <EventDateTime><cds_dt:FullDate>2025-05-03</cds_dt:FullDate></EventDateTime>
      <Format>Binary</Format>
      <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
      <Content><MediaPath>{report_filename}</MediaPath></Content>
      <Notes>{report_notes}</Notes>
    </Reports>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")


def test_bug3_delta_cutover_preserves_clinician_edits_and_records_conflict_warning(
    clean_databases, tmp_path: Path
):
    clinic_id, clinician = _seed_clinician("bug3-conflict", "dr.bug3conflict@clinic.test")
    staging_store = _SpyLocalStorage(str(tmp_path / "staging"))
    enclave_store = _SpyLocalStorage(str(tmp_path / "enclave"))

    pdf_v1 = b"%PDF-1.4\nSynthetic Consult Report v1\n%%EOF"
    pdf_v2 = b"%PDF-1.4\nSynthetic Consult Report v2 updated bytes\n%%EOF"
    archive_pdf = b"%PDF-1.4\nSynthetic Clinic Archive v1\n%%EOF"

    zip_v1 = _make_zip(
        {
            "P-CS-1.xml": _delta_patient_xml(
                "P-CS-1", "Avery", "Conflict", "Initial note 1", "Initial note 2", "consult.pdf"
            ),
            "consult.pdf": pdf_v1,
            "P-CS-1_chart.pdf": archive_pdf,
        }
    )
    zip_v2 = _make_zip(
        {
            "P-CS-1.xml": _delta_patient_xml(
                "P-CS-1",
                "Avery",
                "Conflict",
                "Incoming delta overwrite attempt on note 1",
                "Clean delta update on note 2",
                "consult.pdf",
                report_notes="Incoming delta report update",
            ),
            "consult.pdf": pdf_v2,
            "P-CS-1_chart.pdf": archive_pdf,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        # 1. Initial cutover
        _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_v1,
            filename="v1.zip",
            mode="initial",
            storage=staging_store,
            enclave_storage=enclave_store,
        )

        # Capture initial report content_url before simulating clinician edits
        with econn.cursor() as cur:
            cur.execute(
                "SELECT content_url FROM public.fhir_documents WHERE source_record_key = 'document:P-CS-1:RPT-1'"
            )
            orig_rpt_url = cur.fetchone()["content_url"]

            # Simulate post-import clinician edits on NOTE-1 (meta_version_id=2 + updated_at) and RPT-1 (reviewed_at)
            cur.execute(
                """
                UPDATE public.fhir_encounters
                SET reason_code_text = 'Clinician edited note 1 in Northstar',
                    meta_version_id = 2,
                    updated_at = created_at + interval '15 minutes'
                WHERE source_record_key = 'encounter:P-CS-1:NOTE-1'
                """
            )
            cur.execute(
                """
                UPDATE public.fhir_documents
                SET reviewed_at = CURRENT_TIMESTAMP
                WHERE source_record_key = 'document:P-CS-1:RPT-1'
                """
            )
        econn.commit()
        enclave_store.put_calls.clear()

        # 2. Delta cutover
        job2, _, delta_res = _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_v2,
            filename="v2.zip",
            mode="delta",
            storage=staging_store,
            enclave_storage=enclave_store,
        )

        assert delta_res["rows_conflicted"] == 2
        assert delta_res["rows_updated"] >= 1
        # Conflicted RPT-1 MUST NOT copy its new v2 PDF blob into enclave storage
        assert enclave_store.put_calls == []
        assert delta_res["blobs_written"] == 0

        with econn.cursor() as cur:
            # NOTE-1 preserved untouched
            cur.execute(
                "SELECT reason_code_text, meta_version_id FROM public.fhir_encounters WHERE source_record_key = 'encounter:P-CS-1:NOTE-1'"
            )
            n1 = cur.fetchone()
            assert n1["reason_code_text"] == "Clinician edited note 1 in Northstar"
            assert n1["meta_version_id"] == 2

            # NOTE-2 (unedited) updated cleanly in place
            cur.execute(
                "SELECT reason_code_text FROM public.fhir_encounters WHERE source_record_key = 'encounter:P-CS-1:NOTE-2'"
            )
            assert cur.fetchone()["reason_code_text"] == "Clean delta update on note 2"

            # RPT-1 preserved untouched (original URL & bytes)
            cur.execute(
                "SELECT content_url, description FROM public.fhir_documents WHERE source_record_key = 'document:P-CS-1:RPT-1'"
            )
            r1 = cur.fetchone()
            assert r1["content_url"] == orig_rpt_url
            assert r1["description"] == "Original report notes"

            # Conflict warnings copied to enclave migration_warnings
            cur.execute(
                """
                SELECT source_path FROM public.migration_warnings
                WHERE migration_job_id = %s AND warning_code = 'delta_clinician_edit_conflict'
                """,
                (str(job2["id"]),),
            )
            enclave_conflict_paths = {r["source_path"] for r in cur.fetchall()}
            assert enclave_conflict_paths == {
                "fhir_encounters:encounter:P-CS-1:NOTE-1",
                "fhir_documents:document:P-CS-1:RPT-1",
            }

        with sconn.cursor() as cur:
            # Staging warnings & skipped statuses recorded cleanly
            cur.execute(
                """
                SELECT source_path FROM public.migration_warnings
                WHERE job_id = %s AND warning_code = 'delta_clinician_edit_conflict'
                """,
                (str(job2["id"]),),
            )
            assert len(cur.fetchall()) == 2

            cur.execute(
                """
                SELECT source_record_key, cutover_status FROM public.migration_records
                WHERE job_id = %s AND source_record_key IN ('encounter:P-CS-1:NOTE-1', 'document:P-CS-1:RPT-1')
                """,
                (str(job2["id"]),),
            )
            statuses = {r["source_record_key"]: r["cutover_status"] for r in cur.fetchall()}
            assert statuses == {
                "encounter:P-CS-1:NOTE-1": "skipped",
                "document:P-CS-1:RPT-1": "skipped",
            }

            cur.execute(
                """
                SELECT count(*) AS cnt FROM public.audit_logs
                WHERE job_id = %s AND event_type = 'delta_conflict_detected'
                  AND action = 'delta_clinician_edit_preserved'
                """,
                (str(job2["id"]),),
            )
            assert cur.fetchone()["cnt"] == 1


def test_bug3_delta_no_duplicate_blobs_and_stage6_wipe_accepts_initial_archive_job_id(
    clean_databases, tmp_path: Path
):
    clinic_id, clinician = _seed_clinician("bug3-delta-wipe", "dr.bug3wipe@clinic.test")
    staging_store = _SpyLocalStorage(str(tmp_path / "staging"))
    enclave_store = _SpyLocalStorage(str(tmp_path / "enclave"))

    pdf_p1 = b"%PDF-1.4\nSynthetic P1 Attachment\n%%EOF"
    pdf_p2 = b"%PDF-1.4\nSynthetic P2 Attachment\n%%EOF"
    archive_p1 = b"%PDF-1.4\nSynthetic P1 Clinic-Supplied Archive\n%%EOF"

    # P-DELTA-1 has a clinic-supplied archive PDF; P-DELTA-2 uses generated archive PDF (tests deterministic generation too)
    zip_v1 = _make_zip(
        {
            "P-DELTA-1.xml": _delta_patient_xml(
                "P-DELTA-1", "Sam", "Unchanged", "Note 1A", "Note 1B", "p1_report.pdf"
            ),
            "p1_report.pdf": pdf_p1,
            "P-DELTA-1_chart.pdf": archive_p1,
            "P-DELTA-2.xml": _delta_patient_xml(
                "P-DELTA-2", "Jamie", "MetaOnly", "Note 2A", "Note 2B", "p2_report.pdf", "Original P2 report notes"
            ),
            "p2_report.pdf": pdf_p2,
        }
    )

    # v2: P-DELTA-1 is 100% unchanged; P-DELTA-2 updates report metadata ONLY while keeping exact same PDF bytes
    zip_v2 = _make_zip(
        {
            "P-DELTA-1.xml": _delta_patient_xml(
                "P-DELTA-1", "Sam", "Unchanged", "Note 1A", "Note 1B", "p1_report.pdf"
            ),
            "p1_report.pdf": pdf_p1,
            "P-DELTA-1_chart.pdf": archive_p1,
            "P-DELTA-2.xml": _delta_patient_xml(
                "P-DELTA-2", "Jamie", "MetaOnly", "Note 2A", "Note 2B", "p2_report.pdf", "Updated P2 report notes"
            ),
            "p2_report.pdf": pdf_p2,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        # 1. Initial cutover writes 4 blobs (2 reports + 2 archives)
        job1, _, res1 = _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_v1,
            filename="v1.zip",
            mode="initial",
            storage=staging_store,
            enclave_storage=enclave_store,
        )
        assert res1["blobs_written"] == 4
        assert len(enclave_store.put_calls) == 4

        with econn.cursor() as cur:
            cur.execute(
                "SELECT source_record_key, content_url, migration_job_id FROM public.fhir_documents"
            )
            initial_docs = {r["source_record_key"]: dict(r) for r in cur.fetchall()}

        enclave_store.put_calls.clear()

        # 2. Delta cutover: P-DELTA-1 unchanged + P-DELTA-2 report metadata changed with identical PDF sha256
        #    -> ZERO duplicate blobs copied to enclave storage!
        job2, _, res2 = _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_v2,
            filename="v2.zip",
            mode="delta",
            storage=staging_store,
            enclave_storage=enclave_store,
        )
        assert res2["blobs_written"] == 0
        assert enclave_store.put_calls == []
        assert res2["rows_updated"] == 1  # Only P-DELTA-2's report row metadata updated

        with econn.cursor() as cur:
            cur.execute(
                "SELECT source_record_key, content_url, migration_job_id, description FROM public.fhir_documents"
            )
            after_docs = {r["source_record_key"]: dict(r) for r in cur.fetchall()}

        # Both legacy chart archives still carry initial job1's migration_job_id & content_url
        assert str(after_docs["archive:P-DELTA-1"]["migration_job_id"]) == str(job1["id"])
        assert str(after_docs["archive:P-DELTA-2"]["migration_job_id"]) == str(job1["id"])
        assert after_docs["archive:P-DELTA-1"]["content_url"] == initial_docs["archive:P-DELTA-1"]["content_url"]
        assert after_docs["archive:P-DELTA-2"]["content_url"] == initial_docs["archive:P-DELTA-2"]["content_url"]

        # P-DELTA-2's updated report row reused job1's existing enclave blob URL without copying a duplicate
        assert after_docs["document:P-DELTA-2:RPT-1"]["description"] == "Updated P2 report notes"
        assert after_docs["document:P-DELTA-2:RPT-1"]["content_url"] == initial_docs["document:P-DELTA-2:RPT-1"]["content_url"]

        # 3. Delta Stage 6 wipe accepts unchanged archive PDFs carrying initial migration_job_id across clinic_job_ids
        record_final_acceptance(sconn, job_id=job2["id"], user=clinician, notes="Delta accepted")
        sconn.commit()

        dest_rec = execute_staging_wipe(
            sconn,
            econn,
            job_id=job2["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=staging_store,
            enclave_storage=enclave_store,
        )
        assert get_job(sconn, job2["id"])["status"] == "wiped"
        verification = dest_rec["verification_json"]
        assert verification["archives_verified"] == 2
        assert verification["attachments_verified"] == 4
        assert verification["remaining_staging_blobs"] == 0

        # Confirm job2 staging blobs are wiped while job1 enclave archive & report blobs remain intact
        settings = get_settings()
        assert staging_store.list_prefix(settings.staging_container, f"jobs/{job2['id']}/") == []
        for rec in initial_docs.values():
            assert enclave_store.exists(settings.enclave_container, rec["content_url"])
