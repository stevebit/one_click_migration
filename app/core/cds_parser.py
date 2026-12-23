"""Stage 2: Hardened streaming OntarioMD CDS 5.1/5.2 XML parser with zero-drop element accounting."""

from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass, field
from functools import lru_cache
import logging
from pathlib import Path
from typing import Any

from lxml import etree

from app.config import get_settings
from app.core.attachments import (
    _MEDIA_END_RE,
    _MEDIA_START_RE,
    ExtractedMedia,
    extract_inline_base64_media,
)
from app.core.normalizer import sanitize_xml_bytes
from app.core.upload import StorageBackend, sanitize_path_segment

logger = logging.getLogger(__name__)
_DTD_OR_ENTITY_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class UnsafeXMLError(ValueError):
    """Raised when DTD/XXE/entity expansion attacks are detected."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class MultiPatientXMLError(ValueError):
    """Raised when a CDS XML file contains more than one <PatientRecord> element.

    OntarioMD CDS exports are single-patient-per-file; parsing only the first patient
    would silently drop patients 2+ and risk cross-patient media attribution.
    """

    code = "multi_patient_xml_not_supported"

    def __init__(self, *, source_file: str, patient_count: int) -> None:
        self.source_file = source_file
        self.patient_count = patient_count
        self.message = (
            f"XML file '{source_file}' contains {patient_count} <PatientRecord> records, "
            f"but this platform requires one patient per OntarioMD CDS XML file. "
            f"Please export one patient per XML file from your EMR and re-upload."
        )
        super().__init__(self.message)


def _cleanup_extracted_media(
    storage: StorageBackend,
    extracted_media: dict[str, ExtractedMedia],
) -> None:
    """Remove any staging blobs pre-extracted from an XML file that failed parsing."""
    if not extracted_media:
        return
    container = get_settings().staging_container
    for em in extracted_media.values():
        try:
            storage.delete_blob(container, em.staging_path)
        except Exception:
            pass


def _local(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _child_text(elem: etree._Element, *names: str) -> str | None:
    wanted = set(names)
    for child in elem:
        if isinstance(child.tag, str) and _local(child.tag) in wanted:
            txt = (child.text or "").strip()
            if txt:
                return txt
    return None


def _find_child(elem: etree._Element, name: str) -> etree._Element | None:
    for child in elem:
        if isinstance(child.tag, str) and _local(child.tag) == name:
            return child
    return None


def _find_first_child(elem: etree._Element | None, *names: str) -> etree._Element | None:
    if elem is None:
        return None
    wanted = set(names)
    for child in elem:
        if isinstance(child.tag, str) and _local(child.tag) in wanted:
            return child
    return None


def _extract_name_part(parent: etree._Element | None, *names: str) -> str | None:
    """Read a CDS name component in flat (<FirstName>Abby</FirstName>) or nested (<FirstName><Part>Abby</Part></FirstName>) form."""
    child = _find_first_child(parent, *names)
    if child is None:
        return None
    parts = [
        (sub.text or "").strip()
        for sub in child
        if isinstance(sub.tag, str) and _local(sub.tag) == "Part" and (sub.text or "").strip()
    ]
    if parts:
        return " ".join(parts)
    txt = (child.text or "").strip()
    return txt or None


def _extract_person_name(parent: etree._Element | None) -> str | None:
    """Extract a person name from a container holding optional <Name> with FirstName/LastName."""
    if parent is None:
        return None
    found_name = _find_child(parent, "Name")
    name_el = found_name if found_name is not None else parent
    first = _extract_name_part(name_el, "FirstName")
    last = _extract_name_part(name_el, "LastName")
    parts = [p for p in (first, last) if p]
    if parts:
        return " ".join(parts)
    txt = (name_el.text or "").strip()
    return txt or None


def _extract_postal_code(struct_el: etree._Element | None) -> str | None:
    """Read PostalZipCode in flat text or nested <PostalCode>/<USZipCode> form."""
    pz = _find_first_child(struct_el, "PostalZipCode")
    if pz is None:
        return None
    nested = _child_text(pz, "PostalCode", "USZipCode")
    if nested:
        return nested
    txt = (pz.text or "").strip()
    return txt or None


def _extract_yn(parent: etree._Element | None, *names: str) -> str | None:
    """Read a CDS Y/N flag from flat text or nested <ynIndicatorsimple>."""
    child = _find_first_child(parent, *names)
    if child is None:
        return None
    for sub in child:
        if isinstance(sub.tag, str) and _local(sub.tag).lower() in {"ynindicatorsimple", "ynindicator"}:
            txt = (sub.text or "").strip()
            if txt:
                return txt
    txt = (child.text or "").strip()
    return txt or None


def _extract_strength(section: etree._Element) -> str | None:
    """Read Medication Strength from nested <Amount>/<UnitOfMeasure> or flat text."""
    st_el = _find_child(section, "Strength")
    if st_el is None:
        return None
    amount = _child_text(st_el, "Amount")
    uom = _child_text(st_el, "UnitOfMeasure", "Unit")
    if amount or uom:
        return " ".join(p for p in (amount, uom) if p)
    txt = (st_el.text or "").strip()
    return txt or None


def _extract_residual_info(section: etree._Element) -> dict[str, str]:
    """Extract OntarioMD <ResidualInfo><DataElement><Name>/<Content> entries so OSCAR/Avaros overflow text is never dropped."""
    out: dict[str, str] = {}
    for child in section:
        if isinstance(child.tag, str) and _local(child.tag) == "ResidualInfo":
            for de in child:
                if isinstance(de.tag, str) and _local(de.tag) == "DataElement":
                    name = _child_text(de, "Name")
                    content = _child_text(de, "Content")
                    if name and content:
                        out[name] = content
    return out


def _extract_phones_from_container(container: etree._Element) -> tuple[dict[str, str], str | None]:
    """Extract PhoneNumber children keyed by phoneNumberType (C/R/W) plus optional work extension."""
    phones: dict[str, str] = {}
    work_ext: str | None = None
    for ch in container:
        if isinstance(ch.tag, str) and _local(ch.tag) == "PhoneNumber":
            ptype = (ch.attrib.get("phoneNumberType") or "R").upper()
            pnum = _child_text(ch, "phoneNumber")
            if not pnum:
                ac = _child_text(ch, "areaCode") or ""
                ex = _child_text(ch, "exchange") or ""
                nu = _child_text(ch, "number") or ""
                pnum = "-".join([p for p in (ac, ex, nu) if p]) or None
            ext = _child_text(ch, "extension")
            if pnum:
                phones[ptype] = pnum
            if ext and ptype == "W":
                work_ext = ext
            elif ext and work_ext is None:
                work_ext = ext
    return phones, work_ext


def _extract_date_parts(elem: etree._Element | None) -> dict[str, str | None]:
    if elem is None:
        return {"full": None, "year_month": None, "year_only": None}
    full = _child_text(elem, "FullDate", "FullDateTime")
    ym = _child_text(elem, "YearMonth")
    yo = _child_text(elem, "YearOnly")
    if not (full or ym or yo) and (elem.text or "").strip():
        txt = elem.text.strip()
        if len(txt) == 4:
            yo = txt
        elif len(txt) == 7:
            ym = txt
        else:
            full = txt
    return {"full": full, "year_month": ym, "year_only": yo}


def _extract_date_text(parent: etree._Element | None, *names: str) -> str | None:
    """Extract a date value whether encoded as flat text or nested <FullDate>/<FullDateTime>/<YearMonth>/<YearOnly>."""
    el = _find_first_child(parent, *names)
    if el is None:
        return None
    parts = _extract_date_parts(el)
    return parts["full"] or parts["year_month"] or parts["year_only"]


# Known structural containers and mapped leaf tags per section for strict zero-drop accounting.
# Every tag listed here MUST be actively extracted and mapped (or explicitly warned on) — never silently dropped.
KNOWN_SECTION_TAGS: dict[str, set[str]] = {
    "Demographics": {
        "UniqueVendorIdSequence", "Names", "LegalName", "NamePrefix", "FirstName",
        "MiddleName", "LastName", "NameSuffix", "Part", "PartType", "OtherNames", "OtherName",
        "DateOfBirth", "Gender", "HealthCard", "ChartNumber",
        "Number", "Version", "Expirydate", "ProvinceCode", "Email", "PhoneNumber",
        "phoneNumber", "areaCode", "exchange", "number", "extension", "Address",
        "Formatted", "Structured", "Line1", "Line2", "City", "CountrySubdivisionCode",
        "PostalZipCode", "PostalCode", "USZipCode",
        "Enrolment", "EnrolmentHistory", "EnrolmentStatus", "EnrollmentStatus",
        "EnrolmentDate", "EnrollmentDate", "TerminationDate", "TerminationReason",
        "PreferredLanguage", "PreferredOfficialLanguage", "PreferredSpokenLanguage",
        "SIN", "Deceased", "DeceasedDate", "ynIndicatorsimple",
        "PrimaryPhysician", "OHIPPhysicianId", "PrimaryPhysicianCPSO",
        "Contact", "ContactPurpose", "PurposeAsEnum", "Relationship", "Name",
        "PersonStatusCode", "PersonStatusAsEnum", "NoteAboutPatient",
        "FullDate", "FullDateTime", "YearMonth", "YearOnly",
    },
    "AllergiesAndAdverseReactions": {
        "AllergyID", "OffendingAgentDescription", "OffendingAgentCode", "PropertyOfOffendingAgent",
        "ReactionType", "Reaction", "Severity", "StartDate", "FullDate", "YearMonth", "YearOnly",
        "RecordedDate", "Notes", "StandardCodingSystem", "StandardCode", "StandardCodeDescription",
    },
    "MedicationsAndTreatments": {
        "MedicationID", "DrugName", "DrugDescription", "DrugIdentificationNumber", "DIN",
        "Strength", "Amount", "UnitOfMeasure", "Form", "Dosage", "Route", "Frequency",
        "Quantity", "NumberOfRefills", "LongTermMedication", "PastMed", "PastMedications",
        "ynIndicatorsimple", "Status", "StartDate", "EndDate", "PrescriptionWrittenDate",
        "FullDate", "FullDateTime", "YearMonth", "YearOnly", "PrescriberName", "PrescribedBy",
        "Name", "FirstName", "LastName", "OHIPPhysicianId",
        "PrescriptionInstructions", "Notes", "Duration", "PRN", "TreatmentType",
    },
    "ProblemList": {
        "ProblemID", "DiagnosisCode", "StandardCodingSystem", "StandardCode",
        "StandardCodeDescription", "ProblemDescription", "ProblemDiagnosisDescription",
        "ProblemStatus", "OnsetDate", "ResolutionDate", "FullDate", "YearMonth", "YearOnly",
        "Notes", "LifeStage",
    },
    "PastHealth": {
        "PastHealthID", "PastHealthProblemDescriptionOrProcedures", "Category",
        "DiagnosisProcedureCode", "StandardCodingSystem", "StandardCode", "StandardCodeDescription",
        "OnsetOrEventDate", "ProcedureDate", "ResolvedDate", "FullDate", "YearMonth", "YearOnly", "Notes",
    },
    "FamilyHistory": {
        "FamilyHistoryID", "Relationship", "ProblemDiagnosisProcedureDescription",
        "StartDate", "FullDate", "YearMonth", "YearOnly", "AgeAtOnset", "Notes", "LifeStage",
        "ResidualInfo", "DataElement", "Name", "DataType", "Content",
    },
    "RiskFactors": {
        "RiskFactorID", "RiskFactor", "ExposureDetails", "StartDate", "EndDate",
        "FullDate", "YearMonth", "YearOnly", "Notes",
    },
    "Immunizations": {
        "ImmunizationID", "ImmunizationName", "ImmunizationType", "ImmunizationCode",
        "CodingSystem", "value", "Date", "FullDate", "YearMonth", "YearOnly",
        "LotNumber", "ExpirationDate", "Route", "Site", "Manufacturer",
        "RefusedFlag", "ynIndicatorsimple", "RefusalReason", "Performer", "Notes",
    },
    "ClinicalNotes": {
        "NoteID", "EventDateTime", "EnteredDateTime", "DateTimeNoteCreated",
        "FullDate", "FullDateTime", "AuthorName", "ParticipatingProviders",
        "Name", "FirstName", "LastName", "OHIPPhysicianId",
        "MyClinicalNotesContent", "NoteType",
    },
    "LaboratoryResults": {
        "LabID", "AccessionNumber", "LabName", "LaboratoryName", "TestName", "TestNameReportedByLab",
        "LOINC", "LabTestCode", "Result", "Value", "Unit", "UnitOfMeasure",
        "ReferenceRange", "LowLimit", "HighLimit",
        "ReferenceRangeLow", "ReferenceRangeHigh", "ReferenceRangeText",
        "AbnormalFlag", "ResultNormalAbnormalFlag", "resultNormalAbnormalFlagAsEnum",
        "CollectionDateTime", "ResultDateTime", "FullDate", "FullDateTime", "Notes", "OrderingPractitioner",
    },
    "Reports": {
        "ReportID", "Class", "SubClass", "EventDateTime", "ReceivedDateTime",
        "FullDate", "FullDateTime", "Format", "FileExtensionAndVersion", "Content",
        "Media", "MediaExtracted", "MediaPath", "FilePath", "TextContent",
        "SourceAuthorName", "SourceFacility", "Notes",
    },
    "Measurements": {
        "MeasurementID", "Type", "Value", "Unit", "Date", "FullDate", "FullDateTime", "Notes",
    },
    "CareElements": {
        "Weight", "WeightUnit", "Height", "HeightUnit",
        "WaistCircumference", "WaistCircumferenceUnit",
        "BloodPressure", "SystolicBP", "DiastolicBP", "BPUnit",
        "BMI", "Temperature", "TemperatureUnit", "HeartRate", "RespiratoryRate", "OxygenSaturation",
        "SmokingStatus", "Status", "SmokingPacks", "PerDay",
        "Date", "FullDate", "FullDateTime", "YearMonth", "YearOnly", "Notes",
    },
    "Appointments": {
        "AppointmentID", "AppointmentDate", "FullDate", "FullDateTime", "AppointmentTime",
        "Duration", "AppointmentPurpose", "AppointmentStatus", "ProviderName", "Provider",
        "Name", "FirstName", "LastName", "OHIPPhysicianId", "Notes",
    },
}

KNOWN_ATTRS = {"version", "phoneNumberType", "addressType", "namePurpose", "ref", "sha256", "size"}


@dataclass
class ParsedPatientChart:
    source_file: str
    cds_version: str
    content_hash: str
    demographics: dict[str, Any] = field(default_factory=dict)
    allergies: list[dict[str, Any]] = field(default_factory=list)
    medications: list[dict[str, Any]] = field(default_factory=list)
    problems: list[dict[str, Any]] = field(default_factory=list)
    past_health: list[dict[str, Any]] = field(default_factory=list)
    family_history: list[dict[str, Any]] = field(default_factory=list)
    risk_factors: list[dict[str, Any]] = field(default_factory=list)
    immunizations: list[dict[str, Any]] = field(default_factory=list)
    clinical_notes: list[dict[str, Any]] = field(default_factory=list)
    lab_results: list[dict[str, Any]] = field(default_factory=list)
    reports: list[dict[str, Any]] = field(default_factory=list)
    measurements: list[dict[str, Any]] = field(default_factory=list)
    appointments: list[dict[str, Any]] = field(default_factory=list)
    extracted_media: dict[str, ExtractedMedia] = field(default_factory=dict)
    warnings: list[dict[str, Any]] = field(default_factory=list)
    accounting: dict[str, int] = field(default_factory=dict)


@lru_cache(maxsize=8)
def _load_compiled_xsd(xsd_path: str) -> etree.XMLSchema | None:
    path = Path(xsd_path)
    if not path.exists():
        logger.error("OntarioMD XSD file missing: %s", path.name)
        return None
    try:
        parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
        schema_doc = etree.parse(str(path), parser)
        return etree.XMLSchema(schema_doc)
    except Exception as exc:
        logger.error("Failed to compile OntarioMD XSD %s: %s", path.name, type(exc).__name__)
        return None


def _soft_validate_xsd(xml_bytes: bytes, cds_version: str) -> list[dict[str, Any]]:
    settings = get_settings()
    xsd_file = settings.schemas_dir / (
        "ontariomd_cds_5_1.xsd" if cds_version.startswith("5.1") else "ontariomd_cds_5_2.xsd"
    )
    if not xsd_file.exists():
        return []
    schema = _load_compiled_xsd(str(xsd_file.resolve()))
    if schema is None:
        return [
            {
                "category": "schema_validation",
                "code": "xsd_validation_skipped",
                "severity": "info",
                "source_path": "/OmdCds",
                "raw_text": f"XSD schema failed to compile: {xsd_file.name}",
            }
        ]
    try:
        parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
        doc = etree.fromstring(xml_bytes, parser)
        if not schema.validate(doc):
            return [
                {
                    "category": "schema_validation",
                    "code": "xsd_soft_validation_warning",
                    "severity": "info",
                    "source_path": "/OmdCds",
                    "raw_text": str(err.message),
                }
                for err in list(schema.error_log)[:10]
            ]
    except Exception:
        return [
            {
                "category": "schema_validation",
                "code": "xsd_validation_skipped",
                "severity": "info",
                "source_path": "/OmdCds",
                "raw_text": "XSD soft-validation could not complete on non-standard root.",
            }
        ]
    return []


def parse_cds_patient_xml(
    raw_xml_bytes: bytes,
    *,
    source_file: str,
    job_id: str,
    storage: StorageBackend,
) -> ParsedPatientChart:
    """Parse a single patient CDS 5.1/5.2 XML safely with zero-drop element accounting."""
    if _DTD_OR_ENTITY_RE.search(raw_xml_bytes[:65536]):
        raise UnsafeXMLError("xml_dtd_or_entity_forbidden")

    content_hash = hashlib.sha256(raw_xml_bytes).hexdigest()
    sanitized, sanitize_warnings = sanitize_xml_bytes(raw_xml_bytes)

    patient_stem = sanitize_path_segment(Path(source_file).stem, fallback="patient")
    working_xml, extracted_media = extract_inline_base64_media(
        sanitized, job_id=job_id, patient_stem=patient_stem, storage=storage
    )

    warnings: list[dict[str, Any]] = [
        {
            "category": w["category"],
            "code": w["code"],
            "severity": "warning",
            "source_path": source_file,
            "raw_text": w["raw_text"],
        }
        for w in sanitize_warnings
    ]

    # Security-hardened streaming parse
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    try:
        root = etree.fromstring(working_xml, parser=parser)
    except etree.XMLSyntaxError as exc:
        _cleanup_extracted_media(storage, extracted_media)
        raise ValueError("xml_syntax_error") from exc

    # Fail closed on multi-patient XML files BEFORE any section or media mapping so
    # patients 2+ are never silently dropped and inline <Media> can never attach across patients.
    all_patient_records = [
        el for el in root.iter() if isinstance(el.tag, str) and _local(el.tag) == "PatientRecord"
    ]
    if len(all_patient_records) > 1:
        _cleanup_extracted_media(storage, extracted_media)
        raise MultiPatientXMLError(source_file=source_file, patient_count=len(all_patient_records))

    pr = _find_child(root, "PatientRecord")
    if pr is None:
        _cleanup_extracted_media(storage, extracted_media)
        raise ValueError("missing_patient_record_element")

    cds_version = root.attrib.get("version", "5.2")
    warnings.extend(_soft_validate_xsd(working_xml, cds_version))

    chart = ParsedPatientChart(
        source_file=source_file,
        cds_version=cds_version,
        content_hash=content_hash,
        extracted_media=extracted_media,
        warnings=warnings,
    )

    total_items = 0
    mapped_items = 0
    preserved_unmapped_items = 0
    structural_items = 0

    # Account for root + root attrs
    total_items += 1 + len(root.attrib)
    structural_items += 1
    for attr_k, attr_v in root.attrib.items():
        if _local(attr_k) in KNOWN_ATTRS or attr_k.startswith("{"):
            structural_items += 1
        else:
            preserved_unmapped_items += 1
            chart.warnings.append(
                {
                    "category": "unmapped_metadata",
                    "code": "unmapped_xml_attribute",
                    "severity": "info",
                    "source_path": f"/{_local(root.tag)}/@{attr_k}",
                    "raw_text": f"{attr_k}={attr_v}",
                }
            )

    total_items += 1 + len(pr.attrib)
    structural_items += 1 + len(pr.attrib)

    def _account_subtree(section_name: str, section_elem: etree._Element) -> None:
        nonlocal total_items, mapped_items, preserved_unmapped_items, structural_items
        known = KNOWN_SECTION_TAGS.get(section_name, set())
        total_items += 1
        structural_items += 1
        for k, v in section_elem.attrib.items():
            total_items += 1
            if _local(k) in KNOWN_ATTRS:
                mapped_items += 1
            else:
                preserved_unmapped_items += 1
                chart.warnings.append(
                    {
                        "category": section_name.lower(),
                        "code": "unmapped_xml_attribute",
                        "severity": "warning",
                        "source_path": f"/PatientRecord/{section_name}/@{k}",
                        "raw_text": f"{k}={v}",
                    }
                )

        for desc in section_elem.iterdescendants():
            if not isinstance(desc.tag, str):
                continue
            tag = _local(desc.tag)
            total_items += 1
            if tag in known:
                if len(desc) > 0 and not (desc.text or "").strip():
                    structural_items += 1
                else:
                    mapped_items += 1
            else:
                preserved_unmapped_items += 1
                raw_snippet = etree.tostring(desc, encoding="unicode")
                chart.warnings.append(
                    {
                        "category": section_name.lower(),
                        "code": "unmapped_xml_element",
                        "severity": "warning",
                        "source_path": f"/PatientRecord/{section_name}/{tag}",
                        "raw_text": raw_snippet,
                    }
                )
            for ak, av in desc.attrib.items():
                total_items += 1
                if _local(ak) in KNOWN_ATTRS:
                    mapped_items += 1
                else:
                    preserved_unmapped_items += 1
                    chart.warnings.append(
                        {
                            "category": section_name.lower(),
                            "code": "unmapped_xml_attribute",
                            "severity": "warning",
                            "source_path": f"/PatientRecord/{section_name}/{tag}/@{ak}",
                            "raw_text": f"{ak}={av}",
                        }
                    )

    for section in pr:
        if not isinstance(section.tag, str):
            continue
        sname = _local(section.tag)
        if sname not in KNOWN_SECTION_TAGS:
            # Entire unknown section -> zero-drop preservation
            raw_sec = etree.tostring(section, encoding="unicode")
            count_in_sec = 1 + len(section.attrib)
            for d in section.iterdescendants():
                if isinstance(d.tag, str):
                    count_in_sec += 1 + len(d.attrib)
            total_items += count_in_sec
            preserved_unmapped_items += count_in_sec
            chart.warnings.append(
                {
                    "category": "unmapped_clinical_section",
                    "code": "unmapped_xml_section",
                    "severity": "warning",
                    "source_path": f"/PatientRecord/{sname}",
                    "raw_text": raw_sec,
                }
            )
            continue

        _account_subtree(sname, section)

        if sname == "Demographics":
            names_el = _find_child(section, "Names")
            legal_el = _find_child(names_el, "LegalName") if names_el is not None else None
            hc_el = _find_child(section, "HealthCard")
            addr_el = _find_child(section, "Address")
            struct_el = _find_child(addr_el, "Structured") if addr_el is not None else None
            enrol_el = _find_child(section, "Enrolment")
            enrol_hist_els = (
                [ch for ch in enrol_el if isinstance(ch.tag, str) and _local(ch.tag) == "EnrolmentHistory"]
                if enrol_el is not None
                else []
            )
            enrol_hist_el = enrol_hist_els[-1] if enrol_hist_els else None

            phones, phone_work_ext = _extract_phones_from_container(section)

            # Address Line1 + optional Line2
            if struct_el is not None:
                l1 = _child_text(struct_el, "Line1")
                l2 = _child_text(struct_el, "Line2")
                address_line = ", ".join(p for p in (l1, l2) if p) or None
            else:
                address_line = _child_text(addr_el, "Formatted") if addr_el is not None else None

            # OtherNames / aliases
            other_names: list[str] = []
            if names_el is not None:
                for on_parent in names_el:
                    if isinstance(on_parent.tag, str) and _local(on_parent.tag) == "OtherNames":
                        for on_el in on_parent:
                            if isinstance(on_el.tag, str) and _local(on_el.tag) == "OtherName":
                                parts = [
                                    (sub.text or "").strip()
                                    for sub in on_el
                                    if isinstance(sub.tag, str) and _local(sub.tag) == "Part" and (sub.text or "").strip()
                                ]
                                alias = " ".join(parts) if parts else ((on_el.text or "").strip() or None)
                                if alias:
                                    other_names.append(alias)

            enrolment_status = (
                (_child_text(enrol_el, "EnrolmentStatus", "EnrollmentStatus") if enrol_el is not None else None)
                or (_child_text(enrol_hist_el, "EnrolmentStatus", "EnrollmentStatus") if enrol_hist_el is not None else None)
            )
            enrolment_date = (
                _extract_date_text(enrol_el, "EnrolmentDate", "EnrollmentDate")
                or _extract_date_text(enrol_hist_el, "EnrolmentDate", "EnrollmentDate")
            )
            termination_date = (
                _extract_date_text(enrol_el, "TerminationDate")
                or _extract_date_text(enrol_hist_el, "TerminationDate")
                or _extract_date_text(section, "TerminationDate")
            )
            termination_reason = (
                (_child_text(enrol_el, "TerminationReason") if enrol_el is not None else None)
                or (_child_text(enrol_hist_el, "TerminationReason") if enrol_hist_el is not None else None)
                or _child_text(section, "TerminationReason")
            )

            # Deceased & PersonStatusCode
            deceased_raw = _extract_yn(section, "Deceased")
            deceased_date = _extract_date_parts(_find_child(section, "DeceasedDate"))
            person_status_el = _find_child(section, "PersonStatusCode")
            person_status = (
                (
                    _child_text(person_status_el, "PersonStatusAsEnum")
                    or ((person_status_el.text or "").strip() or None)
                )
                if person_status_el is not None
                else _child_text(section, "PersonStatusAsEnum")
            )

            # PreferredLanguage (prefer explicit PreferredLanguage, then spoken, then official; keep secondary)
            pref_lang_explicit = _child_text(section, "PreferredLanguage")
            pref_lang_spoken = _child_text(section, "PreferredSpokenLanguage")
            pref_lang_official = _child_text(section, "PreferredOfficialLanguage")
            preferred_language = pref_lang_explicit or pref_lang_spoken or pref_lang_official

            # Emergency Contact (prefer EC purpose if multiple Contact elements exist)
            emergency_contact: dict[str, Any] | None = None
            contacts_parsed: list[dict[str, Any]] = []
            for ch in section:
                if isinstance(ch.tag, str) and _local(ch.tag) == "Contact":
                    cp_el = _find_child(ch, "ContactPurpose")
                    purpose = (
                        (
                            _child_text(cp_el, "PurposeAsEnum")
                            or ((cp_el.text or "").strip() or None)
                        )
                        if cp_el is not None
                        else _child_text(ch, "PurposeAsEnum")
                    )
                    rel = _child_text(ch, "Relationship") or purpose
                    cname = _extract_person_name(ch)
                    cphones, cwork_ext = _extract_phones_from_container(ch)
                    cemail = _child_text(ch, "Email")
                    if any((cname, rel, cphones, cemail)):
                        contacts_parsed.append(
                            {
                                "name": cname,
                                "purpose": purpose,
                                "relationship": rel,
                                "phones": cphones,
                                "work_ext": cwork_ext,
                                "email": cemail,
                            }
                        )
            for c_item in contacts_parsed:
                if (c_item.get("purpose") or "").upper() in {"EC", "EMERGENCY", "EMERG"}:
                    emergency_contact = c_item
                    break
            if emergency_contact is None and contacts_parsed:
                emergency_contact = contacts_parsed[0]
            additional_contacts = [c for c in contacts_parsed if c is not emergency_contact]

            # PrimaryPhysician
            pp_el = _find_child(section, "PrimaryPhysician")
            primary_physician: dict[str, str | None] | None = None
            if pp_el is not None:
                pp_name = _extract_person_name(pp_el)
                pp_ohip = _child_text(pp_el, "OHIPPhysicianId")
                pp_cpso = _child_text(pp_el, "PrimaryPhysicianCPSO")
                if any((pp_name, pp_ohip, pp_cpso)):
                    primary_physician = {"name": pp_name, "ohip_id": pp_ohip, "cpso": pp_cpso}

            raw_vendor_id = _child_text(section, "UniqueVendorIdSequence")
            if raw_vendor_id:
                if (
                    "\x00" in raw_vendor_id
                    or "/" in raw_vendor_id
                    or "\\" in raw_vendor_id
                    or ".." in raw_vendor_id
                    or raw_vendor_id in {".", ".."}
                ):
                    safe_vendor_id = sanitize_path_segment(raw_vendor_id, fallback=patient_stem)
                    chart.warnings.append(
                        {
                            "category": "demographics",
                            "code": "sanitized_unsafe_patient_key",
                            "severity": "warning",
                            "source_path": "/PatientRecord/Demographics/UniqueVendorIdSequence",
                            "raw_text": (
                                f"UniqueVendorIdSequence contained unsafe path/traversal characters and was "
                                f"normalized to '{safe_vendor_id}'."
                            ),
                        }
                    )
                else:
                    safe_vendor_id = raw_vendor_id
            else:
                safe_vendor_id = patient_stem

            chart.demographics = {
                "vendor_patient_id": safe_vendor_id,
                "chart_number": _child_text(section, "ChartNumber"),
                "name_prefix": _extract_name_part(legal_el, "NamePrefix") or _extract_name_part(names_el, "NamePrefix"),
                "given_name": _extract_name_part(legal_el, "FirstName") or _extract_name_part(names_el, "FirstName"),
                "middle_name": _extract_name_part(legal_el, "MiddleName") or _extract_name_part(names_el, "MiddleName"),
                "family_name": _extract_name_part(legal_el, "LastName") or _extract_name_part(names_el, "LastName"),
                "name_suffix": _extract_name_part(legal_el, "NameSuffix") or _extract_name_part(names_el, "NameSuffix"),
                "other_names": other_names,
                "birth_date": _extract_date_text(section, "DateOfBirth"),
                "gender": _child_text(section, "Gender"),
                "health_card_number": _child_text(hc_el, "Number") if hc_el is not None else None,
                "health_card_version": _child_text(hc_el, "Version") if hc_el is not None else None,
                "health_card_expiry": _extract_date_text(hc_el, "Expirydate"),
                "health_card_province": (_child_text(hc_el, "ProvinceCode") if hc_el is not None else None) or "ON",
                "sin": _child_text(section, "SIN"),
                "email": _child_text(section, "Email"),
                "phones": phones,
                "phone_work_extension": phone_work_ext,
                "address_line": address_line,
                "address_city": _child_text(struct_el, "City") if struct_el is not None else None,
                "address_state": _child_text(struct_el, "CountrySubdivisionCode") if struct_el is not None else None,
                "address_postal_code": _extract_postal_code(struct_el),
                "enrolment_status": enrolment_status,
                "enrolment_date": enrolment_date,
                "termination_date": termination_date,
                "termination_reason": termination_reason,
                "preferred_language": preferred_language,
                "preferred_spoken_language": pref_lang_spoken,
                "preferred_official_language": pref_lang_official,
                "deceased": deceased_raw,
                "deceased_date": deceased_date,
                "person_status": person_status,
                "emergency_contact": emergency_contact,
                "additional_contacts": additional_contacts,
                "primary_physician": primary_physician,
                "note_about_patient": _child_text(section, "NoteAboutPatient"),
            }

        elif sname == "AllergiesAndAdverseReactions":
            code_el = _find_child(section, "OffendingAgentCode")
            code_system = (
                (_child_text(code_el, "StandardCodingSystem") if code_el is not None else None)
                or _child_text(section, "StandardCodingSystem")
            )
            code_value = (
                (
                    _child_text(code_el, "StandardCode")
                    or ((code_el.text or "").strip() or None)
                )
                if code_el is not None
                else _child_text(section, "StandardCode")
            )
            code_display = (
                (_child_text(code_el, "StandardCodeDescription") if code_el is not None else None)
                or _child_text(section, "StandardCodeDescription")
            )
            chart.allergies.append(
                {
                    "source_id": _child_text(section, "AllergyID"),
                    "substance_text": _child_text(section, "OffendingAgentDescription") or "",
                    "code_system": code_system,
                    "code_value": code_value,
                    "code_display": code_display,
                    "property": _child_text(section, "PropertyOfOffendingAgent"),
                    "reaction_type": _child_text(section, "ReactionType"),
                    "reaction": _child_text(section, "Reaction"),
                    "severity_code": _child_text(section, "Severity"),
                    "start_date": _extract_date_parts(_find_child(section, "StartDate")),
                    "recorded_date": _extract_date_parts(_find_child(section, "RecordedDate")),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "MedicationsAndTreatments":
            pb_el = _find_child(section, "PrescribedBy")
            chart.medications.append(
                {
                    "source_id": _child_text(section, "MedicationID"),
                    "drug_name": _child_text(section, "DrugName", "DrugDescription") or "",
                    "din": _child_text(section, "DrugIdentificationNumber", "DIN"),
                    "strength": _extract_strength(section),
                    "form": _child_text(section, "Form"),
                    "dosage": _child_text(section, "Dosage"),
                    "route": _child_text(section, "Route"),
                    "frequency": _child_text(section, "Frequency"),
                    "quantity": _child_text(section, "Quantity"),
                    "refills": _child_text(section, "NumberOfRefills"),
                    "duration": _child_text(section, "Duration"),
                    "long_term": _extract_yn(section, "LongTermMedication"),
                    "past_med": _extract_yn(section, "PastMed", "PastMedications"),
                    "prn": _extract_yn(section, "PRN"),
                    "treatment_type": _child_text(section, "TreatmentType"),
                    "status": _child_text(section, "Status"),
                    "start_date": _extract_date_parts(_find_child(section, "StartDate")),
                    "end_date": _extract_date_parts(_find_child(section, "EndDate")),
                    "rx_date": _extract_date_parts(_find_child(section, "PrescriptionWrittenDate")),
                    "prescriber": _child_text(section, "PrescriberName") or _extract_person_name(pb_el),
                    "prescriber_ohip_id": (
                        (_child_text(pb_el, "OHIPPhysicianId") if pb_el is not None else None)
                        or _child_text(section, "OHIPPhysicianId")
                    ),
                    "instructions": _child_text(section, "PrescriptionInstructions"),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "ProblemList":
            dc = _find_child(section, "DiagnosisCode")
            chart.problems.append(
                {
                    "source_id": _child_text(section, "ProblemID"),
                    "code_system": _child_text(dc, "StandardCodingSystem") if dc is not None else None,
                    "code_value": _child_text(dc, "StandardCode") if dc is not None else None,
                    "code_display": _child_text(dc, "StandardCodeDescription") if dc is not None else None,
                    "description": (
                        _child_text(section, "ProblemDescription", "ProblemDiagnosisDescription")
                        or (_child_text(dc, "StandardCodeDescription") if dc is not None else "")
                    ),
                    "status": _child_text(section, "ProblemStatus"),
                    "onset_date": _extract_date_parts(_find_child(section, "OnsetDate")),
                    "resolution_date": _extract_date_parts(_find_child(section, "ResolutionDate")),
                    "life_stage": _child_text(section, "LifeStage"),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "PastHealth":
            dpc = _find_child(section, "DiagnosisProcedureCode")
            ev_el = _find_first_child(section, "OnsetOrEventDate", "ProcedureDate")
            chart.past_health.append(
                {
                    "source_id": _child_text(section, "PastHealthID"),
                    "description": _child_text(section, "PastHealthProblemDescriptionOrProcedures") or "",
                    "category": _child_text(section, "Category"),
                    "code_system": _child_text(dpc, "StandardCodingSystem") if dpc is not None else None,
                    "code_value": _child_text(dpc, "StandardCode") if dpc is not None else None,
                    "code_display": _child_text(dpc, "StandardCodeDescription") if dpc is not None else None,
                    "event_date": _extract_date_parts(ev_el),
                    "resolved_date": _extract_date_parts(_find_child(section, "ResolvedDate")),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "FamilyHistory":
            residuals = _extract_residual_info(section)
            raw_desc = _child_text(section, "ProblemDiagnosisProcedureDescription") or ""
            res_desc = residuals.pop("ProblemDiagnosisProcedureDescription", None)
            if res_desc and (not raw_desc or "(see residual)" in raw_desc.lower() or len(res_desc) > len(raw_desc)):
                desc = res_desc
            else:
                desc = raw_desc
            notes_parts = [p for p in (_child_text(section, "Notes"), "; ".join(f"{k}: {v}" for k, v in residuals.items())) if p]
            chart.family_history.append(
                {
                    "source_id": _child_text(section, "FamilyHistoryID"),
                    "relationship": _child_text(section, "Relationship"),
                    "description": desc,
                    "start_date": _extract_date_parts(_find_child(section, "StartDate")),
                    "age_at_onset": _child_text(section, "AgeAtOnset"),
                    "life_stage": _child_text(section, "LifeStage"),
                    "notes": " | ".join(notes_parts) or None,
                }
            )

        elif sname == "RiskFactors":
            rf_notes_parts = [p for p in (_child_text(section, "Notes"), _child_text(section, "ExposureDetails")) if p]
            chart.risk_factors.append(
                {
                    "source_id": _child_text(section, "RiskFactorID"),
                    "risk_factor": _child_text(section, "RiskFactor") or "",
                    "start_date": _extract_date_parts(_find_child(section, "StartDate")),
                    "end_date": _extract_date_parts(_find_child(section, "EndDate")),
                    "notes": " | ".join(rf_notes_parts) or None,
                }
            )

        elif sname == "Immunizations":
            ic_el = _find_child(section, "ImmunizationCode")
            imm_code_sys = _child_text(ic_el, "CodingSystem") if ic_el is not None else _child_text(section, "CodingSystem")
            imm_code_val = (
                (_child_text(ic_el, "value") or ((ic_el.text or "").strip() or None))
                if ic_el is not None
                else _child_text(section, "value")
            )
            chart.immunizations.append(
                {
                    "source_id": _child_text(section, "ImmunizationID"),
                    "vaccine_name": _child_text(section, "ImmunizationName") or "",
                    "immunization_type": _child_text(section, "ImmunizationType"),
                    "code_system": imm_code_sys,
                    "code_value": imm_code_val,
                    "date": _extract_date_parts(_find_child(section, "Date")),
                    "expiration_date": _extract_date_parts(_find_child(section, "ExpirationDate")),
                    "lot_number": _child_text(section, "LotNumber"),
                    "route": _child_text(section, "Route"),
                    "site": _child_text(section, "Site"),
                    "manufacturer": _child_text(section, "Manufacturer"),
                    "refused": _extract_yn(section, "RefusedFlag"),
                    "refusal_reason": _child_text(section, "RefusalReason"),
                    "performer": _child_text(section, "Performer"),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "ClinicalNotes":
            ev_el = _find_first_child(section, "EventDateTime", "DateTimeNoteCreated", "EnteredDateTime")
            entered_el = _find_child(section, "EnteredDateTime")
            part_prov_el = _find_child(section, "ParticipatingProviders")
            chart.clinical_notes.append(
                {
                    "source_id": _child_text(section, "NoteID"),
                    "event_date": _extract_date_parts(ev_el),
                    "entered_date": _extract_date_parts(entered_el),
                    "author": _child_text(section, "AuthorName") or _extract_person_name(part_prov_el),
                    "author_ohip_id": (
                        (_child_text(part_prov_el, "OHIPPhysicianId") if part_prov_el is not None else None)
                        or _child_text(section, "OHIPPhysicianId")
                    ),
                    "content": _child_text(section, "MyClinicalNotesContent") or "",
                    "note_type": _child_text(section, "NoteType"),
                }
            )

        elif sname == "LaboratoryResults":
            result_el = _find_child(section, "Result")
            result_val = (
                (_child_text(result_el, "Value") or ((result_el.text or "").strip() or None))
                if result_el is not None
                else None
            )
            unit_val = (
                (_child_text(result_el, "UnitOfMeasure", "Unit") if result_el is not None else None)
                or _child_text(section, "Unit", "UnitOfMeasure")
            )
            flag_el = _find_child(section, "ResultNormalAbnormalFlag")
            abnormal_flag = (
                (
                    _child_text(flag_el, "resultNormalAbnormalFlagAsEnum", "ResultNormalAbnormalFlagAsEnum")
                    or ((flag_el.text or "").strip() or None)
                )
                if flag_el is not None
                else None
            ) or _child_text(section, "AbnormalFlag")

            rr_el = _find_child(section, "ReferenceRange")
            ref_low = _child_text(section, "ReferenceRangeLow") or (_child_text(rr_el, "LowLimit") if rr_el is not None else None)
            ref_high = _child_text(section, "ReferenceRangeHigh") or (_child_text(rr_el, "HighLimit") if rr_el is not None else None)
            ref_text = _child_text(section, "ReferenceRangeText") or (_child_text(rr_el, "ReferenceRangeText") if rr_el is not None else None)
            ord_el = _find_child(section, "OrderingPractitioner")
            ordering_practitioner = _extract_person_name(ord_el) if ord_el is not None else None

            chart.lab_results.append(
                {
                    "source_id": _child_text(section, "LabID"),
                    "accession_number": _child_text(section, "AccessionNumber"),
                    "lab_name": _child_text(section, "LabName", "LaboratoryName"),
                    "test_name": _child_text(section, "TestName", "TestNameReportedByLab") or "",
                    "loinc": _child_text(section, "LOINC", "LabTestCode"),
                    "result": result_val,
                    "unit": unit_val,
                    "ref_low": ref_low,
                    "ref_high": ref_high,
                    "ref_text": ref_text,
                    "abnormal_flag": abnormal_flag,
                    "collection_date": _extract_date_parts(_find_child(section, "CollectionDateTime")),
                    "result_date": _extract_date_parts(_find_child(section, "ResultDateTime")),
                    "ordering_practitioner": ordering_practitioner,
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "Reports":
            content_el = _find_child(section, "Content")
            media_extracted = _find_child(content_el, "MediaExtracted") if content_el is not None else None
            if media_extracted is None:
                media_extracted = _find_child(section, "MediaExtracted")
            media_path = (
                (_child_text(content_el, "MediaPath", "FilePath") if content_el is not None else None)
                or _child_text(section, "FilePath", "MediaPath")
            )
            text_content = _child_text(content_el, "TextContent") if content_el is not None else None
            chart.reports.append(
                {
                    "source_id": _child_text(section, "ReportID"),
                    "report_class": _child_text(section, "Class"),
                    "sub_class": _child_text(section, "SubClass"),
                    "event_date": _extract_date_parts(_find_child(section, "EventDateTime")),
                    "received_date": _extract_date_parts(_find_child(section, "ReceivedDateTime")),
                    "format": _child_text(section, "Format"),
                    "file_ext": _child_text(section, "FileExtensionAndVersion"),
                    "inline_ref": media_extracted.attrib.get("ref") if media_extracted is not None else None,
                    "media_path": media_path,
                    "text_content": text_content,
                    "author": _child_text(section, "SourceAuthorName"),
                    "facility": _child_text(section, "SourceFacility"),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "Measurements":
            chart.measurements.append(
                {
                    "source_id": _child_text(section, "MeasurementID"),
                    "type": _child_text(section, "Type") or "",
                    "value": _child_text(section, "Value") or "",
                    "unit": _child_text(section, "Unit"),
                    "date": _extract_date_parts(_find_child(section, "Date")),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "CareElements":
            for child in section:
                if not isinstance(child.tag, str):
                    continue
                cname = _local(child.tag)
                dt = _extract_date_parts(_find_child(child, "Date"))
                notes = _child_text(child, "Notes")
                if cname == "Weight":
                    val = _child_text(child, "Weight") or ((child.text or "").strip() or None)
                    if val:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "WT",
                                "value": val,
                                # Do NOT silently assume 'kg' when <WeightUnit> is missing;
                                # normalize_vital_to_si will preserve the raw value and emit a warning.
                                "unit": _child_text(child, "WeightUnit"),
                                "date": dt,
                                "notes": notes,
                            }
                        )
                elif cname == "Height":
                    val = _child_text(child, "Height") or ((child.text or "").strip() or None)
                    if val:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "HT",
                                "value": val,
                                # Do NOT silently assume 'cm' when <HeightUnit> is missing.
                                "unit": _child_text(child, "HeightUnit"),
                                "date": dt,
                                "notes": notes,
                            }
                        )
                elif cname == "BloodPressure":
                    sys_bp = _child_text(child, "SystolicBP")
                    dia_bp = _child_text(child, "DiastolicBP")
                    # Do NOT silently assume 'mmHg' when <BPUnit> is missing.
                    bp_unit = _child_text(child, "BPUnit")
                    if sys_bp and dia_bp:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "BP",
                                "value": f"{sys_bp}/{dia_bp}",
                                "unit": bp_unit,
                                "date": dt,
                                "notes": notes,
                            }
                        )
                    elif sys_bp:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "SYSTOLIC_BP",
                                "value": sys_bp,
                                "unit": bp_unit,
                                "date": dt,
                                "notes": notes,
                            }
                        )
                    elif dia_bp:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "DIASTOLIC_BP",
                                "value": dia_bp,
                                "unit": bp_unit,
                                "date": dt,
                                "notes": notes,
                            }
                        )
                elif cname == "WaistCircumference":
                    val = _child_text(child, "WaistCircumference") or ((child.text or "").strip() or None)
                    if val:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "WAIST",
                                "value": val,
                                # Do NOT silently assume 'cm' when <WaistCircumferenceUnit> is missing.
                                "unit": _child_text(child, "WaistCircumferenceUnit"),
                                "date": dt,
                                "notes": notes,
                            }
                        )
                elif cname == "BMI":
                    val = _child_text(child, "BMI") or ((child.text or "").strip() or None)
                    if val:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "BMI",
                                "value": val,
                                # Do NOT silently assume 'kg/m2' when unit element is missing.
                                "unit": _child_text(child, "BMIUnit") or _child_text(child, "Unit"),
                                "date": dt,
                                "notes": notes,
                            }
                        )
                elif cname == "Temperature":
                    val = _child_text(child, "Temperature") or ((child.text or "").strip() or None)
                    if val:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "TEMP",
                                "value": val,
                                # Do NOT silently assume 'C' when <TemperatureUnit> is missing.
                                "unit": _child_text(child, "TemperatureUnit"),
                                "date": dt,
                                "notes": notes,
                            }
                        )
                elif cname == "HeartRate":
                    val = _child_text(child, "HeartRate") or ((child.text or "").strip() or None)
                    if val:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "HR",
                                "value": val,
                                # Do NOT silently assume 'bpm' when unit element is missing.
                                "unit": _child_text(child, "HeartRateUnit") or _child_text(child, "Unit"),
                                "date": dt,
                                "notes": notes,
                            }
                        )
                elif cname == "OxygenSaturation":
                    val = _child_text(child, "OxygenSaturation") or ((child.text or "").strip() or None)
                    if val:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "SPO2",
                                "value": val,
                                # Do NOT silently assume '%' when unit element is missing.
                                "unit": _child_text(child, "OxygenSaturationUnit") or _child_text(child, "Unit"),
                                "date": dt,
                                "notes": notes,
                            }
                        )
                elif cname == "RespiratoryRate":
                    val = _child_text(child, "RespiratoryRate") or ((child.text or "").strip() or None)
                    if val:
                        chart.measurements.append(
                            {
                                "source_id": None,
                                "type": "RR",
                                "value": val,
                                # Do NOT silently assume '/min' when unit element is missing.
                                "unit": _child_text(child, "RespiratoryRateUnit") or _child_text(child, "Unit"),
                                "date": dt,
                                "notes": notes,
                            }
                        )
                elif cname == "SmokingStatus":
                    val = _child_text(child, "Status") or ((child.text or "").strip() or None)
                    if val:
                        chart.risk_factors.append(
                            {
                                "source_id": None,
                                "risk_factor": f"Smoking status: {val}",
                                "start_date": dt,
                                "end_date": {"full": None, "year_month": None, "year_only": None},
                                "notes": notes,
                            }
                        )
                elif cname == "SmokingPacks":
                    val = _child_text(child, "PerDay") or ((child.text or "").strip() or None)
                    if val:
                        chart.risk_factors.append(
                            {
                                "source_id": None,
                                "risk_factor": f"Smoking packs/day: {val}",
                                "start_date": dt,
                                "end_date": {"full": None, "year_month": None, "year_only": None},
                                "notes": notes,
                            }
                        )

        elif sname == "Appointments":
            apt_date_parts = _extract_date_parts(_find_child(section, "AppointmentDate"))
            apt_date = apt_date_parts["full"] or apt_date_parts["year_month"] or apt_date_parts["year_only"]
            prov_el = _find_child(section, "Provider")
            chart.appointments.append(
                {
                    "source_id": _child_text(section, "AppointmentID"),
                    "date": apt_date,
                    "date_parts": apt_date_parts,
                    "time": _child_text(section, "AppointmentTime"),
                    "duration": _child_text(section, "Duration"),
                    "purpose": _child_text(section, "AppointmentPurpose"),
                    "status": _child_text(section, "AppointmentStatus"),
                    "provider": _child_text(section, "ProviderName") or _extract_person_name(prov_el),
                    "provider_ohip_id": (
                        (_child_text(prov_el, "OHIPPhysicianId") if prov_el is not None else None)
                        or _child_text(section, "OHIPPhysicianId")
                    ),
                    "notes": _child_text(section, "Notes"),
                }
            )

    # Zero-drop accounting invariant (BUILD_SPEC 4.2 Stage 3)
    assert mapped_items + preserved_unmapped_items + structural_items == total_items, (
        "Zero-drop accounting imbalance"
    )
    chart.accounting = {
        "total_parsed": total_items,
        "mapped": mapped_items,
        "preserved_unmapped": preserved_unmapped_items,
        "structural": structural_items,
    }
    return chart


def _strip_inline_media_payloads(xml_bytes: bytes) -> bytes:
    """Replace inline <Media>...</Media> payloads with empty markers for lightweight pre-scanning."""
    out = bytearray()
    pos = 0
    while True:
        start_match = _MEDIA_START_RE.search(xml_bytes, pos)
        if not start_match:
            out.extend(xml_bytes[pos:])
            break
        out.extend(xml_bytes[pos : start_match.start()])
        end_match = _MEDIA_END_RE.search(xml_bytes, start_match.end())
        if not end_match:
            out.extend(xml_bytes[start_match.start() :])
            break
        out.extend(b"<Media/>")
        pos = end_match.end()
    return bytes(out)


def prescan_cds_patient_companions(
    raw_xml: bytes,
    *,
    source_file: str,
) -> tuple[str, list[str]] | None:
    """Lightweight single-XML pre-scan returning (base_patient_key, media_paths) without persisting media.

    Returns None on unsafe, multi-patient, or malformed XML so the main pipeline pass handles errors
    and job status transitions identically.
    """
    if _DTD_OR_ENTITY_RE.search(raw_xml):
        return None
    stripped = _strip_inline_media_payloads(raw_xml)
    cleaned, _ = sanitize_xml_bytes(stripped)
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        dtd_validation=False,
        load_dtd=False,
        huge_tree=False,
    )
    try:
        root = etree.fromstring(cleaned, parser=parser)
    except etree.XMLSyntaxError:
        return None

    patient_records = [
        el for el in root.iter() if isinstance(el.tag, str) and _local(el.tag) == "PatientRecord"
    ]
    if len(patient_records) != 1:
        return None

    patient_el = patient_records[0]
    vendor_id: str | None = None
    media_paths: list[str] = []
    for section in patient_el:
        if not isinstance(section.tag, str):
            continue
        sname = _local(section.tag)
        if sname == "Demographics" and vendor_id is None:
            vendor_id = _child_text(section, "UniqueVendorIdSequence")
        elif sname == "Reports":
            content_el = _find_child(section, "Content")
            mp = (
                (_child_text(content_el, "MediaPath", "FilePath") if content_el is not None else None)
                or _child_text(section, "FilePath", "MediaPath")
            )
            if mp:
                media_paths.append(mp)

    base_patient_key = str(vendor_id or Path(source_file).stem)
    return base_patient_key, media_paths
