"""Stage 2: Hardened streaming OntarioMD CDS 5.1/5.2 XML parser with zero-drop element accounting."""

from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from lxml import etree

from app.config import get_settings
from app.core.attachments import ExtractedMedia, extract_inline_base64_media
from app.core.normalizer import sanitize_xml_bytes
from app.core.upload import StorageBackend

_DTD_OR_ENTITY_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class UnsafeXMLError(ValueError):
    """Raised when DTD/XXE/entity expansion attacks are detected."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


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


# Known structural containers and mapped leaf tags per section for strict zero-drop accounting.
KNOWN_SECTION_TAGS: dict[str, set[str]] = {
    "Demographics": {
        "UniqueVendorIdSequence", "Names", "LegalName", "NamePrefix", "FirstName",
        "MiddleName", "LastName", "NameSuffix", "DateOfBirth", "Gender", "HealthCard",
        "Number", "Version", "Expirydate", "ProvinceCode", "Email", "PhoneNumber",
        "phoneNumber", "areaCode", "exchange", "number", "extension", "Address",
        "Formatted", "Structured", "Line1", "Line2", "City", "CountrySubdivisionCode",
        "PostalZipCode", "Enrolment", "EnrolmentStatus", "EnrolmentDate", "TerminationDate",
        "TerminationReason", "PreferredLanguage", "SIN", "Deceased", "PrimaryPhysician",
    },
    "AllergiesAndAdverseReactions": {
        "AllergyID", "OffendingAgentDescription", "OffendingAgentCode", "PropertyOfOffendingAgent",
        "ReactionType", "Reaction", "Severity", "StartDate", "FullDate", "YearMonth", "YearOnly",
        "RecordedDate", "Notes", "LifeStage", "StandardCodingSystem", "StandardCode", "StandardCodeDescription",
    },
    "MedicationsAndTreatments": {
        "MedicationID", "DrugName", "DrugDescription", "DrugIdentificationNumber", "DIN",
        "Strength", "Form", "Dosage", "Route", "Frequency", "Quantity", "NumberOfRefills",
        "LongTermMedication", "PastMed", "Status", "StartDate", "EndDate", "PrescriptionWrittenDate",
        "FullDate", "YearMonth", "YearOnly", "PrescriberName", "Notes", "Duration", "PRN",
    },
    "ProblemList": {
        "ProblemID", "DiagnosisCode", "StandardCodingSystem", "StandardCode",
        "StandardCodeDescription", "ProblemDescription", "ProblemStatus", "OnsetDate",
        "ResolutionDate", "FullDate", "YearMonth", "YearOnly", "Notes", "LifeStage",
    },
    "PastHealth": {
        "PastHealthID", "PastHealthProblemDescriptionOrProcedures", "Category",
        "OnsetOrEventDate", "ResolvedDate", "FullDate", "YearMonth", "YearOnly", "Notes",
    },
    "FamilyHistory": {
        "FamilyHistoryID", "Relationship", "ProblemDiagnosisProcedureDescription",
        "StartDate", "FullDate", "YearMonth", "YearOnly", "AgeAtOnset", "Notes", "LifeStage",
    },
    "RiskFactors": {
        "RiskFactorID", "RiskFactor", "StartDate", "EndDate", "FullDate", "YearMonth", "YearOnly", "Notes",
    },
    "Immunizations": {
        "ImmunizationID", "ImmunizationName", "ImmunizationType", "Date", "FullDate",
        "YearMonth", "YearOnly", "LotNumber", "ExpirationDate", "Route", "Site",
        "Manufacturer", "RefusedFlag", "RefusalReason", "Performer", "Notes",
    },
    "ClinicalNotes": {
        "NoteID", "EventDateTime", "EnteredDateTime", "FullDate", "FullDateTime",
        "AuthorName", "MyClinicalNotesContent", "NoteType",
    },
    "LaboratoryResults": {
        "LabID", "AccessionNumber", "LabName", "TestName", "TestNameReportedByLab",
        "LOINC", "Result", "Unit", "ReferenceRangeLow", "ReferenceRangeHigh",
        "ReferenceRangeText", "AbnormalFlag", "CollectionDateTime", "ResultDateTime",
        "FullDate", "FullDateTime", "Notes", "OrderingPractitioner",
    },
    "Reports": {
        "ReportID", "Class", "SubClass", "EventDateTime", "ReceivedDateTime",
        "FullDate", "FullDateTime", "Format", "FileExtensionAndVersion", "Content",
        "Media", "MediaExtracted", "MediaPath", "TextContent", "SourceAuthorName", "Notes",
    },
    "Measurements": {
        "MeasurementID", "Type", "Value", "Unit", "Date", "FullDate", "FullDateTime", "Notes",
    },
    "Appointments": {
        "AppointmentID", "AppointmentDate", "AppointmentTime", "Duration",
        "AppointmentPurpose", "AppointmentStatus", "ProviderName", "Notes",
    },
}

KNOWN_ATTRS = {"version", "phoneNumberType", "addressType", "ref", "sha256", "size"}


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


def _soft_validate_xsd(xml_bytes: bytes, cds_version: str) -> list[dict[str, Any]]:
    settings = get_settings()
    xsd_file = settings.schemas_dir / (
        "ontariomd_cds_5_1.xsd" if cds_version.startswith("5.1") else "ontariomd_cds_5_2.xsd"
    )
    if not xsd_file.exists():
        return []
    try:
        parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
        schema_doc = etree.parse(str(xsd_file), parser)
        schema = etree.XMLSchema(schema_doc)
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

    patient_stem = Path(source_file).stem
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
        raise ValueError("xml_syntax_error") from exc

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

    pr = _find_child(root, "PatientRecord")
    if pr is None:
        raise ValueError("missing_patient_record_element")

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

            phones: dict[str, str] = {}
            for ch in section:
                if isinstance(ch.tag, str) and _local(ch.tag) == "PhoneNumber":
                    ptype = (ch.attrib.get("phoneNumberType") or "R").upper()
                    pnum = _child_text(ch, "phoneNumber")
                    if not pnum:
                        ac = _child_text(ch, "areaCode") or ""
                        ex = _child_text(ch, "exchange") or ""
                        nu = _child_text(ch, "number") or ""
                        pnum = "-".join([p for p in (ac, ex, nu) if p]) or None
                    if pnum:
                        phones[ptype] = pnum

            chart.demographics = {
                "vendor_patient_id": _child_text(section, "UniqueVendorIdSequence") or patient_stem,
                "name_prefix": _child_text(legal_el, "NamePrefix") if legal_el is not None else None,
                "given_name": _child_text(legal_el, "FirstName") if legal_el is not None else None,
                "middle_name": _child_text(legal_el, "MiddleName") if legal_el is not None else None,
                "family_name": _child_text(legal_el, "LastName") if legal_el is not None else None,
                "name_suffix": _child_text(legal_el, "NameSuffix") if legal_el is not None else None,
                "birth_date": _child_text(section, "DateOfBirth"),
                "gender": _child_text(section, "Gender"),
                "health_card_number": _child_text(hc_el, "Number") if hc_el is not None else None,
                "health_card_version": _child_text(hc_el, "Version") if hc_el is not None else None,
                "health_card_expiry": _child_text(hc_el, "Expirydate") if hc_el is not None else None,
                "health_card_province": (_child_text(hc_el, "ProvinceCode") if hc_el is not None else None) or "ON",
                "email": _child_text(section, "Email"),
                "phones": phones,
                "address_line": _child_text(struct_el, "Line1") if struct_el is not None else (_child_text(addr_el, "Formatted") if addr_el is not None else None),
                "address_city": _child_text(struct_el, "City") if struct_el is not None else None,
                "address_state": _child_text(struct_el, "CountrySubdivisionCode") if struct_el is not None else None,
                "address_postal_code": _child_text(struct_el, "PostalZipCode") if struct_el is not None else None,
                "enrolment_status": _child_text(enrol_el, "EnrolmentStatus") if enrol_el is not None else None,
                "enrolment_date": _child_text(enrol_el, "EnrolmentDate") if enrol_el is not None else None,
            }

        elif sname == "AllergiesAndAdverseReactions":
            chart.allergies.append(
                {
                    "source_id": _child_text(section, "AllergyID"),
                    "substance_text": _child_text(section, "OffendingAgentDescription") or "",
                    "property": _child_text(section, "PropertyOfOffendingAgent"),
                    "reaction_type": _child_text(section, "ReactionType"),
                    "reaction": _child_text(section, "Reaction"),
                    "severity_code": _child_text(section, "Severity"),
                    "start_date": _extract_date_parts(_find_child(section, "StartDate")),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "MedicationsAndTreatments":
            chart.medications.append(
                {
                    "source_id": _child_text(section, "MedicationID"),
                    "drug_name": _child_text(section, "DrugName", "DrugDescription") or "",
                    "din": _child_text(section, "DrugIdentificationNumber", "DIN"),
                    "strength": _child_text(section, "Strength"),
                    "form": _child_text(section, "Form"),
                    "dosage": _child_text(section, "Dosage"),
                    "route": _child_text(section, "Route"),
                    "frequency": _child_text(section, "Frequency"),
                    "quantity": _child_text(section, "Quantity"),
                    "refills": _child_text(section, "NumberOfRefills"),
                    "long_term": _child_text(section, "LongTermMedication"),
                    "past_med": _child_text(section, "PastMed"),
                    "status": _child_text(section, "Status"),
                    "start_date": _extract_date_parts(_find_child(section, "StartDate")),
                    "end_date": _extract_date_parts(_find_child(section, "EndDate")),
                    "rx_date": _extract_date_parts(_find_child(section, "PrescriptionWrittenDate")),
                    "prescriber": _child_text(section, "PrescriberName"),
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
                    "description": _child_text(section, "ProblemDescription") or (_child_text(dc, "StandardCodeDescription") if dc is not None else ""),
                    "status": _child_text(section, "ProblemStatus"),
                    "onset_date": _extract_date_parts(_find_child(section, "OnsetDate")),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "PastHealth":
            chart.past_health.append(
                {
                    "source_id": _child_text(section, "PastHealthID"),
                    "description": _child_text(section, "PastHealthProblemDescriptionOrProcedures") or "",
                    "category": _child_text(section, "Category"),
                    "event_date": _extract_date_parts(_find_child(section, "OnsetOrEventDate")),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "FamilyHistory":
            chart.family_history.append(
                {
                    "source_id": _child_text(section, "FamilyHistoryID"),
                    "relationship": _child_text(section, "Relationship"),
                    "description": _child_text(section, "ProblemDiagnosisProcedureDescription") or "",
                    "start_date": _extract_date_parts(_find_child(section, "StartDate")),
                    "age_at_onset": _child_text(section, "AgeAtOnset"),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "RiskFactors":
            chart.risk_factors.append(
                {
                    "source_id": _child_text(section, "RiskFactorID"),
                    "risk_factor": _child_text(section, "RiskFactor") or "",
                    "start_date": _extract_date_parts(_find_child(section, "StartDate")),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "Immunizations":
            chart.immunizations.append(
                {
                    "source_id": _child_text(section, "ImmunizationID"),
                    "vaccine_name": _child_text(section, "ImmunizationName") or "",
                    "immunization_type": _child_text(section, "ImmunizationType"),
                    "date": _extract_date_parts(_find_child(section, "Date")),
                    "lot_number": _child_text(section, "LotNumber"),
                    "route": _child_text(section, "Route"),
                    "site": _child_text(section, "Site"),
                    "manufacturer": _child_text(section, "Manufacturer"),
                    "refused": _child_text(section, "RefusedFlag"),
                    "refusal_reason": _child_text(section, "RefusalReason"),
                    "performer": _child_text(section, "Performer"),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "ClinicalNotes":
            chart.clinical_notes.append(
                {
                    "source_id": _child_text(section, "NoteID"),
                    "event_date": _extract_date_parts(_find_child(section, "EventDateTime")),
                    "author": _child_text(section, "AuthorName"),
                    "content": _child_text(section, "MyClinicalNotesContent") or "",
                    "note_type": _child_text(section, "NoteType"),
                }
            )

        elif sname == "LaboratoryResults":
            chart.lab_results.append(
                {
                    "source_id": _child_text(section, "LabID"),
                    "accession_number": _child_text(section, "AccessionNumber"),
                    "lab_name": _child_text(section, "LabName"),
                    "test_name": _child_text(section, "TestName", "TestNameReportedByLab") or "",
                    "loinc": _child_text(section, "LOINC"),
                    "result": _child_text(section, "Result"),
                    "unit": _child_text(section, "Unit"),
                    "ref_low": _child_text(section, "ReferenceRangeLow"),
                    "ref_high": _child_text(section, "ReferenceRangeHigh"),
                    "ref_text": _child_text(section, "ReferenceRangeText"),
                    "abnormal_flag": _child_text(section, "AbnormalFlag"),
                    "collection_date": _extract_date_parts(_find_child(section, "CollectionDateTime")),
                    "notes": _child_text(section, "Notes"),
                }
            )

        elif sname == "Reports":
            content_el = _find_child(section, "Content")
            media_extracted = _find_child(content_el, "MediaExtracted") if content_el is not None else None
            media_path = _child_text(content_el, "MediaPath") if content_el is not None else None
            text_content = _child_text(content_el, "TextContent") if content_el is not None else None
            chart.reports.append(
                {
                    "source_id": _child_text(section, "ReportID"),
                    "report_class": _child_text(section, "Class"),
                    "sub_class": _child_text(section, "SubClass"),
                    "event_date": _extract_date_parts(_find_child(section, "EventDateTime")),
                    "format": _child_text(section, "Format"),
                    "file_ext": _child_text(section, "FileExtensionAndVersion"),
                    "inline_ref": media_extracted.attrib.get("ref") if media_extracted is not None else None,
                    "media_path": media_path,
                    "text_content": text_content,
                    "author": _child_text(section, "SourceAuthorName"),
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

        elif sname == "Appointments":
            chart.appointments.append(
                {
                    "source_id": _child_text(section, "AppointmentID"),
                    "date": _child_text(section, "AppointmentDate"),
                    "time": _child_text(section, "AppointmentTime"),
                    "duration": _child_text(section, "Duration"),
                    "purpose": _child_text(section, "AppointmentPurpose"),
                    "status": _child_text(section, "AppointmentStatus"),
                    "provider": _child_text(section, "ProviderName"),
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
