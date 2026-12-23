"""Stage 3: Deterministic CDS -> Northstar FHIR R4 mapper with clinical safety overrides."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from app.core.attachments import (
    convert_tiff_to_pdf,
    guess_content_type,
    normalize_file_extension,
    resolve_companion_file,
    validate_attachment_bytes,
)
from app.core.cds_parser import ParsedPatientChart
from app.core.encryption import FieldEncryptor
from app.core.normalizer import (
    is_nkda_text,
    localize_appointment_timestamp,
    normalize_allergy_severity,
    normalize_din,
    normalize_vital_to_si,
    parse_partial_date,
    to_ontario_utc_timestamp,
)
from app.core.upload import (
    StorageBackend,
    sanitize_blob_filename,
    sanitize_path_segment,
    validate_blob_path,
)
from app.config import get_settings


def _stable_hash(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _fallback_key(prefix: str, patient_key: str, *parts: Any) -> str:
    digest = hashlib.sha256("|".join(str(p or "") for p in parts).encode("utf-8")).hexdigest()[:16]
    return f"{prefix}:{patient_key}:{digest}"


def _display_id(prefix: str, source_system: str, record_key: str) -> str:
    digest = hashlib.sha256(f"{source_system}|{record_key}".encode("utf-8")).hexdigest()[:12].upper()
    return f"MIG-{prefix}-{digest}"


def _parse_float(val: str | None) -> float | None:
    if not val:
        return None
    try:
        return float(val.strip())
    except ValueError:
        return None


def _parse_int(val: str | None) -> int | None:
    if not val:
        return None
    try:
        return int(float(val.strip()))
    except ValueError:
        return None


def _parse_bool_flag(val: str | None) -> bool | None:
    if val is None:
        return None
    low = val.strip().lower()
    if low in {"y", "yes", "true", "1"}:
        return True
    if low in {"n", "no", "false", "0"}:
        return False
    return None


def _is_date_in_past(d, today: date) -> bool:
    if d is None:
        return False
    if d.full_date is not None:
        return d.full_date < today
    raw = (d.raw_text or "").strip()
    if d.precision == "month" and len(raw) >= 7:
        try:
            y, m = int(raw[:4]), int(raw[5:7])
            return (y, m) < (today.year, today.month)
        except ValueError:
            return False
    if d.precision == "year" and len(raw) >= 4:
        try:
            return int(raw[:4]) < today.year
        except ValueError:
            return False
    return False


def _is_date_future_or_today(d, today: date) -> bool:
    if d is None:
        return False
    if d.full_date is not None:
        return d.full_date >= today
    raw = (d.raw_text or "").strip()
    if d.precision == "month" and len(raw) >= 7:
        try:
            y, m = int(raw[:4]), int(raw[5:7])
            return (y, m) >= (today.year, today.month)
        except ValueError:
            return False
    if d.precision == "year" and len(raw) >= 4:
        try:
            return int(raw[:4]) >= today.year
        except ValueError:
            return False
    return False


def _attach_partial_date(fhir_obj: dict[str, Any], field_name: str, parsed_date) -> None:
    """Preserve partial date precision in fhir_resource without fabricating a day or current timestamp."""
    if parsed_date is not None and parsed_date.full_date is None and parsed_date.raw_text:
        fhir_obj[f"{field_name}Partial"] = parsed_date.raw_text
        fhir_obj[f"{field_name}Precision"] = parsed_date.precision


@dataclass
class StagedRecord:
    target_table: str
    source_system: str
    source_record_key: str
    source_content_hash: str
    row: dict[str, Any]
    blob_staging_path: str | None = None
    blob_target_path: str | None = None
    blob_content_type: str | None = None
    blob_sha256: str | None = None
    warnings: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class MappedPatientBundle:
    patient_key: str
    patient_uuid: str
    records: list[StagedRecord] = field(default_factory=list)
    warnings: list[dict[str, Any]] = field(default_factory=list)
    referenced_companions: set[str] = field(default_factory=set)
    risk_score: int = 0
    risk_reasons: list[str] = field(default_factory=list)


def map_patient_chart(
    chart: ParsedPatientChart,
    *,
    job_id: str,
    source_system: str,
    encryptor: FieldEncryptor,
    storage: StorageBackend,
    zip_member_index: dict[str, str],
    companion_loader,
    existing_patient_id: str | None = None,
    patient_key_override: str | None = None,
    claimed_companions: dict[str, str] | None = None,
    conflicted_companions: set[str] | frozenset[str] | None = None,
    other_patient_ids: set[str] | frozenset[str] | None = None,
) -> MappedPatientBundle:
    """Deterministically map a ParsedPatientChart to Northstar FHIR R4 rows with strict safety overrides."""
    settings = get_settings()
    demo = chart.demographics
    patient_key = str(patient_key_override or demo.get("vendor_patient_id") or Path(chart.source_file).stem)
    safe_patient_key = sanitize_path_segment(patient_key, fallback="patient")
    patient_uuid = existing_patient_id or str(
        uuid.uuid5(uuid.NAMESPACE_URL, f"northstar:migration:{source_system}:patient:{patient_key}")
    )

    bundle = MappedPatientBundle(patient_key=patient_key, patient_uuid=patient_uuid)
    bundle.warnings.extend(chart.warnings)

    # 1. Demographics -> fhir_patients
    phones = demo.get("phones") or {}
    primary_phone = phones.get("C") or phones.get("R") or phones.get("W")
    hin_raw = demo.get("health_card_number")
    sin_raw = (demo.get("sin") or "").strip()[:20] or None
    email_raw = (demo.get("email") or "").strip() or None  # Unique constraint: missing email -> NULL

    birth_date_str = demo.get("birth_date")
    if birth_date_str:
        try:
            dob_year = int(birth_date_str[:4])
            if 2026 - dob_year < 18:
                bundle.risk_score += 15
                bundle.risk_reasons.append("minor_patient")
        except ValueError:
            pass

    deceased_flag = _parse_bool_flag(demo.get("deceased"))
    person_status_raw = (demo.get("person_status") or "").strip().upper()
    deceased_date = parse_partial_date(
        (demo.get("deceased_date") or {}).get("full"),
        (demo.get("deceased_date") or {}).get("year_month"),
        (demo.get("deceased_date") or {}).get("year_only"),
    )
    is_deceased = bool(deceased_flag is True or person_status_raw in {"D", "DECEASED"})
    is_active = False if (is_deceased or person_status_raw in {"I", "INACTIVE"}) else True

    ec = demo.get("emergency_contact") or {}
    ec_phones = ec.get("phones") or {}
    ec_primary_phone = ec_phones.get("C") or ec_phones.get("R") or ec_phones.get("W")

    term_d = parse_partial_date(demo.get("termination_date"))
    term_date_iso = term_d.full_date.isoformat() if term_d and term_d.full_date else None
    enrol_d = parse_partial_date(demo.get("enrolment_date"))
    enrol_date_iso = enrol_d.full_date.isoformat() if enrol_d and enrol_d.full_date else None

    patient_fhir: dict[str, Any] = {
        "resourceType": "Patient",
        "sourceSystem": source_system,
        "cdsVersion": chart.cds_version,
    }
    if demo.get("chart_number"):
        patient_fhir["chartNumber"] = demo["chart_number"]
    if demo.get("other_names"):
        patient_fhir["otherNames"] = demo["other_names"]
    if person_status_raw:
        patient_fhir["personStatus"] = person_status_raw
    if demo.get("preferred_spoken_language") and demo["preferred_spoken_language"] != demo.get("preferred_language"):
        patient_fhir["preferredSpokenLanguage"] = demo["preferred_spoken_language"]
    if demo.get("preferred_official_language") and demo["preferred_official_language"] != demo.get("preferred_language"):
        patient_fhir["preferredOfficialLanguage"] = demo["preferred_official_language"]
    if demo.get("additional_contacts"):
        patient_fhir["additionalContacts"] = demo["additional_contacts"]
        bundle.warnings.append(
            {
                "category": "demographics",
                "code": "unmapped_clinical_field",
                "severity": "warning",
                "source_path": f"{chart.source_file}/Demographics/Contact",
                "raw_text": (
                    f"{len(demo['additional_contacts'])} additional Contact(s) beyond primary emergency contact "
                    f"preserved in fhir_resource.additionalContacts."
                ),
            }
        )
    _attach_partial_date(patient_fhir, "deceasedDate", deceased_date)
    _attach_partial_date(patient_fhir, "enrollmentTerminationDate", term_d)

    primary_physician = demo.get("primary_physician")
    if primary_physician:
        patient_fhir["primaryPhysician"] = primary_physician
        bundle.warnings.append(
            {
                "category": "demographics",
                "code": "unmapped_clinical_field",
                "severity": "warning",
                "source_path": f"{chart.source_file}/Demographics/PrimaryPhysician",
                "raw_text": (
                    f"PrimaryPhysician not linked to fhir_practitioners FK (preserved in fhir_resource): "
                    f"name={primary_physician.get('name') or ''}, "
                    f"ohip={primary_physician.get('ohip_id') or ''}, "
                    f"cpso={primary_physician.get('cpso') or ''}"
                ),
            }
        )

    patient_row: dict[str, Any] = {
        "id": patient_uuid,
        "display_id": _display_id("PAT", source_system, patient_key),
        "email": email_raw,
        "password_hash": None,  # Safety override: never create patient login accounts
        "active": is_active,
        "deceased_boolean": is_deceased,
        "deceased_datetime": to_ontario_utc_timestamp(deceased_date),
        "name_prefix": demo.get("name_prefix"),
        "given_name": demo.get("given_name"),
        "middle_name": demo.get("middle_name"),
        "family_name": demo.get("family_name"),
        "name_suffix": demo.get("name_suffix"),
        "birth_date": birth_date_str[:10] if birth_date_str else None,
        "gender": demo.get("gender"),
        "health_card_number": encryptor.encrypt_str(hin_raw),
        "health_card_blind_index": encryptor.health_card_blind_index(hin_raw),
        "health_card_version": demo.get("health_card_version"),
        "health_card_expiry_date": demo.get("health_card_expiry")[:10] if demo.get("health_card_expiry") else None,
        "health_card_province": demo.get("health_card_province") or "ON",
        "sin": encryptor.encrypt_str(sin_raw),
        "preferred_language": (demo.get("preferred_language") or "")[:50] or None,
        "contact_note": demo.get("note_about_patient"),
        "phone": encryptor.encrypt_str(primary_phone),
        "phone_cell": encryptor.encrypt_str(phones.get("C")),
        "phone_residence": encryptor.encrypt_str(phones.get("R")),
        "phone_work": encryptor.encrypt_str(phones.get("W")),
        "phone_work_extension": (demo.get("phone_work_extension") or "")[:10] or None,
        "emergency_contact_name": (ec.get("name") or "")[:255] or None,
        "emergency_contact_relationship": (ec.get("relationship") or "")[:100] or None,
        "emergency_contact_phone": encryptor.encrypt_str(ec_primary_phone),
        "emergency_contact_cell": encryptor.encrypt_str(ec_phones.get("C")),
        "emergency_contact_work": encryptor.encrypt_str(ec_phones.get("W")),
        "emergency_contact_work_ext": (ec.get("work_ext") or "")[:10] or None,
        "emergency_contact_email": (ec.get("email") or "")[:255] or None,
        "address_line": demo.get("address_line"),
        "address_city": demo.get("address_city"),
        "address_state": demo.get("address_state"),
        "address_postal_code": demo.get("address_postal_code"),
        "enrolment_status": demo.get("enrolment_status") or "unrostered",
        "enrollment_termination_date": term_date_iso,
        # Safety overrides: suppress all patient notifications on import
        "sms_notifications": False,
        "email_notifications": False,
        "push_notifications": False,
        "fhir_resource": patient_fhir,
    }
    pat_rec_key = f"patient:{patient_key}"
    bundle.records.append(
        StagedRecord(
            target_table="fhir_patients",
            source_system=source_system,
            source_record_key=pat_rec_key,
            source_content_hash=_stable_hash(demo),
            row=patient_row,
        )
    )

    # Coverage from Enrolment
    if demo.get("enrolment_status") or demo.get("enrolment_date") or demo.get("termination_date") or demo.get("termination_reason"):
        cov_key = f"coverage:{patient_key}"
        cov_status = "cancelled" if _is_date_in_past(term_d, date.today()) else "active"
        cov_fhir: dict[str, Any] = {"resourceType": "Coverage", "sourceSystem": source_system}
        _attach_partial_date(cov_fhir, "periodStart", enrol_d)
        _attach_partial_date(cov_fhir, "periodEnd", term_d)
        bundle.records.append(
            StagedRecord(
                target_table="fhir_coverage",
                source_system=source_system,
                source_record_key=cov_key,
                source_content_hash=_stable_hash(
                    {
                        "status": demo.get("enrolment_status"),
                        "date": demo.get("enrolment_date"),
                        "termination_date": demo.get("termination_date"),
                        "termination_reason": demo.get("termination_reason"),
                    }
                ),
                row={
                    "patient_id": patient_uuid,
                    "identifier": patient_key,
                    "status": cov_status,
                    "coverage_type": demo.get("enrolment_status"),
                    "period_start": enrol_date_iso,
                    "period_end": term_date_iso,
                    "termination_reason": (demo.get("termination_reason") or "")[:255] or None,
                    "fhir_resource": cov_fhir,
                },
            )
        )

    # 2. Allergies -> fhir_allergies (NKDA vs blank vs uncoded + blocking conflict check)
    nkda_entries = [a for a in chart.allergies if is_nkda_text(a.get("substance_text"))]
    real_allergies = [a for a in chart.allergies if not is_nkda_text(a.get("substance_text")) and a.get("substance_text")]

    if nkda_entries and real_allergies:
        bundle.risk_score += 40
        bundle.risk_reasons.append("nkda_allergy_conflict")
        bundle.warnings.append(
            {
                "category": "allergies",
                "code": "nkda_with_recorded_allergy_conflict",
                "severity": "blocking",
                "source_path": f"{chart.source_file}/AllergiesAndAdverseReactions",
                "raw_text": f"NKDA present alongside recorded allergy: {', '.join(a.get('substance_text', '') for a in real_allergies)}",
            }
        )
    elif not chart.allergies:
        bundle.warnings.append(
            {
                "category": "allergies",
                "code": "allergy_status_blank_unverified",
                "severity": "info",
                "source_path": f"{chart.source_file}/AllergiesAndAdverseReactions",
                "raw_text": "No allergy rows in export (blank/unverified, distinct from NKDA).",
            }
        )

    if real_allergies:
        bundle.risk_score += 10 * min(len(real_allergies), 3)
        bundle.risk_reasons.append("recorded_allergies")

    for idx, alg in enumerate(chart.allergies):
        sub_text = alg.get("substance_text") or "Unspecified substance"
        is_nkda = is_nkda_text(sub_text)
        sev, crit, needs_rev = normalize_allergy_severity(alg.get("severity_code"))
        is_uncoded = not is_nkda and not alg.get("code_value")
        if is_uncoded:
            bundle.warnings.append(
                {
                    "category": "allergies",
                    "code": "uncoded_allergy",
                    "severity": "warning",
                    "source_path": f"{chart.source_file}/AllergiesAndAdverseReactions[{idx}]",
                    "raw_text": f"Uncoded allergen: {sub_text} | Reaction: {alg.get('reaction') or ''}",
                }
            )
        if needs_rev and not is_nkda:
            bundle.warnings.append(
                {
                    "category": "allergies",
                    "code": "allergy_severity_unmapped",
                    "severity": "warning",
                    "source_path": f"{chart.source_file}/AllergiesAndAdverseReactions[{idx}]",
                    "raw_text": f"Severity '{alg.get('severity_code')}' unmapped for {sub_text}",
                }
            )
        sd = parse_partial_date(
            alg.get("start_date", {}).get("full"),
            alg.get("start_date", {}).get("year_month"),
            alg.get("start_date", {}).get("year_only"),
        )
        rd = parse_partial_date(
            (alg.get("recorded_date") or {}).get("full"),
            (alg.get("recorded_date") or {}).get("year_month"),
            (alg.get("recorded_date") or {}).get("year_only"),
        )
        rec_key = (
            f"allergy:{patient_key}:{alg['source_id']}"
            if alg.get("source_id")
            else _fallback_key("allergy", patient_key, sub_text, alg.get("reaction"), idx)
        )
        alg_fhir: dict[str, Any] = {
            "resourceType": "AllergyIntolerance",
            "allergyState": "nkda" if is_nkda else ("uncoded" if is_uncoded else "coded"),
            "sourceSeverityCode": alg.get("severity_code"),
            "sourceReactionType": alg.get("reaction_type"),
        }
        _attach_partial_date(alg_fhir, "recordedDate", rd)
        bundle.records.append(
            StagedRecord(
                target_table="fhir_allergies",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash(alg),
                row={
                    "patient_id": patient_uuid,
                    "clinical_status": "inactive" if is_nkda else "active",
                    "verification_status": "confirmed" if is_nkda else "unconfirmed",
                    "allergy_type": "intolerance" if (alg.get("reaction_type") or "").strip().upper() == "IN" else "allergy",
                    "category": "medication" if (alg.get("property") or "").upper() == "DR" else "other",
                    "criticality": crit,
                    "severity": sev,
                    "substance_code_system": (alg.get("code_system") or "")[:255] or None,
                    "substance_code_value": (alg.get("code_value") or "")[:100] or None,
                    "substance_code_display": (alg.get("code_display") or "")[:500] or None,
                    "coded_display": alg.get("code_display"),
                    "substance_text": sub_text,
                    "original_text": sub_text,
                    "reaction_manifestation": alg.get("reaction"),
                    "onset_datetime": to_ontario_utc_timestamp(sd),
                    "onset_string": sd.raw_text if sd else None,
                    "recorded_date": to_ontario_utc_timestamp(rd),
                    "needs_reconciliation": bool(is_uncoded or needs_rev),
                    "target_type": "ingredient",
                    "notes": alg.get("notes"),
                    "fhir_resource": alg_fhir,
                },
            )
        )

    # 3. Medications -> fhir_medications (+ fhir_medication_requests when discrete Rx present)
    active_med_count = 0
    today = date.today()
    for idx, med in enumerate(chart.medications):
        drug_name = med.get("drug_name") or "Unnamed Medication"
        din = normalize_din(med.get("din"))
        past_flag = (med.get("past_med") or "").strip().upper()
        status_raw = (med.get("status") or "").strip().lower()
        long_term_raw = (med.get("long_term") or "").strip().upper()
        long_term = long_term_raw == "Y"
        is_prn = _parse_bool_flag(med.get("prn")) is True
        end_d = parse_partial_date(
            med.get("end_date", {}).get("full"),
            med.get("end_date", {}).get("year_month"),
            med.get("end_date", {}).get("year_only"),
        )
        start_d = parse_partial_date(
            med.get("start_date", {}).get("full"),
            med.get("start_date", {}).get("year_month"),
            med.get("start_date", {}).get("year_only"),
        )
        rx_d = parse_partial_date(
            (med.get("rx_date") or {}).get("full"),
            (med.get("rx_date") or {}).get("year_month"),
            (med.get("rx_date") or {}).get("year_only"),
        )
        duration_days = _parse_int(med.get("duration"))

        # Determine active vs past; EndDate marks completed ONLY when actually in the past relative to today
        ambiguous_status = False
        if (
            past_flag == "Y"
            or status_raw in {"stopped", "completed", "inactive", "discontinued", "ended", "historical", "archived", "cancelled", "canceled"}
            or _is_date_in_past(end_d, today)
        ):
            is_past = True
            med_status = "completed"
        elif (
            status_raw in {"active", "current", "ongoing"}
            or (long_term and past_flag != "Y")
            or (_is_date_future_or_today(end_d, today) and past_flag != "Y")
        ):
            is_past = False
            med_status = "active"
            active_med_count += 1
        elif long_term_raw == "N" and past_flag == "N":
            # Short-course prescription: decide active vs completed from dates/duration if possible
            if start_d and start_d.full_date and duration_days is not None and duration_days > 0:
                if start_d.full_date + timedelta(days=duration_days) < today:
                    is_past = True
                    med_status = "completed"
                else:
                    is_past = False
                    med_status = "active"
                    active_med_count += 1
            else:
                is_past = False
                med_status = "unknown"
                ambiguous_status = True
                bundle.warnings.append(
                    {
                        "category": "medications",
                        "code": "ambiguous_medication_status",
                        "severity": "warning",
                        "source_path": f"{chart.source_file}/MedicationsAndTreatments[{idx}]",
                        "raw_text": f"Short-course medication without end date/duration: {drug_name}",
                    }
                )
        else:
            is_past = False
            med_status = "unknown"
            ambiguous_status = True
            bundle.warnings.append(
                {
                    "category": "medications",
                    "code": "ambiguous_medication_status",
                    "severity": "warning",
                    "source_path": f"{chart.source_file}/MedicationsAndTreatments[{idx}]",
                    "raw_text": f"Ambiguous active/past status for medication: {drug_name}",
                }
            )

        missing_din_active = (not is_past) and (din is None)
        if missing_din_active:
            bundle.risk_score += 10
            bundle.risk_reasons.append("missing_din_active_med")
            bundle.warnings.append(
                {
                    "category": "medications",
                    "code": "missing_din_active_medication",
                    "severity": "warning",
                    "source_path": f"{chart.source_file}/MedicationsAndTreatments[{idx}]",
                    "raw_text": f"Active medication missing DIN: {drug_name} ({med.get('dosage') or ''})",
                }
            )

        rec_key = (
            f"medication:{patient_key}:{med['source_id']}"
            if med.get("source_id")
            else _fallback_key("medication", patient_key, drug_name, din, idx)
        )
        med_fhir: dict[str, Any] = {"resourceType": "MedicationStatement", "sourceSystem": source_system}
        if med.get("prescriber"):
            med_fhir["prescriber"] = med["prescriber"]
        if med.get("prescriber_ohip_id"):
            med_fhir["prescriberOhipId"] = med["prescriber_ohip_id"]
        if med.get("treatment_type"):
            med_fhir["treatmentType"] = med["treatment_type"]
        if med.get("duration") and duration_days is None:
            med_fhir["durationText"] = med["duration"]
        _attach_partial_date(med_fhir, "effectiveStart", start_d)
        _attach_partial_date(med_fhir, "effectiveEnd", end_d)
        _attach_partial_date(med_fhir, "prescriptionWrittenDate", rx_d)

        bundle.records.append(
            StagedRecord(
                target_table="fhir_medications",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash(med),
                row={
                    "patient_id": patient_uuid,
                    "status": med_status,
                    "medication_text": drug_name,
                    "original_text": drug_name,
                    "din": din,
                    "drug_strength": med.get("strength"),
                    "drug_form": med.get("form"),
                    "dosage_text": med.get("dosage"),
                    "dosage_route": med.get("route"),
                    "dosage_timing": med.get("frequency"),
                    "effective_start": to_ontario_utc_timestamp(start_d),
                    "effective_end": to_ontario_utc_timestamp(end_d),
                    "is_long_term": long_term,
                    "is_past_medication": is_past,
                    "is_prn": is_prn,
                    "treatment_length_days": duration_days,
                    "pharmacist_instructions": med.get("instructions"),
                    "source_reference": (med.get("prescriber") or "")[:255] or None,
                    "needs_reconciliation": bool(missing_din_active or ambiguous_status),
                    "reconciliation_reason": "missing_din" if missing_din_active else ("ambiguous_status" if ambiguous_status else None),
                    "notes": med.get("notes"),
                    "fhir_resource": med_fhir,
                },
            )
        )

        # Discrete prescription -> fhir_medication_requests
        if rx_d is not None or med.get("quantity") or med.get("refills"):
            rx_key = f"med_request:{patient_key}:{med.get('source_id') or idx}"
            bundle.records.append(
                StagedRecord(
                    target_table="fhir_medication_requests",
                    source_system=source_system,
                    source_record_key=rx_key,
                    source_content_hash=_stable_hash({"rx": med}),
                    row={
                        "patient_id": patient_uuid,
                        "medication_name": drug_name[:500],
                        "dosage": (med.get("dosage") or "")[:255] or None,
                        "frequency": (med.get("frequency") or "")[:255] or None,
                        "duration": (med.get("duration") or "")[:255] or None,
                        "route": (med.get("route") or "")[:100] or None,
                        "status": med_status,
                        "authored_on": to_ontario_utc_timestamp(rx_d),
                        "din": din,
                        "drug_strength": med.get("strength"),
                        "quantity": _parse_float(med.get("quantity")),
                        "number_of_refills": _parse_int(med.get("refills")) or 0,
                        "is_long_term": long_term,
                        "is_past_medication": is_past,
                        "is_prn": is_prn,
                        "treatment_type": (med.get("treatment_type") or "")[:100] or None,
                        "treatment_length_days": duration_days,
                        "pharmacist_instructions": med.get("instructions"),
                        "notes": med.get("notes"),
                        "visible_to_patient": False,  # Safety override
                        "needs_reconciliation": bool(missing_din_active or ambiguous_status),
                    },
                )
            )

    if active_med_count >= 3:
        bundle.risk_score += 10
        bundle.risk_reasons.append("polypharmacy")

    # 4. Problem List -> fhir_conditions (visible_to_patient = FALSE)
    for idx, prob in enumerate(chart.problems):
        od = parse_partial_date(
            prob.get("onset_date", {}).get("full"),
            prob.get("onset_date", {}).get("year_month"),
            prob.get("onset_date", {}).get("year_only"),
        )
        res_d = parse_partial_date(
            (prob.get("resolution_date") or {}).get("full"),
            (prob.get("resolution_date") or {}).get("year_month"),
            (prob.get("resolution_date") or {}).get("year_only"),
        )
        rec_key = (
            f"condition:{patient_key}:{prob['source_id']}"
            if prob.get("source_id")
            else _fallback_key("condition", patient_key, prob.get("description"), idx)
        )
        cond_fhir: dict[str, Any] = {"resourceType": "Condition", "sourceSystem": source_system}
        _attach_partial_date(cond_fhir, "onsetDate", od)
        _attach_partial_date(cond_fhir, "resolutionDate", res_d)
        bundle.records.append(
            StagedRecord(
                target_table="fhir_conditions",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash(prob),
                row={
                    "patient_id": patient_uuid,
                    "clinical_status": (prob.get("status") or "active").lower(),
                    "verification_status": "confirmed",
                    "category": "problem-list-item",
                    "code_system": prob.get("code_system"),
                    "code_value": prob.get("code_value"),
                    "code_display": prob.get("code_display"),
                    "coded_display": prob.get("code_display"),
                    "code_text": prob.get("description") or "Unspecified problem",
                    "original_text": prob.get("description"),
                    "onset_datetime": to_ontario_utc_timestamp(od),
                    "onset_string": od.raw_text if od else None,
                    "resolution_date": to_ontario_utc_timestamp(res_d),
                    "recorded_date": None,
                    "life_stage": (prob.get("life_stage") or "")[:50] or None,
                    "visible_to_patient": False,  # Safety override (live default is TRUE)
                    "notes": prob.get("notes"),
                    "fhir_resource": cond_fhir,
                },
            )
        )

    # 5. Past Health -> fhir_procedures (surgical) or resolved fhir_conditions
    for idx, ph in enumerate(chart.past_health):
        ed = parse_partial_date(
            ph.get("event_date", {}).get("full"),
            ph.get("event_date", {}).get("year_month"),
            ph.get("event_date", {}).get("year_only"),
        )
        res_d = parse_partial_date(
            (ph.get("resolved_date") or {}).get("full"),
            (ph.get("resolved_date") or {}).get("year_month"),
            (ph.get("resolved_date") or {}).get("year_only"),
        )
        is_surgical = "surg" in (ph.get("category") or "").lower() or "ectomy" in (ph.get("description") or "").lower()
        if is_surgical:
            rec_key = (
                f"procedure:{patient_key}:{ph['source_id']}"
                if ph.get("source_id")
                else _fallback_key("procedure", patient_key, ph.get("description"), idx)
            )
            proc_fhir: dict[str, Any] = {"resourceType": "Procedure", "sourceSystem": source_system}
            _attach_partial_date(proc_fhir, "performedDate", ed)
            if res_d:
                proc_fhir["resolvedDate"] = to_ontario_utc_timestamp(res_d) or res_d.raw_text
            bundle.records.append(
                StagedRecord(
                    target_table="fhir_procedures",
                    source_system=source_system,
                    source_record_key=rec_key,
                    source_content_hash=_stable_hash(ph),
                    row={
                        "patient_id": patient_uuid,
                        "status": "completed",
                        "category": "surgical",
                        "code_system": ph.get("code_system"),
                        "code_value": ph.get("code_value"),
                        "code_display": ph.get("code_display"),
                        "coded_display": ph.get("code_display"),
                        "code_text": ph.get("description") or "Unspecified procedure",
                        "original_text": ph.get("description"),
                        "performed_datetime": to_ontario_utc_timestamp(ed),
                        "performed_string": ed.raw_text if ed else None,
                        "notes": ph.get("notes"),
                        "fhir_resource": proc_fhir,
                    },
                )
            )
        else:
            rec_key = (
                f"past_condition:{patient_key}:{ph['source_id']}"
                if ph.get("source_id")
                else _fallback_key("past_condition", patient_key, ph.get("description"), idx)
            )
            past_fhir: dict[str, Any] = {"resourceType": "Condition", "sourceSystem": source_system}
            _attach_partial_date(past_fhir, "onsetDate", ed)
            _attach_partial_date(past_fhir, "resolutionDate", res_d)
            bundle.records.append(
                StagedRecord(
                    target_table="fhir_conditions",
                    source_system=source_system,
                    source_record_key=rec_key,
                    source_content_hash=_stable_hash(ph),
                    row={
                        "patient_id": patient_uuid,
                        "clinical_status": "resolved",
                        "verification_status": "confirmed",
                        "category": "past-medical-history",
                        "code_system": ph.get("code_system"),
                        "code_value": ph.get("code_value"),
                        "code_display": ph.get("code_display"),
                        "coded_display": ph.get("code_display"),
                        "code_text": ph.get("description") or "Unspecified past health item",
                        "original_text": ph.get("description"),
                        "onset_datetime": to_ontario_utc_timestamp(ed),
                        "onset_string": ed.raw_text if ed else None,
                        "resolution_date": to_ontario_utc_timestamp(res_d),
                        "recorded_date": None,
                        "visible_to_patient": False,  # Safety override
                        "notes": ph.get("notes"),
                        "fhir_resource": past_fhir,
                    },
                )
            )

    # 6. Family History -> fhir_family_history
    for idx, fh in enumerate(chart.family_history):
        sd = parse_partial_date(
            (fh.get("start_date") or {}).get("full"),
            (fh.get("start_date") or {}).get("year_month"),
            (fh.get("start_date") or {}).get("year_only"),
        )
        age_int = _parse_int(fh.get("age_at_onset"))
        age_str = (fh.get("age_at_onset") or "")[:100] or None
        rec_key = (
            f"family:{patient_key}:{fh['source_id']}"
            if fh.get("source_id")
            else _fallback_key("family", patient_key, fh.get("relationship"), fh.get("description"), idx)
        )
        fh_fhir: dict[str, Any] = {"resourceType": "FamilyMemberHistory", "sourceSystem": source_system}
        if sd:
            fh_fhir["startDate"] = to_ontario_utc_timestamp(sd) if sd.full_datetime else (sd.full_date.isoformat() if sd.full_date else sd.raw_text)
            _attach_partial_date(fh_fhir, "startDate", sd)
        bundle.records.append(
            StagedRecord(
                target_table="fhir_family_history",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash(fh),
                row={
                    "patient_id": patient_uuid,
                    "status": "completed",
                    "relationship_text": fh.get("relationship"),
                    "relationship_display": fh.get("relationship"),
                    "condition_code_text": fh.get("description"),
                    "age_at_onset": age_int,
                    "onset_age_string": age_str if age_int is None else None,
                    "life_stage": (fh.get("life_stage") or "")[:50] or None,
                    "notes": fh.get("notes"),
                    "fhir_resource": fh_fhir,
                },
            )
        )

    # 7. Risk Factors -> fhir_observations (social-history)
    for idx, rf in enumerate(chart.risk_factors):
        sd = parse_partial_date(
            (rf.get("start_date") or {}).get("full"),
            (rf.get("start_date") or {}).get("year_month"),
            (rf.get("start_date") or {}).get("year_only"),
        )
        ed = parse_partial_date(
            (rf.get("end_date") or {}).get("full"),
            (rf.get("end_date") or {}).get("year_month"),
            (rf.get("end_date") or {}).get("year_only"),
        )
        rec_key = (
            f"risk_factor:{patient_key}:{rf['source_id']}"
            if rf.get("source_id")
            else _fallback_key("risk_factor", patient_key, rf.get("risk_factor"), idx)
        )
        rf_fhir: dict[str, Any] = {"resourceType": "Observation", "sourceSystem": source_system}
        _attach_partial_date(rf_fhir, "effectiveDateTime", sd)
        if ed:
            rf_fhir["endDate"] = to_ontario_utc_timestamp(ed) or ed.raw_text
            _attach_partial_date(rf_fhir, "endDate", ed)
        bundle.records.append(
            StagedRecord(
                target_table="fhir_observations",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash(rf),
                row={
                    "patient_id": patient_uuid,
                    "status": "final",
                    "category": "social-history",
                    "code_text": "Risk Factor",
                    "effective_datetime": to_ontario_utc_timestamp(sd),
                    "value_string": rf.get("risk_factor"),
                    "value_type": "string",
                    "notes": rf.get("notes"),
                    "fhir_resource": rf_fhir,
                },
            )
        )

    # 8. Immunizations -> fhir_immunizations (partial date precision preserved)
    for idx, imm in enumerate(chart.immunizations):
        d = parse_partial_date(
            imm.get("date", {}).get("full"),
            imm.get("date", {}).get("year_month"),
            imm.get("date", {}).get("year_only"),
        )
        exp_d = parse_partial_date(
            (imm.get("expiration_date") or {}).get("full"),
            (imm.get("expiration_date") or {}).get("year_month"),
            (imm.get("expiration_date") or {}).get("year_only"),
        )
        rec_key = (
            f"immunization:{patient_key}:{imm['source_id']}"
            if imm.get("source_id")
            else _fallback_key("immunization", patient_key, imm.get("vaccine_name"), d.raw_text if d else "", idx)
        )
        imm_fhir: dict[str, Any] = {"resourceType": "Immunization", "sourceSystem": source_system}
        if imm.get("code_system"):
            imm_fhir["vaccineCodeSystem"] = imm["code_system"]
        _attach_partial_date(imm_fhir, "administeredDate", d)
        _attach_partial_date(imm_fhir, "expirationDate", exp_d)
        bundle.records.append(
            StagedRecord(
                target_table="fhir_immunizations",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash(imm),
                row={
                    "patient_id": patient_uuid,
                    "vaccine_name": (imm.get("vaccine_name") or "Unknown Vaccine")[:255],
                    "vaccine_code": (imm.get("code_value") or "")[:100] or None,
                    "vaccine_text": imm.get("vaccine_name"),
                    "immunization_type": imm.get("immunization_type"),
                    "administered_date": d.full_date.isoformat() if d and d.full_date else None,
                    "administered_date_precision": d.date_precision if d else "day",
                    "expiration_date": exp_d.full_date.isoformat() if exp_d and exp_d.full_date else None,
                    "status": "not-done" if (imm.get("refused") or "").upper() == "Y" else "completed",
                    "lot_number": imm.get("lot_number"),
                    "route": imm.get("route"),
                    "site": imm.get("site"),
                    "manufacturer": imm.get("manufacturer"),
                    "performer_name": imm.get("performer"),
                    "refusal_reason": imm.get("refusal_reason"),
                    "original_text": imm.get("vaccine_name"),
                    "notes": imm.get("notes") or (f"Partial date: {d.raw_text}" if d and not d.full_date else None),
                    "fhir_resource": imm_fhir,
                },
            )
        )

    # 9. Clinical Notes -> fhir_encounters (STRICT safety overrides so AI triage never fires)
    for idx, note in enumerate(chart.clinical_notes):
        ed = parse_partial_date(
            note.get("event_date", {}).get("full"),
            note.get("event_date", {}).get("year_month"),
            note.get("event_date", {}).get("year_only"),
        )
        entered_d = parse_partial_date(
            (note.get("entered_date") or {}).get("full"),
            (note.get("entered_date") or {}).get("year_month"),
            (note.get("entered_date") or {}).get("year_only"),
        )
        rec_key = (
            f"encounter:{patient_key}:{note['source_id']}"
            if note.get("source_id")
            else _fallback_key("encounter", patient_key, ed.raw_text if ed else "", idx)
        )
        enc_fhir: dict[str, Any] = {
            "resourceType": "Encounter",
            "sourceSystem": source_system,
            "sourceAuthorName": note.get("author"),
            "isHistoricalImport": True,
        }
        if note.get("author_ohip_id"):
            enc_fhir["sourceAuthorOhipId"] = note["author_ohip_id"]
        if note.get("note_type"):
            enc_fhir["sourceNoteType"] = note["note_type"]
        if entered_d:
            enc_fhir["enteredDateTime"] = to_ontario_utc_timestamp(entered_d) or entered_d.raw_text
        _attach_partial_date(enc_fhir, "periodStart", ed)
        enc_ts = to_ontario_utc_timestamp(ed)
        bundle.records.append(
            StagedRecord(
                target_table="fhir_encounters",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash(note),
                row={
                    "patient_id": patient_uuid,
                    "display_id": _display_id("ENC", source_system, rec_key),
                    "status": "finished",
                    "class_code": "HIST",
                    "class_display": "historical",
                    "type_code": "historical-import",
                    "type_display": "Historical EMR Note",
                    "reason_code_text": note.get("content"),
                    "period_start": enc_ts,
                    "period_end": enc_ts,
                    "current_phase": None,
                    "physician_review_required": False,
                    "physician_review_status": "not_applicable",
                    "doctor_status": "historical_archived",
                    "can_resume": False,
                    "expires_at": None,
                    "service_provider_reference": f"Organization/{source_system}",
                    "is_historical_import": True,
                    "fhir_resource": enc_fhir,
                },
            )
        )

    # 10. Discrete Labs -> fhir_diagnostic_reports + fhir_observations (visible_to_patient = FALSE, review_status = 'unreviewed')
    labs_by_accession: dict[str, list[dict[str, Any]]] = {}
    for idx, lab in enumerate(chart.lab_results):
        acc = lab.get("accession_number") or f"LAB-{idx}"
        labs_by_accession.setdefault(acc, []).append(lab)

    for acc, lab_items in labs_by_accession.items():
        first_lab = lab_items[0]
        dr_key = f"diag_report:{patient_key}:{acc}"
        dr_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"northstar:migration:{source_system}:{dr_key}"))
        cd = parse_partial_date(
            first_lab.get("collection_date", {}).get("full"),
            first_lab.get("collection_date", {}).get("year_month"),
            first_lab.get("collection_date", {}).get("year_only"),
        )
        rd = parse_partial_date(
            (first_lab.get("result_date") or {}).get("full"),
            (first_lab.get("result_date") or {}).get("year_month"),
            (first_lab.get("result_date") or {}).get("year_only"),
        )
        dr_fhir: dict[str, Any] = {"resourceType": "DiagnosticReport", "sourceSystem": source_system}
        _attach_partial_date(dr_fhir, "collectionDate", cd)
        _attach_partial_date(dr_fhir, "resultDate", rd)
        cd_ts = to_ontario_utc_timestamp(cd)
        rd_ts = to_ontario_utc_timestamp(rd)
        eff_date_iso = cd_ts or rd_ts
        bundle.records.append(
            StagedRecord(
                target_table="fhir_diagnostic_reports",
                source_system=source_system,
                source_record_key=dr_key,
                source_content_hash=_stable_hash(lab_items),
                row={
                    "id": dr_uuid,
                    "patient_id": patient_uuid,
                    "accession_number": acc[:100],
                    "status": "final",
                    "review_status": "unreviewed",  # Safety invariant
                    "category": "LAB",
                    "code_system": "http://loinc.org" if first_lab.get("loinc") else None,
                    "code_value": first_lab.get("loinc"),
                    "code_display": first_lab.get("test_name"),
                    "emr_test_name": (first_lab.get("test_name") or "")[:255] or None,
                    "performing_lab_name": first_lab.get("lab_name"),
                    "ordering_practitioner_name": (first_lab.get("ordering_practitioner") or "")[:255] or None,
                    "collection_datetime": cd_ts,
                    "issued_date": rd_ts,
                    "effective_date": eff_date_iso,
                    "date_entered_in_emr": None,
                    "visible_to_patient": False,  # Safety invariant
                    "fhir_resource": dr_fhir,
                },
            )
        )
        for lidx, lab in enumerate(lab_items):
            lcd = parse_partial_date(
                lab.get("collection_date", {}).get("full"),
                lab.get("collection_date", {}).get("year_month"),
                lab.get("collection_date", {}).get("year_only"),
            ) or cd
            lrd = parse_partial_date(
                (lab.get("result_date") or {}).get("full"),
                (lab.get("result_date") or {}).get("year_month"),
                (lab.get("result_date") or {}).get("year_only"),
            )
            num_val = _parse_float(lab.get("result"))
            if (lab.get("abnormal_flag") or "").upper() in {"H", "L", "HH", "LL", "A", "AA"}:
                bundle.risk_score += 15
                bundle.risk_reasons.append("abnormal_lab")
            obs_key = (
                f"lab_obs:{patient_key}:{lab['source_id']}"
                if lab.get("source_id")
                else _fallback_key("lab_obs", patient_key, acc, lab.get("test_name"), lidx)
            )
            lab_obs_fhir: dict[str, Any] = {"resourceType": "Observation", "sourceSystem": source_system}
            _attach_partial_date(lab_obs_fhir, "effectiveDateTime", lcd)
            if lrd:
                lab_obs_fhir["resultDate"] = to_ontario_utc_timestamp(lrd) or lrd.raw_text
            bundle.records.append(
                StagedRecord(
                    target_table="fhir_observations",
                    source_system=source_system,
                    source_record_key=obs_key,
                    source_content_hash=_stable_hash(lab),
                    row={
                        "patient_id": patient_uuid,
                        "diagnostic_report_id": dr_uuid,
                        "status": "final",
                        "category": "laboratory",
                        "code_system": "http://loinc.org" if lab.get("loinc") else None,
                        "code_value": lab.get("loinc"),
                        "code_display": lab.get("test_name"),
                        "code_text": lab.get("test_name") or "Lab Test",
                        "effective_datetime": to_ontario_utc_timestamp(lcd),
                        "value_quantity_value": num_val,
                        "value_quantity_unit": lab.get("unit"),
                        "value_string": None if num_val is not None else lab.get("result"),
                        "value_type": "quantity" if num_val is not None else "string",
                        "reference_range_low": _parse_float(lab.get("ref_low")),
                        "reference_range_high": _parse_float(lab.get("ref_high")),
                        "reference_range_text": lab.get("ref_text"),
                        "abnormal_flag": lab.get("abnormal_flag"),
                        "lab_notes": lab.get("notes"),
                        "fhir_resource": lab_obs_fhir,
                    },
                )
            )

    # 11. Reports & Attachments -> fhir_documents (+ TIFF->PDF derivative, radiology DiagnosticReport, safe quarantine)
    processed_inline_refs: set[str] = set()
    for idx, rpt in enumerate(chart.reports):
        ed = parse_partial_date(
            rpt.get("event_date", {}).get("full"),
            rpt.get("event_date", {}).get("year_month"),
            rpt.get("event_date", {}).get("year_only"),
        )
        rd = parse_partial_date(
            (rpt.get("received_date") or {}).get("full"),
            (rpt.get("received_date") or {}).get("year_month"),
            (rpt.get("received_date") or {}).get("year_only"),
        )
        resolved: str | None = None
        blob_staging_path: str | None = None
        blob_sha256: str | None = None
        blob_size: int | None = None
        raw_bytes: bytes | None = None
        quarantined = False
        quarantine_reason: str | None = None
        missing_companion_path: str | None = None
        shared_companion_conflict = False
        inline_extracted_path: str | None = None

        if rpt.get("inline_ref") and rpt["inline_ref"] in chart.extracted_media:
            em = chart.extracted_media[rpt["inline_ref"]]
            processed_inline_refs.add(rpt["inline_ref"])
            inline_extracted_path = em.staging_path
            blob_staging_path = em.staging_path
            blob_sha256 = em.sha256
            blob_size = em.size_bytes
            raw_bytes = storage.get_bytes(settings.staging_container, em.staging_path)
            if blob_size > 5 * 1024 * 1024:
                bundle.risk_score += 10
                bundle.risk_reasons.append("large_attachment")
        elif rpt.get("media_path"):
            source_dir = str(Path(chart.source_file).parent)
            resolved = resolve_companion_file(
                rpt["media_path"],
                zip_member_index,
                patient_key,
                source_dir=source_dir if source_dir != "." else None,
                source_stem=Path(chart.source_file).stem,
                other_patient_ids=other_patient_ids,
            )
            if resolved:
                is_conflicted = bool(conflicted_companions and resolved in conflicted_companions)
                prior_owner = claimed_companions.get(resolved) if claimed_companions is not None else None
                if is_conflicted or (prior_owner is not None and prior_owner != patient_key):
                    shared_companion_conflict = True
                    missing_companion_path = rpt["media_path"]
                    bundle.risk_score += 20
                    bundle.risk_reasons.append("shared_companion_multiple_patients")
                    conflict_detail = (
                        f"is referenced by multiple distinct patients"
                        if is_conflicted
                        else f"was already claimed by another patient (key={prior_owner})"
                    )
                    bundle.warnings.append(
                        {
                            "category": "attachments",
                            "code": "shared_companion_multiple_patients",
                            "severity": "blocking",
                            "source_path": f"{chart.source_file}/Reports[{idx}]",
                            "raw_text": (
                                f"Companion attachment '{resolved}' (referenced as '{rpt['media_path']}') "
                                f"{conflict_detail}; refused to attach to patient '{patient_key}' to "
                                f"prevent cross-patient leakage. Requires clinician review."
                            ),
                        }
                    )
                    resolved = None
                else:
                    if claimed_companions is not None:
                        claimed_companions[resolved] = patient_key
                    bundle.referenced_companions.add(resolved)
                    raw_bytes = companion_loader(resolved)
                    blob_size = len(raw_bytes)
                    blob_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            else:
                missing_companion_path = rpt["media_path"]
                bundle.risk_score += 15
                bundle.risk_reasons.append("missing_companion_attachment")
                bundle.warnings.append(
                    {
                        "category": "attachments",
                        "code": "missing_companion_attachment",
                        "severity": "blocking",
                        "source_path": f"{chart.source_file}/Reports[{idx}]",
                        "raw_text": (
                            f"Referenced companion attachment missing or ambiguous (not found in patient's own "
                            f"folder or unambiguous unowned shared folder; cross-patient fallback disabled): "
                            f"{rpt['media_path']}"
                        ),
                    }
                )

        file_ext = normalize_file_extension(rpt.get("file_ext"), resolved or rpt.get("media_path"))
        content_type = guess_content_type(file_ext)

        if raw_bytes is not None:
            validation = validate_attachment_bytes(
                raw_bytes,
                declared_ext=rpt.get("file_ext"),
                filename=resolved or rpt.get("media_path"),
            )
            file_ext = validation.normalized_ext
            content_type = validation.content_type
            if validation.quarantine:
                quarantined = True
                quarantine_reason = validation.reason_code
                q_name = sanitize_blob_filename(
                    resolved or rpt.get("media_path") or f"inline_{idx}.{file_ext}",
                    fallback=f"inline_{idx}.bin",
                )
                q_path = validate_blob_path(
                    f"jobs/{job_id}/quarantine/{safe_patient_key}/{(blob_sha256 or 'unknown')[:12]}_{q_name}",
                    required_prefix=f"jobs/{job_id}/",
                )
                storage.put_bytes(
                    settings.staging_container,
                    q_path,
                    raw_bytes,
                    content_type="application/octet-stream",
                )
                if inline_extracted_path:
                    storage.delete_blob(settings.staging_container, inline_extracted_path)
                blob_staging_path = None
                bundle.risk_score += 10
                bundle.risk_reasons.append("quarantined_attachment")
                warn_severity = (
                    "blocking"
                    if validation.reason_code in {"malware_scanner_unavailable", "malware_scanner_error"}
                    else "warning"
                )
                bundle.warnings.append(
                    {
                        "category": "attachments",
                        "code": validation.reason_code or "attachment_quarantined",
                        "severity": warn_severity,
                        "source_path": f"{chart.source_file}/Reports[{idx}]",
                        "raw_text": (
                            f"{validation.message} "
                            f"(sha256={blob_sha256}, size={blob_size}, quarantine_path={q_path})"
                        ),
                    }
                )
            elif resolved is not None:
                safe_att_name = sanitize_blob_filename(resolved, fallback=f"attachment_{idx}.{file_ext}")
                blob_staging_path = validate_blob_path(
                    f"jobs/{job_id}/attachments/{safe_patient_key}/{blob_sha256[:12]}_{safe_att_name}",
                    required_prefix=f"jobs/{job_id}/",
                )
                storage.put_bytes(settings.staging_container, blob_staging_path, raw_bytes, content_type=content_type)
            if quarantined or file_ext not in {"tif", "tiff"}:
                raw_bytes = None

        rec_key = (
            f"document:{patient_key}:{rpt['source_id']}"
            if rpt.get("source_id")
            else _fallback_key("document", patient_key, rpt.get("report_class"), rpt.get("media_path"), idx)
        )
        safe_target_stem = sanitize_path_segment(rec_key.replace(":", "_"), fallback=f"document_{idx}")
        safe_target_ext = sanitize_path_segment(file_ext, fallback="bin")
        target_blob = (
            validate_blob_path(
                f"patient/{patient_uuid}/migrated/{job_id}/{safe_target_stem}.{safe_target_ext}",
                required_prefix=f"patient/{patient_uuid}/migrated/{job_id}/",
            )
            if (blob_staging_path and not quarantined)
            else None
        )
        doc_fhir: dict[str, Any] = {
            "resourceType": "DocumentReference",
            "sourceSystem": source_system,
            "sha256": blob_sha256,
        }
        if rpt.get("facility"):
            doc_fhir["sourceFacility"] = rpt["facility"]
        _attach_partial_date(doc_fhir, "documentDate", ed)
        _attach_partial_date(doc_fhir, "receiveDate", rd)
        if quarantined:
            doc_fhir["quarantined"] = True
            doc_fhir["quarantineReason"] = quarantine_reason
        if missing_companion_path:
            doc_fhir["missingCompanionAttachment"] = True
            doc_fhir["expectedMediaPath"] = missing_companion_path
        if shared_companion_conflict:
            doc_fhir["sharedCompanionConflict"] = True

        report_class = (rpt.get("report_class") or "clinical-document")[:100]
        report_sub = (rpt.get("sub_class") or "")[:100] or None
        bundle.records.append(
            StagedRecord(
                target_table="fhir_documents",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash({"rpt": rpt, "sha256": blob_sha256, "quarantined": quarantined}),
                blob_staging_path=blob_staging_path,
                blob_target_path=target_blob,
                blob_content_type=content_type if target_blob else None,
                blob_sha256=blob_sha256 if target_blob else None,
                row={
                    "patient_id": patient_uuid,
                    "status": "current",
                    "category": report_class,
                    "document_type": (rpt.get("report_class") or "migrated_report")[:100],
                    "document_subtype": report_sub,
                    "document_date": to_ontario_utc_timestamp(ed),
                    "receive_date": to_ontario_utc_timestamp(rd),
                    "date_entered_in_emr": None,
                    "description": rpt.get("notes"),
                    "content_type": content_type[:100],
                    "content_url": target_blob,
                    "content_size": blob_size,
                    "content_data": None,  # Never put file bytes in DB
                    "content_title": f"{rpt.get('report_class') or 'Report'} - {rpt.get('sub_class') or 'Document'}"[:500],
                    "source_author_name": (rpt.get("author") or "")[:255] or None,
                    "report_content_text": rpt.get("text_content"),
                    "visible_to_patient": False,  # Safety override
                    "notify_patient_on_release": False,  # Safety override (live default is TRUE)
                    "reviewed_at": None,  # Safety override
                    "fhir_resource": doc_fhir,
                },
            )
        )

        # If valid TIFF (companion OR inline), also create a browser-viewable PDF derivative while preserving the original TIFF
        if not quarantined and file_ext in {"tif", "tiff"} and raw_bytes is not None:
            try:
                pdf_bytes = convert_tiff_to_pdf(raw_bytes)
                pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
                pdf_staging = validate_blob_path(
                    f"jobs/{job_id}/derivatives/{safe_patient_key}/{pdf_sha[:12]}_viewing.pdf",
                    required_prefix=f"jobs/{job_id}/",
                )
                storage.put_bytes(settings.staging_container, pdf_staging, pdf_bytes, content_type="application/pdf")
                deriv_key = f"{rec_key}:pdf_derivative"
                safe_deriv_stem = sanitize_path_segment(
                    deriv_key.replace(":", "_"), fallback=f"document_{idx}_pdf_derivative"
                )
                deriv_target = validate_blob_path(
                    f"patient/{patient_uuid}/migrated/{job_id}/{safe_deriv_stem}.pdf",
                    required_prefix=f"patient/{patient_uuid}/migrated/{job_id}/",
                )
                deriv_fhir: dict[str, Any] = {
                    "resourceType": "DocumentReference",
                    "derivedFrom": rec_key,
                    "originalSha256": blob_sha256,
                    "sha256": pdf_sha,
                }
                _attach_partial_date(deriv_fhir, "documentDate", ed)
                _attach_partial_date(deriv_fhir, "receiveDate", rd)
                bundle.records.append(
                    StagedRecord(
                        target_table="fhir_documents",
                        source_system=source_system,
                        source_record_key=deriv_key,
                        source_content_hash=pdf_sha,
                        blob_staging_path=pdf_staging,
                        blob_target_path=deriv_target,
                        blob_content_type="application/pdf",
                        blob_sha256=pdf_sha,
                        row={
                            "patient_id": patient_uuid,
                            "status": "current",
                            "category": report_class,
                            "document_type": "tiff_pdf_viewing_derivative",
                            "document_subtype": report_sub,
                            "document_date": to_ontario_utc_timestamp(ed),
                            "receive_date": to_ontario_utc_timestamp(rd),
                            "date_entered_in_emr": None,
                            "description": rpt.get("notes"),
                            "content_type": "application/pdf",
                            "content_url": deriv_target,
                            "content_size": len(pdf_bytes),
                            "content_data": None,
                            "content_title": f"{rpt.get('report_class') or 'Report'} (PDF Viewing Copy)"[:500],
                            "source_author_name": (rpt.get("author") or "")[:255] or None,
                            "visible_to_patient": False,
                            "notify_patient_on_release": False,
                            "reviewed_at": None,
                            "fhir_resource": deriv_fhir,
                        },
                    )
                )
            except Exception:
                bundle.warnings.append(
                    {
                        "category": "attachments",
                        "code": "tiff_pdf_conversion_failed",
                        "severity": "warning",
                        "source_path": f"{chart.source_file}/Reports[{idx}]",
                        "raw_text": f"Could not generate PDF viewing copy for TIFF attachment {rec_key}; original TIFF preserved.",
                    }
                )

        # If this is an accepted Lab or Diagnostic Imaging/Radiology report, also stage fhir_diagnostic_reports
        rc_low = (rpt.get("report_class") or "").strip().lower()
        is_lab_report = rc_low in {"lab", "lab report", "laboratory"}
        is_rad_report = any(
            k in rc_low for k in ("diagnostic imaging", "imaging", "radiology", "x-ray", "mri", "ct scan", "ultrasound")
        ) or rc_low == "di"
        if not quarantined and target_blob and (is_lab_report or is_rad_report):
            dr_prefix = "pdf_lab" if is_lab_report else "rad_report"
            dr_key = f"{dr_prefix}:{patient_key}:{rpt.get('source_id') or idx}"
            rpt_dr_fhir: dict[str, Any] = {
                "resourceType": "DiagnosticReport",
                "sourceSystem": source_system,
                "sha256": blob_sha256,
            }
            _attach_partial_date(rpt_dr_fhir, "effectiveDate", ed)
            _attach_partial_date(rpt_dr_fhir, "receiveDate", rd)
            bundle.records.append(
                StagedRecord(
                    target_table="fhir_diagnostic_reports",
                    source_system=source_system,
                    source_record_key=dr_key,
                    source_content_hash=_stable_hash({dr_prefix: rpt, "sha256": blob_sha256}),
                    blob_staging_path=blob_staging_path,
                    blob_target_path=target_blob,
                    blob_content_type=content_type,
                    blob_sha256=blob_sha256,
                    row={
                        "patient_id": patient_uuid,
                        "status": "final",
                        "review_status": "unreviewed",  # Safety invariant
                        "category": "LAB" if is_lab_report else "RAD",
                        "report_class": report_class,
                        "report_sub_class": report_sub,
                        "emr_test_name": (rpt.get("sub_class") or ("PDF Lab Report" if is_lab_report else "Radiology Report"))[:255],
                        "performing_lab_name": (rpt.get("facility") or "")[:255] or None,
                        "effective_date": to_ontario_utc_timestamp(ed),
                        "receive_date": to_ontario_utc_timestamp(rd),
                        "date_entered_in_emr": None,
                        "notes": rpt.get("notes"),
                        "presented_form_url": target_blob,
                        "presented_form_content_type": content_type[:100],
                        "visible_to_patient": False,  # Safety invariant
                        "fhir_resource": rpt_dr_fhir,
                    },
                )
            )

    # Validate any extracted inline base64 <Media> not referenced by a <Reports> entry so no decoded bytes escape ClamAV.
    for ref_id, em in chart.extracted_media.items():
        if ref_id in processed_inline_refs:
            continue
        unreferenced_bytes = storage.get_bytes(settings.staging_container, em.staging_path)
        unreferenced_val = validate_attachment_bytes(unreferenced_bytes, filename=f"{ref_id}.bin")
        safe_ref = sanitize_path_segment(ref_id, fallback="inline")
        q_path = validate_blob_path(
            f"jobs/{job_id}/quarantine/{safe_patient_key}/{em.sha256[:12]}_{safe_ref}.bin",
            required_prefix=f"jobs/{job_id}/",
        )
        storage.put_bytes(
            settings.staging_container,
            q_path,
            unreferenced_bytes,
            content_type="application/octet-stream",
        )
        storage.delete_blob(settings.staging_container, em.staging_path)
        warn_severity = (
            "blocking"
            if unreferenced_val.reason_code in {"malware_scanner_unavailable", "malware_scanner_error"}
            else "warning"
        )
        bundle.warnings.append(
            {
                "category": "attachments",
                "code": unreferenced_val.reason_code or "unreferenced_inline_media_quarantined",
                "severity": warn_severity,
                "source_path": f"{chart.source_file}/Media[{ref_id}]",
                "raw_text": (
                    f"{unreferenced_val.message or 'Unreferenced inline <Media> quarantined.'} "
                    f"(sha256={em.sha256}, size={em.size_bytes}, quarantine_path={q_path})"
                ),
            }
        )

    # 12. Measurements / Vitals -> fhir_observations + cdm_flowsheet_entries
    for idx, msr in enumerate(chart.measurements):
        md = parse_partial_date(
            msr.get("date", {}).get("full"),
            msr.get("date", {}).get("year_month"),
            msr.get("date", {}).get("year_only"),
        )
        si_items = normalize_vital_to_si(msr.get("type") or "", msr.get("value") or "", msr.get("unit"))
        partial_note = f"Partial date: {md.raw_text}" if md and md.full_date is None and md.raw_text else None
        cdm_notes = " | ".join(p for p in (msr.get("notes"), partial_note) if p) or None
        for sub_idx, si in enumerate(si_items):
            if si.get("warning"):
                w = dict(si["warning"])
                w.setdefault("source_path", f"{chart.source_file}/Measurements[{idx}]")
                bundle.warnings.append(w)
            obs_key = (
                f"vital:{patient_key}:{msr['source_id']}:{sub_idx}"
                if msr.get("source_id")
                else _fallback_key("vital", patient_key, msr.get("type"), msr.get("value"), idx, sub_idx)
            )
            vital_fhir: dict[str, Any] = {
                "resourceType": "Observation",
                "rawValue": si.get("raw_value"),
                "rawUnit": si.get("raw_unit"),
                "sourceSystem": source_system,
            }
            if si.get("unit_missing"):
                vital_fhir["unitMissing"] = True
            _attach_partial_date(vital_fhir, "effectiveDateTime", md)
            bundle.records.append(
                StagedRecord(
                    target_table="fhir_observations",
                    source_system=source_system,
                    source_record_key=obs_key,
                    source_content_hash=_stable_hash({"msr": msr, "si": si}),
                    row={
                        "patient_id": patient_uuid,
                        "status": "final",
                        "category": "vital-signs",
                        "code_system": si.get("code_system"),
                        "code_value": si.get("code_value"),
                        "code_display": si.get("code_display"),
                        "code_text": si.get("code_text"),
                        "effective_datetime": to_ontario_utc_timestamp(md),
                        "value_quantity_value": si.get("value_numeric"),
                        "value_quantity_unit": si.get("unit"),
                        "value_string": si.get("value_string"),
                        "value_type": "quantity" if si.get("value_numeric") is not None else "string",
                        "notes": msr.get("notes"),
                        "fhir_resource": vital_fhir,
                    },
                )
            )
            cdm_key = f"cdm:{obs_key}"
            bundle.records.append(
                StagedRecord(
                    target_table="cdm_flowsheet_entries",
                    source_system=source_system,
                    source_record_key=cdm_key,
                    source_content_hash=_stable_hash({"cdm": si, "notes": cdm_notes, "date": md.raw_text if md else None}),
                    row={
                        "patient_id": patient_uuid,
                        "flowsheet_type": "vitals",
                        "element_code": (si.get("code_value") or msr.get("type") or "MSR")[:50],
                        "element_name": (si.get("code_display") or msr.get("type") or "Measurement")[:255],
                        "value_numeric": si.get("value_numeric"),
                        "value_string": si.get("value_string") or f"{si.get('raw_value')} {si.get('raw_unit') or ''}".strip(),
                        "entry_date": to_ontario_utc_timestamp(md),
                        "notes": cdm_notes,
                    },
                )
            )

    # 13. Appointments from CDS XML -> fhir_appointments (requires_payment = FALSE, auto_assigned_doctor = FALSE)
    for idx, apt in enumerate(chart.appointments):
        rec_key = (
            f"appointment:{patient_key}:{apt['source_id']}"
            if apt.get("source_id")
            else _fallback_key("appointment", patient_key, apt.get("date"), apt.get("time"), idx)
        )
        dp = apt.get("date_parts") or {}
        apt_d = parse_partial_date(
            dp.get("full") or (apt.get("date") if apt.get("date") and len(str(apt.get("date"))) >= 10 else None),
            dp.get("year_month") or (apt.get("date") if apt.get("date") and len(str(apt.get("date"))) == 7 else None),
            dp.get("year_only") or (apt.get("date") if apt.get("date") and len(str(apt.get("date"))) == 4 else None),
        )
        loc = localize_appointment_timestamp(apt_d, apt.get("time"))
        start_iso = loc.start_iso
        apt_fhir: dict[str, Any] = {"resourceType": "Appointment", "source": "cds_xml", "sourceSystem": source_system}
        _attach_partial_date(apt_fhir, "startDateTime", apt_d)
        if loc.time_unknown:
            apt_fhir["timeUnknown"] = True
            apt_fhir["timeUnknownReason"] = loc.reason
            if loc.raw_time:
                apt_fhir["rawAppointmentTime"] = loc.raw_time
            bundle.warnings.append(
                {
                    "category": "appointments",
                    "code": loc.reason or "missing_appointment_time",
                    "severity": "warning",
                    "source_path": f"{chart.source_file}/Appointments[{idx}]",
                    "raw_text": (
                        f"Appointment on {apt_d.full_date.isoformat() if apt_d and apt_d.full_date else ''} has "
                        f"{'missing' if loc.reason == 'missing_appointment_time' else f'unparseable ({loc.raw_time!r})'} "
                        f"time; stored at clinic-day start (00:00 America/Toronto) with timeUnknown=true for review."
                    ),
                }
            )
        if apt.get("provider") or apt.get("provider_ohip_id"):
            apt_fhir["provider"] = {"name": apt.get("provider"), "ohip_id": apt.get("provider_ohip_id")}
            bundle.warnings.append(
                {
                    "category": "appointments",
                    "code": "unmapped_clinical_field",
                    "severity": "warning",
                    "source_path": f"{chart.source_file}/Appointments[{idx}]/Provider",
                    "raw_text": (
                        f"Appointment provider not linked to fhir_practitioners FK (preserved in fhir_resource): "
                        f"name={apt.get('provider') or ''}, ohip={apt.get('provider_ohip_id') or ''}"
                    ),
                }
            )
        bundle.records.append(
            StagedRecord(
                target_table="fhir_appointments",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash(apt),
                row={
                    "patient_id": patient_uuid,
                    "display_id": _display_id("APT", source_system, rec_key),
                    "status": (apt.get("status") or "fulfilled").lower(),
                    "reason_code_text": apt.get("purpose"),
                    "start_datetime": start_iso,
                    "minutes_duration": _parse_int(apt.get("duration")) or 15,
                    "requires_payment": False,  # Safety override (live default is TRUE)
                    "auto_assigned_doctor": False,  # Safety override (live default is TRUE)
                    "appointment_notes": apt.get("notes"),
                    "fhir_resource": apt_fhir,
                },
            )
        )

    if bundle.warnings:
        bundle.risk_score += min(len(bundle.warnings) * 2, 20)
        bundle.risk_reasons.append("has_warnings")

    return bundle
