"""Stage 3: Deterministic CDS -> Northstar FHIR R4 mapper with clinical safety overrides."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.core.attachments import convert_tiff_to_pdf, guess_content_type, resolve_companion_file
from app.core.cds_parser import ParsedPatientChart
from app.core.encryption import FieldEncryptor
from app.core.normalizer import (
    is_nkda_text,
    normalize_allergy_severity,
    normalize_din,
    normalize_vital_to_si,
    parse_partial_date,
)
from app.core.upload import StorageBackend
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
) -> MappedPatientBundle:
    """Deterministically map a ParsedPatientChart to Northstar FHIR R4 rows with strict safety overrides."""
    settings = get_settings()
    demo = chart.demographics
    patient_key = str(demo.get("vendor_patient_id") or Path(chart.source_file).stem)
    patient_uuid = existing_patient_id or str(
        uuid.uuid5(uuid.NAMESPACE_URL, f"northstar:migration:{source_system}:patient:{patient_key}")
    )

    bundle = MappedPatientBundle(patient_key=patient_key, patient_uuid=patient_uuid)
    bundle.warnings.extend(chart.warnings)

    # 1. Demographics -> fhir_patients
    phones = demo.get("phones") or {}
    primary_phone = phones.get("C") or phones.get("R") or phones.get("W")
    hin_raw = demo.get("health_card_number")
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

    patient_row: dict[str, Any] = {
        "id": patient_uuid,
        "display_id": _display_id("PAT", source_system, patient_key),
        "email": email_raw,
        "password_hash": None,  # Safety override: never create patient login accounts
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
        "phone": encryptor.encrypt_str(primary_phone),
        "phone_cell": encryptor.encrypt_str(phones.get("C")),
        "phone_residence": encryptor.encrypt_str(phones.get("R")),
        "phone_work": encryptor.encrypt_str(phones.get("W")),
        "address_line": demo.get("address_line"),
        "address_city": demo.get("address_city"),
        "address_state": demo.get("address_state"),
        "address_postal_code": demo.get("address_postal_code"),
        "enrolment_status": demo.get("enrolment_status") or "unrostered",
        # Safety overrides: suppress all patient notifications on import
        "sms_notifications": False,
        "email_notifications": False,
        "push_notifications": False,
        "fhir_resource": {"resourceType": "Patient", "sourceSystem": source_system, "cdsVersion": chart.cds_version},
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
    if demo.get("enrolment_status"):
        cov_key = f"coverage:{patient_key}"
        bundle.records.append(
            StagedRecord(
                target_table="fhir_coverage",
                source_system=source_system,
                source_record_key=cov_key,
                source_content_hash=_stable_hash({"status": demo.get("enrolment_status"), "date": demo.get("enrolment_date")}),
                row={
                    "patient_id": patient_uuid,
                    "identifier": patient_key,
                    "status": "active",
                    "coverage_type": demo.get("enrolment_status"),
                    "period_start": demo.get("enrolment_date")[:10] if demo.get("enrolment_date") else None,
                    "fhir_resource": {"resourceType": "Coverage", "sourceSystem": source_system},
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
        rec_key = (
            f"allergy:{patient_key}:{alg['source_id']}"
            if alg.get("source_id")
            else _fallback_key("allergy", patient_key, sub_text, alg.get("reaction"), idx)
        )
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
                    "allergy_type": "allergy",
                    "category": "medication" if (alg.get("property") or "").upper() == "DR" else "other",
                    "criticality": crit,
                    "severity": sev,
                    "substance_text": sub_text,
                    "original_text": sub_text,
                    "reaction_manifestation": alg.get("reaction"),
                    "onset_datetime": sd.full_date.isoformat() if sd and sd.full_date else None,
                    "onset_string": sd.raw_text if sd else None,
                    "needs_reconciliation": bool(is_uncoded or needs_rev),
                    "target_type": "ingredient",
                    "notes": alg.get("notes"),
                    "fhir_resource": {
                        "resourceType": "AllergyIntolerance",
                        "allergyState": "nkda" if is_nkda else ("uncoded" if is_uncoded else "coded"),
                        "sourceSeverityCode": alg.get("severity_code"),
                    },
                },
            )
        )

    # 3. Medications -> fhir_medications (+ fhir_medication_requests when discrete Rx present)
    active_med_count = 0
    for idx, med in enumerate(chart.medications):
        drug_name = med.get("drug_name") or "Unnamed Medication"
        din = normalize_din(med.get("din"))
        past_flag = (med.get("past_med") or "").strip().upper()
        status_raw = (med.get("status") or "").strip().lower()
        long_term_raw = (med.get("long_term") or "").strip().upper()
        long_term = long_term_raw == "Y"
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

        # Determine active vs past; flag truly ambiguous cases instead of guessing
        ambiguous_status = False
        if past_flag == "Y" or status_raw in {"stopped", "completed", "inactive", "discontinued"} or (end_d and end_d.full_date):
            is_past = True
            med_status = "completed"
        elif status_raw == "active" or (long_term and past_flag != "Y"):
            is_past = False
            med_status = "active"
            active_med_count += 1
        elif long_term_raw == "N" and past_flag == "N":
            # Short-course prescription: decide active vs completed from dates/duration if possible
            duration_days = _parse_int(med.get("duration"))
            if start_d and start_d.full_date and duration_days is not None and duration_days > 0:
                if start_d.full_date + timedelta(days=duration_days) < date.today():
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
                    "effective_start": start_d.full_date.isoformat() if start_d and start_d.full_date else None,
                    "effective_end": end_d.full_date.isoformat() if end_d and end_d.full_date else None,
                    "is_long_term": long_term,
                    "is_past_medication": is_past,
                    "needs_reconciliation": bool(missing_din_active or ambiguous_status),
                    "reconciliation_reason": "missing_din" if missing_din_active else ("ambiguous_status" if ambiguous_status else None),
                    "notes": med.get("notes"),
                    "fhir_resource": {"resourceType": "MedicationStatement", "sourceSystem": source_system},
                },
            )
        )

        # Discrete prescription -> fhir_medication_requests
        if med.get("rx_date", {}).get("full") or med.get("quantity"):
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
                        "route": (med.get("route") or "")[:100] or None,
                        "status": med_status,
                        "din": din,
                        "drug_strength": med.get("strength"),
                        "quantity": _parse_float(med.get("quantity")),
                        "number_of_refills": _parse_int(med.get("refills")) or 0,
                        "is_long_term": long_term,
                        "is_past_medication": is_past,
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
        rec_key = (
            f"condition:{patient_key}:{prob['source_id']}"
            if prob.get("source_id")
            else _fallback_key("condition", patient_key, prob.get("description"), idx)
        )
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
                    "code_text": prob.get("description") or "Unspecified problem",
                    "original_text": prob.get("description"),
                    "onset_datetime": od.full_date.isoformat() if od and od.full_date else None,
                    "onset_string": od.raw_text if od else None,
                    "visible_to_patient": False,  # Safety override (live default is TRUE)
                    "notes": prob.get("notes"),
                    "fhir_resource": {"resourceType": "Condition", "sourceSystem": source_system},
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
        is_surgical = "surg" in (ph.get("category") or "").lower() or "ectomy" in (ph.get("description") or "").lower()
        if is_surgical:
            rec_key = (
                f"procedure:{patient_key}:{ph['source_id']}"
                if ph.get("source_id")
                else _fallback_key("procedure", patient_key, ph.get("description"), idx)
            )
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
                        "code_text": ph.get("description") or "Unspecified procedure",
                        "original_text": ph.get("description"),
                        "performed_datetime": ed.full_date.isoformat() if ed and ed.full_date else None,
                        "performed_string": ed.raw_text if ed else None,
                        "notes": ph.get("notes"),
                        "fhir_resource": {"resourceType": "Procedure", "sourceSystem": source_system},
                    },
                )
            )
        else:
            rec_key = (
                f"past_condition:{patient_key}:{ph['source_id']}"
                if ph.get("source_id")
                else _fallback_key("past_condition", patient_key, ph.get("description"), idx)
            )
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
                        "code_text": ph.get("description") or "Unspecified past health item",
                        "original_text": ph.get("description"),
                        "onset_datetime": ed.full_date.isoformat() if ed and ed.full_date else None,
                        "onset_string": ed.raw_text if ed else None,
                        "visible_to_patient": False,  # Safety override
                        "notes": ph.get("notes"),
                        "fhir_resource": {"resourceType": "Condition", "sourceSystem": source_system},
                    },
                )
            )

    # 6. Family History -> fhir_family_history
    for idx, fh in enumerate(chart.family_history):
        rec_key = (
            f"family:{patient_key}:{fh['source_id']}"
            if fh.get("source_id")
            else _fallback_key("family", patient_key, fh.get("relationship"), fh.get("description"), idx)
        )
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
                    "age_at_onset": _parse_int(fh.get("age_at_onset")),
                    "notes": fh.get("notes"),
                    "fhir_resource": {"resourceType": "FamilyMemberHistory", "sourceSystem": source_system},
                },
            )
        )

    # 7. Risk Factors -> fhir_observations (social-history)
    for idx, rf in enumerate(chart.risk_factors):
        rec_key = (
            f"risk_factor:{patient_key}:{rf['source_id']}"
            if rf.get("source_id")
            else _fallback_key("risk_factor", patient_key, rf.get("risk_factor"), idx)
        )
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
                    "value_string": rf.get("risk_factor"),
                    "value_type": "string",
                    "notes": rf.get("notes"),
                    "fhir_resource": {"resourceType": "Observation", "sourceSystem": source_system},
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
        rec_key = (
            f"immunization:{patient_key}:{imm['source_id']}"
            if imm.get("source_id")
            else _fallback_key("immunization", patient_key, imm.get("vaccine_name"), d.raw_text if d else "", idx)
        )
        bundle.records.append(
            StagedRecord(
                target_table="fhir_immunizations",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash(imm),
                row={
                    "patient_id": patient_uuid,
                    "vaccine_name": (imm.get("vaccine_name") or "Unknown Vaccine")[:255],
                    "vaccine_text": imm.get("vaccine_name"),
                    "immunization_type": imm.get("immunization_type"),
                    "administered_date": d.full_date.isoformat() if d and d.full_date else None,
                    "administered_date_precision": d.precision if d else "day",
                    "status": "not-done" if (imm.get("refused") or "").upper() == "Y" else "completed",
                    "lot_number": imm.get("lot_number"),
                    "route": imm.get("route"),
                    "site": imm.get("site"),
                    "manufacturer": imm.get("manufacturer"),
                    "performer_name": imm.get("performer"),
                    "refusal_reason": imm.get("refusal_reason"),
                    "original_text": imm.get("vaccine_name"),
                    "notes": imm.get("notes") or (f"Partial date: {d.raw_text}" if d and not d.full_date else None),
                    "fhir_resource": {"resourceType": "Immunization", "sourceSystem": source_system},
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
        rec_key = (
            f"encounter:{patient_key}:{note['source_id']}"
            if note.get("source_id")
            else _fallback_key("encounter", patient_key, ed.raw_text if ed else "", idx)
        )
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
                    "period_start": ed.full_date.isoformat() if ed and ed.full_date else datetime.now(timezone.utc).isoformat(),
                    "period_end": ed.full_date.isoformat() if ed and ed.full_date else None,
                    "current_phase": None,
                    "physician_review_required": False,
                    "physician_review_status": "not_applicable",
                    "doctor_status": "historical_archived",
                    "can_resume": False,
                    "expires_at": None,
                    "service_provider_reference": f"Organization/{source_system}",
                    "is_historical_import": True,
                    "fhir_resource": {
                        "resourceType": "Encounter",
                        "sourceSystem": source_system,
                        "sourceAuthorName": note.get("author"),
                        "isHistoricalImport": True,
                    },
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
                    "collection_datetime": cd.full_date.isoformat() if cd and cd.full_date else None,
                    "visible_to_patient": False,  # Safety invariant
                    "fhir_resource": {"resourceType": "DiagnosticReport", "sourceSystem": source_system},
                },
            )
        )
        for lidx, lab in enumerate(lab_items):
            lcd = parse_partial_date(
                lab.get("collection_date", {}).get("full"),
                lab.get("collection_date", {}).get("year_month"),
                lab.get("collection_date", {}).get("year_only"),
            ) or cd
            num_val = _parse_float(lab.get("result"))
            if (lab.get("abnormal_flag") or "").upper() in {"H", "L", "HH", "LL", "A", "AA"}:
                bundle.risk_score += 15
                bundle.risk_reasons.append("abnormal_lab")
            obs_key = (
                f"lab_obs:{patient_key}:{lab['source_id']}"
                if lab.get("source_id")
                else _fallback_key("lab_obs", patient_key, acc, lab.get("test_name"), lidx)
            )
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
                        "effective_datetime": lcd.full_date.isoformat() if lcd and lcd.full_date else datetime.now(timezone.utc).isoformat(),
                        "value_quantity_value": num_val,
                        "value_quantity_unit": lab.get("unit"),
                        "value_string": None if num_val is not None else lab.get("result"),
                        "value_type": "quantity" if num_val is not None else "string",
                        "reference_range_low": _parse_float(lab.get("ref_low")),
                        "reference_range_high": _parse_float(lab.get("ref_high")),
                        "reference_range_text": lab.get("ref_text"),
                        "abnormal_flag": lab.get("abnormal_flag"),
                        "lab_notes": lab.get("notes"),
                        "fhir_resource": {"resourceType": "Observation", "sourceSystem": source_system},
                    },
                )
            )

    # 11. Reports & Attachments -> fhir_documents (+ TIFF->PDF derivative, keeping original)
    for idx, rpt in enumerate(chart.reports):
        ed = parse_partial_date(
            rpt.get("event_date", {}).get("full"),
            rpt.get("event_date", {}).get("year_month"),
            rpt.get("event_date", {}).get("year_only"),
        )
        file_ext = (rpt.get("file_ext") or "pdf").lower().lstrip(".")
        content_type = guess_content_type(file_ext)
        blob_staging_path: str | None = None
        blob_sha256: str | None = None
        blob_size: int | None = None
        raw_bytes: bytes | None = None

        if rpt.get("inline_ref") and rpt["inline_ref"] in chart.extracted_media:
            em = chart.extracted_media[rpt["inline_ref"]]
            blob_staging_path = em.staging_path
            blob_sha256 = em.sha256
            blob_size = em.size_bytes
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
            )
            if resolved:
                bundle.referenced_companions.add(resolved)
                raw_bytes = companion_loader(resolved)
                blob_size = len(raw_bytes)
                blob_sha256 = hashlib.sha256(raw_bytes).hexdigest()
                blob_staging_path = f"jobs/{job_id}/attachments/{patient_key}/{blob_sha256[:12]}_{Path(resolved).name}"
                storage.put_bytes(settings.staging_container, blob_staging_path, raw_bytes, content_type=content_type)
            else:
                bundle.warnings.append(
                    {
                        "category": "attachments",
                        "code": "missing_companion_attachment",
                        "severity": "warning",
                        "source_path": f"{chart.source_file}/Reports[{idx}]",
                        "raw_text": f"Referenced attachment not found in archive: {rpt['media_path']}",
                    }
                )

        rec_key = (
            f"document:{patient_key}:{rpt['source_id']}"
            if rpt.get("source_id")
            else _fallback_key("document", patient_key, rpt.get("report_class"), rpt.get("media_path"), idx)
        )
        target_blob = (
            f"patient/{patient_uuid}/migrated/{job_id}/{rec_key.replace(':', '_')}.{file_ext}"
            if blob_staging_path
            else None
        )
        bundle.records.append(
            StagedRecord(
                target_table="fhir_documents",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash({"rpt": rpt, "sha256": blob_sha256}),
                blob_staging_path=blob_staging_path,
                blob_target_path=target_blob,
                blob_content_type=content_type,
                blob_sha256=blob_sha256,
                row={
                    "patient_id": patient_uuid,
                    "status": "current",
                    "category": rpt.get("report_class") or "clinical-document",
                    "document_type": rpt.get("report_class") or "migrated_report",
                    "document_subtype": rpt.get("sub_class"),
                    "document_date": ed.full_date.isoformat() if ed and ed.full_date else datetime.now(timezone.utc).isoformat(),
                    "content_type": content_type,
                    "content_url": target_blob,
                    "content_size": blob_size,
                    "content_data": None,  # Never put file bytes in DB
                    "content_title": f"{rpt.get('report_class') or 'Report'} - {rpt.get('sub_class') or 'Document'}",
                    "source_author_name": rpt.get("author"),
                    "report_content_text": rpt.get("text_content"),
                    "visible_to_patient": False,  # Safety override
                    "notify_patient_on_release": False,  # Safety override (live default is TRUE)
                    "reviewed_at": None,  # Safety override
                    "fhir_resource": {"resourceType": "DocumentReference", "sourceSystem": source_system, "sha256": blob_sha256},
                },
            )
        )

        # If TIFF, also create a browser-viewable PDF derivative while preserving the original TIFF
        if file_ext in {"tif", "tiff"} and raw_bytes is not None:
            pdf_bytes = convert_tiff_to_pdf(raw_bytes)
            pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
            pdf_staging = f"jobs/{job_id}/derivatives/{patient_key}/{pdf_sha[:12]}_viewing.pdf"
            storage.put_bytes(settings.staging_container, pdf_staging, pdf_bytes, content_type="application/pdf")
            deriv_key = f"{rec_key}:pdf_derivative"
            deriv_target = f"patient/{patient_uuid}/migrated/{job_id}/{deriv_key.replace(':', '_')}.pdf"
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
                        "category": rpt.get("report_class") or "clinical-document",
                        "document_type": "tiff_pdf_viewing_derivative",
                        "document_subtype": rpt.get("sub_class"),
                        "document_date": ed.full_date.isoformat() if ed and ed.full_date else datetime.now(timezone.utc).isoformat(),
                        "content_type": "application/pdf",
                        "content_url": deriv_target,
                        "content_size": len(pdf_bytes),
                        "content_data": None,
                        "content_title": f"{rpt.get('report_class') or 'Report'} (PDF Viewing Copy)",
                        "source_author_name": rpt.get("author"),
                        "visible_to_patient": False,
                        "notify_patient_on_release": False,
                        "reviewed_at": None,
                        "fhir_resource": {
                            "resourceType": "DocumentReference",
                            "derivedFrom": rec_key,
                            "originalSha256": blob_sha256,
                            "sha256": pdf_sha,
                        },
                    },
                )
            )

        # If this is a PDF/TIFF lab report, also create a fhir_diagnostic_reports entry pointing to presented_form_url
        if (rpt.get("report_class") or "").lower() == "lab" and target_blob:
            dr_key = f"pdf_lab:{patient_key}:{rpt.get('source_id') or idx}"
            bundle.records.append(
                StagedRecord(
                    target_table="fhir_diagnostic_reports",
                    source_system=source_system,
                    source_record_key=dr_key,
                    source_content_hash=_stable_hash({"pdf_lab": rpt, "sha256": blob_sha256}),
                    row={
                        "patient_id": patient_uuid,
                        "status": "final",
                        "review_status": "unreviewed",
                        "category": "LAB",
                        "report_class": rpt.get("report_class"),
                        "report_sub_class": rpt.get("sub_class"),
                        "emr_test_name": rpt.get("sub_class") or "PDF Lab Report",
                        "presented_form_url": target_blob,
                        "presented_form_content_type": content_type,
                        "visible_to_patient": False,
                        "fhir_resource": {"resourceType": "DiagnosticReport", "sourceSystem": source_system},
                    },
                )
            )

    # 12. Measurements / Vitals -> fhir_observations + cdm_flowsheet_entries
    for idx, msr in enumerate(chart.measurements):
        md = parse_partial_date(
            msr.get("date", {}).get("full"),
            msr.get("date", {}).get("year_month"),
            msr.get("date", {}).get("year_only"),
        )
        si_items = normalize_vital_to_si(msr.get("type") or "", msr.get("value") or "", msr.get("unit"))
        for sub_idx, si in enumerate(si_items):
            obs_key = (
                f"vital:{patient_key}:{msr['source_id']}:{sub_idx}"
                if msr.get("source_id")
                else _fallback_key("vital", patient_key, msr.get("type"), msr.get("value"), idx, sub_idx)
            )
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
                        "effective_datetime": md.full_date.isoformat() if md and md.full_date else datetime.now(timezone.utc).isoformat(),
                        "value_quantity_value": si.get("value_numeric"),
                        "value_quantity_unit": si.get("unit"),
                        "value_string": si.get("value_string"),
                        "value_type": "quantity" if si.get("value_numeric") is not None else "string",
                        "fhir_resource": {
                            "resourceType": "Observation",
                            "rawValue": si.get("raw_value"),
                            "rawUnit": si.get("raw_unit"),
                            "sourceSystem": source_system,
                        },
                    },
                )
            )
            cdm_key = f"cdm:{obs_key}"
            bundle.records.append(
                StagedRecord(
                    target_table="cdm_flowsheet_entries",
                    source_system=source_system,
                    source_record_key=cdm_key,
                    source_content_hash=_stable_hash({"cdm": si}),
                    row={
                        "patient_id": patient_uuid,
                        "flowsheet_type": "vitals",
                        "element_code": (si.get("code_value") or msr.get("type") or "MSR")[:50],
                        "element_name": (si.get("code_display") or msr.get("type") or "Measurement")[:255],
                        "value_numeric": si.get("value_numeric"),
                        "value_string": si.get("value_string") or f"{si.get('raw_value')} {si.get('raw_unit') or ''}".strip(),
                        "entry_date": md.full_date.isoformat() if md and md.full_date else datetime.now(timezone.utc).isoformat(),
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
        start_iso = None
        if apt.get("date"):
            t = apt.get("time") or "09:00"
            start_iso = f"{apt['date'][:10]}T{t[:5]}:00+00:00"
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
                    "fhir_resource": {"resourceType": "Appointment", "source": "cds_xml", "sourceSystem": source_system},
                },
            )
        )

    if bundle.warnings:
        bundle.risk_score += min(len(bundle.warnings) * 2, 20)
        bundle.risk_reasons.append("has_warnings")

    return bundle
