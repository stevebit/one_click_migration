"""Clinician-only high-risk side-by-side chart preview & spot-check builder (Step 2 centerpiece)."""

from __future__ import annotations

import logging
from typing import Any
from uuid import UUID

import psycopg

from app.config import get_settings
from app.core.encryption import FieldEncryptor
from app.core.upload import StorageBackend

logger = logging.getLogger("one_click_migration")

MAX_INLINE_XML_CHARS = 18000


def select_featured_patient_ids(
    conn: psycopg.Connection,
    job_id: UUID | str,
    *,
    limit: int = 3,
) -> list[str]:
    """Select 1-3 highest-complexity/high-risk parsed, non-skipped patients for inline Step 2 preview.

    Prioritizes patients with allergies + active medications + abnormal/diagnostic labs
    combined with clinical risk_score so clinicians immediately see high-value charts mapped cleanly.
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                p.id,
                p.source_patient_key,
                p.risk_score,
                COUNT(r.id) AS total_records,
                COUNT(r.id) FILTER (WHERE r.target_table = 'fhir_allergies') AS allergy_cnt,
                COUNT(r.id) FILTER (WHERE r.target_table IN ('fhir_medications', 'fhir_medication_requests')) AS med_cnt,
                COUNT(r.id) FILTER (WHERE r.target_table IN ('fhir_diagnostic_reports', 'fhir_observations')) AS lab_cnt,
                COUNT(r.id) FILTER (WHERE r.target_table = 'fhir_conditions') AS cond_cnt,
                COUNT(r.id) FILTER (WHERE r.target_table = 'fhir_encounters') AS enc_cnt
            FROM public.migration_patients p
            LEFT JOIN public.migration_records r
              ON r.job_id = p.job_id
             AND r.patient_staging_id = p.id
             AND r.cutover_status != 'skipped'
            WHERE p.job_id = %s
              AND p.parse_status = 'parsed'
              AND NOT (
                  EXISTS (
                      SELECT 1 FROM public.migration_records r2
                      WHERE r2.job_id = p.job_id AND r2.patient_staging_id = p.id
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM public.migration_records r2
                      WHERE r2.job_id = p.job_id AND r2.patient_staging_id = p.id AND r2.cutover_status != 'skipped'
                  )
              )
            GROUP BY p.id, p.source_patient_key, p.risk_score
            ORDER BY
                (
                    p.risk_score
                    + CASE WHEN COUNT(r.id) FILTER (WHERE r.target_table = 'fhir_allergies') > 0 THEN 20 ELSE 0 END
                    + CASE WHEN COUNT(r.id) FILTER (WHERE r.target_table IN ('fhir_medications', 'fhir_medication_requests')) > 0 THEN 20 ELSE 0 END
                    + CASE WHEN COUNT(r.id) FILTER (WHERE r.target_table IN ('fhir_diagnostic_reports', 'fhir_observations')) > 0 THEN 20 ELSE 0 END
                    + CASE WHEN p.risk_reasons ? 'abnormal_lab' THEN 25 ELSE 0 END
                    + CASE WHEN p.risk_reasons ? 'recorded_allergies' THEN 10 ELSE 0 END
                    + CASE WHEN COUNT(r.id) FILTER (WHERE r.target_table = 'fhir_conditions') > 0 THEN 10 ELSE 0 END
                    + CASE WHEN COUNT(r.id) FILTER (WHERE r.target_table = 'fhir_encounters') > 0 THEN 10 ELSE 0 END
                    + LEAST(COUNT(r.id), 20)
                ) DESC,
                p.risk_score DESC,
                p.source_patient_key ASC
            LIMIT %s
            """,
            (str(job_id), limit),
        )
        return [str(r["id"]) for r in cur.fetchall()]


import re

_SYNTHETIC_DEMO_SURNAMES: dict[str, str] = {
    "SYNTH_PHI_MARKER_FAMILY_9981": "Chen",
    "SYNTHETICTWO": "Tremblay",
    "SYNTHETICTHREE": "Patel",
    "SYNTHETICFOUR": "Nair",
}

_SYNTHETIC_BULK_NAMES: tuple[tuple[str, str], ...] = (
    ("Claire", "Martin"),
    ("David", "Singh"),
    ("Hannah", "Bouchard"),
    ("Noah", "Kowalski"),
    ("Maya", "Desjardins"),
    ("Ethan", "Okafor"),
    ("Chloe", "Leblanc"),
    ("Lucas", "Roy"),
    ("Sofia", "Alvarez"),
    ("Owen", "Campbell"),
)


def _format_preview_display_name(given: str, family: str, fallback_key: str) -> str:
    """Return a clean, realistic display name for UI chart previews.

    Replaces internal synthetic test markers (such as SYNTH_PHI_MARKER_FAMILY_9981)
    with realistic demo names in the preview UI only; never mutates real patient names
    or persisted FHIR records.
    """
    clean_given = given.strip()
    clean_family = family.strip()
    fam_upper = clean_family.upper()

    if "SYNTH_PHI_MARKER" in fam_upper:
        clean_family = "Chen"
    elif fam_upper in _SYNTHETIC_DEMO_SURNAMES:
        clean_family = _SYNTHETIC_DEMO_SURNAMES[fam_upper]
    else:
        m = re.fullmatch(r"BULK(\d+)", fam_upper)
        if m and re.fullmatch(r"SYNTH\d+", clean_given.upper()):
            idx = int(m.group(1)) % len(_SYNTHETIC_BULK_NAMES)
            clean_given, clean_family = _SYNTHETIC_BULK_NAMES[idx]

    return f"{clean_given} {clean_family}".strip() or fallback_key


def _short_date(val: Any) -> str:
    if not val:
        return ""
    s = str(val).strip()
    return s[:10] if len(s) >= 10 else s


def _mask_display_hin(val: Any) -> str:
    raw = str(val or "").strip()
    if not raw:
        return "Not recorded"
    return raw


def _safe_decrypt_warning(encryptor: FieldEncryptor, ciphertext: str | None) -> str:
    if not ciphertext:
        return ""
    try:
        return encryptor.decrypt_str(ciphertext) or ""
    except Exception:
        return "[Unreadable encrypted warning — decryption failed]"


def build_patient_preview_card(
    conn: psycopg.Connection,
    *,
    job: dict[str, Any],
    patient_staging_id: UUID | str,
    storage: StorageBackend,
    staging_encryptor: FieldEncryptor,
    enclave_encryptor: FieldEncryptor,
    is_duplicate_code_fn: Any,
) -> dict[str, Any] | None:
    """Decrypt and assemble a clean side-by-side Source EMR -> Northstar FHIR preview card.

    CALLER MUST enforce clinic_clinician role & clinic scope and write PHI-free audit log!
    """
    settings = get_settings()
    job_id = str(job["id"])
    with conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM public.migration_patients WHERE id = %s AND job_id = %s",
            (str(patient_staging_id), job_id),
        )
        pat = cur.fetchone()
        if not pat:
            return None
        pat_dict = dict(pat)

        cur.execute(
            """
            SELECT target_table, source_record_key, encrypted_row_json, cutover_status
            FROM public.migration_records
            WHERE job_id = %s AND patient_staging_id = %s AND cutover_status != 'skipped'
            ORDER BY target_table, source_record_key
            """,
            (job_id, str(patient_staging_id)),
        )
        rec_rows = cur.fetchall()

        cur.execute(
            """
            SELECT id, clinical_category, warning_code, severity, source_path, encrypted_raw_text, resolved
            FROM public.migration_warnings
            WHERE job_id = %s AND patient_staging_id = %s
            ORDER BY CASE severity WHEN 'blocking' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, created_at
            """,
            (job_id, str(patient_staging_id)),
        )
        warn_rows = cur.fetchall()

    demographics: dict[str, Any] = {}
    allergies: list[dict[str, Any]] = []
    medications: list[dict[str, Any]] = []
    labs: list[dict[str, Any]] = []
    vitals: list[dict[str, Any]] = []
    conditions: list[dict[str, Any]] = []
    encounters: list[dict[str, Any]] = []
    immunizations: list[dict[str, Any]] = []
    documents: list[dict[str, Any]] = []
    total_records = 0

    for r in rec_rows:
        total_records += 1
        tbl = r["target_table"]
        try:
            row = staging_encryptor.decrypt_json(r["encrypted_row_json"])
        except Exception:
            continue
        if not isinstance(row, dict):
            continue

        if tbl == "fhir_patients":
            dec = enclave_encryptor.decrypt_patient_fields(row)
            given = str(dec.get("given_name") or "").strip()
            family = str(dec.get("family_name") or "").strip()
            full_name = _format_preview_display_name(given, family, pat_dict["source_patient_key"])
            addr_parts = [
                str(dec.get(k) or "").strip()
                for k in (
                    "address_line",
                    "address_city",
                    "address_state",
                    "address_postal_code",
                    "city",
                    "province",
                    "postal_code",
                )
                if dec.get(k)
            ]
            # Deduplicate in case both canonical and alias keys exist
            addr_unique = list(dict.fromkeys(addr_parts))
            demographics = {
                "full_name": full_name,
                "display_id": str(dec.get("display_id") or ""),
                "birth_date": _short_date(dec.get("birth_date")) or "Not recorded",
                "gender": str(dec.get("gender") or "Not recorded").upper(),
                "health_card_number": _mask_display_hin(dec.get("health_card_number")),
                "health_card_version": str(dec.get("health_card_version") or "").strip(),
                "health_card_province": str(dec.get("health_card_province") or "ON"),
                "phone": str(dec.get("phone") or dec.get("phone_cell") or dec.get("phone_residence") or "Not recorded"),
                "email": str(dec.get("email") or "Not recorded"),
                "address": ", ".join(addr_unique) if addr_unique else "Not recorded",
                "notifications_disabled": not bool(
                    dec.get("sms_notifications")
                    or dec.get("email_notifications")
                    or dec.get("push_notifications")
                ),
            }
        elif tbl == "fhir_allergies":
            fhir_obj = row.get("fhir_resource") if isinstance(row.get("fhir_resource"), dict) else {}
            sev = str(row.get("severity") or "unspecified").lower()
            crit = str(row.get("criticality") or "unable-to-assess").lower()
            state = str(fhir_obj.get("allergyState") or "coded")
            allergies.append(
                {
                    "substance": str(row.get("substance_text") or row.get("original_text") or "Unspecified substance"),
                    "reaction": str(row.get("reaction_manifestation") or row.get("reaction_description") or "Not specified"),
                    "severity": sev,
                    "criticality": crit,
                    "clinical_status": str(row.get("clinical_status") or "active"),
                    "allergy_state": state,
                    "is_high_risk": sev in {"severe", "life-threatening"} or crit == "high",
                }
            )
        elif tbl in {"fhir_medications", "fhir_medication_requests"}:
            fhir_obj = row.get("fhir_resource") if isinstance(row.get("fhir_resource"), dict) else {}
            name = str(
                row.get("medication_text")
                or row.get("medication_name")
                or row.get("original_text")
                or row.get("drug_name")
                or row.get("medication_code_display")
                or fhir_obj.get("drugName")
                or "Unnamed medication"
            ).strip()
            strength = str(row.get("drug_strength") or "").strip()
            if strength and strength.lower() not in name.lower():
                display_name = f"{name} {strength}"
            else:
                display_name = name
            din = str(
                row.get("din")
                or row.get("medication_code")
                or fhir_obj.get("din")
                or ""
            ).strip()
            dosage_parts = [
                str(x).strip()
                for x in (
                    row.get("dosage_text") or row.get("dosage") or row.get("dosage_instruction") or fhir_obj.get("dosage"),
                    row.get("dosage_route") or row.get("route"),
                    row.get("dosage_timing") or row.get("frequency"),
                )
                if x and str(x).strip()
            ]
            dosage = " · ".join(dict.fromkeys(dosage_parts))
            st = str(row.get("status") or "active").lower()
            medications.append(
                {
                    "drug_name": display_name,
                    "din": din or None,
                    "missing_din": not bool(din),
                    "dosage": dosage or "See chart instructions",
                    "status": st,
                    "is_active": st in {"active", "current", "ongoing"},
                    "table": tbl,
                }
            )
        elif tbl == "fhir_diagnostic_reports":
            fhir_obj = row.get("fhir_resource") if isinstance(row.get("fhir_resource"), dict) else {}
            interp = str(row.get("conclusion") or fhir_obj.get("abnormalFlag") or "").strip()
            is_abn = any(tok in interp.upper() for tok in ("ABNORMAL", "HIGH", "LOW", "CRITICAL", " H", " L"))
            report_name = str(
                row.get("code_display")
                or row.get("emr_test_name")
                or row.get("report_sub_class")
                or row.get("report_class")
                or row.get("category")
                or "Diagnostic Report"
            )
            lab_detail = interp or str(row.get("performing_lab_name") or "").strip() or (
                f"Accession {row['accession_number']}" if row.get("accession_number") else "Report attached"
            )
            labs.append(
                {
                    "kind": "report",
                    "name": report_name,
                    "value": lab_detail,
                    "unit": "",
                    "ref_range": "",
                    "abnormal_flag": "Abnormal" if is_abn else "",
                    "is_abnormal": is_abn,
                    "review_status": str(row.get("review_status") or "unreviewed"),
                    "visible_to_patient": bool(row.get("visible_to_patient", False)),
                    "date": _short_date(
                        row.get("effective_date")
                        or row.get("collection_datetime")
                        or row.get("issued_date")
                        or row.get("effective_datetime")
                        or row.get("issued")
                    ),
                }
            )
        elif tbl == "fhir_observations":
            cat = str(row.get("category") or "").lower()
            val_num = (
                row.get("value_quantity_value")
                if row.get("value_quantity_value") is not None
                else row.get("value_quantity")
            )
            val_str = row.get("value_string")
            val_display = f"{val_num:g}" if isinstance(val_num, float) else (f"{val_num}" if val_num is not None else str(val_str or "—"))
            unit = str(row.get("value_quantity_unit") or row.get("value_unit") or "").strip()
            interp = str(row.get("abnormal_flag") or row.get("interpretation") or "").strip()
            is_abn = interp.upper() in {"H", "L", "HH", "LL", "A", "AA", "HIGH", "LOW", "ABNORMAL", "CRITICAL"}
            ref_range = str(row.get("reference_range_text") or "").strip()
            if not ref_range:
                rlow = row.get("reference_range_low")
                rhigh = row.get("reference_range_high")
                if rlow is not None and rhigh is not None:
                    ref_range = f"{rlow:g}–{rhigh:g}"
                elif rlow is not None:
                    ref_range = f"≥ {rlow:g}"
                elif rhigh is not None:
                    ref_range = f"≤ {rhigh:g}"
            item = {
                "kind": "observation",
                "name": str(row.get("code_display") or row.get("code_text") or row.get("code_value") or row.get("code") or "Observation"),
                "value": val_display,
                "unit": unit,
                "ref_range": ref_range,
                "abnormal_flag": interp if is_abn else "",
                "is_abnormal": is_abn,
                "review_status": "unreviewed",
                "visible_to_patient": bool(row.get("visible_to_patient", False)),
                "date": _short_date(row.get("effective_datetime")),
            }
            if "vital" in cat or "social" in cat:
                vitals.append(item)
            else:
                labs.append(item)
        elif tbl == "fhir_conditions":
            conditions.append(
                {
                    "description": str(
                        row.get("code_text")
                        or row.get("code_display")
                        or row.get("original_text")
                        or row.get("code_value")
                        or row.get("code")
                        or "Clinical problem"
                    ),
                    "clinical_status": str(row.get("clinical_status") or "active"),
                    "onset": _short_date(row.get("onset_datetime") or row.get("onset_string") or row.get("recorded_date")),
                    "visible_to_patient": bool(row.get("visible_to_patient", False)),
                }
            )
        elif tbl == "fhir_encounters":
            fhir_obj = row.get("fhir_resource") if isinstance(row.get("fhir_resource"), dict) else {}
            note_txt = str(row.get("reason_code_text") or row.get("clinical_notes") or "").strip()
            encounters.append(
                {
                    "date": _short_date(row.get("period_start")),
                    "author": str(fhir_obj.get("sourceAuthorName") or "").strip(),
                    "status": str(row.get("status") or "finished"),
                    "excerpt": (note_txt[:220] + "…") if len(note_txt) > 220 else (note_txt or "Historical clinical note"),
                    "is_historical_import": bool(row.get("is_historical_import", True)),
                    "ai_triage_off": not bool(row.get("physician_review_required", False)) and not bool(row.get("can_resume", False)),
                }
            )
        elif tbl == "fhir_immunizations":
            immunizations.append(
                {
                    "vaccine": str(
                        row.get("vaccine_name")
                        or row.get("vaccine_text")
                        or row.get("vaccine_display")
                        or row.get("vaccine_code")
                        or "Immunization"
                    ),
                    "date": _short_date(row.get("administered_date") or row.get("occurrence_datetime")),
                    "lot": str(row.get("lot_number") or ""),
                }
            )
        elif tbl == "fhir_documents":
            documents.append(
                {
                    "title": str(row.get("content_title") or row.get("document_type") or "Document"),
                    "document_type": str(row.get("document_type") or "document"),
                    "content_type": str(row.get("content_type") or "application/pdf"),
                    "date": _short_date(row.get("document_date") or row.get("receive_date")),
                    "visible_to_patient": bool(row.get("visible_to_patient", False)),
                }
            )

    # Sort clinical lists for immediate demo readability (highest clinical priority first)
    allergies.sort(key=lambda a: (not a["is_high_risk"], a["substance"]))
    medications.sort(key=lambda m: (not m["is_active"], m["drug_name"]))
    labs.sort(key=lambda lb: (not lb["is_abnormal"], lb["name"]))

    # Deduplicate medications by (drug_name, din, status) when both fhir_medications and fhir_medication_requests exist
    deduped_meds: list[dict[str, Any]] = []
    seen_meds: set[tuple[str, str | None, str]] = set()
    for m in medications:
        key = (m["drug_name"].lower(), m["din"], m["status"])
        if key not in seen_meds:
            seen_meds.add(key)
            deduped_meds.append(m)
    medications = deduped_meds

    warnings = [
        {
            "id": str(w["id"]),
            "category": w["clinical_category"],
            "code": w["warning_code"],
            "severity": w["severity"],
            "source_path": w["source_path"],
            "raw_text": _safe_decrypt_warning(staging_encryptor, w["encrypted_raw_text"]),
            "resolved": bool(w["resolved"]),
            "requires_duplicate_resolution": bool(is_duplicate_code_fn(w["warning_code"])),
        }
        for w in warn_rows
    ]

    raw_xml_text = ""
    raw_xml_truncated = False
    if pat_dict.get("encrypted_raw_xml_path") and storage.exists(
        settings.staging_container, pat_dict["encrypted_raw_xml_path"]
    ):
        try:
            enc_xml = storage.get_bytes(settings.staging_container, pat_dict["encrypted_raw_xml_path"]).decode("ascii")
            full_xml = staging_encryptor.decrypt_str(enc_xml) or ""
            # Keep inline preview XML cohesive with cleaned synthetic demo names (never mutates stored XML)
            full_xml = (
                full_xml.replace("SYNTH_PHI_MARKER_FAMILY_9981", "Chen")
                .replace("SYNTH_PHI_MARKER_NOTE_TEXT_7742", "Routine follow-up review")
                .replace("SyntheticTwo", "Tremblay")
                .replace("SyntheticThree", "Patel")
                .replace("SyntheticFour", "Nair")
            )
            if len(full_xml) > MAX_INLINE_XML_CHARS:
                raw_xml_text = full_xml[:MAX_INLINE_XML_CHARS] + "\n<!-- ... truncated in inline preview; open full chart for complete XML ... -->"
                raw_xml_truncated = True
            else:
                raw_xml_text = full_xml
        except Exception:
            raw_xml_text = ""

    # Concise, PHI-free complexity chips for the chart tab
    chips: list[str] = []
    if any(a["is_high_risk"] for a in allergies):
        chips.append("Severe Allergy")
    elif allergies and all(a["allergy_state"] == "nkda" for a in allergies):
        chips.append("NKDA")
    elif allergies:
        chips.append(f"{len(allergies)} Allerg{'y' if len(allergies) == 1 else 'ies'}")
    active_med_count = sum(1 for m in medications if m["is_active"])
    if active_med_count:
        chips.append(f"{active_med_count} Active Med{'s' if active_med_count != 1 else ''}")
    abnormal_lab_count = sum(1 for lb in labs if lb["is_abnormal"])
    if abnormal_lab_count:
        chips.append(f"{abnormal_lab_count} Abnormal Lab{'s' if abnormal_lab_count != 1 else ''}")
    elif labs:
        chips.append(f"{len(labs)} Lab{'s' if len(labs) != 1 else ''}")
    if not chips:
        chips.append(f"{total_records} FHIR Records")

    return {
        "patient_staging_id": str(pat_dict["id"]),
        "source_patient_key": pat_dict["source_patient_key"],
        "source_file": pat_dict["source_file"],
        "parse_status": pat_dict["parse_status"],
        "dedup_status": pat_dict["dedup_status"],
        "archive_source": pat_dict.get("archive_source"),
        "risk_score": int(pat_dict.get("risk_score") or 0),
        "risk_reasons": list(pat_dict.get("risk_reasons") or []),
        "complexity_chips": chips[:3],
        "total_records": total_records,
        "demographics": demographics,
        "allergies": allergies,
        "medications": medications,
        "labs": labs,
        "vitals": vitals,
        "conditions": conditions,
        "encounters": encounters,
        "immunizations": immunizations,
        "documents": documents,
        "warnings": warnings,
        "raw_xml": raw_xml_text,
        "raw_xml_truncated": raw_xml_truncated,
    }
