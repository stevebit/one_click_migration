"""Abstract EMRAdapter interface and shared supplemental CSV/manifest parsers."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from abc import ABC, abstractmethod
from typing import Any

from app.core.cds_parser import ParsedPatientChart
from app.core.fhir_mapper import StagedRecord, _display_id, _parse_int, _stable_hash
from app.core.normalizer import localize_appointment_timestamp


def parse_readme_manifest(readme_bytes: bytes | None) -> dict[str, Any]:
    if not readme_bytes:
        return {}
    text = readme_bytes.decode("utf-8", errors="replace")
    result: dict[str, Any] = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            k_low = k.strip().lower()
            v_str = v.strip()
            if "total" in k_low and "patient" in k_low:
                m = re.search(r"\d+", v_str)
                if m:
                    result["readme_total_patients"] = int(m.group(0))
            elif "vendor" in k_low:
                result["vendor"] = v_str
            elif "version" in k_low:
                result["vendor_version"] = v_str
            elif "clinic" in k_low:
                result["clinic_name"] = v_str
    return result


def parse_patient_list_csv(csv_bytes: bytes | None) -> list[dict[str, str]]:
    if not csv_bytes:
        return []
    text = csv_bytes.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    rows: list[dict[str, str]] = []
    for row in reader:
        norm = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        rows.append(
            {
                "patient_id": norm.get("patientid") or norm.get("patient_id") or norm.get("id") or norm.get("chartno") or "",
                "last_name": norm.get("lastname") or norm.get("last_name") or norm.get("surname") or "",
                "first_name": norm.get("firstname") or norm.get("first_name") or norm.get("givenname") or "",
                "dob": norm.get("dob") or norm.get("dateofbirth") or norm.get("birth_date") or "",
                "gender": norm.get("gender") or norm.get("sex") or "",
                "hin": norm.get("healthcardnumber") or norm.get("hin") or norm.get("ohip") or "",
                "email": norm.get("email") or "",
                "phone": norm.get("phone") or norm.get("cellphone") or "",
            }
        )
    return rows


def parse_appointments_csv(
    csv_bytes: bytes | None,
    *,
    source_system: str,
    patient_key_to_uuid: dict[str, str],
    source_tag: str | None = None,
    warnings_out: list[dict[str, Any]] | None = None,
) -> list[StagedRecord]:
    if not csv_bytes:
        return []
    text = csv_bytes.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    records: list[StagedRecord] = []
    for idx, row in enumerate(reader):
        norm = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        pkey = norm.get("patientid") or norm.get("patient_id") or norm.get("chartno") or ""
        patient_uuid = patient_key_to_uuid.get(pkey)
        if not patient_uuid:
            continue
        explicit_apt_id = norm.get("appointmentid") or norm.get("appointment_id")
        if explicit_apt_id:
            apt_id = explicit_apt_id
        elif source_tag:
            apt_id = f"csv-{source_tag}-{idx}"
        else:
            apt_id = f"csv-{idx}"
        apt_date = norm.get("date") or norm.get("appointmentdate") or ""
        apt_time = norm.get("starttime") or norm.get("time") or ""
        loc = localize_appointment_timestamp(apt_date, apt_time) if apt_date else None
        start_iso = loc.start_iso if loc else None
        rec_key = f"appointment_csv:{pkey}:{apt_id}"
        apt_fhir: dict[str, Any] = {
            "resourceType": "Appointment",
            "source": "supplemental_csv",
            "provider": norm.get("provider"),
            "sourceSystem": source_system,
        }
        rec_warnings: list[dict[str, Any]] = []
        if loc and loc.time_unknown:
            apt_fhir["timeUnknown"] = True
            apt_fhir["timeUnknownReason"] = loc.reason
            if loc.raw_time:
                apt_fhir["rawAppointmentTime"] = loc.raw_time
            warn = {
                "category": "appointments",
                "code": loc.reason or "missing_appointment_time",
                "severity": "warning",
                "source_path": f"appointments_csv[{idx}]:{rec_key}",
                "raw_text": (
                    f"Supplemental CSV appointment {apt_id} on {apt_date} has "
                    f"{'missing' if loc.reason == 'missing_appointment_time' else f'unparseable ({loc.raw_time!r})'} "
                    f"time; stored at clinic-day start (00:00 America/Toronto) with timeUnknown=true for review."
                ),
            }
            rec_warnings.append(warn)
            if warnings_out is not None:
                warnings_out.append(warn)
        records.append(
            StagedRecord(
                target_table="fhir_appointments",
                source_system=source_system,
                source_record_key=rec_key,
                source_content_hash=_stable_hash(norm),
                row={
                    "patient_id": patient_uuid,
                    "display_id": _display_id("APT", source_system, rec_key),
                    "status": (norm.get("status") or "booked").lower(),
                    "reason_code_text": norm.get("reason") or norm.get("purpose") or "Migrated Appointment",
                    "start_datetime": start_iso,
                    "minutes_duration": _parse_int(norm.get("duration")) or 15,
                    "requires_payment": False,  # Safety override
                    "auto_assigned_doctor": False,  # Safety override
                    "fhir_resource": apt_fhir,
                },
                warnings=rec_warnings,
            )
        )
    return records


def parse_address_book_csv(csv_bytes: bytes | None, *, source_system: str) -> list[StagedRecord]:
    if not csv_bytes:
        return []
    text = csv_bytes.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    records: list[StagedRecord] = []
    for idx, row in enumerate(reader):
        norm = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        name = norm.get("name") or norm.get("organization") or norm.get("clinicname") or ""
        if not name:
            continue
        fax_or_idx = norm.get("fax") or idx
        org_key = f"org:{hashlib.sha256(f'{name}|{fax_or_idx}'.encode('utf-8')).hexdigest()[:16]}"
        records.append(
            StagedRecord(
                target_table="fhir_organizations",
                source_system=source_system,
                source_record_key=org_key,
                source_content_hash=_stable_hash(norm),
                row={
                    "identifier_value": norm.get("cpso") or None,
                    "organization_type": norm.get("organizationtype") or norm.get("type") or "provider",
                    "name": name[:255],
                    "telecom_phone": (norm.get("phone") or "")[:50] or None,
                    "telecom_fax": (norm.get("fax") or "")[:50] or None,
                    "telecom_email": (norm.get("email") or "")[:255] or None,
                    "address_line": norm.get("address") or None,
                    "address_city": (norm.get("city") or "")[:100] or None,
                    "address_state": (norm.get("province") or "ON")[:50],
                    "address_postal_code": (norm.get("postalcode") or "")[:20] or None,
                    "fhir_resource": {"resourceType": "Organization", "sourceSystem": source_system},
                },
            )
        )
        loc_key = f"loc:{org_key}"
        records.append(
            StagedRecord(
                target_table="fhir_locations",
                source_system=source_system,
                source_record_key=loc_key,
                source_content_hash=_stable_hash({"loc": norm}),
                row={
                    "name": name[:255],
                    "location_type": norm.get("organizationtype") or "clinic",
                    "telecom_phone": (norm.get("phone") or "")[:50] or None,
                    "telecom_fax": (norm.get("fax") or "")[:50] or None,
                    "telecom_email": (norm.get("email") or "")[:255] or None,
                    "address_line": norm.get("address") or None,
                    "address_city": (norm.get("city") or "")[:100] or None,
                    "address_state": (norm.get("province") or "ON")[:50],
                    "address_postal_code": (norm.get("postalcode") or "")[:20] or None,
                    "fhir_resource": {"resourceType": "Location", "sourceSystem": source_system},
                },
            )
        )
    return records


class EMRAdapter(ABC):
    """Thin, isolated EMR-specific adapter (20% adapter / 80% shared core)."""

    name: str
    display_name: str
    source_system: str
    market_share_note: str = ""

    def normalize_chart_quirks(self, chart: ParsedPatientChart) -> ParsedPatientChart:
        """Apply EMR-specific post-parse normalization without dropping any data."""
        return chart

    def expected_scope_gaps(self) -> list[str]:
        return [
            "OHIP billing history is excluded from OntarioMD CDS exports; clinic retains its own billing archive.",
            "Internal clinic messages, tasks, and proprietary fillable eForm templates do not export in CDS.",
        ]

    def parse_supplements(
        self,
        *,
        readme_bytes: bytes | list[bytes] | None,
        patient_list_bytes: bytes | list[bytes] | None,
        appointments_bytes: bytes | list[bytes] | None,
        address_book_bytes: bytes | list[bytes] | None,
        patient_key_to_uuid: dict[str, str],
    ) -> tuple[dict[str, Any], list[StagedRecord]]:
        def _as_list(val: bytes | list[bytes] | None) -> list[bytes]:
            if val is None:
                return []
            if isinstance(val, list):
                return [b for b in val if b]
            return [val] if val else []

        manifest: dict[str, Any] = {}
        readme_total = 0
        has_readme_total = False
        for rb in _as_list(readme_bytes):
            part = parse_readme_manifest(rb)
            if "readme_total_patients" in part:
                readme_total += int(part["readme_total_patients"])
                has_readme_total = True
            for k, v in part.items():
                if k != "readme_total_patients" and k not in manifest:
                    manifest[k] = v
        if has_readme_total:
            manifest["readme_total_patients"] = readme_total

        plist: list[dict[str, str]] = []
        for plb in _as_list(patient_list_bytes):
            plist.extend(parse_patient_list_csv(plb))
        if plist:
            manifest["patient_list_total_patients"] = len(plist)

        records: list[StagedRecord] = []
        apt_list = _as_list(appointments_bytes)
        seen_apt_keys: dict[str, str] = {}
        for file_idx, ab in enumerate(apt_list):
            source_tag = f"f{file_idx + 1}" if len(apt_list) > 1 else None
            parsed_apts = parse_appointments_csv(
                ab,
                source_system=self.source_system,
                patient_key_to_uuid=patient_key_to_uuid,
                source_tag=source_tag,
            )
            for rec in parsed_apts:
                prior_hash = seen_apt_keys.get(rec.source_record_key)
                if prior_hash is not None and prior_hash != rec.source_content_hash:
                    disambig_key = f"{rec.source_record_key}:f{file_idx + 1}"
                    rec = StagedRecord(
                        target_table=rec.target_table,
                        source_system=rec.source_system,
                        source_record_key=disambig_key,
                        source_content_hash=rec.source_content_hash,
                        row={
                            **rec.row,
                            "display_id": _display_id("APT", self.source_system, disambig_key),
                        },
                        blob_staging_path=rec.blob_staging_path,
                        blob_target_path=rec.blob_target_path,
                        blob_content_type=rec.blob_content_type,
                        blob_sha256=rec.blob_sha256,
                        warnings=rec.warnings,
                    )
                seen_apt_keys[rec.source_record_key] = rec.source_content_hash
                records.append(rec)

        for abb in _as_list(address_book_bytes):
            records.extend(parse_address_book_csv(abb, source_system=self.source_system))
        return manifest, records
