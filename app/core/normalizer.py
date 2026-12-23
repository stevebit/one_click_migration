"""Encoding cleanup, SI unit normalization, DIN/LOINC/allergy/partial-date normalization."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Any

# Windows-1252 printable punctuation bytes (0x80-0x9F) that are invalid in UTF-8
_CP1252_REPLACEMENTS: dict[int, bytes] = {
    0x80: "€".encode("utf-8"),
    0x85: "…".encode("utf-8"),
    0x91: "‘".encode("utf-8"),
    0x92: "’".encode("utf-8"),
    0x93: "“".encode("utf-8"),
    0x94: "”".encode("utf-8"),
    0x95: "•".encode("utf-8"),
    0x96: "–".encode("utf-8"),
    0x97: "—".encode("utf-8"),
}

_ILLEGAL_XML_CTRL_RE = re.compile(rb"[\x00-\x08\x0B\x0C\x0E-\x1F]")


def sanitize_xml_bytes(raw_bytes: bytes) -> tuple[bytes, list[dict[str, str]]]:
    """Clean invalid XML 1.0 control characters and CP1252 bytes in a working copy.

    Originals remain untouched in staging; every change is logged as a warning.
    """
    warnings: list[dict[str, str]] = []
    working = raw_bytes

    # 1. Strip illegal XML 1.0 control characters
    ctrl_matches = _ILLEGAL_XML_CTRL_RE.findall(working)
    if ctrl_matches:
        working = _ILLEGAL_XML_CTRL_RE.sub(b"", working)
        warnings.append(
            {
                "category": "encoding",
                "code": "xml_control_chars_stripped",
                "raw_text": f"Stripped {len(ctrl_matches)} illegal XML 1.0 control byte(s).",
            }
        )

    # 2. Repair invalid UTF-8 sequences (Windows-1252 bytes)
    try:
        working.decode("utf-8")
    except UnicodeDecodeError:
        repaired = bytearray()
        cp1252_count = 0
        i = 0
        n = len(working)
        while i < n:
            b = working[i]
            if b < 0x80:
                repaired.append(b)
                i += 1
            else:
                # Try valid UTF-8 sequence of length 2..4
                matched_utf8 = False
                for length in (2, 3, 4):
                    if i + length <= n:
                        try:
                            working[i : i + length].decode("utf-8")
                            repaired.extend(working[i : i + length])
                            i += length
                            matched_utf8 = True
                            break
                        except UnicodeDecodeError:
                            continue
                if not matched_utf8:
                    cp1252_count += 1
                    if b in _CP1252_REPLACEMENTS:
                        repaired.extend(_CP1252_REPLACEMENTS[b])
                    else:
                        repaired.extend(bytes([b]).decode("cp1252", errors="replace").encode("utf-8"))
                    i += 1
        working = bytes(repaired)
        warnings.append(
            {
                "category": "encoding",
                "code": "cp1252_bytes_normalized",
                "raw_text": f"Normalized {cp1252_count} Windows-1252 byte(s) to UTF-8.",
            }
        )

    return working, warnings


def normalize_din(raw_din: str | None) -> str | None:
    """Normalize Health Canada DIN to 8-digit zero-padded string."""
    if not raw_din:
        return None
    digits = re.sub(r"\D+", "", raw_din)
    if not digits or len(digits) > 8:
        return None
    return digits.zfill(8)


@dataclass
class ParsedPartialDate:
    full_date: date | None
    precision: str  # 'day', 'month', 'year'
    raw_text: str


def parse_partial_date(
    full_date_str: str | None = None,
    year_month_str: str | None = None,
    year_only_str: str | None = None,
) -> ParsedPartialDate | None:
    """Preserve partial dates without inventing a day or month."""
    if full_date_str and full_date_str.strip():
        txt = full_date_str.strip()
        m = re.match(r"^(\d{4})-(\d{2})-(\d{2})", txt)
        if m:
            try:
                return ParsedPartialDate(
                    full_date=date(int(m.group(1)), int(m.group(2)), int(m.group(3))),
                    precision="day",
                    raw_text=txt,
                )
            except ValueError:
                pass
        return ParsedPartialDate(full_date=None, precision="day", raw_text=txt)

    if year_month_str and year_month_str.strip():
        txt = year_month_str.strip()
        return ParsedPartialDate(full_date=None, precision="month", raw_text=txt)

    if year_only_str and year_only_str.strip():
        txt = year_only_str.strip()
        return ParsedPartialDate(full_date=None, precision="year", raw_text=txt)

    return None


def normalize_vital_to_si(
    measurement_type: str, raw_value: str, raw_unit: str | None
) -> list[dict[str, Any]]:
    """Normalize imperial vitals to SI/metric while preserving raw value/unit, and split combined BP."""
    mtype = (measurement_type or "").strip().upper()
    unit = (raw_unit or "").strip().lower()
    val_str = (raw_value or "").strip()

    # Blood pressure split (e.g. "134/86")
    if mtype in {"BP", "BLOOD PRESSURE", "BLOOD_PRESSURE"} and "/" in val_str:
        parts = val_str.split("/", 1)
        try:
            sys_val = float(parts[0].strip())
            dia_val = float(parts[1].strip())
            return [
                {
                    "code_system": "http://loinc.org",
                    "code_value": "8480-6",
                    "code_display": "Systolic blood pressure",
                    "code_text": "Systolic BP",
                    "value_numeric": round(sys_val, 2),
                    "unit": "mmHg",
                    "raw_value": val_str,
                    "raw_unit": raw_unit or "mmHg",
                },
                {
                    "code_system": "http://loinc.org",
                    "code_value": "8462-4",
                    "code_display": "Diastolic blood pressure",
                    "code_text": "Diastolic BP",
                    "value_numeric": round(dia_val, 2),
                    "unit": "mmHg",
                    "raw_value": val_str,
                    "raw_unit": raw_unit or "mmHg",
                },
            ]
        except ValueError:
            pass

    num_val: float | None = None
    try:
        num_val = float(val_str)
    except ValueError:
        num_val = None

    if mtype in {"WT", "WEIGHT", "BODY WEIGHT"} and num_val is not None:
        if unit in {"lb", "lbs", "pound", "pounds"}:
            si_val = round(num_val * 0.45359237, 2)
        else:
            si_val = round(num_val, 2)
        return [
            {
                "code_system": "http://loinc.org",
                "code_value": "29463-7",
                "code_display": "Body weight",
                "code_text": "Weight",
                "value_numeric": si_val,
                "unit": "kg",
                "raw_value": val_str,
                "raw_unit": raw_unit,
            }
        ]

    if mtype in {"HT", "HEIGHT", "BODY HEIGHT"} and num_val is not None:
        if unit in {"in", "inch", "inches"}:
            si_val = round(num_val * 2.54, 2)
        elif unit in {"m", "meter", "meters"}:
            si_val = round(num_val * 100.0, 2)
        else:
            si_val = round(num_val, 2)
        return [
            {
                "code_system": "http://loinc.org",
                "code_value": "8302-2",
                "code_display": "Body height",
                "code_text": "Height",
                "value_numeric": si_val,
                "unit": "cm",
                "raw_value": val_str,
                "raw_unit": raw_unit,
            }
        ]

    if mtype in {"TEMP", "TEMPERATURE", "BODY TEMPERATURE"} and num_val is not None:
        if unit in {"f", "°f", "degf", "fahrenheit"}:
            si_val = round((num_val - 32.0) * 5.0 / 9.0, 2)
        else:
            si_val = round(num_val, 2)
        return [
            {
                "code_system": "http://loinc.org",
                "code_value": "8310-5",
                "code_display": "Body temperature",
                "code_text": "Temperature",
                "value_numeric": si_val,
                "unit": "Cel",
                "raw_value": val_str,
                "raw_unit": raw_unit,
            }
        ]

    loinc_map = {
        "HR": ("8867-4", "Heart rate", "bpm"),
        "HEART RATE": ("8867-4", "Heart rate", "bpm"),
        "PULSE": ("8867-4", "Heart rate", "bpm"),
        "BMI": ("39156-5", "Body mass index", "kg/m2"),
        "BODY MASS INDEX": ("39156-5", "Body mass index", "kg/m2"),
        "WAIST": ("8280-0", "Waist circumference", "cm"),
        "WAIST CIRCUMFERENCE": ("8280-0", "Waist circumference", "cm"),
        "SPO2": ("2708-6", "Oxygen saturation", "%"),
        "O2 SAT": ("2708-6", "Oxygen saturation", "%"),
        "OXYGEN SATURATION": ("2708-6", "Oxygen saturation", "%"),
        "RR": ("9279-1", "Respiratory rate", "/min"),
        "RESPIRATORY RATE": ("9279-1", "Respiratory rate", "/min"),
        "SYSTOLIC_BP": ("8480-6", "Systolic blood pressure", "mmHg"),
        "DIASTOLIC_BP": ("8462-4", "Diastolic blood pressure", "mmHg"),
        "A1C": ("4548-4", "Hemoglobin A1c", "%"),
        "HBA1C": ("4548-4", "Hemoglobin A1c", "%"),
        "EGFR": ("33914-3", "eGFR", "mL/min/1.73m2"),
        "FBG": ("1558-6", "Fasting blood glucose", "mmol/L"),
        "FBS": ("1558-6", "Fasting blood glucose", "mmol/L"),
    }
    code, display, default_unit = loinc_map.get(mtype, ("", mtype or "Measurement", raw_unit or ""))
    return [
        {
            "code_system": "http://loinc.org" if code else None,
            "code_value": code or None,
            "code_display": display,
            "code_text": display,
            "value_numeric": num_val,
            "value_string": None if num_val is not None else val_str,
            "unit": raw_unit or default_unit,
            "raw_value": val_str,
            "raw_unit": raw_unit,
        }
    ]


def normalize_allergy_severity(cds_code: str | None) -> tuple[str | None, str | None, bool]:
    """Return (fhir_severity, criticality, needs_review).

    docs/target-schema-map.md: LT -> severe + criticality=high; MO -> moderate;
    MI -> mild; NO -> None + flagged for review.
    """
    code = (cds_code or "").strip().upper()
    if code == "LT":
        return "severe", "high", False
    if code == "MO":
        return "moderate", "high", False
    if code == "MI":
        return "mild", "low", False
    if code in {"NO", ""}:
        return None, None, True
    return None, None, True


_NKDA_RE = re.compile(r"^(nkda|nka|no known (drug )?allergies|none known)$", re.IGNORECASE)


def is_nkda_text(substance_text: str | None) -> bool:
    if not substance_text:
        return False
    return bool(_NKDA_RE.match(substance_text.strip()))
