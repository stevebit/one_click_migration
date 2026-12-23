"""Encoding cleanup, SI unit normalization, DIN/LOINC/allergy/partial-date normalization."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo

ONTARIO_TZ = ZoneInfo("America/Toronto")
_TIME_HMS_RE = re.compile(r"^(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?$")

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


def localize_ontario_timestamp(
    date_str: str | None,
    time_str: str | None = None,
    *,
    default_time: str = "09:00",
) -> str | None:
    """Localize a naive Ontario clinic date/time in America/Toronto (EST/EDT) and return UTC ISO-8601.

    Already-timezone-aware ISO timestamps are converted directly to UTC without double-shifting.
    """
    raw_date = (date_str or "").strip()
    if not raw_date:
        return None

    # Full ISO datetime string passed in date_str (e.g. '2026-01-15T09:30:00' or with offset/Z)
    if "T" in raw_date or "t" in raw_date or (" " in raw_date and ":" in raw_date):
        iso_candidate = raw_date[:-1] + "+00:00" if raw_date.endswith(("Z", "z")) else raw_date
        try:
            dt = datetime.fromisoformat(iso_candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=ONTARIO_TZ)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            pass

    m_date = re.match(r"^(\d{4})-(\d{2})-(\d{2})", raw_date)
    if not m_date:
        return None
    try:
        d = date(int(m_date.group(1)), int(m_date.group(2)), int(m_date.group(3)))
    except ValueError:
        return None

    raw_time = (time_str or "").strip() or default_time
    m_time = _TIME_HMS_RE.match(raw_time)
    if not m_time:
        m_time = _TIME_HMS_RE.match(default_time)
        if not m_time:
            return None

    hour = int(m_time.group(1))
    minute = int(m_time.group(2))
    second = int(m_time.group(3) or 0)
    tz_part = m_time.group(4)

    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        return None

    if tz_part:
        tz_iso = "+00:00" if tz_part.upper() == "Z" else tz_part
        if len(tz_iso) == 5 and tz_iso[0] in "+-":
            tz_iso = f"{tz_iso[:3]}:{tz_iso[3:]}"
        try:
            dt = datetime.fromisoformat(f"{d.isoformat()}T{hour:02d}:{minute:02d}:{second:02d}{tz_iso}")
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            return None

    local_dt = datetime(d.year, d.month, d.day, hour, minute, second, tzinfo=ONTARIO_TZ)
    return local_dt.astimezone(timezone.utc).isoformat()


def _norm_unit(raw_unit: str | None) -> str:
    return re.sub(r"[\s.]+", "", (raw_unit or "").strip().lower())


def _unrecognized_unit_warning(display: str, val_str: str, raw_unit: str | None) -> dict[str, str]:
    unit_desc = repr(raw_unit) if raw_unit is not None and raw_unit.strip() else "missing/empty"
    return {
        "category": "vitals",
        "code": "unrecognized_vital_unit",
        "severity": "warning",
        "raw_text": (
            f"Unrecognized or unconvertible unit ({unit_desc}) for {display} "
            f"(value={val_str}); preserved original value and unit without SI relabeling."
        ),
    }


def normalize_vital_to_si(
    measurement_type: str, raw_value: str, raw_unit: str | None
) -> list[dict[str, Any]]:
    """Normalize known imperial/metric vitals to SI/metric while preserving raw value/unit, and split combined BP.

    NEVER silently relabels an unknown or unconvertible unit as the target SI unit:
    preserves the original value and unit and attaches a warning dict on the item.
    """
    mtype = (measurement_type or "").strip().upper()
    unit = _norm_unit(raw_unit)
    raw_unit_clean = (raw_unit or "").strip() or None
    val_str = (raw_value or "").strip()

    # Blood pressure split (e.g. "134/86")
    if mtype in {"BP", "BLOOD PRESSURE", "BLOOD_PRESSURE"} and "/" in val_str:
        parts = val_str.split("/", 1)
        try:
            sys_val = float(parts[0].strip())
            dia_val = float(parts[1].strip())
            bp_unit = "mmHg"
            bp_warning: dict[str, str] | None = None
            if unit and unit not in {"mmhg", "mm[hg]"}:
                bp_unit = raw_unit_clean or "mmHg"
                bp_warning = _unrecognized_unit_warning("Blood pressure", val_str, raw_unit)
            sys_item: dict[str, Any] = {
                "code_system": "http://loinc.org",
                "code_value": "8480-6",
                "code_display": "Systolic blood pressure",
                "code_text": "Systolic BP",
                "value_numeric": round(sys_val, 2),
                "unit": bp_unit,
                "raw_value": val_str,
                "raw_unit": raw_unit or "mmHg",
            }
            dia_item: dict[str, Any] = {
                "code_system": "http://loinc.org",
                "code_value": "8462-4",
                "code_display": "Diastolic blood pressure",
                "code_text": "Diastolic BP",
                "value_numeric": round(dia_val, 2),
                "unit": bp_unit,
                "raw_value": val_str,
                "raw_unit": raw_unit or "mmHg",
            }
            if bp_warning:
                sys_item["warning"] = bp_warning
            return [sys_item, dia_item]
        except ValueError:
            pass

    num_val: float | None = None
    try:
        num_val = float(val_str)
    except ValueError:
        num_val = None

    if mtype in {"WT", "WEIGHT", "BODY WEIGHT"} and num_val is not None:
        warning: dict[str, str] | None = None
        if unit in {"kg", "kgs", "kilogram", "kilograms", "kilo", "kilos"}:
            out_val = round(num_val, 3)
            out_unit: str | None = "kg"
        elif unit in {"g", "gm", "gms", "gram", "grams"}:
            out_val = round(num_val / 1000.0, 4)
            out_unit = "kg"
        elif unit in {"mg", "milligram", "milligrams"}:
            out_val = round(num_val / 1_000_000.0, 6)
            out_unit = "kg"
        elif unit in {"lb", "lbs", "pound", "pounds", "[lb_av]"}:
            out_val = round(num_val * 0.45359237, 2)
            out_unit = "kg"
        elif unit in {"oz", "ozs", "ounce", "ounces", "[oz_av]"}:
            out_val = round(num_val * 0.028349523125, 4)
            out_unit = "kg"
        elif unit in {"st", "stone", "stones"}:
            out_val = round(num_val * 6.35029318, 2)
            out_unit = "kg"
        else:
            out_val = num_val
            out_unit = raw_unit_clean
            warning = _unrecognized_unit_warning("Body weight", val_str, raw_unit)
        item: dict[str, Any] = {
            "code_system": "http://loinc.org",
            "code_value": "29463-7",
            "code_display": "Body weight",
            "code_text": "Weight",
            "value_numeric": out_val,
            "unit": out_unit,
            "raw_value": val_str,
            "raw_unit": raw_unit,
        }
        if warning:
            item["warning"] = warning
        return [item]

    if mtype in {"HT", "HEIGHT", "BODY HEIGHT", "WAIST", "WAIST CIRCUMFERENCE", "WAIS", "HC", "HEAD CIRCUMFERENCE"} and num_val is not None:
        if mtype in {"WAIST", "WAIST CIRCUMFERENCE", "WAIS"}:
            code_val, code_disp, code_txt = "8280-0", "Waist circumference", "Waist circumference"
        elif mtype in {"HC", "HEAD CIRCUMFERENCE"}:
            code_val, code_disp, code_txt = "9843-4", "Head circumference", "Head circumference"
        else:
            code_val, code_disp, code_txt = "8302-2", "Body height", "Height"
        warning = None
        if unit in {"cm", "cms", "centimeter", "centimeters", "centimetre", "centimetres"}:
            out_val = round(num_val, 2)
            out_unit = "cm"
        elif unit in {"mm", "millimeter", "millimeters", "millimetre", "millimetres"}:
            out_val = round(num_val / 10.0, 2)
            out_unit = "cm"
        elif unit in {"m", "meter", "meters", "metre", "metres"}:
            out_val = round(num_val * 100.0, 2)
            out_unit = "cm"
        elif unit in {"in", "ins", "inch", "inches", '"', "[in_i]", "[in_us]"}:
            out_val = round(num_val * 2.54, 2)
            out_unit = "cm"
        elif unit in {"ft", "foot", "feet", "'", "[ft_i]", "[ft_us]"}:
            out_val = round(num_val * 30.48, 2)
            out_unit = "cm"
        else:
            out_val = num_val
            out_unit = raw_unit_clean
            warning = _unrecognized_unit_warning(code_disp, val_str, raw_unit)
        item = {
            "code_system": "http://loinc.org",
            "code_value": code_val,
            "code_display": code_disp,
            "code_text": code_txt,
            "value_numeric": out_val,
            "unit": out_unit,
            "raw_value": val_str,
            "raw_unit": raw_unit,
        }
        if warning:
            item["warning"] = warning
        return [item]

    if mtype in {"TEMP", "TEMPERATURE", "BODY TEMPERATURE"} and num_val is not None:
        warning = None
        if unit in {"c", "°c", "degc", "cel", "celsius", "centigrade"}:
            out_val = round(num_val, 2)
            out_unit = "Cel"
        elif unit in {"f", "°f", "degf", "[degf]", "fahrenheit"}:
            out_val = round((num_val - 32.0) * 5.0 / 9.0, 2)
            out_unit = "Cel"
        elif unit in {"k", "kelvin"}:
            out_val = round(num_val - 273.15, 2)
            out_unit = "Cel"
        else:
            out_val = num_val
            out_unit = raw_unit_clean
            warning = _unrecognized_unit_warning("Body temperature", val_str, raw_unit)
        item = {
            "code_system": "http://loinc.org",
            "code_value": "8310-5",
            "code_display": "Body temperature",
            "code_text": "Temperature",
            "value_numeric": out_val,
            "unit": out_unit,
            "raw_value": val_str,
            "raw_unit": raw_unit,
        }
        if warning:
            item["warning"] = warning
        return [item]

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
