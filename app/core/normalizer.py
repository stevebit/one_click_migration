"""Encoding cleanup, SI unit normalization, DIN/LOINC/allergy/partial-date normalization."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone, tzinfo
from typing import Any
from zoneinfo import ZoneInfo

ONTARIO_TZ = ZoneInfo("America/Toronto")
_TIME_12H_RE = re.compile(
    r"^(\d{1,2})(?::(\d{2})(?::(\d{2})(?:\.(\d+))?)?)?\s*([AaPp])\.?[Mm]\.?$"
)
_TIME_24H_RE = re.compile(
    r"^(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?\s*(Z|z|[+-]\d{2}:?\d{2})?$"
)
_ISO_DATETIME_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[Tt ](\d{1,2}:\d{2}.*)$")
_DATE_ONLY_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_YEAR_MONTH_RE = re.compile(r"^(\d{4})-(\d{2})$")
_YEAR_ONLY_RE = re.compile(r"^(\d{4})$")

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


def _parse_tz_offset(tz_part: str) -> tzinfo | None:
    """Parse 'Z', 'z', '+HH:MM', '-HH:MM', '+HHMM', or '-HHMM' into a tzinfo."""
    if not tz_part:
        return None
    up = tz_part.upper()
    if up == "Z":
        return timezone.utc
    sign = 1 if up[0] == "+" else -1
    digits = up[1:].replace(":", "")
    if len(digits) != 4 or not digits.isdigit():
        return None
    hh, mm = int(digits[:2]), int(digits[2:])
    if hh > 23 or mm > 59:
        return None
    return timezone(timedelta(hours=sign * hh, minutes=sign * mm))


def _parse_clock_time(raw_time: str) -> tuple[int, int, int, int, tzinfo | None] | None:
    """Parse 12-hour (AM/PM) or 24-hour clock times (with optional offset/Z).

    Returns ``(hour, minute, second, microsecond, tzinfo_or_none)`` or ``None`` if unparseable.
    NEVER fabricates a default time.
    """
    txt = (raw_time or "").strip()
    if not txt:
        return None

    m12 = _TIME_12H_RE.match(txt)
    if m12:
        hour_12 = int(m12.group(1))
        minute = int(m12.group(2) or 0)
        second = int(m12.group(3) or 0)
        frac = m12.group(4) or ""
        meridiem = m12.group(5).upper()
        if not (1 <= hour_12 <= 12 and 0 <= minute <= 59 and 0 <= second <= 59):
            return None
        if meridiem == "A":
            hour = 0 if hour_12 == 12 else hour_12
        else:
            hour = 12 if hour_12 == 12 else hour_12 + 12
        micro = int(frac[:6].ljust(6, "0")) if frac else 0
        return hour, minute, second, micro, None

    m24 = _TIME_24H_RE.match(txt)
    if m24:
        hour = int(m24.group(1))
        minute = int(m24.group(2))
        second = int(m24.group(3) or 0)
        frac = m24.group(4) or ""
        tz_part = m24.group(5)
        if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
            return None
        tz_obj: tzinfo | None = None
        if tz_part:
            tz_obj = _parse_tz_offset(tz_part)
            if tz_obj is None:
                return None
        micro = int(frac[:6].ljust(6, "0")) if frac else 0
        return hour, minute, second, micro, tz_obj

    return None


@dataclass
class ParsedPartialDate:
    full_date: date | None
    precision: str  # 'datetime', 'day', 'month', 'year'
    raw_text: str
    full_datetime: datetime | None = None
    has_explicit_tz: bool = False

    @property
    def date_precision(self) -> str:
        """Coarse date precision ('day', 'month', 'year') for DATE-only schema constraints."""
        return "day" if self.precision == "datetime" else self.precision


def parse_partial_date(
    full_date_str: str | None = None,
    year_month_str: str | None = None,
    year_only_str: str | None = None,
) -> ParsedPartialDate | None:
    """Parse OntarioMD CDS date/datetime fields without truncating FullDateTime or inventing partial components.

    - ``FullDateTime`` (e.g. ``2026-01-15T08:30:00``, ``2026-01-15T08:30:00-05:00``, ``2026-01-15T13:30:00Z``):
      preserves ``full_datetime`` (including time of day and any explicit offset/Z) with ``precision='datetime'``
      and ``full_date=dt.date()``.
    - Bare ``FullDate`` (``YYYY-MM-DD``): sets ``full_date`` with ``full_datetime=None`` and ``precision='day'``.
    - Partial ``YearMonth`` / ``YearOnly``: keeps ``full_date=None`` and ``full_datetime=None`` with
      ``precision='month'`` or ``'year'`` and ``raw_text`` preserved.
    """
    if full_date_str and full_date_str.strip():
        txt = full_date_str.strip()

        # 1. FullDateTime (with T or space separator and time component)
        m_dt = _ISO_DATETIME_PREFIX_RE.match(txt)
        if m_dt:
            date_part, time_part = m_dt.group(1), m_dt.group(2).strip()
            # Pad single-digit hour if needed (e.g. "2026-01-15T8:30:00")
            padded_time = re.sub(r"^(\d):", r"0\1:", time_part)
            iso_candidate = f"{date_part}T{padded_time}"
            if iso_candidate.endswith(("Z", "z")):
                iso_candidate = iso_candidate[:-1] + "+00:00"
            try:
                dt = datetime.fromisoformat(iso_candidate)
                return ParsedPartialDate(
                    full_date=dt.date(),
                    precision="datetime",
                    raw_text=txt,
                    full_datetime=dt,
                    has_explicit_tz=dt.tzinfo is not None,
                )
            except ValueError:
                # Try date + 12-hour/24-hour clock time (e.g. "2026-01-15 2:30 PM")
                try:
                    d_only = date.fromisoformat(date_part)
                except ValueError:
                    d_only = None
                if d_only is not None:
                    parsed_t = _parse_clock_time(time_part)
                    if parsed_t is not None:
                        hh, mm, ss, micro, tz_obj = parsed_t
                        dt = datetime(d_only.year, d_only.month, d_only.day, hh, mm, ss, micro, tzinfo=tz_obj)
                        return ParsedPartialDate(
                            full_date=d_only,
                            precision="datetime",
                            raw_text=txt,
                            full_datetime=dt,
                            has_explicit_tz=tz_obj is not None,
                        )
                    return ParsedPartialDate(full_date=d_only, precision="day", raw_text=txt)

        # 2. Bare full date (YYYY-MM-DD)
        m_date = _DATE_ONLY_RE.match(txt)
        if m_date:
            try:
                return ParsedPartialDate(
                    full_date=date(int(m_date.group(1)), int(m_date.group(2)), int(m_date.group(3))),
                    precision="day",
                    raw_text=txt,
                )
            except ValueError:
                return ParsedPartialDate(full_date=None, precision="day", raw_text=txt)

        # 3. Partial strings occasionally passed via full_date_str
        if _YEAR_MONTH_RE.match(txt):
            return ParsedPartialDate(full_date=None, precision="month", raw_text=txt)
        if _YEAR_ONLY_RE.match(txt):
            return ParsedPartialDate(full_date=None, precision="year", raw_text=txt)

        # Fallback prefix check for unexpected trailing text on a date
        m_prefix = re.match(r"^(\d{4})-(\d{2})-(\d{2})(?!\d)", txt)
        if m_prefix:
            try:
                return ParsedPartialDate(
                    full_date=date(int(m_prefix.group(1)), int(m_prefix.group(2)), int(m_prefix.group(3))),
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


def clinic_day_start_utc(d: date) -> datetime:
    """Return the UTC datetime for 00:00:00 America/Toronto (DST-aware) on civil clinic date ``d``.

    Matches the target Northstar backend convention (``services/display_timezone.py:clinic_day_start_utc``):
    PostgreSQL ``timestamptz`` columns store UTC and the backend ALWAYS displays timestamps by converting
    UTC to ``America/Toronto``. Storing a bare date as UTC midnight (``00:00:00Z``) would display one day
    early in Ontario (19:00 EST / 20:00 EDT the previous day). Storing midnight ``America/Toronto``
    converted to UTC ensures the date always displays on the exact civil clinic day:
      - Winter (EST, UTC-5): ``2026-01-15`` -> ``2026-01-15T05:00:00+00:00``
      - Summer (EDT, UTC-4): ``2026-07-15`` -> ``2026-07-15T04:00:00+00:00``

    Plain SQL ``DATE`` columns (such as ``birth_date``, ``health_card_expiry_date``,
    ``enrollment_termination_date``, ``period_start``/``period_end`` on ``fhir_coverage``, and
    ``administered_date``/``expiration_date`` on ``fhir_immunizations``) must remain plain ``YYYY-MM-DD``
    dates and MUST NOT use this function.
    """
    return datetime(d.year, d.month, d.day, 0, 0, 0, tzinfo=ONTARIO_TZ).astimezone(timezone.utc)


def to_ontario_utc_timestamp(
    value: ParsedPartialDate | date | datetime | str | None,
) -> str | None:
    """Centralized helper converting clinical dates/datetimes to UTC ISO-8601 for ``timestamptz`` columns.

    Convention (documented in ``docs/clinical-dates-and-timezones.md``):
    1. ``None`` or partial dates (year-only, year-month) -> ``None`` (never invent a day or month).
    2. Date-only clinical values (bare ``YYYY-MM-DD`` / ``date`` / ``ParsedPartialDate(precision='day')``) ->
       ``clinic_day_start_utc(d)`` (00:00 ``America/Toronto``, DST-aware, converted to UTC).
    3. Explicit time without timezone offset (naive Ontario EMR ``FullDateTime``) ->
       interpreted as ``America/Toronto`` local time and converted to UTC.
    4. Explicit timezone offset or ``Z`` -> preserved unchanged as the exact UTC instant.
    5. Plain SQL ``DATE`` columns (e.g. ``birth_date``) must stay plain ``YYYY-MM-DD`` — do not pass them here.
    """
    if value is None:
        return None

    if isinstance(value, ParsedPartialDate):
        if value.full_datetime is not None:
            dt = value.full_datetime
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=ONTARIO_TZ)
            return dt.astimezone(timezone.utc).isoformat()
        if value.full_date is not None:
            return clinic_day_start_utc(value.full_date).isoformat()
        return None

    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=ONTARIO_TZ)
        return dt.astimezone(timezone.utc).isoformat()

    if isinstance(value, date):
        return clinic_day_start_utc(value).isoformat()

    if isinstance(value, str):
        parsed = parse_partial_date(value)
        return to_ontario_utc_timestamp(parsed)

    return None


@dataclass
class LocalizedAppointmentTime:
    start_iso: str | None
    time_unknown: bool
    reason: str | None = None  # None | 'missing_appointment_time' | 'unparseable_appointment_time'
    raw_time: str | None = None


def localize_appointment_timestamp(
    date_val: ParsedPartialDate | str | None,
    time_str: str | None = None,
) -> LocalizedAppointmentTime:
    """Resolve an appointment date + optional 12-hour/24-hour time into UTC ISO-8601 without fabricating 09:00.

    - Parses 12-hour times (e.g. ``2:30 PM``, ``02:30pm``, ``12:00 AM``, ``12:15 PM``) and 24-hour times.
    - If ``time_str`` is empty but ``date_val`` already carried a ``FullDateTime``, preserves that time.
    - When the time is genuinely missing or unparseable, stores the appointment at ``clinic_day_start_utc(date)``
      (00:00 America/Toronto -> UTC) and sets ``time_unknown=True`` with a reason code so callers emit
      an explicit warning for clinician/operator review.
    """
    if date_val is None:
        return LocalizedAppointmentTime(start_iso=None, time_unknown=False)

    parsed = date_val if isinstance(date_val, ParsedPartialDate) else parse_partial_date(date_val)
    if parsed is None or parsed.full_date is None:
        return LocalizedAppointmentTime(start_iso=None, time_unknown=False)

    raw_time = (time_str or "").strip()
    if raw_time:
        parsed_t = _parse_clock_time(raw_time)
        if parsed_t is not None:
            hh, mm, ss, micro, tz_obj = parsed_t
            d = parsed.full_date
            dt = datetime(d.year, d.month, d.day, hh, mm, ss, micro, tzinfo=tz_obj or ONTARIO_TZ)
            return LocalizedAppointmentTime(
                start_iso=dt.astimezone(timezone.utc).isoformat(),
                time_unknown=False,
            )
        # Unparseable time: NEVER invent 09:00; use clinic-day start and flag as unknown-time.
        return LocalizedAppointmentTime(
            start_iso=clinic_day_start_utc(parsed.full_date).isoformat(),
            time_unknown=True,
            reason="unparseable_appointment_time",
            raw_time=raw_time,
        )

    # No separate time_str: use time from FullDateTime if present.
    if parsed.full_datetime is not None:
        return LocalizedAppointmentTime(
            start_iso=to_ontario_utc_timestamp(parsed),
            time_unknown=False,
        )

    # Genuinely missing time: NEVER invent 09:00; use clinic-day start and flag as unknown-time.
    return LocalizedAppointmentTime(
        start_iso=clinic_day_start_utc(parsed.full_date).isoformat(),
        time_unknown=True,
        reason="missing_appointment_time",
        raw_time=None,
    )


def localize_ontario_timestamp(
    date_str: str | None,
    time_str: str | None = None,
) -> str | None:
    """Localize an Ontario clinic date/time in America/Toronto (EST/EDT) and return UTC ISO-8601.

    - Supports 24-hour and 12-hour (AM/PM) clock times in ``time_str``.
    - Already-timezone-aware ISO timestamps are converted directly to UTC without double-shifting.
    - Bare dates with no ``time_str`` resolve to ``clinic_day_start_utc()`` (00:00 America/Toronto -> UTC),
      NEVER a fabricated 09:00.
    - Returns ``None`` if a non-empty ``time_str`` is unparseable (callers needing an unknown-time
      fallback with explicit review warnings should use ``localize_appointment_timestamp``).
    """
    raw_date = (date_str or "").strip()
    if not raw_date:
        return None

    raw_time = (time_str or "").strip()
    if not raw_time:
        return to_ontario_utc_timestamp(raw_date)

    parsed = parse_partial_date(raw_date)
    if parsed is None or parsed.full_date is None:
        return None

    parsed_t = _parse_clock_time(raw_time)
    if parsed_t is None:
        return None

    hh, mm, ss, micro, tz_obj = parsed_t
    d = parsed.full_date
    dt = datetime(d.year, d.month, d.day, hh, mm, ss, micro, tzinfo=tz_obj or ONTARIO_TZ)
    return dt.astimezone(timezone.utc).isoformat()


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


def _missing_vital_unit_warning(display: str, val_str: str) -> dict[str, str]:
    return {
        "category": "vitals",
        "code": "missing_vital_unit",
        "severity": "warning",
        "raw_text": (
            f"Unlabelled {display} (value={val_str}) has no unit; preserved raw value with "
            f"unit=None for clinician review (no default unit assumed)."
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
            bp_unit: str | None
            bp_warning: dict[str, str] | None = None
            bp_unit_missing = False
            if not unit:
                bp_unit = None
                bp_unit_missing = True
                bp_warning = _missing_vital_unit_warning("Blood pressure", val_str)
            elif unit in {"mmhg", "mm[hg]"}:
                bp_unit = "mmHg"
            else:
                bp_unit = raw_unit_clean
                bp_warning = _unrecognized_unit_warning("Blood pressure", val_str, raw_unit)
            sys_item: dict[str, Any] = {
                "code_system": "http://loinc.org",
                "code_value": "8480-6",
                "code_display": "Systolic blood pressure",
                "code_text": "Systolic BP",
                "value_numeric": round(sys_val, 2),
                "unit": bp_unit,
                "raw_value": val_str,
                "raw_unit": raw_unit,
            }
            dia_item: dict[str, Any] = {
                "code_system": "http://loinc.org",
                "code_value": "8462-4",
                "code_display": "Diastolic blood pressure",
                "code_text": "Diastolic BP",
                "value_numeric": round(dia_val, 2),
                "unit": bp_unit,
                "raw_value": val_str,
                "raw_unit": raw_unit,
            }
            if bp_unit_missing:
                sys_item["unit_missing"] = True
                dia_item["unit_missing"] = True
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
        if not unit:
            item["unit_missing"] = True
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
        if not unit:
            item["unit_missing"] = True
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
        if not unit:
            item["unit_missing"] = True
        if warning:
            item["warning"] = warning
        return [item]

    if mtype in {"A1C", "HBA1C", "HEMOGLOBIN A1C", "HAEMOGLOBIN A1C"}:
        # NEVER silently assume '%' for unlabelled A1C (values may be IFCC mmol/mol).
        warning = None
        unit_missing = False
        code_val: str | None = "4548-4"
        if unit in {"%", "pct", "percent", "percentage"}:
            out_val = round(num_val, 2) if num_val is not None else None
            out_unit = "%"
        elif unit in {"mmol/mol", "mmolmol"}:
            out_val = round(num_val, 2) if num_val is not None else None
            out_unit = "mmol/mol"
            code_val = "59261-8"
        elif not unit:
            out_val = num_val
            out_unit = None
            unit_missing = True
            code_val = None
            if num_val is not None and num_val > 20.0:
                warning = {
                    "category": "vitals",
                    "code": "missing_vital_unit",
                    "severity": "warning",
                    "raw_text": (
                        f"Unlabelled Hemoglobin A1c (value={val_str}) has no unit and exceeds 20 "
                        f"(plausibly IFCC mmol/mol rather than %); preserved raw value with unit=None "
                        f"for clinician review (NOT stored as %)."
                    ),
                }
            else:
                warning = {
                    "category": "vitals",
                    "code": "missing_vital_unit",
                    "severity": "warning",
                    "raw_text": (
                        f"Unlabelled Hemoglobin A1c (value={val_str}) has no unit (could be % or mmol/mol); "
                        f"preserved raw value with unit=None for clinician review (NOT assumed to be %)."
                    ),
                }
        else:
            out_val = num_val
            out_unit = raw_unit_clean
            code_val = None
            warning = _unrecognized_unit_warning("Hemoglobin A1c", val_str, raw_unit)
        item = {
            "code_system": "http://loinc.org" if code_val else None,
            "code_value": code_val,
            "code_display": "Hemoglobin A1c",
            "code_text": "Hemoglobin A1c",
            "value_numeric": out_val,
            "value_string": None if out_val is not None else val_str,
            "unit": out_unit,
            "raw_value": val_str,
            "raw_unit": raw_unit,
        }
        if unit_missing:
            item["unit_missing"] = True
        if warning:
            item["warning"] = warning
        return [item]

    loinc_map = {
        "HR": ("8867-4", "Heart rate"),
        "HEART RATE": ("8867-4", "Heart rate"),
        "PULSE": ("8867-4", "Heart rate"),
        "BMI": ("39156-5", "Body mass index"),
        "BODY MASS INDEX": ("39156-5", "Body mass index"),
        "WAIST": ("8280-0", "Waist circumference"),
        "WAIST CIRCUMFERENCE": ("8280-0", "Waist circumference"),
        "SPO2": ("2708-6", "Oxygen saturation"),
        "O2 SAT": ("2708-6", "Oxygen saturation"),
        "OXYGEN SATURATION": ("2708-6", "Oxygen saturation"),
        "RR": ("9279-1", "Respiratory rate"),
        "RESPIRATORY RATE": ("9279-1", "Respiratory rate"),
        "SYSTOLIC_BP": ("8480-6", "Systolic blood pressure"),
        "DIASTOLIC_BP": ("8462-4", "Diastolic blood pressure"),
        "EGFR": ("33914-3", "eGFR"),
        "FBG": ("1558-6", "Fasting blood glucose"),
        "FBS": ("1558-6", "Fasting blood glucose"),
    }
    if mtype in loinc_map:
        code, display = loinc_map[mtype]
        item = {
            "code_system": "http://loinc.org",
            "code_value": code,
            "code_display": display,
            "code_text": display,
            "value_numeric": num_val,
            "value_string": None if num_val is not None else val_str,
            "unit": raw_unit_clean if unit else None,
            "raw_value": val_str,
            "raw_unit": raw_unit,
        }
        if not unit:
            item["unit_missing"] = True
            item["warning"] = _missing_vital_unit_warning(display, val_str)
        return [item]

    return [
        {
            "code_system": None,
            "code_value": None,
            "code_display": mtype or "Measurement",
            "code_text": mtype or "Measurement",
            "value_numeric": num_val,
            "value_string": None if num_val is not None else val_str,
            "unit": raw_unit_clean or "",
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
