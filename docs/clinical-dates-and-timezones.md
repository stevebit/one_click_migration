# Clinical Dates & Ontario Timezone Convention

This note documents how the migration pipeline normalizes Ontario EMR dates, datetimes, and appointment times into the target Northstar PostgreSQL schema.

## Why bare dates cannot be stored at UTC midnight in `timestamptz`

The target Northstar backend (`services/display_timezone.py`) stores PostgreSQL `timestamp with time zone` (`timestamptz`) values in UTC and **always** renders them in `America/Toronto` (DST-aware: EST `UTC-5` in winter, EDT `UTC-4` in summer).

If a date-only clinical value such as `2026-01-15` is written into a `timestamptz` column as a bare `YYYY-MM-DD` string, PostgreSQL interprets it at UTC midnight (`2026-01-15T00:00:00Z`), which renders as `2026-01-14 19:00 EST` — **one day early** in Ontario.

## Centralized Conversion Rules (`app/core/normalizer.py`)

All clinical dates and datetimes written to `timestamptz` columns pass through `to_ontario_utc_timestamp()` (backed by `clinic_day_start_utc()` using Python's `zoneinfo.ZoneInfo("America/Toronto")`):

| Source Input | Example | Stored UTC `timestamptz` | Displayed in `America/Toronto` |
|---|---|---|---|
| Bare date in winter (EST) | `2026-01-15` | `2026-01-15T05:00:00+00:00` | `2026-01-15 00:00:00 EST` |
| Bare date in summer (EDT) | `2026-07-15` | `2026-07-15T04:00:00+00:00` | `2026-07-15 00:00:00 EDT` |
| Naive `FullDateTime` (Ontario local) | `2026-01-15T08:30:00` | `2026-01-15T13:30:00+00:00` | `2026-01-15 08:30:00 EST` |
| Offset-bearing or `Z` `FullDateTime` | `2026-01-15T14:00:00Z` | `2026-01-15T14:00:00+00:00` | `2026-01-15 09:00:00 EST` |
| Partial date (`YearMonth` / `YearOnly`) | `2025-06` / `2025` | `NULL` (raw partial text preserved in `fhir_resource`) | — |

- **`FullDateTime` preservation:** `parse_partial_date()` preserves the full time-of-day and any explicit timezone offset (`full_datetime`, `precision="datetime"`), so same-day serial lab collections and encounters maintain exact chronological order.
- **Plain SQL `DATE` columns are never shifted:** Columns typed as SQL `date` (`fhir_patients.birth_date`, `fhir_patients.health_card_expiry_date`, `fhir_patients.enrollment_termination_date`, `fhir_coverage.period_start`, `fhir_coverage.period_end`, `fhir_immunizations.administered_date`, `fhir_immunizations.expiration_date`) stay plain `YYYY-MM-DD` strings.

## Appointment Times (`localize_appointment_timestamp`)

- Both 24-hour times (`09:30`, `14:30:00`) and 12-hour AM/PM times (`2:30 PM`, `02:30pm`, `12:00 AM`, `12:15 PM`) are parsed explicitly in `America/Toronto` (or with their explicit offset if present).
- Missing or unparseable appointment times **never** default to a fabricated `09:00`. Instead, the appointment keeps its civil clinic date stored at `clinic_day_start_utc()` (`00:00 America/Toronto` -> UTC), marks `fhir_resource.timeUnknown = true` with `timeUnknownReason`, and emits a `missing_appointment_time` or `unparseable_appointment_time` warning into `migration_warnings` and the Stage 4 reconciliation report.
