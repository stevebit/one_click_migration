"""Milestone 2: WELLSTAR OSCAR Pro / OSCAR EMR adapter."""

from __future__ import annotations

from app.adapters.base import EMRAdapter
from app.core.cds_parser import ParsedPatientChart


class OscarAdapter(EMRAdapter):
    name = "oscar"
    display_name = "WELLSTAR OSCAR Pro / OSCAR"
    source_system = "oscar_cds"
    market_share_note = "19.1% of Ontario clinicians"

    def normalize_chart_quirks(self, chart: ParsedPatientChart) -> ParsedPatientChart:
        # OSCAR measurement type codes (e.g., WT, HT, BP, A1C, EGFR, WAIS, O2, PULSE)
        alias_map = {
            "WT": "WT",
            "HT": "HT",
            "BP": "BP",
            "A1C": "HBA1C",
            "EGFR": "EGFR",
            "TEMP": "TEMP",
            "HR": "HR",
            "PULSE": "HR",
            "WAIS": "WAIST",
            "WAIST": "WAIST",
            "O2": "SPO2",
            "O2SAT": "SPO2",
            "SPO2": "SPO2",
            "BMI": "BMI",
            "FBG": "FBG",
            "FBS": "FBS",
        }
        for msr in chart.measurements:
            t = (msr.get("type") or "").strip().upper()
            if t in alias_map:
                msr["type"] = alias_map[t]
        # OSCAR often marks discontinued meds with status='archived' / 'deleted' / 'inactive'
        for med in chart.medications:
            if (med.get("status") or "").strip().lower() in {"archived", "deleted", "inactive"}:
                med["past_med"] = "Y"
        return chart

    def expected_scope_gaps(self) -> list[str]:
        return super().expected_scope_gaps() + [
            "OSCAR ticklers, messenger threads, and custom HTML eForm templates do not export in CDS; completed eForms import as PDFs.",
        ]
