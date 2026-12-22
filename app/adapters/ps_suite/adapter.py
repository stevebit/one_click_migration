"""Milestone 1: TELUS PS Suite EMR adapter."""

from __future__ import annotations

from app.adapters.base import EMRAdapter
from app.core.cds_parser import ParsedPatientChart


class PSSuiteAdapter(EMRAdapter):
    name = "ps_suite"
    display_name = "TELUS Health PS Suite EMR"
    source_system = "ps_suite_cds"
    market_share_note = "33.8% of Ontario clinicians"

    def normalize_chart_quirks(self, chart: ParsedPatientChart) -> ParsedPatientChart:
        # PS Suite sometimes places surgical procedures in PastHealth without Category='Surgical'
        for ph in chart.past_health:
            desc = (ph.get("description") or "").lower()
            if not ph.get("category") and any(k in desc for k in ("ectomy", "scopy", "plasty", "surgery", "c-section")):
                ph["category"] = "Surgical"
        # PS Suite stores BP or weight/height in mixed case measurement types
        for msr in chart.measurements:
            t = (msr.get("type") or "").strip().upper()
            if t in {"WEIGHT", "WT (LBS)", "WT (KG)"}:
                msr["type"] = "WT"
            elif t in {"HEIGHT", "HT (IN)", "HT (CM)"}:
                msr["type"] = "HT"
            elif t in {"BLOOD PRESSURE", "B/P"}:
                msr["type"] = "BP"
        return chart

    def expected_scope_gaps(self) -> list[str]:
        return super().expected_scope_gaps() + [
            "PS Suite standard CDS exports include injection-only immunizations and omit non-injection cancer screening preventions (PAP, FIT, mammogram, colonoscopy).",
            "PS Suite custom .cfm fillable forms, toolbar macros, and stamps do not export; completed eForms import as flattened PDFs.",
        ]
