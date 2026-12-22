"""Milestone 2: QHR Accuro EMR adapter."""

from __future__ import annotations

from app.adapters.base import EMRAdapter
from app.core.cds_parser import ParsedPatientChart


class AccuroAdapter(EMRAdapter):
    name = "accuro"
    display_name = "QHR Accuro EMR"
    source_system = "accuro_cds"
    market_share_note = "28.8% of Ontario clinicians"

    def normalize_chart_quirks(self, chart: ParsedPatientChart) -> ParsedPatientChart:
        # Accuro exports lab panels with sub-class prefixes like "ACC_LAB" and uses "HGT"/"WGT" measurement aliases
        for msr in chart.measurements:
            t = (msr.get("type") or "").strip().upper()
            if t == "WGT":
                msr["type"] = "WT"
            elif t == "HGT":
                msr["type"] = "HT"
            elif t == "B/P":
                msr["type"] = "BP"
        for rpt in chart.reports:
            rc = (rpt.get("report_class") or "").strip()
            if rc.upper().startswith("ACC_LAB") or rc.upper() == "LABORATORY":
                rpt["report_class"] = "Lab"
        return chart

    def expected_scope_gaps(self) -> list[str]:
        return super().expected_scope_gaps() + [
            "Accuro custom Query Builder rules, task inbox items, and OHIP billing macros do not export in CDS.",
        ]
