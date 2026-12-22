"""Milestone 3: TELUS Collaborative Health Record (CHR) adapter."""

from __future__ import annotations

from app.adapters.base import EMRAdapter
from app.core.cds_parser import ParsedPatientChart


class TelusCHRAdapter(EMRAdapter):
    name = "telus_chr"
    display_name = "TELUS Collaborative Health Record (CHR)"
    source_system = "telus_chr_cds"
    market_share_note = "4.2% of Ontario clinicians"

    def normalize_chart_quirks(self, chart: ParsedPatientChart) -> ParsedPatientChart:
        # TELUS CHR Qnaires export as PDF reports under Class='Qnaire'
        for rpt in chart.reports:
            if (rpt.get("report_class") or "").strip().lower() == "qnaire":
                rpt["report_class"] = "eForm"
                rpt["sub_class"] = rpt.get("sub_class") or "CHR Qnaire"
        return chart

    def expected_scope_gaps(self) -> list[str]:
        return super().expected_scope_gaps() + [
            "TELUS CHR Qnaire templates, portal chat threads, and automated recall rules do not export; completed Qnaires import as PDFs.",
        ]
