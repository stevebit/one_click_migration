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
        # TELUS CHR Qnaires export as PDF reports under Class='Qnaire' / 'Questionnaire'
        for rpt in chart.reports:
            rc = (rpt.get("report_class") or "").strip().lower()
            if rc in {"qnaire", "questionnaire", "chr qnaire"}:
                rpt["report_class"] = "eForm"
                rpt["sub_class"] = rpt.get("sub_class") or "CHR Qnaire"
            elif rc in {"medical imaging", "radiology", "di"}:
                rpt["report_class"] = "Diagnostic Imaging Report"

        # TELUS CHR exports verbose vital-sign labels
        chr_vitals = {
            "BODY WEIGHT": "WT",
            "BODY HEIGHT": "HT",
            "BLOOD PRESSURE": "BP",
            "HEART RATE": "HR",
            "PULSE": "HR",
            "O2 SAT": "SPO2",
            "OXYGEN SATURATION": "SPO2",
            "BODY TEMPERATURE": "TEMP",
            "RESPIRATORY RATE": "RR",
        }
        for msr in chart.measurements:
            t = (msr.get("type") or "").strip().upper()
            if t in chr_vitals:
                msr["type"] = chr_vitals[t]

        # TELUS CHR medication statuses ('Current', 'Ended', 'Historical')
        for med in chart.medications:
            st = (med.get("status") or "").strip().lower()
            if st in {"ended", "historical", "discontinued"}:
                med["past_med"] = "Y"
            elif st in {"current", "ongoing"}:
                med["status"] = "active"
        return chart

    def expected_scope_gaps(self) -> list[str]:
        return super().expected_scope_gaps() + [
            "TELUS CHR Qnaire templates, portal chat threads, and automated recall rules do not export; completed Qnaires import as PDFs.",
        ]
