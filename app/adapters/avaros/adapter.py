"""Milestone 3: Avaros EMR adapter (OSCAR-derived)."""

from __future__ import annotations

from app.adapters.oscar.adapter import OscarAdapter
from app.core.cds_parser import ParsedPatientChart


class AvarosAdapter(OscarAdapter):
    name = "avaros"
    display_name = "Avaros EMR"
    source_system = "avaros_cds"
    market_share_note = "4.9% of Ontario clinicians"

    def normalize_chart_quirks(self, chart: ParsedPatientChart) -> ParsedPatientChart:
        chart = super().normalize_chart_quirks(chart)
        # Avaros extends OSCAR with eDocument/DI report classes and smoking measurement codes (NOSK/SMK)
        kept_measurements = []
        for msr in chart.measurements:
            t = (msr.get("type") or "").strip().upper()
            if t in {"NOSK", "SMK", "SMOKING"}:
                chart.risk_factors.append(
                    {
                        "source_id": msr.get("source_id"),
                        "risk_factor": f"Smoking ({t}): {msr.get('value') or ''}".strip(),
                        "start_date": msr.get("date") or {},
                        "notes": msr.get("notes"),
                    }
                )
            else:
                kept_measurements.append(msr)
        chart.measurements = kept_measurements

        for rpt in chart.reports:
            rc = (rpt.get("report_class") or "").strip().lower()
            if rc in {"di", "diagnostic imaging"}:
                rpt["report_class"] = "Diagnostic Imaging Report"
            elif rc in {"edocument", "edoc"}:
                rpt["report_class"] = "Clinical Document"
        return chart

    def expected_scope_gaps(self) -> list[str]:
        return [
            "OHIP billing history is excluded from OntarioMD CDS exports; clinic retains its own billing archive.",
            "Avaros internal messages, fillable eForm templates, and non-injection cancer screening preventions do not export in CDS.",
        ]
