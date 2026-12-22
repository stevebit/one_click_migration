"""Pluggable EMR adapter registry (Milestones 1, 2, and 3)."""

from __future__ import annotations

from app.adapters.accuro.adapter import AccuroAdapter
from app.adapters.avaros.adapter import AvarosAdapter
from app.adapters.base import EMRAdapter
from app.adapters.bulk_pdf.adapter import BulkPDFAdapter
from app.adapters.oscar.adapter import OscarAdapter
from app.adapters.ps_suite.adapter import PSSuiteAdapter
from app.adapters.telus_chr.adapter import TelusCHRAdapter

ADAPTERS: dict[str, EMRAdapter] = {
    "ps_suite": PSSuiteAdapter(),
    "accuro": AccuroAdapter(),
    "oscar": OscarAdapter(),
    "telus_chr": TelusCHRAdapter(),
    "avaros": AvarosAdapter(),
    "bulk_pdf": BulkPDFAdapter(),
}


def get_adapter(name: str) -> EMRAdapter:
    if name not in ADAPTERS:
        raise ValueError(f"Unknown EMR adapter: {name}. Valid: {sorted(ADAPTERS.keys())}")
    return ADAPTERS[name]
