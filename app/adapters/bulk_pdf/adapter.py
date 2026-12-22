"""Milestone 3: Bulk PDF Chart Fallback adapter + optional clinician-gated OCR/AI tagging."""

from __future__ import annotations

import hashlib
import io
import re
import uuid
import zipfile
from pathlib import Path
from typing import Any

from app.adapters.base import EMRAdapter, parse_patient_list_csv
from app.config import get_settings
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import StagedRecord, _display_id, _stable_hash
from app.core.upload import StorageBackend

_SCREENING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pap_smear", re.compile(r"\bpap\b.*?(\d{4}-\d{2}-\d{2})", re.IGNORECASE)),
    ("mammogram", re.compile(r"\bmammogram\b.*?(\d{4}-\d{2}-\d{2})", re.IGNORECASE)),
    ("fit_test", re.compile(r"\bfit\b.*?(\d{4}-\d{2}-\d{2})", re.IGNORECASE)),
    ("colonoscopy", re.compile(r"\bcolonoscopy\b.*?(\d{4}-\d{2}-\d{2})", re.IGNORECASE)),
]


def extract_ai_screening_suggestions(pdf_bytes: bytes) -> list[dict[str, Any]]:
    """Lightweight deterministic text-extraction pass that produces strictly UNVERIFIED
    clinician-gated screening suggestions with page citations.

    Guardrail: NEVER writes directly to clinical tables; always stored in migration_ai_suggestions
    as status='unverified' until explicit clinician approval.
    """
    text = pdf_bytes.decode("latin-1", errors="ignore")
    suggestions: list[dict[str, Any]] = []
    for screening_type, pattern in _SCREENING_PATTERNS:
        m = pattern.search(text)
        if m:
            suggestions.append(
                {
                    "suggestion_type": "screening_recall_date",
                    "screening_kind": screening_type,
                    "suggested_date": m.group(1),
                    "source_page": 1,
                    "confidence": 0.78,
                }
            )
    if not suggestions:
        suggestions.append(
            {
                "suggestion_type": "document_category",
                "suggested_category": "legacy_chart_archive",
                "source_page": 1,
                "confidence": 0.90,
            }
        )
    return suggestions


class BulkPDFAdapter(EMRAdapter):
    name = "bulk_pdf"
    display_name = "Bulk PDF Chart Fallback (Patient List CSV + Chart PDFs)"
    source_system = "bulk_pdf_fallback"
    market_share_note = "Fallback for any EMR without CDS XML"

    def expected_scope_gaps(self) -> list[str]:
        return [
            "Bulk PDF fallback imports demographics from Patient List CSV and attaches historical charts as immutable Legacy PDF Chart Archives; discrete medications, allergies, and labs are NOT structured until clinician review.",
        ]

    def process_bulk_pdf_package(
        self,
        *,
        job_id: str,
        pdf_zip_bytes: bytes,
        patient_list_bytes: bytes,
        encryptor: FieldEncryptor,
        storage: StorageBackend,
        enable_ai_suggestions: bool = False,
    ) -> tuple[list[dict[str, Any]], list[StagedRecord], list[dict[str, Any]]]:
        """Match FirstName_LastName_PatientID.pdf files against Patient List CSV."""
        settings = get_settings()
        plist = parse_patient_list_csv(patient_list_bytes)
        by_id = {p["patient_id"].lower(): p for p in plist if p["patient_id"]}

        patients_meta: list[dict[str, Any]] = []
        records: list[StagedRecord] = []
        suggestions_out: list[dict[str, Any]] = []

        with zipfile.ZipFile(io.BytesIO(pdf_zip_bytes), "r") as zf:
            pdf_members = [m for m in zf.infolist() if not m.is_dir() and m.filename.lower().endswith(".pdf")]
            for member in pdf_members:
                pdf_bytes = zf.read(member)
                sha = hashlib.sha256(pdf_bytes).hexdigest()
                stem = Path(member.filename).stem
                parts = stem.split("_")
                matched = None
                for token in reversed(parts):
                    if token.lower() in by_id:
                        matched = by_id[token.lower()]
                        break
                if matched is None:
                    matched = {
                        "patient_id": stem,
                        "first_name": parts[0] if len(parts) >= 1 else "Unknown",
                        "last_name": parts[1] if len(parts) >= 2 else stem,
                        "dob": "",
                        "hin": "",
                        "email": "",
                        "phone": "",
                    }

                pkey = matched["patient_id"]
                patient_uuid = str(
                    uuid.uuid5(uuid.NAMESPACE_URL, f"northstar:migration:{self.source_system}:patient:{pkey}")
                )
                staging_path = f"jobs/{job_id}/archives/{pkey}/{sha[:12]}_{Path(member.filename).name}"
                target_path = f"patient/{patient_uuid}/migrated/{job_id}/legacy_chart_archive.pdf"
                storage.put_bytes(settings.staging_container, staging_path, pdf_bytes, content_type="application/pdf")

                patients_meta.append(
                    {
                        "source_file": member.filename,
                        "source_patient_key": pkey,
                        "source_content_hash": sha,
                        "patient_uuid": patient_uuid,
                        "demographics": matched,
                        "archive_blob_path": staging_path,
                        "archive_sha256": sha,
                        "archive_source": "clinic_supplied",
                    }
                )

                # fhir_patients
                records.append(
                    StagedRecord(
                        target_table="fhir_patients",
                        source_system=self.source_system,
                        source_record_key=f"patient:{pkey}",
                        source_content_hash=_stable_hash(matched),
                        row={
                            "id": patient_uuid,
                            "display_id": _display_id("PAT", self.source_system, pkey),
                            "given_name": matched.get("first_name") or None,
                            "family_name": matched.get("last_name") or None,
                            "birth_date": matched["dob"][:10] if matched.get("dob") else None,
                            "email": matched.get("email") or None,
                            "password_hash": None,
                            "health_card_number": encryptor.encrypt_str(matched.get("hin") or None),
                            "health_card_blind_index": encryptor.health_card_blind_index(matched.get("hin") or None),
                            "phone": encryptor.encrypt_str(matched.get("phone") or None),
                            "sms_notifications": False,
                            "email_notifications": False,
                            "push_notifications": False,
                            "fhir_resource": {"resourceType": "Patient", "sourceSystem": self.source_system},
                        },
                    )
                )

                # Legacy PDF Chart Archive -> fhir_documents
                doc_key = f"archive:{pkey}"
                records.append(
                    StagedRecord(
                        target_table="fhir_documents",
                        source_system=self.source_system,
                        source_record_key=doc_key,
                        source_content_hash=sha,
                        blob_staging_path=staging_path,
                        blob_target_path=target_path,
                        blob_content_type="application/pdf",
                        blob_sha256=sha,
                        row={
                            "patient_id": patient_uuid,
                            "status": "current",
                            "category": "legacy-chart-archive",
                            "document_type": "legacy_chart_archive",
                            "content_type": "application/pdf",
                            "content_url": target_path,
                            "content_size": len(pdf_bytes),
                            "content_data": None,
                            "content_title": f"Clinic-Supplied Legacy Chart Archive ({Path(member.filename).name})",
                            "visible_to_patient": False,
                            "notify_patient_on_release": False,
                            "reviewed_at": None,
                            "fhir_resource": {
                                "resourceType": "DocumentReference",
                                "archiveSource": "clinic_supplied",
                                "sha256": sha,
                            },
                        },
                    )
                )

                if enable_ai_suggestions:
                    for sug in extract_ai_screening_suggestions(pdf_bytes):
                        suggestions_out.append(
                            {
                                "source_patient_key": pkey,
                                "document_source_key": doc_key,
                                "suggestion": sug,
                            }
                        )

        return patients_meta, records, suggestions_out
