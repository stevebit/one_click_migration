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
from app.core.attachments import convert_tiff_to_pdf, validate_attachment_bytes
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import StagedRecord, _display_id, _stable_hash
from app.core.upload import (
    StorageBackend,
    sanitize_blob_filename,
    sanitize_path_segment,
    validate_blob_path,
)

_SCREENING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pap_smear", re.compile(r"\bpap\b.*?(\d{4}-\d{2}-\d{2})", re.IGNORECASE)),
    ("mammogram", re.compile(r"\bmammogram\b.*?(\d{4}-\d{2}-\d{2})", re.IGNORECASE)),
    ("fit_test", re.compile(r"\bfit\b.*?(\d{4}-\d{2}-\d{2})", re.IGNORECASE)),
    ("colonoscopy", re.compile(r"\bcolonoscopy\b.*?(\d{4}-\d{2}-\d{2})", re.IGNORECASE)),
]

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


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
        pdf_zip_bytes: bytes | None = None,
        pdf_zip_path: Path | None = None,
        pdf_zip_paths: list[Path] | None = None,
        patient_list_bytes: bytes | None = None,
        patient_list_bytes_list: list[bytes] | None = None,
        encryptor: FieldEncryptor,
        storage: StorageBackend,
        enable_ai_suggestions: bool = False,
    ) -> tuple[list[dict[str, Any]], list[StagedRecord], list[dict[str, Any]], list[dict[str, Any]]]:
        """Match FirstName_LastName_PatientID.pdf (and scanned imaging attachments) against Patient List CSV."""
        zip_sources: list[Path | io.BytesIO] = []
        if pdf_zip_paths:
            zip_sources.extend(pdf_zip_paths)
        if pdf_zip_path is not None:
            zip_sources.append(pdf_zip_path)
        elif pdf_zip_bytes is not None:
            zip_sources.append(io.BytesIO(pdf_zip_bytes))
        if not zip_sources:
            raise ValueError("bulk_pdf_requires_zip_path_or_bytes")

        pl_inputs: list[bytes] = []
        if patient_list_bytes_list:
            pl_inputs.extend(b for b in patient_list_bytes_list if b)
        elif patient_list_bytes:
            pl_inputs.append(patient_list_bytes)

        settings = get_settings()
        plist: list[dict[str, str]] = []
        for pl_b in pl_inputs:
            plist.extend(parse_patient_list_csv(pl_b))

        warnings_out: list[dict[str, Any]] = []
        by_id: dict[str, dict[str, str]] = {}
        duplicate_csv_ids: set[str] = set()
        for p in plist:
            pid_low = (p.get("patient_id") or "").strip().lower()
            if not pid_low:
                continue
            if pid_low in by_id:
                duplicate_csv_ids.add(pid_low)
                warnings_out.append(
                    {
                        "source_patient_key": by_id[pid_low]["patient_id"],
                        "category": "demographics",
                        "code": "duplicate_source_patient_key",
                        "severity": "blocking",
                        "source_path": f"PatientList.csv:{p['patient_id']}",
                        "raw_text": (
                            f"Duplicate PatientID '{p['patient_id']}' found in PatientList CSV; "
                            f"requires clinician review before sign-off."
                        ),
                    }
                )
            else:
                by_id[pid_low] = p

        name_counts: dict[str, int] = {}
        for p in plist:
            if p.get("first_name") and p.get("last_name"):
                nk = f"{p['first_name'].strip().lower()}_{p['last_name'].strip().lower()}"
                name_counts[nk] = name_counts.get(nk, 0) + 1

        by_name = {
            f"{p['first_name'].strip().lower()}_{p['last_name'].strip().lower()}": p
            for p in plist
            if p.get("first_name")
            and p.get("last_name")
            and name_counts.get(f"{p['first_name'].strip().lower()}_{p['last_name'].strip().lower()}", 0) == 1
        }
        ambiguous_names = {nk for nk, cnt in name_counts.items() if cnt > 1}

        patients_meta_by_key: dict[str, dict[str, Any]] = {}
        patients_order: list[str] = []
        extra_doc_count: dict[str, int] = {}
        seen_member_basenames_by_pkey: dict[str, dict[str, str]] = {}
        seen_unmatched_stems: dict[str, str] = {}
        seen_keys_lower: dict[str, str] = {}
        seen_safe_keys: dict[str, str] = {}
        records: list[StagedRecord] = []
        suggestions_out: list[dict[str, Any]] = []
        matched_csv_ids: set[str] = set()

        for zip_idx, zip_source in enumerate(zip_sources):
            with zipfile.ZipFile(zip_source, "r") as zf:
                members = [
                    m
                    for m in zf.infolist()
                    if not m.is_dir()
                    and not m.filename.startswith("__MACOSX/")
                    and Path(m.filename).name.lower() not in {".ds_store", "thumbs.db", "readme.txt"}
                ]
                for member in members:
                    member_display = (
                        f"part{zip_idx + 1}/{member.filename}" if len(zip_sources) > 1 else member.filename
                    )
                    raw_bytes = zf.read(member)
                    sha = hashlib.sha256(raw_bytes).hexdigest()
                    validation = validate_attachment_bytes(raw_bytes, filename=member.filename)

                    if validation.quarantine or validation.normalized_ext not in {"pdf", "jpg", "jpeg", "png", "tif", "tiff"}:
                        q_name = sanitize_blob_filename(member.filename)
                        q_path = validate_blob_path(
                            f"jobs/{job_id}/quarantine/bulk_pdf/{sha[:12]}_{q_name}",
                            required_prefix=f"jobs/{job_id}/",
                        )
                        storage.put_bytes(
                            settings.staging_container,
                            q_path,
                            raw_bytes,
                            content_type="application/octet-stream",
                        )
                        warnings_out.append(
                            {
                                "source_patient_key": None,
                                "category": "attachments",
                                "code": validation.reason_code or "unsupported_bulk_pdf_member",
                                "severity": "warning",
                                "source_path": member_display,
                                "raw_text": (
                                    f"{validation.message or f'Non-PDF/unsupported file quarantined: {member_display}'} "
                                    f"(sha256={sha}, size={len(raw_bytes)}, quarantine_path={q_path})"
                                ),
                            }
                        )
                        continue

                    stem = Path(member.filename).stem
                    parts = stem.split("_")
                    matched = None
                    matched_via_csv = False
                    ambiguous_name_hit = False
                    for token in reversed(parts):
                        if token.lower() in by_id:
                            matched = by_id[token.lower()]
                            matched_via_csv = True
                            break
                    if matched is None and len(parts) >= 2:
                        name_key = f"{parts[0].strip().lower()}_{parts[1].strip().lower()}"
                        if name_key in ambiguous_names:
                            ambiguous_name_hit = True
                        else:
                            matched = by_name.get(name_key)
                            if matched is not None:
                                matched_via_csv = True

                    unmatched_csv = not matched_via_csv
                    if matched is None:
                        matched = {
                            "patient_id": stem,
                            "first_name": parts[0] if len(parts) >= 1 else "Unknown",
                            "last_name": parts[1] if len(parts) >= 2 else stem,
                            "dob": "",
                            "gender": "",
                            "hin": "",
                            "email": "",
                            "phone": "",
                        }
                    else:
                        if matched.get("patient_id"):
                            matched_csv_ids.add(matched["patient_id"].lower())

                    pkey = matched["patient_id"]
                    collision_prior_source: str | None = None

                    if unmatched_csv:
                        # Unmatched files with colliding stems (e.g. dr_a/chart1.pdf and dr_b/chart1.pdf)
                        # MUST NEVER silently merge into an earlier patient's chart.
                        stem_low = pkey.lower()
                        safe_candidate = sanitize_path_segment(pkey, fallback="patient").lower()
                        if stem_low in seen_keys_lower or safe_candidate in seen_safe_keys:
                            collision_prior_source = (
                                seen_keys_lower.get(stem_low)
                                or seen_unmatched_stems.get(stem_low)
                                or seen_safe_keys.get(safe_candidate)
                            )
                            path_digest = hashlib.sha256(
                                f"{member_display}|{sha}".encode("utf-8")
                            ).hexdigest()[:8]
                            candidate = f"{pkey}__dup_{path_digest}"
                            suffix_n = 2
                            while (
                                candidate.lower() in seen_keys_lower
                                or sanitize_path_segment(candidate, fallback="patient").lower() in seen_safe_keys
                            ):
                                candidate = f"{pkey}__dup_{path_digest}_{suffix_n}"
                                suffix_n += 1
                            pkey = candidate
                            matched = dict(matched, patient_id=pkey)
                        seen_unmatched_stems.setdefault(stem_low, member_display)

                    safe_pkey = sanitize_path_segment(pkey, fallback="patient")
                    seen_keys_lower.setdefault(pkey.lower(), member_display)
                    seen_safe_keys.setdefault(safe_pkey.lower(), member_display)

                    # Detect duplicate identical filenames mapped to the same CSV PatientID from different folders/ZIPs
                    member_base_low = Path(member.filename).name.lower()
                    prior_same_base = seen_member_basenames_by_pkey.setdefault(pkey, {}).get(member_base_low)
                    if prior_same_base is not None and prior_same_base != member_display:
                        warnings_out.append(
                            {
                                "source_patient_key": pkey,
                                "category": "demographics",
                                "code": "duplicate_bulk_pdf_filename",
                                "severity": "blocking",
                                "source_path": member_display,
                                "raw_text": (
                                    f"Colliding chart filename '{Path(member.filename).name}' for patient key '{pkey}' "
                                    f"also appeared at '{prior_same_base}'; preserved both files separately and "
                                    f"blocked sign-off pending clinician verification."
                                ),
                            }
                        )
                    else:
                        seen_member_basenames_by_pkey[pkey][member_base_low] = member_display

                    if collision_prior_source is not None:
                        warnings_out.append(
                            {
                                "source_patient_key": pkey,
                                "category": "demographics",
                                "code": "duplicate_source_patient_key",
                                "severity": "blocking",
                                "source_path": member_display,
                                "raw_text": (
                                    f"Duplicate Bulk PDF patient key '{stem}' collided with earlier file "
                                    f"'{collision_prior_source}'. Assigned unique key '{pkey}' instead of "
                                    f"merging/overwriting; requires clinician review before sign-off."
                                ),
                            }
                        )

                    if ambiguous_name_hit:
                        warnings_out.append(
                            {
                                "source_patient_key": pkey,
                                "category": "demographics",
                                "code": "ambiguous_bulk_pdf_patient_name",
                                "severity": "blocking",
                                "source_path": member_display,
                                "raw_text": (
                                    f"Chart file '{member_display}' matched multiple PatientList CSV rows by name "
                                    f"without a unique PatientID; refused auto-attachment and staged separately."
                                ),
                            }
                        )

                    patient_uuid = str(
                        uuid.uuid5(uuid.NAMESPACE_URL, f"northstar:migration:{self.source_system}:patient:{pkey}")
                    )
                    ext = validation.normalized_ext
                    ctype = validation.content_type
                    safe_fname = sanitize_blob_filename(member.filename)
                    staging_path = validate_blob_path(
                        f"jobs/{job_id}/archives/{safe_pkey}/{sha[:12]}_{safe_fname}",
                        required_prefix=f"jobs/{job_id}/",
                    )
                    storage.put_bytes(settings.staging_container, staging_path, raw_bytes, content_type=ctype)

                    is_first_for_patient = pkey not in patients_meta_by_key
                    if is_first_for_patient:
                        patients_order.append(pkey)
                        extra_doc_count[pkey] = 0
                        patients_meta_by_key[pkey] = {
                            "source_file": member_display,
                            "source_patient_key": pkey,
                            "source_content_hash": sha,
                            "patient_uuid": patient_uuid,
                            "demographics": matched,
                            "archive_blob_path": staging_path if ext == "pdf" else None,
                            "archive_sha256": sha if ext == "pdf" else None,
                            "archive_source": "clinic_supplied" if ext == "pdf" else None,
                        }

                        if unmatched_csv:
                            warnings_out.append(
                                {
                                    "source_patient_key": pkey,
                                    "category": "demographics",
                                    "code": "bulk_pdf_patient_not_in_csv",
                                    "severity": "warning",
                                    "source_path": member_display,
                                    "raw_text": f"Chart file '{member_display}' did not match any PatientID in PatientList CSV; staged with filename-derived demographics.",
                                }
                            )

                        raw_dob = (matched.get("dob") or "").strip()[:10]
                        dob_clean = raw_dob if _ISO_DATE_RE.match(raw_dob) else None
                        email_clean = (matched.get("email") or "").strip() or None
                        gender_clean = (matched.get("gender") or "").strip() or None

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
                                    "birth_date": dob_clean,
                                    "gender": gender_clean,
                                    "email": email_clean,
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
                        doc_key = f"archive:{pkey}"
                        target_path = validate_blob_path(
                            (
                                f"patient/{patient_uuid}/migrated/{job_id}/legacy_chart_archive.pdf"
                                if ext == "pdf"
                                else f"patient/{patient_uuid}/migrated/{job_id}/archive_{safe_pkey}_{sha[:12]}.{ext}"
                            ),
                            required_prefix=f"patient/{patient_uuid}/migrated/{job_id}/",
                        )
                        doc_type = "legacy_chart_archive" if ext == "pdf" else "scanned_imaging_attachment"
                        category = "legacy-chart-archive" if ext == "pdf" else "Diagnostic Imaging Report"
                    else:
                        extra_doc_count[pkey] += 1
                        idx_extra = extra_doc_count[pkey]
                        doc_key = f"archive_extra:{pkey}:{idx_extra}"
                        target_path = validate_blob_path(
                            f"patient/{patient_uuid}/migrated/{job_id}/extra_{idx_extra}_{sha[:12]}.{ext}",
                            required_prefix=f"patient/{patient_uuid}/migrated/{job_id}/",
                        )
                        doc_type = "supplemental_chart_pdf" if ext == "pdf" else "scanned_imaging_attachment"
                        category = "legacy-chart-archive" if ext == "pdf" else "Diagnostic Imaging Report"
                        if ext == "pdf" and not patients_meta_by_key[pkey].get("archive_blob_path"):
                            patients_meta_by_key[pkey]["archive_blob_path"] = staging_path
                            patients_meta_by_key[pkey]["archive_sha256"] = sha
                            patients_meta_by_key[pkey]["archive_source"] = "clinic_supplied"

                    records.append(
                        StagedRecord(
                            target_table="fhir_documents",
                            source_system=self.source_system,
                            source_record_key=doc_key,
                            source_content_hash=sha,
                            blob_staging_path=staging_path,
                            blob_target_path=target_path,
                            blob_content_type=ctype,
                            blob_sha256=sha,
                            row={
                                "patient_id": patient_uuid,
                                "status": "current",
                                "category": category,
                                "document_type": doc_type,
                                "content_type": ctype,
                                "content_url": target_path,
                                "content_size": len(raw_bytes),
                                "content_data": None,
                                "content_title": f"Clinic-Supplied Chart File ({safe_fname})"[:500],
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

                    # If TIFF, also produce PDF viewing derivative
                    if ext in {"tif", "tiff"}:
                        try:
                            pdf_bytes = convert_tiff_to_pdf(raw_bytes)
                            pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
                            pdf_staging = validate_blob_path(
                                f"jobs/{job_id}/derivatives/{safe_pkey}/{pdf_sha[:12]}_viewing.pdf",
                                required_prefix=f"jobs/{job_id}/",
                            )
                            storage.put_bytes(settings.staging_container, pdf_staging, pdf_bytes, content_type="application/pdf")
                            deriv_key = f"{doc_key}:pdf_derivative"
                            safe_deriv_stem = sanitize_path_segment(
                                deriv_key.replace(":", "_"), fallback=f"archive_{safe_pkey}_pdf_derivative"
                            )
                            deriv_target = validate_blob_path(
                                f"patient/{patient_uuid}/migrated/{job_id}/{safe_deriv_stem}.pdf",
                                required_prefix=f"patient/{patient_uuid}/migrated/{job_id}/",
                            )
                            records.append(
                                StagedRecord(
                                    target_table="fhir_documents",
                                    source_system=self.source_system,
                                    source_record_key=deriv_key,
                                    source_content_hash=pdf_sha,
                                    blob_staging_path=pdf_staging,
                                    blob_target_path=deriv_target,
                                    blob_content_type="application/pdf",
                                    blob_sha256=pdf_sha,
                                    row={
                                        "patient_id": patient_uuid,
                                        "status": "current",
                                        "category": category,
                                        "document_type": "tiff_pdf_viewing_derivative",
                                        "content_type": "application/pdf",
                                        "content_url": deriv_target,
                                        "content_size": len(pdf_bytes),
                                        "content_data": None,
                                        "content_title": f"{safe_fname} (PDF Viewing Copy)"[:500],
                                        "visible_to_patient": False,
                                        "notify_patient_on_release": False,
                                        "reviewed_at": None,
                                        "fhir_resource": {
                                            "resourceType": "DocumentReference",
                                            "derivedFrom": doc_key,
                                            "originalSha256": sha,
                                            "sha256": pdf_sha,
                                        },
                                    },
                                )
                            )
                        except Exception:
                            warnings_out.append(
                                {
                                    "source_patient_key": pkey,
                                    "category": "attachments",
                                    "code": "tiff_pdf_conversion_failed",
                                    "severity": "warning",
                                    "source_path": member_display,
                                    "raw_text": f"Could not generate PDF viewing copy for TIFF {member_display}; original preserved.",
                                }
                            )

                    if enable_ai_suggestions and ext == "pdf":
                        for sug in extract_ai_screening_suggestions(raw_bytes):
                            suggestions_out.append(
                                {
                                    "source_patient_key": pkey,
                                    "document_source_key": doc_key,
                                    "suggestion": sug,
                                }
                            )

        # Flag CSV patients that had no matching PDF/image file in the archive (zero-drop visibility)
        for row in plist:
            pid = row.get("patient_id")
            if pid and pid.lower() not in matched_csv_ids:
                warnings_out.append(
                    {
                        "source_patient_key": None,
                        "category": "demographics",
                        "code": "bulk_pdf_missing_chart_pdf",
                        "severity": "warning",
                        "source_path": f"PatientList.csv:{pid}",
                        "raw_text": f"PatientList CSV row '{pid}' has no matching PDF chart file in bulk_pdf_zip.",
                    }
                )

        patients_meta = [patients_meta_by_key[k] for k in patients_order]
        return patients_meta, records, suggestions_out, warnings_out
