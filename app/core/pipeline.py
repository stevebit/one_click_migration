"""End-to-end dry-run pipeline orchestrator (Stages 1 -> 4) for CDS XML and Bulk PDF modes."""

from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg

from app.adapters import get_adapter
from app.adapters.bulk_pdf.adapter import BulkPDFAdapter
from app.config import get_settings
from app.core.archive import GENERATED_ARCHIVE_DISCLAIMER, generate_legacy_chart_pdf
from app.core.audit import write_staging_audit
from app.core.cds_parser import UnsafeXMLError, parse_cds_patient_xml
from app.core.deduplicator import IntraJobPatientIndex, match_patient_in_enclave
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import StagedRecord, map_patient_chart
from app.core.jobs import (
    JobAlreadyProcessingError,
    get_job,
    release_job_lock,
    transition_job,
    try_acquire_job_lock,
)
from app.core.upload import StorageBackend, get_storage, scan_job_files
from app.core.validator import build_reconciliation_report


def _insert_staged_record(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    clinic_id: UUID | str,
    patient_staging_id: UUID | str | None,
    rec: StagedRecord,
    encryptor: FieldEncryptor,
) -> str:
    enc_row = encryptor.encrypt_json(rec.row)
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_records (
                job_id, clinic_id, patient_staging_id, target_table,
                source_system, source_record_key, source_content_hash,
                encrypted_row_json, blob_staging_path, blob_target_path,
                blob_content_type, blob_sha256
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (job_id, target_table, source_record_key) DO UPDATE SET
                source_content_hash = EXCLUDED.source_content_hash,
                encrypted_row_json = EXCLUDED.encrypted_row_json,
                blob_staging_path = EXCLUDED.blob_staging_path,
                blob_target_path = EXCLUDED.blob_target_path,
                blob_content_type = EXCLUDED.blob_content_type,
                blob_sha256 = EXCLUDED.blob_sha256
            RETURNING id
            """,
            (
                str(job_id),
                str(clinic_id),
                str(patient_staging_id) if patient_staging_id else None,
                rec.target_table,
                rec.source_system,
                rec.source_record_key,
                rec.source_content_hash,
                enc_row,
                rec.blob_staging_path,
                rec.blob_target_path,
                rec.blob_content_type,
                rec.blob_sha256,
            ),
        )
        return str(cur.fetchone()["id"])


def _insert_warning(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    clinic_id: UUID | str,
    patient_staging_id: UUID | str | None,
    warning: dict[str, Any],
    encryptor: FieldEncryptor,
) -> None:
    enc_text = encryptor.encrypt_str(str(warning.get("raw_text") or ""))
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_warnings (
                job_id, clinic_id, patient_staging_id, clinical_category,
                warning_code, severity, source_path, encrypted_raw_text
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                str(job_id),
                str(clinic_id),
                str(patient_staging_id) if patient_staging_id else None,
                str(warning.get("category") or "general"),
                str(warning.get("code") or "unmapped_data"),
                str(warning.get("severity") or "warning"),
                warning.get("source_path"),
                enc_text,
            ),
        )


def run_dry_run_pipeline(
    staging_c: psycopg.Connection,
    enclave_c: psycopg.Connection,
    *,
    job_id: UUID | str,
    actor_id: UUID | str | None = None,
    actor_role: str | None = None,
    storage: StorageBackend | None = None,
    encryptor: FieldEncryptor | None = None,
    enable_ai_suggestions: bool = False,
    _lock_held: bool = False,
) -> dict[str, Any]:
    """Run Stages 1 (scan) -> 2 (parse) -> 3 (map & zero-drop) -> 4 (reconcile & sample selection)."""
    settings = get_settings()
    storage = storage or get_storage()
    encryptor = encryptor or FieldEncryptor()

    acquired_here = False
    if not _lock_held:
        if not try_acquire_job_lock(staging_c, job_id):
            raise JobAlreadyProcessingError("job_already_processing")
        acquired_here = True

    try:
        return _run_dry_run_pipeline_locked(
            staging_c,
            enclave_c,
            job_id=job_id,
            actor_id=actor_id,
            actor_role=actor_role,
            storage=storage,
            encryptor=encryptor,
            enable_ai_suggestions=enable_ai_suggestions,
            settings=settings,
        )
    finally:
        if acquired_here:
            release_job_lock(staging_c, job_id)


def _run_dry_run_pipeline_locked(
    staging_c: psycopg.Connection,
    enclave_c: psycopg.Connection,
    *,
    job_id: UUID | str,
    actor_id: UUID | str | None,
    actor_role: str | None,
    storage: StorageBackend,
    encryptor: FieldEncryptor,
    enable_ai_suggestions: bool,
    settings: Any,
) -> dict[str, Any]:
    # Unified locking order everywhere: lock migration_jobs row FIRST before touching migration_files.
    # Retry once on DeadlockDetected as defense-in-depth.
    job: dict[str, Any] | None = None
    for attempt in range(2):
        try:
            with staging_c.cursor() as cur:
                cur.execute("SELECT * FROM public.migration_jobs WHERE id = %s FOR UPDATE", (str(job_id),))
                row = cur.fetchone()
            if not row:
                raise ValueError("job_not_found")
            job = dict(row)
            clinic_id = job["clinic_id"]

            if job["status"] == "awaiting_signoff":
                staging_c.commit()
                return dict(job["reconciliation_json"] or {})
            if job["status"] in {"parsed", "mapped"}:
                staging_c.rollback()
                raise JobAlreadyProcessingError("job_already_processing")
            if job["status"] not in {"uploaded", "scanned"}:
                staging_c.rollback()
                raise ValueError(f"invalid_job_status_for_dry_run:{job['status']}")

            # Stage 1: Scan uploaded files while holding job row lock (migration_jobs -> migration_files order)
            if job["status"] == "uploaded":
                scan_job_files(
                    staging_c,
                    job_id=job_id,
                    clinic_id=clinic_id,
                    actor_id=actor_id,
                    actor_role=actor_role,
                    storage=storage,
                )
                job = transition_job(
                    staging_c, job_id=job_id, to_status="scanned", actor_id=actor_id, actor_role=actor_role
                )
                staging_c.commit()
            else:
                staging_c.commit()
            break
        except psycopg.errors.DeadlockDetected:
            staging_c.rollback()
            if attempt == 0:
                time.sleep(0.1)
                continue
            raise

    assert job is not None
    clinic_id = job["clinic_id"]
    adapter = get_adapter(job["adapter_name"])

    # Load uploaded file records
    with staging_c.cursor() as cur:
        cur.execute("SELECT * FROM public.migration_files WHERE job_id = %s ORDER BY created_at", (str(job_id),))
        files = cur.fetchall()
    files_by_role: dict[str, dict[str, Any]] = {f["file_role"]: dict(f) for f in files}

    patient_key_to_uuid: dict[str, str] = {}
    orphaned_attachments: list[str] = []
    readme_bytes: bytes | None = None

    # Branch: Bulk PDF Fallback (Milestone 3) vs Standard CDS XML (Milestones 1-3)
    if job["mode"] == "bulk_pdf" or isinstance(adapter, BulkPDFAdapter):
        bulk_adapter = BulkPDFAdapter()
        pdf_zip_file = files_by_role.get("bulk_pdf_zip") or files_by_role.get("cds_zip")
        pl_file = files_by_role.get("patient_list_csv")
        if not pdf_zip_file or not pl_file:
            raise ValueError("bulk_pdf_requires_zip_and_patient_list")
        pdf_zip_bytes = storage.get_bytes(settings.staging_container, pdf_zip_file["storage_path"])
        pl_bytes = storage.get_bytes(settings.staging_container, pl_file["storage_path"])

        patients_meta, records, ai_suggestions = bulk_adapter.process_bulk_pdf_package(
            job_id=str(job_id),
            pdf_zip_bytes=pdf_zip_bytes,
            patient_list_bytes=pl_bytes,
            encryptor=encryptor,
            storage=storage,
            enable_ai_suggestions=enable_ai_suggestions,
        )
        transition_job(staging_c, job_id=job_id, to_status="parsed", actor_id=actor_id, actor_role=actor_role)

        pat_key_to_staging_id: dict[str, str] = {}
        for pm in patients_meta:
            demo = pm["demographics"]
            dedup = match_patient_in_enclave(
                enclave_c,
                hin=demo.get("hin"),
                birth_date=demo.get("dob"),
                family_name=demo.get("last_name"),
                given_name=demo.get("first_name"),
                gender=None,
                encryptor=encryptor,
            )
            with staging_c.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.migration_patients (
                        job_id, clinic_id, source_file, source_patient_key, source_content_hash,
                        parse_status, dedup_status, matched_enclave_patient_id,
                        hin_blind_index, encrypted_demographics,
                        archive_blob_path, archive_sha256, archive_source
                    ) VALUES (%s, %s, %s, %s, %s, 'parsed', %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        str(job_id),
                        str(clinic_id),
                        pm["source_file"],
                        pm["source_patient_key"],
                        pm["source_content_hash"],
                        dedup.status,
                        str(dedup.matched_enclave_patient_id) if dedup.matched_enclave_patient_id else None,
                        encryptor.health_card_blind_index(demo.get("hin")),
                        encryptor.encrypt_json(demo),
                        pm["archive_blob_path"],
                        pm["archive_sha256"],
                        pm["archive_source"],
                    ),
                )
                pid_staging = str(cur.fetchone()["id"])
            pat_key_to_staging_id[pm["source_patient_key"]] = pid_staging
            patient_key_to_uuid[pm["source_patient_key"]] = pm["patient_uuid"]

        doc_key_to_rec_id: dict[str, str] = {}
        for rec in records:
            pkey = rec.source_record_key.split(":", 1)[1] if ":" in rec.source_record_key else None
            rec_id = _insert_staged_record(
                staging_c,
                job_id=job_id,
                clinic_id=clinic_id,
                patient_staging_id=pat_key_to_staging_id.get(pkey or ""),
                rec=rec,
                encryptor=encryptor,
            )
            doc_key_to_rec_id[rec.source_record_key] = rec_id

        # Store Milestone 3 clinician-gated AI suggestions strictly as 'unverified'
        for sug_item in ai_suggestions:
            sug = sug_item["suggestion"]
            with staging_c.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.migration_ai_suggestions (
                        job_id, clinic_id, patient_staging_id, document_record_id,
                        suggestion_type, encrypted_suggestion_json, source_page, confidence, status
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'unverified')
                    """,
                    (
                        str(job_id),
                        str(clinic_id),
                        pat_key_to_staging_id.get(sug_item["source_patient_key"]),
                        doc_key_to_rec_id.get(sug_item["document_source_key"]),
                        sug["suggestion_type"],
                        encryptor.encrypt_json(sug),
                        sug.get("source_page", 1),
                        sug.get("confidence", 0.5),
                    ),
                )
        transition_job(staging_c, job_id=job_id, to_status="mapped", actor_id=actor_id, actor_role=actor_role)
        staging_c.commit()
    else:
        # Standard CDS 5.1/5.2 XML streaming pipeline (one patient XML at a time)
        cds_zip_file = files_by_role.get("cds_zip")
        if not cds_zip_file:
            raise ValueError("missing_cds_zip_upload")
        zip_bytes = storage.get_bytes(settings.staging_container, cds_zip_file["storage_path"])

        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            zip_member_index = {m.filename.replace("\\", "/").lower(): m.filename for m in members}
            xml_members = [m for m in members if m.filename.lower().endswith(".xml")]
            attachment_members = {
                m.filename
                for m in members
                if not m.filename.lower().endswith(".xml")
                and Path(m.filename).name.lower() != "readme.txt"
            }

            for m in members:
                if Path(m.filename).name.lower() == "readme.txt":
                    readme_bytes = zf.read(m)
                    break

            referenced_companions: set[str] = set()
            seen_patient_keys: set[str] = set()
            intra_index = IntraJobPatientIndex()

            # Stage 2 & 3: Stream one patient XML at a time (never hold entire clinic in RAM)
            for member in xml_members:
                raw_xml = zf.read(member)
                try:
                    chart = parse_cds_patient_xml(
                        raw_xml,
                        source_file=member.filename,
                        job_id=str(job_id),
                        storage=storage,
                    )
                    chart = adapter.normalize_chart_quirks(chart)
                except UnsafeXMLError as exc:
                    # XML entity/DTD attack is a security failure for the job
                    transition_job(
                        staging_c,
                        job_id=job_id,
                        to_status="failed",
                        actor_id=actor_id,
                        actor_role=actor_role,
                        error_code=exc.code,
                    )
                    staging_c.commit()
                    raise
                except Exception:
                    # BUILD_SPEC 4.2: One unreadable patient file must not stop the job;
                    # list as failed and block sign-off until resolved or explicitly accepted.
                    fallback_key = Path(member.filename).stem
                    with staging_c.cursor() as cur:
                        cur.execute(
                            """
                            INSERT INTO public.migration_patients (
                                job_id, clinic_id, source_file, source_patient_key,
                                source_content_hash, parse_status, error_code
                            ) VALUES (%s, %s, %s, %s, %s, 'failed', 'xml_parse_error')
                            ON CONFLICT (job_id, source_patient_key) DO UPDATE SET
                                parse_status = 'failed', error_code = 'xml_parse_error'
                            """,
                            (
                                str(job_id),
                                str(clinic_id),
                                member.filename,
                                fallback_key,
                                hashlib.sha256(raw_xml).hexdigest(),
                            ),
                        )
                    continue

                demo = chart.demographics
                hin_blind = encryptor.health_card_blind_index(demo.get("health_card_number"))
                dedup = match_patient_in_enclave(
                    enclave_c,
                    hin=demo.get("health_card_number"),
                    birth_date=demo.get("birth_date"),
                    family_name=demo.get("family_name"),
                    given_name=demo.get("given_name"),
                    gender=demo.get("gender"),
                    encryptor=encryptor,
                )
                intra = intra_index.match(
                    hin_blind_index=hin_blind,
                    birth_date=demo.get("birth_date"),
                    family_name=demo.get("family_name"),
                    given_name=demo.get("given_name"),
                    gender=demo.get("gender"),
                    email=demo.get("email"),
                )
                existing_uuid = (
                    str(dedup.matched_enclave_patient_id)
                    if dedup.status == "exact_match" and dedup.matched_enclave_patient_id and intra.status == "new"
                    else None
                )

                bundle = map_patient_chart(
                    chart,
                    job_id=str(job_id),
                    source_system=adapter.source_system,
                    encryptor=encryptor,
                    storage=storage,
                    zip_member_index=zip_member_index,
                    companion_loader=lambda name: zf.read(name),
                    existing_patient_id=existing_uuid,
                )
                referenced_companions.update(bundle.referenced_companions)
                seen_patient_keys.add(bundle.patient_key)
                patient_key_to_uuid[bundle.patient_key] = bundle.patient_uuid

                effective_dedup_status = dedup.status
                matched_enclave_id = dedup.matched_enclave_patient_id

                if dedup.status == "conflict":
                    bundle.risk_score += 50
                    bundle.risk_reasons.append("patient_dedup_conflict")
                    bundle.warnings.append(
                        {
                            "category": "demographics",
                            "code": "patient_hin_dob_conflict",
                            "severity": "blocking",
                            "source_path": chart.source_file,
                            "raw_text": f"HIN+DOB matches enclave patient but name/sex conflicts ({dedup.reason}).",
                        }
                    )
                elif dedup.status == "probable_match":
                    bundle.risk_score += 20
                    bundle.risk_reasons.append("probable_duplicate")
                    bundle.warnings.append(
                        {
                            "category": "demographics",
                            "code": "patient_probable_duplicate",
                            "severity": "warning",
                            "source_path": chart.source_file,
                            "raw_text": "Probable match on Name+DOB+Sex without HIN; requires human review (not auto-merged).",
                        }
                    )

                if intra.status != "new":
                    if effective_dedup_status == "new" or intra.status == "conflict":
                        effective_dedup_status = intra.status
                        if dedup.status == "new":
                            matched_enclave_id = None
                    if intra.status == "conflict":
                        bundle.risk_score += 50
                    elif intra.status == "exact_match":
                        bundle.risk_score += 30
                    else:
                        bundle.risk_score += 20
                    if intra.reason:
                        bundle.risk_reasons.append(intra.reason)
                    if intra.duplicate_email and intra.reason != "intra_job_duplicate_email":
                        bundle.risk_reasons.append("intra_job_duplicate_email")
                    if intra.matched_patient_key:
                        bundle.risk_reasons.append(f"matched_staged_patient:{intra.matched_patient_key}")
                    bundle.warnings.append(
                        {
                            "category": "demographics",
                            "code": intra.reason or "intra_job_duplicate_patient",
                            "severity": "blocking",
                            "source_path": chart.source_file,
                            "raw_text": (
                                f"Intra-job duplicate ({intra.status}: {intra.reason}) matches staged patient "
                                f"key={intra.matched_patient_key} (staging_id={intra.matched_staging_id}). "
                                f"Requires clinician resolution before sign-off (never auto-merged)."
                            ),
                        }
                    )

                # Legacy PDF Chart Archive: clinic-supplied if present in zip, else generated with disclaimer
                clinic_pdf_member = None
                for cand in attachment_members:
                    if Path(cand).name.lower() == f"{bundle.patient_key.lower()}_chart.pdf":
                        clinic_pdf_member = cand
                        break
                if clinic_pdf_member:
                    referenced_companions.add(clinic_pdf_member)
                    arch_bytes = zf.read(clinic_pdf_member)
                    arch_sha = hashlib.sha256(arch_bytes).hexdigest()
                    arch_source = "clinic_supplied"
                else:
                    arch_bytes, arch_sha = generate_legacy_chart_pdf(chart, source_system=adapter.source_system)
                    arch_source = "generated"

                arch_staging_path = f"jobs/{job_id}/archives/{bundle.patient_key}/legacy_chart_archive.pdf"
                arch_target_path = f"patient/{bundle.patient_uuid}/migrated/{job_id}/legacy_chart_archive.pdf"
                storage.put_bytes(settings.staging_container, arch_staging_path, arch_bytes, content_type="application/pdf")

                # Store encrypted raw XML reference in staging for side-by-side clinician validation UI
                raw_xml_staging_path = f"jobs/{job_id}/raw_xml/{bundle.patient_key}.xml.enc"
                enc_xml = encryptor.encrypt_str(raw_xml.decode("utf-8", errors="replace"))
                assert enc_xml is not None
                storage.put_bytes(settings.staging_container, raw_xml_staging_path, enc_xml.encode("ascii"))

                with staging_c.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.migration_patients (
                            job_id, clinic_id, source_file, source_patient_key, source_content_hash,
                            parse_status, dedup_status, matched_enclave_patient_id,
                            hin_blind_index, demographic_match_key, risk_score, risk_reasons,
                            encrypted_demographics, encrypted_raw_xml_path,
                            archive_blob_path, archive_sha256, archive_source, element_counts_json
                        ) VALUES (
                            %s, %s, %s, %s, %s, 'parsed', %s, %s, %s, %s, %s, %s::jsonb,
                            %s, %s, %s, %s, %s, %s::jsonb
                        )
                        ON CONFLICT (job_id, source_patient_key) DO UPDATE SET
                            source_content_hash = EXCLUDED.source_content_hash,
                            risk_score = EXCLUDED.risk_score,
                            risk_reasons = EXCLUDED.risk_reasons,
                            archive_blob_path = EXCLUDED.archive_blob_path,
                            archive_sha256 = EXCLUDED.archive_sha256,
                            element_counts_json = EXCLUDED.element_counts_json
                        RETURNING id
                        """,
                        (
                            str(job_id),
                            str(clinic_id),
                            chart.source_file,
                            bundle.patient_key,
                            chart.content_hash,
                            effective_dedup_status,
                            str(matched_enclave_id) if matched_enclave_id else None,
                            hin_blind,
                            encryptor.demographic_match_key(
                                demo.get("family_name"), demo.get("given_name"), demo.get("birth_date"), demo.get("gender")
                            ),
                            bundle.risk_score,
                            json.dumps(bundle.risk_reasons),
                            encryptor.encrypt_json(demo),
                            raw_xml_staging_path,
                            arch_staging_path,
                            arch_sha,
                            arch_source,
                            json.dumps(chart.accounting),
                        ),
                    )
                    patient_staging_id = str(cur.fetchone()["id"])

                intra_index.register(
                    patient_key=bundle.patient_key,
                    staging_id=patient_staging_id,
                    hin_blind_index=hin_blind,
                    birth_date=demo.get("birth_date"),
                    family_name=demo.get("family_name"),
                    given_name=demo.get("given_name"),
                    gender=demo.get("gender"),
                    email=demo.get("email"),
                )

                # Stage Legacy PDF Chart Archive as fhir_documents row
                bundle.records.append(
                    StagedRecord(
                        target_table="fhir_documents",
                        source_system=adapter.source_system,
                        source_record_key=f"archive:{bundle.patient_key}",
                        source_content_hash=arch_sha,
                        blob_staging_path=arch_staging_path,
                        blob_target_path=arch_target_path,
                        blob_content_type="application/pdf",
                        blob_sha256=arch_sha,
                        row={
                            "patient_id": bundle.patient_uuid,
                            "status": "current",
                            "category": "legacy-chart-archive",
                            "document_type": "legacy_chart_archive",
                            "content_type": "application/pdf",
                            "content_url": arch_target_path,
                            "content_size": len(arch_bytes),
                            "content_data": None,
                            "content_title": (
                                "Legacy Chart Archive (Clinic-Supplied)"
                                if arch_source == "clinic_supplied"
                                else f"Legacy Chart Archive ({GENERATED_ARCHIVE_DISCLAIMER})"
                            ),
                            "visible_to_patient": False,
                            "notify_patient_on_release": False,
                            "reviewed_at": None,
                            "fhir_resource": {
                                "resourceType": "DocumentReference",
                                "archiveSource": arch_source,
                                "disclaimer": GENERATED_ARCHIVE_DISCLAIMER if arch_source == "generated" else None,
                                "sha256": arch_sha,
                            },
                        },
                    )
                )

                for rec in bundle.records:
                    _insert_staged_record(
                        staging_c,
                        job_id=job_id,
                        clinic_id=clinic_id,
                        patient_staging_id=patient_staging_id,
                        rec=rec,
                        encryptor=encryptor,
                    )
                for w in bundle.warnings:
                    _insert_warning(
                        staging_c,
                        job_id=job_id,
                        clinic_id=clinic_id,
                        patient_staging_id=patient_staging_id,
                        warning=w,
                        encryptor=encryptor,
                    )

            orphaned_attachments = sorted(attachment_members - referenced_companions)
            for orph in orphaned_attachments:
                _insert_warning(
                    staging_c,
                    job_id=job_id,
                    clinic_id=clinic_id,
                    patient_staging_id=None,
                    warning={
                        "category": "attachments",
                        "code": "orphaned_attachment",
                        "severity": "warning",
                        "source_path": orph,
                        "raw_text": f"Attachment in archive not referenced by any patient XML: {orph}",
                    },
                    encryptor=encryptor,
                )

            # Milestone 2 Delta Mode: flag records present in enclave but missing from delta export (never auto-delete!)
            if job["mode"] == "delta":
                with enclave_c.cursor() as ecur:
                    ecur.execute(
                        """
                        SELECT source_record_key FROM public.fhir_patients
                        WHERE source_system = %s AND source_record_key IS NOT NULL
                        """,
                        (adapter.source_system,),
                    )
                    enclave_pat_keys = {r["source_record_key"] for r in ecur.fetchall()}
                current_pat_keys = {f"patient:{k}" for k in seen_patient_keys}
                for missing_key in sorted(enclave_pat_keys - current_pat_keys):
                    _insert_warning(
                        staging_c,
                        job_id=job_id,
                        clinic_id=clinic_id,
                        patient_staging_id=None,
                        warning={
                            "category": "delta_reconciliation",
                            "code": "record_missing_in_delta_export",
                            "severity": "warning",
                            "source_path": missing_key,
                            "raw_text": f"Previously imported patient key missing from delta export (flagged, not deleted): {missing_key}",
                        },
                        encryptor=encryptor,
                    )

        transition_job(staging_c, job_id=job_id, to_status="parsed", actor_id=actor_id, actor_role=actor_role)
        transition_job(staging_c, job_id=job_id, to_status="mapped", actor_id=actor_id, actor_role=actor_role)
        staging_c.commit()

    # Supplemental CSVs (Patient List, Appointments, Address Book)
    pl_bytes = (
        storage.get_bytes(settings.staging_container, files_by_role["patient_list_csv"]["storage_path"])
        if "patient_list_csv" in files_by_role
        else None
    )
    apt_bytes = (
        storage.get_bytes(settings.staging_container, files_by_role["appointments_csv"]["storage_path"])
        if "appointments_csv" in files_by_role
        else None
    )
    ab_bytes = (
        storage.get_bytes(settings.staging_container, files_by_role["address_book_csv"]["storage_path"])
        if "address_book_csv" in files_by_role
        else None
    )

    manifest, supp_records = adapter.parse_supplements(
        readme_bytes=readme_bytes,
        patient_list_bytes=pl_bytes,
        appointments_bytes=apt_bytes,
        address_book_bytes=ab_bytes,
        patient_key_to_uuid=patient_key_to_uuid,
    )
    for rec in supp_records:
        _insert_staged_record(
            staging_c,
            job_id=job_id,
            clinic_id=clinic_id,
            patient_staging_id=None,
            rec=rec,
            encryptor=encryptor,
        )

    # Stage 4: Reconciliation & Sample Selection -> awaiting_signoff
    report = build_reconciliation_report(
        staging_c,
        job_id=job_id,
        manifest=manifest,
        orphaned_attachments=orphaned_attachments,
        expected_gaps=adapter.expected_scope_gaps(),
    )
    transition_job(
        staging_c,
        job_id=job_id,
        to_status="awaiting_signoff",
        actor_id=actor_id,
        actor_role=actor_role,
        extra_updates={
            "staged_data_hash": report["staged_data_hash"],
            "manifest_json": json.dumps(manifest),
            "reconciliation_json": json.dumps(report),
        },
    )
    write_staging_audit(
        staging_c,
        clinic_id=clinic_id,
        job_id=job_id,
        event_type="dry_run_completed",
        action="complete_dry_run",
        resource_type="migration_job",
        resource_id=str(job_id),
        actor_id=actor_id,
        actor_role=actor_role,
        details={
            "patient_count": report["parsed_patients"],
            "warning_count": sum(report["warning_counts"].values()),
            "blocking_warning_count": report["blocking_unresolved_warnings"],
            "sample_count": report["sample_count"],
            "staged_data_hash": report["staged_data_hash"],
        },
    )
    staging_c.commit()
    return report
