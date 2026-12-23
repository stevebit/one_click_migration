"""End-to-end dry-run pipeline orchestrator (Stages 1 -> 4) for CDS XML and Bulk PDF modes."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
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
from app.core.attachments import resolve_companion_file, validate_attachment_bytes
from app.core.audit import write_staging_audit
from app.core.cds_parser import (
    MultiPatientXMLError,
    UnsafeXMLError,
    parse_cds_patient_xml,
    prescan_cds_patient_companions,
)
from app.core.cutover_writer import PreflightError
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
from app.core.upload import (
    SecurityScanError,
    StorageBackend,
    cleanup_job_scratch,
    download_verified_file,
    get_job_scratch_dir,
    get_storage,
    get_verified_bytes,
    sanitize_blob_filename,
    sanitize_path_segment,
    scan_job_files,
    validate_blob_path,
)
from app.core.validator import build_reconciliation_report
from app.db.session import get_clinic_enclave_meta


def verify_enclave_clinic_binding(
    staging_c: psycopg.Connection,
    enclave_c: psycopg.Connection,
    *,
    clinic_id: UUID | str,
) -> dict[str, Any]:
    """Verify target enclave DB belongs to clinic_id BEFORE querying target enclave fhir_patients."""
    clinic_meta = get_clinic_enclave_meta(staging_c, clinic_id)
    expected_enclave_id = (clinic_meta.get("enclave_identifier") or "").strip()
    if not expected_enclave_id:
        raise PreflightError("clinic_enclave_identifier_missing")

    with enclave_c.cursor() as ecur:
        ecur.execute("SELECT to_regclass('public.enclave_clinic_binding') AS tbl")
        tbl_row = ecur.fetchone()
        has_binding_tbl = bool(tbl_row and tbl_row["tbl"] is not None)
        if has_binding_tbl:
            ecur.execute(
                "SELECT clinic_id, enclave_identifier FROM public.enclave_clinic_binding WHERE id = 1"
            )
            binding = ecur.fetchone()
            if binding is not None:
                if (
                    str(binding["clinic_id"]) != str(clinic_id)
                    or (binding["enclave_identifier"] or "").strip() != expected_enclave_id
                ):
                    raise PreflightError("enclave_clinic_identity_mismatch")

        # Fallback cross-clinic guard when binding row is absent: check migration_job_id provenance only (no PHI).
        ecur.execute("SELECT to_regclass('public.fhir_patients') AS tbl")
        pat_tbl_row = ecur.fetchone()
        if pat_tbl_row and pat_tbl_row["tbl"] is not None:
            ecur.execute(
                "SELECT DISTINCT migration_job_id FROM public.fhir_patients WHERE migration_job_id IS NOT NULL"
            )
            enclave_job_ids = [str(r["migration_job_id"]) for r in ecur.fetchall()]
        else:
            enclave_job_ids = []

    if enclave_job_ids:
        with staging_c.cursor() as scur:
            scur.execute(
                "SELECT DISTINCT clinic_id FROM public.migration_jobs WHERE id = ANY(%s::uuid[])",
                (enclave_job_ids,),
            )
            other_clinics = [
                str(r["clinic_id"])
                for r in scur.fetchall()
                if str(r["clinic_id"]) != str(clinic_id)
            ]
        if other_clinics:
            raise PreflightError("enclave_clinic_identity_mismatch")

    return clinic_meta


def _allocate_unique_patient_key(
    base_key: str,
    source_file: str,
    seen_key_sources: dict[str, str],
    seen_safe_key_sources: dict[str, str],
) -> tuple[str, str | None]:
    """Allocate a unique source_patient_key and safe blob-path segment within a job.

    Returns ``(effective_key, colliding_prior_source_file)`` so duplicate XML stems or
    duplicate vendor patient IDs never silently overwrite an earlier patient's row or blobs.
    """
    base_clean = (base_key or "").strip() or "patient"
    low = base_clean.lower()
    safe_low = sanitize_path_segment(base_clean, fallback="patient").lower()
    prior = seen_key_sources.get(low) or seen_safe_key_sources.get(safe_low)
    if prior is None:
        seen_key_sources[low] = source_file
        seen_safe_key_sources[safe_low] = source_file
        return base_clean, None

    digest = hashlib.sha256(f"{source_file}|{base_clean}".encode("utf-8")).hexdigest()[:8]
    candidate = f"{base_clean}__dup_{digest}"
    suffix_n = 2
    while (
        candidate.lower() in seen_key_sources
        or sanitize_path_segment(candidate, fallback="patient").lower() in seen_safe_key_sources
    ):
        candidate = f"{base_clean}__dup_{digest}_{suffix_n}"
        suffix_n += 1
    seen_key_sources[candidate.lower()] = source_file
    seen_safe_key_sources[sanitize_path_segment(candidate, fallback="patient").lower()] = source_file
    return candidate, prior


def _remap_staged_record_patient_uuid(
    rec: StagedRecord,
    uuid_remap: dict[str, str],
    *,
    job_id: UUID | str,
) -> None:
    """Remap generated Bulk PDF patient UUIDs (row ID, FKs, and target blob URLs) to matched enclave IDs."""
    if not uuid_remap:
        return
    old_uuid: str | None = None
    if rec.target_table == "fhir_patients" and str(rec.row.get("id") or "") in uuid_remap:
        old_uuid = str(rec.row["id"])
        rec.row["id"] = uuid_remap[old_uuid]
    for col, val in list(rec.row.items()):
        if (col == "patient_id" or col.endswith("_patient_id")) and isinstance(val, str) and val in uuid_remap:
            old_uuid = val
            rec.row[col] = uuid_remap[val]
    if old_uuid is None:
        return
    new_uuid = uuid_remap[old_uuid]
    old_prefix = f"patient/{old_uuid}/"
    new_prefix = f"patient/{new_uuid}/"
    if rec.blob_target_path and rec.blob_target_path.startswith(old_prefix):
        rec.blob_target_path = validate_blob_path(
            new_prefix + rec.blob_target_path[len(old_prefix) :],
            required_prefix=f"patient/{new_uuid}/migrated/{job_id}/",
        )
    for url_col in ("content_url", "presented_form_url"):
        uval = rec.row.get(url_col)
        if isinstance(uval, str) and uval.startswith(old_prefix):
            rec.row[url_col] = validate_blob_path(
                new_prefix + uval[len(old_prefix) :],
                required_prefix=f"patient/{new_uuid}/migrated/{job_id}/",
            )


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
    staging_encryptor: FieldEncryptor | None = None,
    enable_ai_suggestions: bool | None = None,
    _lock_held: bool = False,
) -> dict[str, Any]:
    """Run Stages 1 (scan) -> 2 (parse) -> 3 (map & zero-drop) -> 4 (reconcile & sample selection)."""
    settings = get_settings()
    storage = storage or get_storage()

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
            staging_encryptor=staging_encryptor,
            enable_ai_suggestions=enable_ai_suggestions,
            settings=settings,
        )
    finally:
        cleanup_job_scratch(job_id)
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
    encryptor: FieldEncryptor | None,
    staging_encryptor: FieldEncryptor | None,
    enable_ai_suggestions: bool | None,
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
            if job["status"] not in {"uploaded", "queued_dry_run", "scanned"}:
                staging_c.rollback()
                raise ValueError(f"invalid_job_status_for_dry_run:{job['status']}")

            if enable_ai_suggestions is not None and bool(enable_ai_suggestions) != bool(job.get("enable_ai_suggestions", False)):
                with staging_c.cursor() as cur:
                    cur.execute(
                        "UPDATE public.migration_jobs SET enable_ai_suggestions = %s WHERE id = %s",
                        (bool(enable_ai_suggestions), str(job_id)),
                    )
                job["enable_ai_suggestions"] = bool(enable_ai_suggestions)

            # Verify enclave_clinic_binding BEFORE scanning/querying target enclave fhir_patients
            verify_enclave_clinic_binding(staging_c, enclave_c, clinic_id=clinic_id)

            # Stage 1: Scan uploaded files while holding job row lock (migration_jobs -> migration_files order)
            if job["status"] in {"uploaded", "queued_dry_run"}:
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
                # Defense-in-depth for already-'scanned' jobs: refuse if any file is missing or not 'clean'
                with staging_c.cursor() as cur:
                    cur.execute(
                        "SELECT count(*) AS total_cnt, count(*) FILTER (WHERE scan_status != 'clean') AS unclean_cnt FROM public.migration_files WHERE job_id = %s",
                        (str(job_id),),
                    )
                    counts = cur.fetchone()
                if not counts or int(counts["total_cnt"]) == 0:
                    staging_c.rollback()
                    raise SecurityScanError("no_files_uploaded")
                if int(counts["unclean_cnt"]) > 0:
                    staging_c.rollback()
                    raise SecurityScanError("unscanned_files_present")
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
    effective_ai_suggestions = (
        bool(job.get("enable_ai_suggestions", False))
        if enable_ai_suggestions is None
        else bool(enable_ai_suggestions)
    )
    enclave_encryptor = encryptor or FieldEncryptor.for_clinic_id(staging_c, clinic_id)
    stg_encryptor = staging_encryptor or FieldEncryptor.for_staging_clinic_id(
        staging_c, clinic_id, job_id=job_id
    )
    stg_encryptor.assert_distinct_key(enclave_encryptor)
    adapter = get_adapter(job["adapter_name"])

    # Load ALL uploaded file records grouped by file_role (preserving upload order; never dropping earlier files)
    with staging_c.cursor() as cur:
        cur.execute("SELECT * FROM public.migration_files WHERE job_id = %s ORDER BY created_at, id", (str(job_id),))
        files = cur.fetchall()
    files_by_role: dict[str, list[dict[str, Any]]] = {}
    for f in files:
        files_by_role.setdefault(f["file_role"], []).append(dict(f))

    consumed_roles: set[str] = set()
    patient_key_to_uuid: dict[str, str] = {}
    patient_uuid_to_staging_id: dict[str, str] = {}
    orphaned_attachments: list[str] = []
    file_errors: list[dict[str, Any]] = []
    readme_bytes_list: list[bytes] = []

    # Branch: Bulk PDF Fallback (Milestone 3) vs Standard CDS XML (Milestones 1-3)
    scratch_dir = get_job_scratch_dir(job_id)
    if job["mode"] == "bulk_pdf" or isinstance(adapter, BulkPDFAdapter):
        bulk_adapter = BulkPDFAdapter()
        if files_by_role.get("bulk_pdf_zip"):
            pdf_zip_files = files_by_role["bulk_pdf_zip"]
            consumed_roles.add("bulk_pdf_zip")
        elif files_by_role.get("cds_zip"):
            pdf_zip_files = files_by_role["cds_zip"]
            consumed_roles.add("cds_zip")
        else:
            pdf_zip_files = []
        pl_files = files_by_role.get("patient_list_csv") or []
        if pl_files:
            consumed_roles.add("patient_list_csv")
        if not pdf_zip_files or not pl_files:
            raise ValueError("bulk_pdf_requires_zip_and_patient_list")

        pl_bytes_list = [
            get_verified_bytes(
                storage,
                settings.staging_container,
                pf["storage_path"],
                expected_sha256=pf["sha256"],
            )
            for pf in pl_files
        ]
        tmp_zip_paths: list[Path] = []
        try:
            for zf_rec in pdf_zip_files:
                tmp_fd, tmp_zip_name = tempfile.mkstemp(prefix="bulk_pdf_", suffix=".zip", dir=str(scratch_dir))
                os.close(tmp_fd)
                p = Path(tmp_zip_name)
                tmp_zip_paths.append(p)
                download_verified_file(
                    storage,
                    settings.staging_container,
                    zf_rec["storage_path"],
                    p,
                    expected_sha256=zf_rec["sha256"],
                )
            patients_meta, records, ai_suggestions, bulk_warnings = bulk_adapter.process_bulk_pdf_package(
                job_id=str(job_id),
                pdf_zip_paths=tmp_zip_paths,
                patient_list_bytes_list=pl_bytes_list,
                encryptor=enclave_encryptor,
                storage=storage,
                enable_ai_suggestions=effective_ai_suggestions,
            )
        finally:
            for p in tmp_zip_paths:
                p.unlink(missing_ok=True)
        transition_job(staging_c, job_id=job_id, to_status="parsed", actor_id=actor_id, actor_role=actor_role)

        pat_key_to_staging_id: dict[str, str] = {}
        uuid_remap: dict[str, str] = {}
        intra_index = IntraJobPatientIndex()
        for pm in patients_meta:
            demo = pm["demographics"]
            hin_blind = stg_encryptor.health_card_blind_index(demo.get("hin"))
            dedup = match_patient_in_enclave(
                enclave_c,
                hin=demo.get("hin"),
                birth_date=demo.get("dob"),
                family_name=demo.get("last_name"),
                given_name=demo.get("first_name"),
                gender=demo.get("gender") or None,
                encryptor=enclave_encryptor,
            )
            intra = intra_index.match(
                hin_blind_index=hin_blind,
                birth_date=demo.get("dob"),
                family_name=demo.get("last_name"),
                given_name=demo.get("first_name"),
                gender=demo.get("gender") or None,
                email=demo.get("email") or None,
            )

            effective_dedup_status = dedup.status
            matched_enclave_id = dedup.matched_enclave_patient_id
            risk_score = 0
            risk_reasons: list[str] = []
            pat_warnings: list[dict[str, Any]] = []

            if dedup.status == "conflict":
                risk_score += 50
                risk_reasons.append("patient_dedup_conflict")
                pat_warnings.append(
                    {
                        "category": "demographics",
                        "code": "patient_hin_dob_conflict",
                        "severity": "blocking",
                        "source_path": pm["source_file"],
                        "raw_text": f"HIN+DOB matches enclave patient but name/sex conflicts ({dedup.reason}).",
                    }
                )
            elif dedup.status == "probable_match":
                risk_score += 20
                risk_reasons.append("probable_duplicate")
                pat_warnings.append(
                    {
                        "category": "demographics",
                        "code": "patient_probable_duplicate",
                        "severity": "warning",
                        "source_path": pm["source_file"],
                        "raw_text": "Probable match on Name+DOB+Sex without HIN; requires human review (not auto-merged).",
                    }
                )

            if intra.status != "new":
                if effective_dedup_status == "new" or intra.status == "conflict":
                    effective_dedup_status = intra.status
                    if dedup.status == "new":
                        matched_enclave_id = None
                risk_score += 50 if intra.status == "conflict" else (30 if intra.status == "exact_match" else 20)
                if intra.reason:
                    risk_reasons.append(intra.reason)
                if intra.duplicate_email and intra.reason != "intra_job_duplicate_email":
                    risk_reasons.append("intra_job_duplicate_email")
                if intra.matched_patient_key:
                    risk_reasons.append(f"matched_staged_patient:{intra.matched_patient_key}")
                pat_warnings.append(
                    {
                        "category": "demographics",
                        "code": intra.reason or "intra_job_duplicate_patient",
                        "severity": "blocking",
                        "source_path": pm["source_file"],
                        "raw_text": (
                            f"Intra-job duplicate ({intra.status}: {intra.reason}) matches staged patient "
                            f"key={intra.matched_patient_key} (staging_id={intra.matched_staging_id}). "
                            f"Requires clinician resolution before sign-off (never auto-merged)."
                        ),
                    }
                )

            # On an unambiguous exact enclave match, remap the generated patient UUID to the
            # existing enclave patient ID so cutover links documents/FKs to the live patient
            # instead of creating a duplicate patient row. Non-exact/fuzzy matches and intra-job
            # duplicates keep their generated UUID and existing clinician-review behaviour.
            effective_patient_uuid = pm["patient_uuid"]
            if (
                dedup.status == "exact_match"
                and dedup.matched_enclave_patient_id
                and intra.status == "new"
            ):
                matched_uuid = str(dedup.matched_enclave_patient_id)
                if matched_uuid != effective_patient_uuid:
                    uuid_remap[effective_patient_uuid] = matched_uuid
                    effective_patient_uuid = matched_uuid
                    pm["patient_uuid"] = effective_patient_uuid

            with staging_c.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.migration_patients (
                        job_id, clinic_id, source_file, source_patient_key, source_content_hash,
                        parse_status, dedup_status, matched_enclave_patient_id,
                        hin_blind_index, demographic_match_key, risk_score, risk_reasons,
                        encrypted_demographics,
                        archive_blob_path, archive_sha256, archive_source
                    ) VALUES (%s, %s, %s, %s, %s, 'parsed', %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        str(job_id),
                        str(clinic_id),
                        pm["source_file"],
                        pm["source_patient_key"],
                        pm["source_content_hash"],
                        effective_dedup_status,
                        str(matched_enclave_id) if matched_enclave_id else None,
                        hin_blind,
                        stg_encryptor.demographic_match_key(
                            demo.get("last_name"), demo.get("first_name"), demo.get("dob"), demo.get("gender")
                        ),
                        risk_score,
                        json.dumps(risk_reasons),
                        stg_encryptor.encrypt_json(demo),
                        pm["archive_blob_path"],
                        pm["archive_sha256"],
                        pm["archive_source"],
                    ),
                )
                pid_staging = str(cur.fetchone()["id"])
            pat_key_to_staging_id[pm["source_patient_key"]] = pid_staging
            patient_key_to_uuid[pm["source_patient_key"]] = effective_patient_uuid
            patient_uuid_to_staging_id[effective_patient_uuid] = pid_staging
            intra_index.register(
                patient_key=pm["source_patient_key"],
                staging_id=pid_staging,
                hin_blind_index=hin_blind,
                birth_date=demo.get("dob"),
                family_name=demo.get("last_name"),
                given_name=demo.get("first_name"),
                gender=demo.get("gender") or None,
                email=demo.get("email") or None,
            )
            for pw in pat_warnings:
                _insert_warning(
                    staging_c,
                    job_id=job_id,
                    clinic_id=clinic_id,
                    patient_staging_id=pid_staging,
                    warning=pw,
                    encryptor=stg_encryptor,
                )

        for bw in bulk_warnings:
            pkey_w = bw.get("source_patient_key")
            _insert_warning(
                staging_c,
                job_id=job_id,
                clinic_id=clinic_id,
                patient_staging_id=pat_key_to_staging_id.get(pkey_w) if pkey_w else None,
                warning=bw,
                encryptor=stg_encryptor,
            )

        doc_key_to_rec_id: dict[str, str] = {}
        for rec in records:
            _remap_staged_record_patient_uuid(rec, uuid_remap, job_id=job_id)
            parts_k = rec.source_record_key.split(":")
            pkey = parts_k[1] if len(parts_k) >= 2 else None
            rec_id = _insert_staged_record(
                staging_c,
                job_id=job_id,
                clinic_id=clinic_id,
                patient_staging_id=pat_key_to_staging_id.get(pkey or ""),
                rec=rec,
                encryptor=stg_encryptor,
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
                        stg_encryptor.encrypt_json(sug),
                        sug.get("source_page", 1),
                        sug.get("confidence", 0.5),
                    ),
                )
        transition_job(staging_c, job_id=job_id, to_status="mapped", actor_id=actor_id, actor_role=actor_role)
        staging_c.commit()
    else:
        # Standard CDS 5.1/5.2 XML streaming pipeline (disk-backed ZIP, one patient XML at a time)
        cds_zip_files = files_by_role.get("cds_zip") or []
        if not cds_zip_files:
            raise ValueError("missing_cds_zip_upload")
        consumed_roles.add("cds_zip")

        seen_patient_keys: set[str] = set()
        seen_key_sources: dict[str, str] = {}
        seen_safe_key_sources: dict[str, str] = {}
        intra_index = IntraJobPatientIndex()

        for zip_idx, cds_zip_file in enumerate(cds_zip_files):
            tmp_fd, tmp_zip_name = tempfile.mkstemp(prefix="cds_export_", suffix=".zip", dir=str(scratch_dir))
            os.close(tmp_fd)
            tmp_zip_path = Path(tmp_zip_name)
            try:
                download_verified_file(
                    storage,
                    settings.staging_container,
                    cds_zip_file["storage_path"],
                    tmp_zip_path,
                    expected_sha256=cds_zip_file["sha256"],
                )
                with zipfile.ZipFile(tmp_zip_path, "r") as zf:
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
                            readme_bytes_list.append(zf.read(m))
                            break

                    referenced_companions: set[str] = set()
                    claimed_companions: dict[str, str] = {}

                    # Lightweight streaming pre-scan (one XML at a time; never holds all XMLs in RAM)
                    # to collect all patient identifiers and detect any companion file or clinic chart PDF
                    # referenced by more than one distinct patient so all conflicting patients are flagged
                    # symmetrically (never silently awarding an ambiguous shared file to the first patient).
                    prescan_entries: list[tuple[str, str, str | None, str, list[str]]] = []
                    all_patient_ids: set[str] = set()
                    for member in xml_members:
                        stem = Path(member.filename).stem
                        if stem:
                            all_patient_ids.add(stem)
                        scanned = prescan_cds_patient_companions(
                            zf.read(member), source_file=member.filename
                        )
                        if scanned is None:
                            continue
                        p_key, p_media_paths = scanned
                        if p_key:
                            all_patient_ids.add(p_key)
                        mdir = str(Path(member.filename).parent)
                        prescan_entries.append(
                            (member.filename, p_key, mdir if mdir != "." else None, stem, p_media_paths)
                        )

                    companion_owners: dict[str, set[str]] = {}
                    for fname, p_key, mdir_opt, stem, p_media_paths in prescan_entries:
                        other_ids = all_patient_ids - {p_key, stem}
                        for mp in p_media_paths:
                            res_mp = resolve_companion_file(
                                mp,
                                zip_member_index,
                                p_key,
                                source_dir=mdir_opt,
                                source_stem=stem,
                                other_patient_ids=other_ids,
                            )
                            if res_mp:
                                companion_owners.setdefault(res_mp, set()).add(fname)
                        res_chart_pdf = resolve_companion_file(
                            f"{p_key}_chart.pdf",
                            zip_member_index,
                            patient_id=p_key,
                            source_dir=mdir_opt,
                            source_stem=stem,
                            other_patient_ids=other_ids,
                        )
                        if res_chart_pdf:
                            companion_owners.setdefault(res_chart_pdf, set()).add(fname)

                    conflicted_companions: set[str] = {
                        member_name for member_name, owners in companion_owners.items() if len(owners) > 1
                    }

                    # Stage 2 & 3: Stream one patient XML at a time (never hold entire clinic in RAM)
                    for member in xml_members:
                        source_file_ref = (
                            f"part{zip_idx + 1}/{member.filename}"
                            if len(cds_zip_files) > 1
                            else member.filename
                        )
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
                        except MultiPatientXMLError as exc:
                            # Single-patient XML contract: fail closed on this file without crashing the job,
                            # surface an explicit actionable error in per-file errors, warnings, and reconciliation.
                            raw_fallback_key = Path(member.filename).stem
                            fallback_key, colliding_prior = _allocate_unique_patient_key(
                                raw_fallback_key,
                                source_file_ref,
                                seen_key_sources,
                                seen_safe_key_sources,
                            )
                            actionable_msg = (
                                f"XML file '{source_file_ref}' contains {exc.patient_count} <PatientRecord> records, "
                                f"but this platform requires one patient per OntarioMD CDS XML file. "
                                f"Please export one patient per XML file from your EMR and re-upload."
                            )
                            with staging_c.cursor() as cur:
                                cur.execute(
                                    """
                                    INSERT INTO public.migration_patients (
                                        job_id, clinic_id, source_file, source_patient_key,
                                        source_content_hash, parse_status, error_code
                                    ) VALUES (%s, %s, %s, %s, %s, 'failed', %s)
                                    RETURNING id
                                    """,
                                    (
                                        str(job_id),
                                        str(clinic_id),
                                        source_file_ref,
                                        fallback_key,
                                        hashlib.sha256(raw_xml).hexdigest(),
                                        exc.code,
                                    ),
                                )
                                failed_pid = str(cur.fetchone()["id"])
                            _insert_warning(
                                staging_c,
                                job_id=job_id,
                                clinic_id=clinic_id,
                                patient_staging_id=failed_pid,
                                warning={
                                    "category": "parsing",
                                    "code": exc.code,
                                    "severity": "warning",
                                    "source_path": source_file_ref,
                                    "raw_text": actionable_msg,
                                },
                                encryptor=stg_encryptor,
                            )
                            file_errors.append(
                                {
                                    "source_file": source_file_ref,
                                    "error_code": exc.code,
                                    "patient_count": exc.patient_count,
                                    "message": actionable_msg,
                                }
                            )
                            if colliding_prior is not None:
                                _insert_warning(
                                    staging_c,
                                    job_id=job_id,
                                    clinic_id=clinic_id,
                                    patient_staging_id=failed_pid,
                                    warning={
                                        "category": "demographics",
                                        "code": "duplicate_source_patient_key",
                                        "severity": "blocking",
                                        "source_path": source_file_ref,
                                        "raw_text": (
                                            f"Failed XML '{source_file_ref}' collided on patient key "
                                            f"'{raw_fallback_key}' with earlier file '{colliding_prior}'. "
                                            f"Assigned unique key '{fallback_key}' to prevent overwriting "
                                            f"the earlier patient."
                                        ),
                                    },
                                    encryptor=stg_encryptor,
                                )
                            continue
                        except Exception:
                            # BUILD_SPEC 4.2: One unreadable patient file must not stop the job;
                            # list as failed and block sign-off until resolved or explicitly accepted.
                            # NEVER overwrite an earlier valid/failed patient sharing the same filename stem.
                            raw_fallback_key = Path(member.filename).stem
                            fallback_key, colliding_prior = _allocate_unique_patient_key(
                                raw_fallback_key,
                                source_file_ref,
                                seen_key_sources,
                                seen_safe_key_sources,
                            )
                            with staging_c.cursor() as cur:
                                cur.execute(
                                    """
                                    INSERT INTO public.migration_patients (
                                        job_id, clinic_id, source_file, source_patient_key,
                                        source_content_hash, parse_status, error_code
                                    ) VALUES (%s, %s, %s, %s, %s, 'failed', 'xml_parse_error')
                                    RETURNING id
                                    """,
                                    (
                                        str(job_id),
                                        str(clinic_id),
                                        source_file_ref,
                                        fallback_key,
                                        hashlib.sha256(raw_xml).hexdigest(),
                                    ),
                                )
                                failed_pid = str(cur.fetchone()["id"])
                            file_errors.append(
                                {
                                    "source_file": source_file_ref,
                                    "error_code": "xml_parse_error",
                                    "message": f"XML file '{source_file_ref}' could not be parsed.",
                                }
                            )
                            if colliding_prior is not None:
                                _insert_warning(
                                    staging_c,
                                    job_id=job_id,
                                    clinic_id=clinic_id,
                                    patient_staging_id=failed_pid,
                                    warning={
                                        "category": "demographics",
                                        "code": "duplicate_source_patient_key",
                                        "severity": "blocking",
                                        "source_path": source_file_ref,
                                        "raw_text": (
                                            f"Failed XML '{source_file_ref}' collided on patient key "
                                            f"'{raw_fallback_key}' with earlier file '{colliding_prior}'. "
                                            f"Assigned unique key '{fallback_key}' to prevent overwriting "
                                            f"the earlier patient."
                                        ),
                                    },
                                    encryptor=stg_encryptor,
                                )
                            continue

                        demo = chart.demographics
                        base_patient_key = str(demo.get("vendor_patient_id") or Path(chart.source_file).stem)
                        effective_patient_key, colliding_prior = _allocate_unique_patient_key(
                            base_patient_key,
                            source_file_ref,
                            seen_key_sources,
                            seen_safe_key_sources,
                        )

                        hin_blind = stg_encryptor.health_card_blind_index(demo.get("health_card_number"))
                        dedup = match_patient_in_enclave(
                            enclave_c,
                            hin=demo.get("health_card_number"),
                            birth_date=demo.get("birth_date"),
                            family_name=demo.get("family_name"),
                            given_name=demo.get("given_name"),
                            gender=demo.get("gender"),
                            encryptor=enclave_encryptor,
                            source_system=adapter.source_system,
                            source_record_key=f"patient:{effective_patient_key}" if colliding_prior is None else None,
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
                            if (
                                colliding_prior is None
                                and dedup.status == "exact_match"
                                and dedup.matched_enclave_patient_id
                                and intra.status == "new"
                            )
                            else None
                        )

                        member_stem = Path(member.filename).stem
                        other_ids_for_patient = all_patient_ids - {base_patient_key, effective_patient_key, member_stem}
                        bundle = map_patient_chart(
                            chart,
                            job_id=str(job_id),
                            source_system=adapter.source_system,
                            encryptor=enclave_encryptor,
                            storage=storage,
                            zip_member_index=zip_member_index,
                            companion_loader=lambda name: zf.read(name),
                            existing_patient_id=existing_uuid,
                            patient_key_override=effective_patient_key if colliding_prior is not None else None,
                            claimed_companions=claimed_companions,
                            conflicted_companions=conflicted_companions,
                            other_patient_ids=other_ids_for_patient,
                        )
                        referenced_companions.update(bundle.referenced_companions)
                        seen_patient_keys.add(bundle.patient_key)
                        patient_key_to_uuid[bundle.patient_key] = bundle.patient_uuid

                        if colliding_prior is not None:
                            bundle.risk_score += 50
                            bundle.risk_reasons.append("duplicate_source_patient_key")
                            bundle.warnings.append(
                                {
                                    "category": "demographics",
                                    "code": "duplicate_source_patient_key",
                                    "severity": "blocking",
                                    "source_path": source_file_ref,
                                    "raw_text": (
                                        f"Duplicate source_patient_key '{base_patient_key}' collided with earlier file "
                                        f"'{colliding_prior}'. Assigned unique key '{bundle.patient_key}' to prevent "
                                        f"silent cross-patient overwrite; requires clinician review before sign-off."
                                    ),
                                }
                            )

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
                                    "source_path": source_file_ref,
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
                                    "source_path": source_file_ref,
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
                                    "source_path": source_file_ref,
                                    "raw_text": (
                                        f"Intra-job duplicate ({intra.status}: {intra.reason}) matches staged patient "
                                        f"key={intra.matched_patient_key} (staging_id={intra.matched_staging_id}). "
                                        f"Requires clinician resolution before sign-off (never auto-merged)."
                                    ),
                                }
                            )

                        safe_pkey = sanitize_path_segment(bundle.patient_key, fallback="patient")

                        # Legacy PDF Chart Archive: clinic-supplied if present in patient's own folder or unambiguous shared root
                        member_dir = str(Path(member.filename).parent)
                        member_dir_opt = member_dir if member_dir != "." else None
                        clinic_pdf_member = resolve_companion_file(
                            f"{base_patient_key}_chart.pdf",
                            zip_member_index,
                            patient_id=base_patient_key,
                            source_dir=member_dir_opt,
                            source_stem=member_stem,
                            other_patient_ids=other_ids_for_patient,
                        )
                        if clinic_pdf_member and (
                            clinic_pdf_member in conflicted_companions
                            or (
                                clinic_pdf_member in claimed_companions
                                and claimed_companions[clinic_pdf_member] != bundle.patient_key
                            )
                        ):
                            # Never share or silently drop a colliding clinic chart PDF across patients
                            bundle.risk_score += 20
                            bundle.risk_reasons.append("shared_companion_multiple_patients")
                            bundle.warnings.append(
                                {
                                    "category": "attachments",
                                    "code": "shared_companion_multiple_patients",
                                    "severity": "blocking",
                                    "source_path": source_file_ref,
                                    "raw_text": (
                                        f"Clinic chart PDF '{clinic_pdf_member}' collided with another patient's "
                                        f"attachment or chart PDF reference; refused to attach to patient "
                                        f"'{bundle.patient_key}' and fell back to generated legacy chart archive. "
                                        f"Requires clinician review."
                                    ),
                                }
                            )
                            clinic_pdf_member = None
                        if clinic_pdf_member:
                            referenced_companions.add(clinic_pdf_member)
                            claimed_companions[clinic_pdf_member] = bundle.patient_key
                            raw_clinic_pdf = zf.read(clinic_pdf_member)
                            pdf_val = validate_attachment_bytes(
                                raw_clinic_pdf,
                                declared_ext="pdf",
                                filename=clinic_pdf_member,
                            )
                            if pdf_val.accepted and not pdf_val.quarantine and pdf_val.normalized_ext == "pdf":
                                arch_bytes = raw_clinic_pdf
                                arch_sha = hashlib.sha256(arch_bytes).hexdigest()
                                arch_source = "clinic_supplied"
                            else:
                                q_sha = hashlib.sha256(raw_clinic_pdf).hexdigest()
                                q_name = sanitize_blob_filename(clinic_pdf_member, fallback=f"{safe_pkey}_chart.pdf")
                                q_path = validate_blob_path(
                                    f"jobs/{job_id}/quarantine/{safe_pkey}/{q_sha[:12]}_{q_name}",
                                    required_prefix=f"jobs/{job_id}/",
                                )
                                storage.put_bytes(
                                    settings.staging_container,
                                    q_path,
                                    raw_clinic_pdf,
                                    content_type="application/octet-stream",
                                )
                                bundle.risk_score += 10
                                bundle.risk_reasons.append("quarantined_clinic_chart_pdf")
                                warn_severity = (
                                    "blocking"
                                    if pdf_val.reason_code in {"malware_scanner_unavailable", "malware_scanner_error"}
                                    else "warning"
                                )
                                bundle.warnings.append(
                                    {
                                        "category": "attachments",
                                        "code": pdf_val.reason_code or "invalid_clinic_chart_pdf",
                                        "severity": warn_severity,
                                        "source_path": clinic_pdf_member,
                                        "raw_text": (
                                            f"Clinic-supplied legacy chart PDF rejected and quarantined: "
                                            f"{pdf_val.message or 'Invalid or hostile PDF payload.'} "
                                            f"(sha256={q_sha}, size={len(raw_clinic_pdf)}, quarantine_path={q_path})"
                                        ),
                                    }
                                )
                                arch_bytes, arch_sha = generate_legacy_chart_pdf(chart, source_system=adapter.source_system)
                                arch_source = "generated"
                        else:
                            arch_bytes, arch_sha = generate_legacy_chart_pdf(chart, source_system=adapter.source_system)
                            arch_source = "generated"

                        arch_staging_path = validate_blob_path(
                            f"jobs/{job_id}/archives/{safe_pkey}/legacy_chart_archive.pdf",
                            required_prefix=f"jobs/{job_id}/",
                        )
                        arch_target_path = validate_blob_path(
                            f"patient/{bundle.patient_uuid}/migrated/{job_id}/legacy_chart_archive.pdf",
                            required_prefix=f"patient/{bundle.patient_uuid}/migrated/{job_id}/",
                        )
                        storage.put_bytes(settings.staging_container, arch_staging_path, arch_bytes, content_type="application/pdf")

                        # Store encrypted raw XML reference in staging for side-by-side clinician validation UI
                        raw_xml_staging_path = validate_blob_path(
                            f"jobs/{job_id}/raw_xml/{safe_pkey}.xml.enc",
                            required_prefix=f"jobs/{job_id}/",
                        )
                        enc_xml = stg_encryptor.encrypt_str(raw_xml.decode("utf-8", errors="replace"))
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
                                RETURNING id
                                """,
                                (
                                    str(job_id),
                                    str(clinic_id),
                                    source_file_ref,
                                    bundle.patient_key,
                                    chart.content_hash,
                                    effective_dedup_status,
                                    str(matched_enclave_id) if matched_enclave_id else None,
                                    hin_blind,
                                    stg_encryptor.demographic_match_key(
                                        demo.get("family_name"), demo.get("given_name"), demo.get("birth_date"), demo.get("gender")
                                    ),
                                    bundle.risk_score,
                                    json.dumps(bundle.risk_reasons),
                                    stg_encryptor.encrypt_json(demo),
                                    raw_xml_staging_path,
                                    arch_staging_path,
                                    arch_sha,
                                    arch_source,
                                    json.dumps(chart.accounting),
                                ),
                            )
                            patient_staging_id = str(cur.fetchone()["id"])
                        patient_uuid_to_staging_id[bundle.patient_uuid] = patient_staging_id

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
                                encryptor=stg_encryptor,
                            )
                        for w in bundle.warnings:
                            _insert_warning(
                                staging_c,
                                job_id=job_id,
                                clinic_id=clinic_id,
                                patient_staging_id=patient_staging_id,
                                warning=w,
                                encryptor=stg_encryptor,
                            )

                    zip_orphans = sorted(
                        a for a in (attachment_members - referenced_companions)
                        if not a.startswith("__MACOSX/") and Path(a).name.lower() not in {".ds_store", "thumbs.db"}
                    )
                    for orph in zip_orphans:
                        orph_display = f"part{zip_idx + 1}/{orph}" if len(cds_zip_files) > 1 else orph
                        orphaned_attachments.append(orph_display)
                        orph_bytes = zf.read(orph)
                        if Path(orph).name.lower() != "exportevent.log":
                            orph_val = validate_attachment_bytes(orph_bytes, filename=orph)
                            if orph_val.quarantine:
                                osha = hashlib.sha256(orph_bytes).hexdigest()
                                q_name = sanitize_blob_filename(orph)
                                q_path = validate_blob_path(
                                    f"jobs/{job_id}/quarantine/orphaned/{osha[:12]}_{q_name}",
                                    required_prefix=f"jobs/{job_id}/",
                                )
                                storage.put_bytes(
                                    settings.staging_container,
                                    q_path,
                                    orph_bytes,
                                    content_type="application/octet-stream",
                                )
                                _insert_warning(
                                    staging_c,
                                    job_id=job_id,
                                    clinic_id=clinic_id,
                                    patient_staging_id=None,
                                    warning={
                                        "category": "attachments",
                                        "code": orph_val.reason_code or "disallowed_orphaned_attachment",
                                        "severity": "warning",
                                        "source_path": orph_display,
                                        "raw_text": (
                                            f"Orphaned unreferenced file quarantined: {orph_val.message} "
                                            f"(sha256={osha}, quarantine_path={q_path})"
                                        ),
                                    },
                                    encryptor=stg_encryptor,
                                )
                                continue
                        _insert_warning(
                            staging_c,
                            job_id=job_id,
                            clinic_id=clinic_id,
                            patient_staging_id=None,
                            warning={
                                "category": "attachments",
                                "code": "orphaned_attachment",
                                "severity": "warning",
                                "source_path": orph_display,
                                "raw_text": f"Attachment in archive not referenced by any patient XML: {orph_display}",
                            },
                            encryptor=stg_encryptor,
                        )
            finally:
                tmp_zip_path.unlink(missing_ok=True)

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
                    encryptor=stg_encryptor,
                )

        transition_job(staging_c, job_id=job_id, to_status="parsed", actor_id=actor_id, actor_role=actor_role)
        transition_job(staging_c, job_id=job_id, to_status="mapped", actor_id=actor_id, actor_role=actor_role)
        staging_c.commit()

    # Supplemental CSVs (Patient List, Appointments, Address Book) — load ALL uploaded files per role
    pl_bytes_all = [
        get_verified_bytes(
            storage,
            settings.staging_container,
            f["storage_path"],
            expected_sha256=f["sha256"],
        )
        for f in files_by_role.get("patient_list_csv", [])
    ]
    apt_bytes_all = [
        get_verified_bytes(
            storage,
            settings.staging_container,
            f["storage_path"],
            expected_sha256=f["sha256"],
        )
        for f in files_by_role.get("appointments_csv", [])
    ]
    ab_bytes_all = [
        get_verified_bytes(
            storage,
            settings.staging_container,
            f["storage_path"],
            expected_sha256=f["sha256"],
        )
        for f in files_by_role.get("address_book_csv", [])
    ]
    for supp_role in ("patient_list_csv", "appointments_csv", "address_book_csv"):
        if supp_role in files_by_role:
            consumed_roles.add(supp_role)

    # Zero-drop visibility: warn if any uploaded file role was not processed by this pipeline mode
    for role, role_files in files_by_role.items():
        if role not in consumed_roles:
            for rf in role_files:
                _insert_warning(
                    staging_c,
                    job_id=job_id,
                    clinic_id=clinic_id,
                    patient_staging_id=None,
                    warning={
                        "category": "uploads",
                        "code": "unprocessed_file_role",
                        "severity": "warning",
                        "source_path": f"file_role:{role}",
                        "raw_text": (
                            f"Uploaded file (id={rf['id']}, role={role}, sha256={rf.get('sha256')}) "
                            f"was scanned and preserved in staging but is not consumed by mode={job['mode']}."
                        ),
                    },
                    encryptor=stg_encryptor,
                )

    manifest, supp_records = adapter.parse_supplements(
        readme_bytes=readme_bytes_list or None,
        patient_list_bytes=pl_bytes_all or None,
        appointments_bytes=apt_bytes_all or None,
        address_book_bytes=ab_bytes_all or None,
        patient_key_to_uuid=patient_key_to_uuid,
    )
    for rec in supp_records:
        pat_stg_id = patient_uuid_to_staging_id.get(str(rec.row.get("patient_id") or ""))
        _insert_staged_record(
            staging_c,
            job_id=job_id,
            clinic_id=clinic_id,
            patient_staging_id=pat_stg_id,
            rec=rec,
            encryptor=stg_encryptor,
        )
        for w in rec.warnings:
            _insert_warning(
                staging_c,
                job_id=job_id,
                clinic_id=clinic_id,
                patient_staging_id=pat_stg_id,
                warning=w,
                encryptor=stg_encryptor,
            )

    # Stage 4: Reconciliation & Sample Selection -> awaiting_signoff
    report = build_reconciliation_report(
        staging_c,
        job_id=job_id,
        manifest=manifest,
        orphaned_attachments=orphaned_attachments,
        expected_gaps=adapter.expected_scope_gaps(),
        file_errors=file_errors,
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
