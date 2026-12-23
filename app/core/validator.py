"""Stage 4: Reconciliation, risk-based 5-30 sample selection, and two-stage clinician sign-off."""

from __future__ import annotations

import hashlib
import json
import random
from typing import Any
from uuid import UUID

import psycopg

from app import MAPPER_VERSION
from app.core.audit import write_staging_audit
from app.core.auth import AuthenticatedUser, enforce_clinician_signoff_authority
from app.core.encryption import FieldEncryptor
from app.core.jobs import get_job, transition_job

NON_INJECTION_SCREENING_GAP_NOTICE = (
    "Non-injection cancer screening preventions (PAP, FIT, mammogram, colonoscopy) "
    "are omitted from standard OntarioMD CDS exports and require clinic follow-up or "
    "optional clinician-reviewed PDF extraction."
)

DUPLICATE_PATIENT_WARNING_PREFIX = "intra_job_duplicate"
DUPLICATE_PATIENT_WARNING_EXACT_CODES = frozenset(
    {
        "patient_hin_dob_conflict",
        "patient_probable_duplicate",
    }
)


class DuplicateAlreadyResolvedError(ValueError):
    """Raised when a duplicate decision has already been recorded for a patient."""


def is_duplicate_patient_warning_code(warning_code: str | None) -> bool:
    """Return True if a warning represents a duplicate-patient conflict requiring explicit duplicate resolution."""
    code = (warning_code or "").strip().lower()
    return code.startswith(DUPLICATE_PATIENT_WARNING_PREFIX) or code in DUPLICATE_PATIENT_WARNING_EXACT_CODES


def compute_staged_data_hash(conn: psycopg.Connection, job_id: UUID | str) -> str:
    """Deterministic SHA-256 over all staged records, warnings, and mapper version."""
    hasher = hashlib.sha256()
    hasher.update(MAPPER_VERSION.encode("utf-8"))
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT target_table, source_record_key, source_content_hash
            FROM public.migration_records
            WHERE job_id = %s AND cutover_status != 'skipped'
            ORDER BY target_table, source_record_key
            """,
            (str(job_id),),
        )
        for r in cur.fetchall():
            hasher.update(f"{r['target_table']}|{r['source_record_key']}|{r['source_content_hash']}\n".encode("utf-8"))
        cur.execute(
            """
            SELECT id, clinical_category, warning_code, severity
            FROM public.migration_warnings
            WHERE job_id = %s
            ORDER BY id
            """,
            (str(job_id),),
        )
        for w in cur.fetchall():
            hasher.update(f"W|{w['id']}|{w['clinical_category']}|{w['warning_code']}|{w['severity']}\n".encode("utf-8"))
    return hasher.hexdigest()


def select_sample_charts(conn: psycopg.Connection, job_id: UUID | str) -> list[str]:
    """Select 5-30 sample charts (or all if < 5) by clinical risk + deterministic random share."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, risk_score, source_patient_key
            FROM public.migration_patients
            WHERE job_id = %s AND parse_status = 'parsed'
            ORDER BY risk_score DESC, source_patient_key ASC
            """,
            (str(job_id),),
        )
        patients = cur.fetchall()
        cur.execute("UPDATE public.migration_patients SET sample_selected = false WHERE job_id = %s", (str(job_id),))

        n = len(patients)
        if n == 0:
            return []
        if n <= 5:
            selected_ids = [str(p["id"]) for p in patients]
        else:
            target = min(30, max(5, int(round(n * 0.1))))
            risk_count = max(1, int(round(target * 0.7)))
            risk_picks = patients[:risk_count]
            remaining = patients[risk_count:]
            rng = random.Random(str(job_id))
            rand_picks = rng.sample(remaining, min(target - len(risk_picks), len(remaining)))
            selected_ids = [str(p["id"]) for p in risk_picks] + [str(p["id"]) for p in rand_picks]

        for pid in selected_ids:
            cur.execute("UPDATE public.migration_patients SET sample_selected = true WHERE id = %s", (pid,))
    return selected_ids


def build_reconciliation_report(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    manifest: dict[str, Any],
    orphaned_attachments: list[str],
    expected_gaps: list[str],
    file_errors: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT parse_status, dedup_status, count(*) AS cnt
            FROM public.migration_patients
            WHERE job_id = %s
            GROUP BY parse_status, dedup_status
            """,
            (str(job_id),),
        )
        pat_rows = cur.fetchall()

        cur.execute(
            """
            SELECT target_table, count(*) AS cnt
            FROM public.migration_records
            WHERE job_id = %s AND cutover_status != 'skipped'
            GROUP BY target_table
            ORDER BY target_table
            """,
            (str(job_id),),
        )
        domain_counts = {r["target_table"]: r["cnt"] for r in cur.fetchall()}

        cur.execute(
            """
            SELECT warning_code, severity, resolved, count(*) AS cnt
            FROM public.migration_warnings
            WHERE job_id = %s
            GROUP BY warning_code, severity, resolved
            """,
            (str(job_id),),
        )
        warn_rows = cur.fetchall()

    parsed_count = sum(r["cnt"] for r in pat_rows if r["parse_status"] == "parsed")
    failed_count = sum(r["cnt"] for r in pat_rows if r["parse_status"] == "failed")
    accepted_failed_count = sum(r["cnt"] for r in pat_rows if r["parse_status"] == "accepted_failed")
    exact_matches = sum(r["cnt"] for r in pat_rows if r["dedup_status"] == "exact_match")
    probable_matches = sum(r["cnt"] for r in pat_rows if r["dedup_status"] == "probable_match")
    conflicts = sum(r["cnt"] for r in pat_rows if r["dedup_status"] == "conflict")

    warning_by_code: dict[str, int] = {}
    blocking_unresolved = 0
    for w in warn_rows:
        warning_by_code[w["warning_code"]] = warning_by_code.get(w["warning_code"], 0) + w["cnt"]
        if w["severity"] == "blocking" and not w["resolved"]:
            blocking_unresolved += w["cnt"]

    readme_total = manifest.get("readme_total_patients")
    patient_list_total = manifest.get("patient_list_total_patients")
    count_discrepancies: list[str] = []
    if readme_total is not None and readme_total != (parsed_count + failed_count + accepted_failed_count):
        count_discrepancies.append(
            f"readme_mismatch:{readme_total}_vs_{parsed_count + failed_count + accepted_failed_count}"
        )
    if patient_list_total is not None and patient_list_total != parsed_count:
        count_discrepancies.append(f"patient_list_mismatch:{patient_list_total}_vs_{parsed_count}")

    selected_samples = select_sample_charts(conn, job_id)
    staged_hash = compute_staged_data_hash(conn, job_id)

    report = {
        "staged_data_hash": staged_hash,
        "mapper_version": MAPPER_VERSION,
        "parsed_patients": parsed_count,
        "failed_patients": failed_count,
        "accepted_failed_patients": accepted_failed_count,
        "exact_duplicate_patients": exact_matches,
        "probable_duplicate_patients": probable_matches,
        "conflicting_patients": conflicts,
        "manifest_counts": {
            "readme_total_patients": readme_total,
            "patient_list_total_patients": patient_list_total,
        },
        "count_discrepancies": count_discrepancies,
        "domain_counts": domain_counts,
        "warning_counts": warning_by_code,
        "blocking_unresolved_warnings": blocking_unresolved,
        "uncoded_allergies": warning_by_code.get("uncoded_allergy", 0),
        "missing_din_active_meds": warning_by_code.get("missing_din_active_medication", 0),
        "unknown_time_appointments": (
            warning_by_code.get("missing_appointment_time", 0)
            + warning_by_code.get("unparseable_appointment_time", 0)
        ),
        "missing_or_unrecognized_vital_units": (
            warning_by_code.get("unrecognized_vital_unit", 0)
            + warning_by_code.get("missing_vital_unit", 0)
        ),
        "file_errors": list(file_errors or []),
        "orphaned_attachments": orphaned_attachments,
        "sample_patient_ids": selected_samples,
        "sample_count": len(selected_samples),
        "scope_gaps": list(dict.fromkeys([NON_INJECTION_SCREENING_GAP_NOTICE, *expected_gaps])),
    }
    return report


def resolve_duplicate_patient(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    patient_staging_id: UUID | str,
    action: str,
    user: AuthenticatedUser,
    encryptor: FieldEncryptor | None = None,
) -> dict[str, Any]:
    """Clinician resolution for a flagged intra-job duplicate patient before sign-off.

    Actions:
    - 'skip_duplicate': Exclude this duplicate chart's staged records from cutover
      (sets cutover_status='skipped') and resolve its blocking duplicate warnings.
    - 'keep_separate': Keep this chart as a separate patient, resolve its blocking duplicate
      warnings, and if its email collides with another active staged patient in this job,
      clear its email to NULL with an explicit non-silent warning.
    """
    if action not in {"skip_duplicate", "keep_separate"}:
        raise ValueError("invalid_duplicate_resolution_action")

    job = get_job(conn, job_id)
    if not job:
        raise ValueError("job_not_found")
    enforce_clinician_signoff_authority(user, job["clinic_id"])
    if job["status"] not in {"awaiting_signoff", "failed"}:
        raise ValueError(f"invalid_job_status_for_duplicate_resolution:{job['status']}")

    encryptor = encryptor or FieldEncryptor.for_staging_clinic_id(
        conn, job["clinic_id"], job_id=job_id, allow_legacy_fallback=True
    )
    email_cleared = False
    skipped_records = 0

    with conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM public.migration_patients WHERE id = %s AND job_id = %s FOR UPDATE",
            (str(patient_staging_id), str(job_id)),
        )
        pat = cur.fetchone()
        if not pat:
            raise ValueError("patient_not_found")
        if pat.get("duplicate_resolution"):
            raise DuplicateAlreadyResolvedError(
                f"duplicate_already_resolved:{pat['duplicate_resolution']}"
            )

        cur.execute(
            """
            UPDATE public.migration_patients
            SET duplicate_resolution = %s
            WHERE id = %s AND job_id = %s
            """,
            (action, str(patient_staging_id), str(job_id)),
        )

        if action == "skip_duplicate":
            cur.execute(
                """
                UPDATE public.migration_records
                SET cutover_status = 'skipped'
                WHERE job_id = %s AND patient_staging_id = %s AND cutover_status = 'staged'
                """,
                (str(job_id), str(patient_staging_id)),
            )
            skipped_records = cur.rowcount
        else:
            # keep_separate: check if this patient's email collides with another active staged patient
            cur.execute(
                """
                SELECT id, patient_staging_id, encrypted_row_json
                FROM public.migration_records
                WHERE job_id = %s AND target_table = 'fhir_patients' AND cutover_status != 'skipped'
                """,
                (str(job_id),),
            )
            pat_recs = cur.fetchall()
            target_rec = None
            other_emails: set[str] = set()
            for r in pat_recs:
                data = encryptor.decrypt_json(r["encrypted_row_json"])
                em = (data.get("email") or "").strip().lower()
                if str(r["patient_staging_id"]) == str(patient_staging_id):
                    target_rec = (r, data, em)
                elif em:
                    other_emails.add(em)
            if target_rec and target_rec[2] and target_rec[2] in other_emails:
                rec_row, data, _ = target_rec
                data["email"] = None
                new_enc = encryptor.encrypt_json(data)
                new_hash = hashlib.sha256(
                    json.dumps(data, sort_keys=True, default=str).encode("utf-8")
                ).hexdigest()
                cur.execute(
                    """
                    UPDATE public.migration_records
                    SET encrypted_row_json = %s, source_content_hash = %s
                    WHERE id = %s
                    """,
                    (new_enc, new_hash, str(rec_row["id"])),
                )
                enc_warn = encryptor.encrypt_str(
                    f"Duplicate email cleared to NULL when clinician chose keep_separate for patient key {pat['source_patient_key']}."
                )
                cur.execute(
                    """
                    INSERT INTO public.migration_warnings (
                        job_id, clinic_id, patient_staging_id, clinical_category,
                        warning_code, severity, source_path, encrypted_raw_text, resolved, resolved_by
                    ) VALUES (%s, %s, %s, 'demographics', 'duplicate_email_cleared_on_keep_separate', 'warning', %s, %s, true, %s)
                    """,
                    (
                        str(job_id),
                        str(job["clinic_id"]),
                        str(patient_staging_id),
                        pat["source_file"],
                        enc_warn,
                        str(user.id),
                    ),
                )
                email_cleared = True

        # Resolve duplicate-patient warnings for this patient (intra-job and enclave duplicate/conflict)
        cur.execute(
            """
            UPDATE public.migration_warnings
            SET resolved = true, resolved_by = %s
            WHERE job_id = %s
              AND patient_staging_id = %s
              AND (
                  warning_code LIKE 'intra_job_duplicate%%'
                  OR warning_code IN ('patient_hin_dob_conflict', 'patient_probable_duplicate')
              )
              AND resolved = false
            """,
            (str(user.id), str(job_id), str(patient_staging_id)),
        )
        warnings_resolved = cur.rowcount

    new_hash = compute_staged_data_hash(conn, job_id)
    recon = dict(job.get("reconciliation_json") or {})
    with conn.cursor() as cur:
        cur.execute(
            "SELECT count(*) AS cnt FROM public.migration_warnings WHERE job_id = %s AND severity = 'blocking' AND resolved = false",
            (str(job_id),),
        )
        blocking_left = cur.fetchone()["cnt"]
        recon["blocking_unresolved_warnings"] = blocking_left
        recon["staged_data_hash"] = new_hash
        cur.execute(
            """
            UPDATE public.migration_jobs
            SET staged_data_hash = %s, reconciliation_json = %s::jsonb, updated_at = CURRENT_TIMESTAMP
            WHERE id = %s
            """,
            (new_hash, json.dumps(recon), str(job_id)),
        )

    write_staging_audit(
        conn,
        clinic_id=job["clinic_id"],
        job_id=job_id,
        event_type="duplicate_patient_resolved",
        action=f"resolve_duplicate_{action}",
        resource_type="migration_patient",
        resource_id=str(patient_staging_id),
        actor_id=user.id,
        actor_role=user.role,
        details={
            "resolution": action,
            "skipped_records": skipped_records,
            "warnings_resolved": warnings_resolved,
            "email_cleared": email_cleared,
        },
    )
    return {
        "patient_staging_id": str(patient_staging_id),
        "action": action,
        "skipped_records": skipped_records,
        "warnings_resolved": warnings_resolved,
        "email_cleared": email_cleared,
        "staged_data_hash": new_hash,
    }


def mark_sample_chart_reviewed(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    patient_staging_id: UUID | str,
    user: AuthenticatedUser,
) -> bool:
    """Mark migration_patients.sample_reviewed = true when a clinician views the patient chart."""
    if user.role != "clinic_clinician":
        return False
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE public.migration_patients
            SET sample_reviewed = true
            WHERE id = %s AND job_id = %s
            RETURNING id
            """,
            (str(patient_staging_id), str(job_id)),
        )
        return cur.fetchone() is not None


def accept_failed_patient(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    patient_staging_id: UUID | str,
    reason: str,
    user: AuthenticatedUser,
    reason_code: str = "clinician_accepted_failed_patient",
    encryptor: FieldEncryptor | None = None,
) -> dict[str, Any]:
    """Clinician resolution transitioning a failed patient (parse_status='failed') to 'accepted_failed'.

    Preserves the clinician's reason encrypted in migration_warnings (zero-drop) and writes a
    strictly PHI-free audit entry, unblocking cutover sign-off and preflight.
    """
    clean_reason = (reason or "").strip()
    if not clean_reason:
        raise ValueError("acceptance_reason_required")
    safe_reason_code = (reason_code or "clinician_accepted_failed_patient").strip()[:64]

    job = get_job(conn, job_id)
    if not job:
        raise ValueError("job_not_found")
    enforce_clinician_signoff_authority(user, job["clinic_id"])
    if job["status"] not in {"awaiting_signoff", "failed"}:
        raise ValueError(f"invalid_job_status_for_accept_failed:{job['status']}")

    encryptor = encryptor or FieldEncryptor.for_staging_clinic_id(
        conn, job["clinic_id"], job_id=job_id, allow_legacy_fallback=True
    )

    with conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM public.migration_patients WHERE id = %s AND job_id = %s FOR UPDATE",
            (str(patient_staging_id), str(job_id)),
        )
        pat = cur.fetchone()
        if not pat:
            raise ValueError("patient_not_found")
        if pat["parse_status"] != "failed":
            raise ValueError(f"patient_not_failed:{pat['parse_status']}")

        cur.execute(
            """
            UPDATE public.migration_patients
            SET parse_status = 'accepted_failed'
            WHERE id = %s AND job_id = %s
            """,
            (str(patient_staging_id), str(job_id)),
        )
        enc_reason = encryptor.encrypt_str(
            f"Clinician accepted failed patient '{pat['source_patient_key']}' (error={pat['error_code']}): {clean_reason}"
        )
        cur.execute(
            """
            INSERT INTO public.migration_warnings (
                job_id, clinic_id, patient_staging_id, clinical_category,
                warning_code, severity, source_path, encrypted_raw_text, resolved, resolved_by
            ) VALUES (%s, %s, %s, 'parsing', 'failed_patient_accepted', 'info', %s, %s, true, %s)
            """,
            (
                str(job_id),
                str(job["clinic_id"]),
                str(patient_staging_id),
                pat["source_file"],
                enc_reason,
                str(user.id),
            ),
        )
        cur.execute(
            "SELECT count(*) AS cnt FROM public.migration_patients WHERE job_id = %s AND parse_status = 'failed'",
            (str(job_id),),
        )
        remaining_failed = cur.fetchone()["cnt"]
        cur.execute(
            "SELECT count(*) AS cnt FROM public.migration_patients WHERE job_id = %s AND parse_status = 'accepted_failed'",
            (str(job_id),),
        )
        accepted_failed_count = cur.fetchone()["cnt"]

    new_hash = compute_staged_data_hash(conn, job_id)
    recon = dict(job.get("reconciliation_json") or {})
    recon["failed_patients"] = remaining_failed
    recon["accepted_failed_patients"] = accepted_failed_count
    recon["staged_data_hash"] = new_hash
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE public.migration_jobs
            SET staged_data_hash = %s, reconciliation_json = %s::jsonb, updated_at = CURRENT_TIMESTAMP
            WHERE id = %s
            """,
            (new_hash, json.dumps(recon), str(job_id)),
        )

    write_staging_audit(
        conn,
        clinic_id=job["clinic_id"],
        job_id=job_id,
        event_type="failed_patient_accepted",
        action="accept_failed_patient",
        resource_type="migration_patient",
        resource_id=str(patient_staging_id),
        actor_id=user.id,
        actor_role=user.role,
        details={
            "previous_parse_status": "failed",
            "new_parse_status": "accepted_failed",
            "reason_code": safe_reason_code,
            "error_code": pat["error_code"],
            "accepted_failed_count": accepted_failed_count,
        },
    )
    return {
        "patient_staging_id": str(patient_staging_id),
        "parse_status": "accepted_failed",
        "remaining_failed_patients": remaining_failed,
        "accepted_failed_patients": accepted_failed_count,
        "staged_data_hash": new_hash,
    }


def resolve_count_discrepancy(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    reason: str,
    user: AuthenticatedUser,
) -> dict[str, Any]:
    """Clinician acknowledgement/resolution for a manifest count mismatch blocking Step 2."""
    clean_reason = (reason or "").strip()
    if not clean_reason:
        raise ValueError("resolution_reason_required")

    job = get_job(conn, job_id)
    if not job:
        raise ValueError("job_not_found")
    enforce_clinician_signoff_authority(user, job["clinic_id"])
    if job["status"] not in {"awaiting_signoff", "failed"}:
        raise ValueError(f"invalid_job_status_for_count_resolution:{job['status']}")

    recon = dict(job.get("reconciliation_json") or {})
    discrepancies = list(recon.get("count_discrepancies") or [])
    recon["count_discrepancies_resolved"] = True
    recon["count_discrepancies_resolved_by"] = str(user.id)

    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE public.migration_jobs
            SET reconciliation_json = %s::jsonb, updated_at = CURRENT_TIMESTAMP
            WHERE id = %s
            """,
            (json.dumps(recon), str(job_id)),
        )

    write_staging_audit(
        conn,
        clinic_id=job["clinic_id"],
        job_id=job_id,
        event_type="count_discrepancy_resolved",
        action="resolve_count_discrepancy",
        resource_type="migration_job",
        resource_id=str(job_id),
        actor_id=user.id,
        actor_role=user.role,
        details={
            "count_discrepancies_resolved": True,
            "reason_code": "clinician_acknowledged_count_variance",
            "counts": {"discrepancy_count": len(discrepancies)},
        },
    )
    return {
        "job_id": str(job_id),
        "count_discrepancies_resolved": True,
        "resolved_count": len(discrepancies),
    }


def record_cutover_signoff(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    user: AuthenticatedUser,
    acknowledged_scope_limits: list[str],
    notes: str | None = None,
    enforce_probable_duplicates_and_counts: bool = False,
) -> dict[str, Any]:
    """Sign-off 1 (Cutover Authorization): moves awaiting_signoff -> approved.

    Strictly requires clinic_clinician role for THAT clinic (Northstar staff cannot sign),
    zero unresolved blocking warnings, and zero unaccepted failed patients.
    When enforce_probable_duplicates_and_counts=True (Step 2 Approve & Cut Over), also blocks
    on unresolved probable duplicate patients and unresolved manifest count/zero-drop mismatches.
    Optional chart previewing never blocks sign-off.
    """
    job = get_job(conn, job_id)
    if not job:
        raise ValueError("job_not_found")
    enforce_clinician_signoff_authority(user, job["clinic_id"])
    if job["status"] != "awaiting_signoff":
        raise ValueError(f"job_not_awaiting_signoff:{job['status']}")

    # Block sign-off if unresolved blocking warnings or unaccepted failed patients remain
    with conn.cursor() as cur:
        cur.execute(
            "SELECT count(*) AS cnt FROM public.migration_warnings WHERE job_id = %s AND severity = 'blocking' AND resolved = false",
            (str(job_id),),
        )
        if cur.fetchone()["cnt"] > 0:
            raise ValueError("unresolved_blocking_warnings")
        cur.execute(
            "SELECT count(*) AS cnt FROM public.migration_patients WHERE job_id = %s AND parse_status = 'failed'",
            (str(job_id),),
        )
        if cur.fetchone()["cnt"] > 0:
            raise ValueError("unresolved_failed_patients")
        if enforce_probable_duplicates_and_counts:
            cur.execute(
                """
                SELECT count(*) AS cnt
                FROM public.migration_warnings
                WHERE job_id = %s
                  AND warning_code = 'patient_probable_duplicate'
                  AND resolved = false
                """,
                (str(job_id),),
            )
            if cur.fetchone()["cnt"] > 0:
                raise ValueError("unresolved_probable_duplicates")

    recon = job.get("reconciliation_json") or {}
    if enforce_probable_duplicates_and_counts:
        discrepancies = recon.get("count_discrepancies") or []
        if discrepancies and not bool(recon.get("count_discrepancies_resolved", False)):
            raise ValueError("unresolved_count_discrepancies")

    ack_cleaned = [str(x).strip() for x in (acknowledged_scope_limits or []) if str(x).strip()]
    if not ack_cleaned:
        raise ValueError("scope_acknowledgements_required")
    required_gaps = [
        str(g).strip()
        for g in (recon.get("scope_gaps") or [])
        if str(g).strip()
    ]
    if required_gaps:
        ack_set = set(ack_cleaned)
        missing_gaps = [g for g in required_gaps if g not in ack_set]
        if missing_gaps:
            raise ValueError("missing_required_scope_acknowledgements")

    current_hash = compute_staged_data_hash(conn, job_id)
    sample_ids = recon.get("sample_patient_ids", [])

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_signoffs (
                job_id, clinic_id, signoff_type, signed_by_user_id, signer_role,
                staged_data_hash, mapper_version, sample_patient_ids,
                acknowledged_scope_limits, notes
            ) VALUES (%s, %s, 'cutover_authorization', %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)
            RETURNING *
            """,
            (
                str(job_id),
                str(job["clinic_id"]),
                str(user.id),
                user.role,
                current_hash,
                MAPPER_VERSION,
                json.dumps(sample_ids),
                json.dumps(acknowledged_scope_limits),
                notes,
            ),
        )
        signoff = dict(cur.fetchone())

    transition_job(
        conn,
        job_id=job_id,
        to_status="approved",
        actor_id=user.id,
        actor_role=user.role,
        extra_updates={"staged_data_hash": current_hash, "cutover_signoff_hash": current_hash},
    )
    write_staging_audit(
        conn,
        clinic_id=job["clinic_id"],
        job_id=job_id,
        event_type="clinician_signoff",
        action="cutover_authorization",
        resource_type="migration_signoff",
        resource_id=str(signoff["id"]),
        actor_id=user.id,
        actor_role=user.role,
        details={
            "signoff_type": "cutover_authorization",
            "staged_data_hash": current_hash,
            "mapper_version": MAPPER_VERSION,
            "sample_count": len(sample_ids),
            "acknowledged_scope_limits": acknowledged_scope_limits,
        },
    )
    return signoff


def record_final_acceptance(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    user: AuthenticatedUser,
    notes: str | None = None,
) -> dict[str, Any]:
    """Sign-off 2 (Final Acceptance): moves cut_over -> accepted. Closes rollback and unlocks wipe."""
    job = get_job(conn, job_id)
    if not job:
        raise ValueError("job_not_found")
    enforce_clinician_signoff_authority(user, job["clinic_id"])
    if job["status"] != "cut_over":
        raise ValueError(f"job_not_cut_over:{job['status']}")

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO public.migration_signoffs (
                job_id, clinic_id, signoff_type, signed_by_user_id, signer_role,
                staged_data_hash, mapper_version, notes
            ) VALUES (%s, %s, 'final_acceptance', %s, %s, %s, %s, %s)
            RETURNING *
            """,
            (
                str(job_id),
                str(job["clinic_id"]),
                str(user.id),
                user.role,
                job["staged_data_hash"] or "",
                job["mapper_version"],
                notes,
            ),
        )
        signoff = dict(cur.fetchone())

    transition_job(
        conn,
        job_id=job_id,
        to_status="accepted",
        actor_id=user.id,
        actor_role=user.role,
    )
    write_staging_audit(
        conn,
        clinic_id=job["clinic_id"],
        job_id=job_id,
        event_type="clinician_signoff",
        action="final_acceptance",
        resource_type="migration_signoff",
        resource_id=str(signoff["id"]),
        actor_id=user.id,
        actor_role=user.role,
        details={
            "signoff_type": "final_acceptance",
            "staged_data_hash": job["staged_data_hash"],
            "mapper_version": job["mapper_version"],
        },
    )
    return signoff
