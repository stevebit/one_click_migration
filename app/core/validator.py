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
from app.core.jobs import get_job, transition_job

NON_INJECTION_SCREENING_GAP_NOTICE = (
    "Non-injection cancer screening preventions (PAP, FIT, mammogram, colonoscopy) "
    "are omitted from standard OntarioMD CDS exports and require clinic follow-up or "
    "optional clinician-reviewed PDF extraction."
)


def compute_staged_data_hash(conn: psycopg.Connection, job_id: UUID | str) -> str:
    """Deterministic SHA-256 over all staged records, warnings, and mapper version."""
    hasher = hashlib.sha256()
    hasher.update(MAPPER_VERSION.encode("utf-8"))
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT target_table, source_record_key, source_content_hash
            FROM public.migration_records
            WHERE job_id = %s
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
            WHERE job_id = %s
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
    if readme_total is not None and readme_total != (parsed_count + failed_count):
        count_discrepancies.append(f"readme_mismatch:{readme_total}_vs_{parsed_count + failed_count}")
    if patient_list_total is not None and patient_list_total != parsed_count:
        count_discrepancies.append(f"patient_list_mismatch:{patient_list_total}_vs_{parsed_count}")

    selected_samples = select_sample_charts(conn, job_id)
    staged_hash = compute_staged_data_hash(conn, job_id)

    report = {
        "staged_data_hash": staged_hash,
        "mapper_version": MAPPER_VERSION,
        "parsed_patients": parsed_count,
        "failed_patients": failed_count,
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
        "orphaned_attachments": orphaned_attachments,
        "sample_patient_ids": selected_samples,
        "sample_count": len(selected_samples),
        "scope_gaps": list(dict.fromkeys([NON_INJECTION_SCREENING_GAP_NOTICE, *expected_gaps])),
    }
    return report


def record_cutover_signoff(
    conn: psycopg.Connection,
    *,
    job_id: UUID | str,
    user: AuthenticatedUser,
    acknowledged_scope_limits: list[str],
    notes: str | None = None,
) -> dict[str, Any]:
    """Sign-off 1 (Cutover Authorization): moves awaiting_signoff -> approved.

    Strictly requires clinic_clinician role for THAT clinic (Northstar staff cannot sign).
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

    current_hash = compute_staged_data_hash(conn, job_id)
    sample_ids = (job.get("reconciliation_json") or {}).get("sample_patient_ids", [])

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
