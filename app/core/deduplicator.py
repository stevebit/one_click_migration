"""Tiered patient deduplication against enclave fhir_patients.

BUILD_SPEC 4.2 Stage 3:
- Exact HIN + DOB is a match ONLY if name and sex do not conflict.
- Name + DOB + sex without HIN is a *probable* match for human review. Never auto-merge probable matches.
"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

import psycopg

from app.core.encryption import FieldEncryptor


@dataclass
class DedupResult:
    status: str  # 'new', 'exact_match', 'probable_match', 'conflict'
    matched_enclave_patient_id: UUID | None = None
    reason: str | None = None


def _norm(val: str | None) -> str:
    return (val or "").strip().lower()


def match_patient_in_enclave(
    enclave_conn: psycopg.Connection,
    *,
    hin: str | None,
    birth_date: str | None,
    family_name: str | None,
    given_name: str | None,
    gender: str | None,
    encryptor: FieldEncryptor,
) -> DedupResult:
    hin_index = encryptor.health_card_blind_index(hin)

    # Tier 1: Exact HIN blind index + DOB
    if hin_index and birth_date:
        with enclave_conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, family_name, given_name, birth_date, gender
                FROM public.fhir_patients
                WHERE health_card_blind_index = %s AND birth_date = %s::date
                LIMIT 1
                """,
                (hin_index, birth_date[:10]),
            )
            row = cur.fetchone()
        if row:
            name_conflict = (
                _norm(row["family_name"]) != _norm(family_name)
                or _norm(row["given_name"]) != _norm(given_name)
            )
            sex_conflict = (
                bool(row["gender"])
                and bool(gender)
                and _norm(row["gender"])[:1] != _norm(gender)[:1]
            )
            if name_conflict or sex_conflict:
                return DedupResult(
                    status="conflict",
                    matched_enclave_patient_id=row["id"],
                    reason="hin_dob_match_name_or_sex_conflict",
                )
            return DedupResult(status="exact_match", matched_enclave_patient_id=row["id"])

    # Tier 2: Name + DOB + Sex without HIN -> probable_match (NEVER auto-merge)
    if family_name and given_name and birth_date:
        with enclave_conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, gender
                FROM public.fhir_patients
                WHERE lower(family_name) = lower(%s)
                  AND lower(given_name) = lower(%s)
                  AND birth_date = %s::date
                LIMIT 1
                """,
                (family_name.strip(), given_name.strip(), birth_date[:10]),
            )
            row = cur.fetchone()
        if row:
            if not gender or not row["gender"] or _norm(row["gender"])[:1] == _norm(gender)[:1]:
                return DedupResult(
                    status="probable_match",
                    matched_enclave_patient_id=row["id"],
                    reason="name_dob_sex_without_hin_requires_human_review",
                )

    return DedupResult(status="new")
