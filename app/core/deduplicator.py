"""Tiered patient deduplication against enclave fhir_patients and within a single migration job.

BUILD_SPEC 4.2 Stage 3:
- Exact HIN + DOB is a match ONLY if name and sex do not conflict.
- Name + DOB + sex without HIN is a *probable* match for human review. Never auto-merge probable matches.
- Intra-job duplicates (same HIN+DOB, same Name+DOB+sex, or same non-null email) are flagged
  for clinician review and block sign-off until resolved; never auto-merged.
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


@dataclass
class IntraJobMatch:
    status: str  # 'new', 'exact_match', 'probable_match', 'conflict'
    matched_patient_key: str | None = None
    matched_staging_id: str | None = None
    reason: str | None = None
    duplicate_email: bool = False


@dataclass
class _StagedPatientEntry:
    patient_key: str
    staging_id: str | None
    hin_blind_index: str | None
    birth_date: str | None
    family_name_norm: str
    given_name_norm: str
    gender_norm: str
    email_norm: str


def _norm(val: str | None) -> str:
    return (val or "").strip().lower()


class IntraJobPatientIndex:
    """In-memory per-job index detecting duplicate patient charts within a single export."""

    def __init__(self) -> None:
        self._by_hin_dob: dict[tuple[str, str], _StagedPatientEntry] = {}
        self._by_name_dob: dict[tuple[str, str, str], list[_StagedPatientEntry]] = {}
        self._by_email: dict[str, _StagedPatientEntry] = {}

    def match(
        self,
        *,
        hin_blind_index: str | None,
        birth_date: str | None,
        family_name: str | None,
        given_name: str | None,
        gender: str | None,
        email: str | None,
    ) -> IntraJobMatch:
        dob = (birth_date or "").strip()[:10]
        fam = _norm(family_name)
        giv = _norm(given_name)
        gen = _norm(gender)
        email_norm = _norm(email)
        email_hit = self._by_email.get(email_norm) if email_norm else None

        # Tier 1: Exact HIN blind index + DOB
        if hin_blind_index and dob:
            prev = self._by_hin_dob.get((hin_blind_index, dob))
            if prev is not None:
                name_conflict = (prev.family_name_norm != fam) or (prev.given_name_norm != giv)
                sex_conflict = bool(prev.gender_norm) and bool(gen) and prev.gender_norm[:1] != gen[:1]
                if name_conflict or sex_conflict:
                    return IntraJobMatch(
                        status="conflict",
                        matched_patient_key=prev.patient_key,
                        matched_staging_id=prev.staging_id,
                        reason="intra_job_duplicate_hin_conflict",
                        duplicate_email=email_hit is not None,
                    )
                return IntraJobMatch(
                    status="exact_match",
                    matched_patient_key=prev.patient_key,
                    matched_staging_id=prev.staging_id,
                    reason="intra_job_duplicate_hin",
                    duplicate_email=email_hit is not None,
                )

        # Tier 2: Family name + Given name + DOB (+ compatible sex), with or without HIN
        if fam and giv and dob:
            for prev in self._by_name_dob.get((fam, giv, dob), []):
                if not gen or not prev.gender_norm or prev.gender_norm[:1] == gen[:1]:
                    return IntraJobMatch(
                        status="probable_match",
                        matched_patient_key=prev.patient_key,
                        matched_staging_id=prev.staging_id,
                        reason="intra_job_duplicate_demographics",
                        duplicate_email=email_hit is not None,
                    )

        # Tier 3: Same non-null email
        if email_hit is not None:
            return IntraJobMatch(
                status="probable_match",
                matched_patient_key=email_hit.patient_key,
                matched_staging_id=email_hit.staging_id,
                reason="intra_job_duplicate_email",
                duplicate_email=True,
            )

        return IntraJobMatch(status="new")

    def register(
        self,
        *,
        patient_key: str,
        staging_id: str | None,
        hin_blind_index: str | None,
        birth_date: str | None,
        family_name: str | None,
        given_name: str | None,
        gender: str | None,
        email: str | None,
    ) -> None:
        dob = (birth_date or "").strip()[:10]
        fam = _norm(family_name)
        giv = _norm(given_name)
        gen = _norm(gender)
        email_norm = _norm(email)
        entry = _StagedPatientEntry(
            patient_key=patient_key,
            staging_id=staging_id,
            hin_blind_index=hin_blind_index,
            birth_date=dob or None,
            family_name_norm=fam,
            given_name_norm=giv,
            gender_norm=gen,
            email_norm=email_norm,
        )
        if hin_blind_index and dob and (hin_blind_index, dob) not in self._by_hin_dob:
            self._by_hin_dob[(hin_blind_index, dob)] = entry
        if fam and giv and dob:
            self._by_name_dob.setdefault((fam, giv, dob), []).append(entry)
        if email_norm and email_norm not in self._by_email:
            self._by_email[email_norm] = entry


def match_patient_in_enclave(
    enclave_conn: psycopg.Connection,
    *,
    hin: str | None,
    birth_date: str | None,
    family_name: str | None,
    given_name: str | None,
    gender: str | None,
    encryptor: FieldEncryptor,
    source_system: str | None = None,
    source_record_key: str | None = None,
) -> DedupResult:
    hin_index = encryptor.health_card_blind_index(hin)

    # Tier 0: Re-import of the exact same (source_system, source_record_key) from the same EMR.
    # Only treated as an exact_match when demographics (name, DOB, sex, HIN) do not conflict;
    # otherwise fails closed as 'conflict' so a reused vendor ID for a different patient is never auto-merged.
    if source_system and source_record_key:
        with enclave_conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, family_name, given_name, birth_date, gender, health_card_blind_index
                FROM public.fhir_patients
                WHERE source_system = %s AND source_record_key = %s
                LIMIT 1
                """,
                (source_system, source_record_key),
            )
            src_row = cur.fetchone()
        if src_row:
            row_dob = str(src_row["birth_date"])[:10] if src_row.get("birth_date") else ""
            in_dob = (birth_date or "").strip()[:10]
            name_conflict = (
                bool(family_name and src_row.get("family_name") and _norm(src_row["family_name"]) != _norm(family_name))
                or bool(given_name and src_row.get("given_name") and _norm(src_row["given_name"]) != _norm(given_name))
            )
            dob_conflict = bool(row_dob and in_dob and row_dob != in_dob)
            sex_conflict = (
                bool(src_row.get("gender"))
                and bool(gender)
                and _norm(src_row["gender"])[:1] != _norm(gender)[:1]
            )
            hin_conflict = (
                bool(hin_index)
                and bool(src_row.get("health_card_blind_index"))
                and src_row["health_card_blind_index"] != hin_index
            )
            if name_conflict or dob_conflict or sex_conflict or hin_conflict:
                return DedupResult(
                    status="conflict",
                    matched_enclave_patient_id=src_row["id"],
                    reason="source_record_key_demographic_conflict",
                )
            return DedupResult(
                status="exact_match",
                matched_enclave_patient_id=src_row["id"],
                reason="exact_source_record_key_match",
            )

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
