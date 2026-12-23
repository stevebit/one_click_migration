"""AES-256-GCM field-level encryption (enc:v1: format) and HMAC-SHA256 blind index."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings

ENC_PREFIX = "enc:v1:"

# Canonical list of fhir_patients columns encrypted at rest with the clinic enclave key.
ENCRYPTED_PATIENT_FIELDS: tuple[str, ...] = (
    "health_card_number",
    "sin",
    "phone",
    "phone_cell",
    "phone_residence",
    "phone_work",
    "emergency_contact_phone",
    "emergency_contact_cell",
    "emergency_contact_work",
)


def _derive_32_byte_key(raw_key: str) -> bytes:
    """Accept base64-encoded 32-byte key or derive 32 bytes deterministically via SHA-256."""
    try:
        decoded = base64.b64decode(raw_key.encode("ascii"), validate=True)
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    return hashlib.sha256(raw_key.encode("utf-8")).digest()


class FieldEncryptor:
    """AES-256-GCM encryptor using Northstar's enc:v1: wire format.

    Supports strict key separation between:
    - Enclave clinic keys (`for_clinic` / `for_enclave`): long-lived clinic keys protecting live enclave PHI.
    - Staging-scoped keys (`for_staging` / `for_staging_clinic_id`): ephemeral staging keys that can be
      cryptographically purged in Stage 6 without affecting any live enclave data.
    """

    def __init__(
        self,
        key_material: str | None = None,
        blind_key_material: str | None = None,
        *,
        key_scope: str = "enclave",
        job_id: str | None = None,
        read_only: bool = False,
        legacy_fallback: "FieldEncryptor | None" = None,
    ) -> None:
        if key_material is None or blind_key_material is None:
            from app.core.secrets import get_secret_provider

            provider = get_secret_provider()
            default_enc, default_blind = provider.get_clinic_encryption_keys(clinic_slug=None)
            key_material = key_material or default_enc
            blind_key_material = blind_key_material or default_blind
        self._key = _derive_32_byte_key(key_material)
        self._blind_key = _derive_32_byte_key(blind_key_material)
        self._aesgcm = AESGCM(self._key)
        self.key_scope = key_scope
        self.job_id = str(job_id).strip() if job_id is not None and str(job_id).strip() else None
        self._read_only = bool(read_only)
        self._legacy_fallback = legacy_fallback

    @property
    def key_fingerprint(self) -> str:
        """Non-sensitive 16-hex SHA-256 fingerprint of the active AES key (never exposes key material)."""
        return hashlib.sha256(self._key).hexdigest()[:16]

    def assert_distinct_key(self, other: "FieldEncryptor") -> None:
        """Fail closed if two encryptors (e.g. staging vs enclave) share identical AES key material."""
        if hmac.compare_digest(self._key, other._key):
            raise ValueError("staging_and_enclave_keys_must_be_separate")

    def verify_key_roundtrip(self) -> bool:
        """Verify active AES key material round-trips in memory (safe even for read-only encryptors)."""
        nonce = os.urandom(12)
        probe = b"preflight-key-roundtrip-probe"
        ct = self._aesgcm.encrypt(nonce, probe, None)
        return self._aesgcm.decrypt(nonce, ct, None) == probe

    @staticmethod
    def _resolve_clinic_slug(conn, clinic_id) -> str | None:
        clinic_slug: str | None = None
        if conn is not None and clinic_id is not None:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT slug, enclave_identifier FROM public.migration_clinics WHERE id = %s",
                    (str(clinic_id),),
                )
                row = cur.fetchone()
            if row:
                clinic_slug = row["slug"] or row["enclave_identifier"]
        return clinic_slug

    @classmethod
    def for_clinic(cls, clinic_slug: str | None = None, secret_provider=None) -> "FieldEncryptor":
        """Build an enclave clinic-scoped FieldEncryptor using KeyVaultSecretProvider."""
        from app.core.secrets import get_secret_provider

        provider = secret_provider or get_secret_provider()
        enc_key, blind_key = provider.get_clinic_encryption_keys(clinic_slug=clinic_slug)
        return cls(key_material=enc_key, blind_key_material=blind_key, key_scope="enclave")

    @classmethod
    def for_enclave(cls, clinic_slug: str | None = None, secret_provider=None) -> "FieldEncryptor":
        """Explicit alias for for_clinic(): builds the live enclave clinic FieldEncryptor."""
        return cls.for_clinic(clinic_slug=clinic_slug, secret_provider=secret_provider)

    @classmethod
    def for_clinic_id(cls, conn, clinic_id, secret_provider=None) -> "FieldEncryptor":
        """Resolve clinic_slug from migration_clinics and build an enclave clinic FieldEncryptor."""
        clinic_slug = cls._resolve_clinic_slug(conn, clinic_id)
        return cls.for_clinic(clinic_slug=clinic_slug, secret_provider=secret_provider)

    @classmethod
    def for_enclave_clinic_id(cls, conn, clinic_id, secret_provider=None) -> "FieldEncryptor":
        """Explicit alias for for_clinic_id(): builds the live enclave clinic FieldEncryptor."""
        return cls.for_clinic_id(conn, clinic_id, secret_provider=secret_provider)

    @staticmethod
    def _is_job_staging_purged(conn, job_id_str: str | None) -> bool:
        """Return True if the job has a Stage 6 destruction record or is already wiped."""
        if conn is None or not job_id_str:
            return False
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT (
                    EXISTS (SELECT 1 FROM public.migration_destruction_records WHERE job_id = %s)
                    OR EXISTS (SELECT 1 FROM public.migration_jobs WHERE id = %s AND status = 'wiped')
                ) AS is_purged
                """,
                (job_id_str, job_id_str),
            )
            row = cur.fetchone()
        return bool(row and row["is_purged"])

    @classmethod
    def for_staging(
        cls,
        clinic_slug: str | None = None,
        *,
        job_id: Any = None,
        secret_provider=None,
        allow_legacy_fallback: bool = False,
        read_only: bool = False,
        conn=None,
    ) -> "FieldEncryptor":
        """Build a staging-scoped FieldEncryptor strictly separate from the live enclave clinic key.

        Pass job_id for per-job key isolation so Stage 6 key purge for Job A never breaks
        concurrent or other jobs for the same clinic.

        When ``allow_legacy_fallback=True`` (for reading jobs that may have been staged under the
        legacy clinic-level staging key before per-job keys were introduced), decryption falls back
        to the legacy clinic-level key ONLY on authentication failure (InvalidTag) or when the
        per-job secret does not exist in Key Vault, and NEVER if the job has been purged/wiped.
        All new writes still use the per-job key.
        """
        from app.core.secrets import SecretProviderError, get_secret_provider

        job_id_str = str(job_id).strip() if job_id is not None and str(job_id).strip() else None
        provider = secret_provider or get_secret_provider()

        # Durable DB purge/destruction check MUST run on ALL for_staging paths whenever
        # job_id and conn are available (regardless of allow_legacy_fallback) so a purged
        # per-job key can never be recreated after a restart or from another process.
        if job_id_str and cls._is_job_staging_purged(conn, job_id_str):
            raise SecretProviderError(f"staging_job_key_purged:{job_id_str}")

        if not allow_legacy_fallback or not job_id_str:
            try:
                enc_key, blind_key = provider.get_staging_encryption_keys(
                    clinic_slug=clinic_slug,
                    job_id=job_id_str,
                    create_if_missing=not read_only,
                )
            except SecretProviderError as exc:
                derive_ro = getattr(provider, "derive_staging_encryption_keys_readonly", None)
                if (
                    read_only
                    and job_id_str
                    and str(exc).startswith("staging_job_key_not_found:")
                    and callable(derive_ro)
                ):
                    enc_key, blind_key = derive_ro(clinic_slug=clinic_slug, job_id=job_id_str)
                else:
                    raise
            return cls(
                key_material=enc_key,
                blind_key_material=blind_key,
                key_scope="staging",
                job_id=job_id_str,
                read_only=read_only,
            )

        def _build_legacy_reader() -> "FieldEncryptor | None":
            try:
                leg_enc, leg_blind = provider.get_staging_encryption_keys(
                    clinic_slug=clinic_slug, job_id=None
                )
            except SecretProviderError:
                return None
            return cls(
                key_material=leg_enc,
                blind_key_material=leg_blind,
                key_scope="staging_legacy",
                job_id=None,
                read_only=True,
            )

        try:
            enc_key, blind_key = provider.get_staging_encryption_keys(
                clinic_slug=clinic_slug, job_id=job_id_str, create_if_missing=False
            )
        except SecretProviderError as exc:
            # Never fall back when the job key was purged, soft-deleted, or on non-404 vault errors.
            if not str(exc).startswith("staging_job_key_not_found:"):
                raise
            legacy_reader = _build_legacy_reader()
            derive_ro = getattr(provider, "derive_staging_encryption_keys_readonly", None)
            if read_only and callable(derive_ro):
                # LocalEnvSecretProvider derives per-job keys deterministically across processes
                # (e.g. worker -> web). Try the per-job key first, with legacy clinic key fallback.
                enc_key, blind_key = derive_ro(clinic_slug=clinic_slug, job_id=job_id_str)
                return cls(
                    key_material=enc_key,
                    blind_key_material=blind_key,
                    key_scope="staging",
                    job_id=job_id_str,
                    read_only=True,
                    legacy_fallback=legacy_reader,
                )
            if legacy_reader is None:
                raise
            if read_only:
                return legacy_reader
            # Read+write caller on a legacy Azure job: create per-job key for new writes while
            # keeping the legacy clinic-level key as read-only fallback for pre-existing rows.
            enc_key, blind_key = provider.get_staging_encryption_keys(
                clinic_slug=clinic_slug, job_id=job_id_str, create_if_missing=True
            )
            return cls(
                key_material=enc_key,
                blind_key_material=blind_key,
                key_scope="staging",
                job_id=job_id_str,
                read_only=False,
                legacy_fallback=legacy_reader,
            )

        legacy_reader = _build_legacy_reader()
        return cls(
            key_material=enc_key,
            blind_key_material=blind_key,
            key_scope="staging",
            job_id=job_id_str,
            read_only=read_only,
            legacy_fallback=legacy_reader,
        )

    @classmethod
    def for_staging_clinic_id(
        cls,
        conn,
        clinic_id,
        *,
        job_id: Any = None,
        secret_provider=None,
        allow_legacy_fallback: bool = False,
        read_only: bool = False,
    ) -> "FieldEncryptor":
        """Resolve clinic_slug from migration_clinics and build a staging-scoped FieldEncryptor."""
        clinic_slug = cls._resolve_clinic_slug(conn, clinic_id)
        return cls.for_staging(
            clinic_slug=clinic_slug,
            job_id=job_id,
            secret_provider=secret_provider,
            allow_legacy_fallback=allow_legacy_fallback,
            read_only=read_only,
            conn=conn,
        )

    @classmethod
    def for_staging_job(
        cls,
        conn,
        clinic_id,
        job_id: Any,
        *,
        secret_provider=None,
    ) -> "FieldEncryptor":
        """Build a strictly per-job staging FieldEncryptor; fails closed if job_id is missing."""
        if job_id is None or not str(job_id).strip():
            raise ValueError("job_id_required_for_staging_key")
        return cls.for_staging_clinic_id(
            conn, clinic_id, job_id=str(job_id).strip(), secret_provider=secret_provider
        )

    def encrypt_str(self, plaintext: str | None) -> str | None:
        if self._read_only:
            raise RuntimeError("cannot_encrypt_with_read_only_encryptor")
        if plaintext is None:
            return None
        if plaintext.startswith(ENC_PREFIX):
            return plaintext
        nonce = os.urandom(12)
        ct = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        token = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
        return f"{ENC_PREFIX}{token}"

    def decrypt_str(self, ciphertext: str | None) -> str | None:
        if ciphertext is None:
            return None
        if not ciphertext.startswith(ENC_PREFIX):
            raise ValueError("Ciphertext missing enc:v1: prefix")
        raw = base64.urlsafe_b64decode(ciphertext[len(ENC_PREFIX) :].encode("ascii"))
        nonce, ct = raw[:12], raw[12:]
        try:
            pt = self._aesgcm.decrypt(nonce, ct, None)
        except InvalidTag:
            if self._legacy_fallback is not None:
                return self._legacy_fallback.decrypt_str(ciphertext)
            raise
        return pt.decode("utf-8")

    def encrypt_json(self, obj: Any) -> str:
        serialized = json.dumps(obj, sort_keys=True, default=str, ensure_ascii=False)
        enc = self.encrypt_str(serialized)
        assert enc is not None
        return enc

    def decrypt_json(self, ciphertext: str) -> Any:
        raw = self.decrypt_str(ciphertext)
        assert raw is not None
        return json.loads(raw)

    def decrypt_patient_fields(self, row: dict[str, Any]) -> dict[str, Any]:
        """Return a shallow copy of a fhir_patients row with encrypted PHI fields decrypted (including SIN)."""
        out = dict(row)
        for field_name in ENCRYPTED_PATIENT_FIELDS:
            val = out.get(field_name)
            if isinstance(val, str) and val.startswith(ENC_PREFIX):
                out[field_name] = self.decrypt_str(val)
        return out

    def health_card_blind_index(self, hin: str | None) -> str | None:
        """Normalize Ontario HIN to digits only and compute HMAC-SHA256 hex digest."""
        if not hin:
            return None
        digits = re.sub(r"\D+", "", hin)
        if not digits:
            return None
        return hmac.new(self._blind_key, digits.encode("ascii"), hashlib.sha256).hexdigest()

    def demographic_match_key(
        self, family_name: str | None, given_name: str | None, birth_date: str | None, gender: str | None
    ) -> str | None:
        if not (family_name and given_name and birth_date):
            return None
        norm = "|".join(
            [
                re.sub(r"\s+", "", family_name).lower(),
                re.sub(r"\s+", "", given_name).lower(),
                birth_date.strip()[:10],
                (gender or "").strip().lower()[:1],
            ]
        )
        return hmac.new(self._blind_key, norm.encode("utf-8"), hashlib.sha256).hexdigest()
