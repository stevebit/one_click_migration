"""AES-256-GCM field-level encryption (enc:v1: format) and HMAC-SHA256 blind index."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings

ENC_PREFIX = "enc:v1:"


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
    """Clinic-scoped AES-256-GCM encryptor using Northstar's enc:v1: wire format."""

    def __init__(self, key_material: str | None = None, blind_key_material: str | None = None) -> None:
        if key_material is None or blind_key_material is None:
            from app.core.secrets import get_secret_provider

            provider = get_secret_provider()
            default_enc, default_blind = provider.get_clinic_encryption_keys(clinic_slug=None)
            key_material = key_material or default_enc
            blind_key_material = blind_key_material or default_blind
        self._key = _derive_32_byte_key(key_material)
        self._blind_key = _derive_32_byte_key(blind_key_material)
        self._aesgcm = AESGCM(self._key)

    @classmethod
    def for_clinic(cls, clinic_slug: str | None = None, secret_provider=None) -> "FieldEncryptor":
        """Build a clinic-scoped FieldEncryptor using KeyVaultSecretProvider (Azure KV or local env)."""
        from app.core.secrets import get_secret_provider

        provider = secret_provider or get_secret_provider()
        enc_key, blind_key = provider.get_clinic_encryption_keys(clinic_slug=clinic_slug)
        return cls(key_material=enc_key, blind_key_material=blind_key)

    @classmethod
    def for_clinic_id(cls, conn, clinic_id, secret_provider=None) -> "FieldEncryptor":
        """Resolve clinic_slug from migration_clinics and build a clinic-scoped FieldEncryptor."""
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
        return cls.for_clinic(clinic_slug=clinic_slug, secret_provider=secret_provider)

    def encrypt_str(self, plaintext: str | None) -> str | None:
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
        pt = self._aesgcm.decrypt(nonce, ct, None)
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
