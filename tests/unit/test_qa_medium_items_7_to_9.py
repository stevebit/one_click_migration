"""Regression tests for QA MEDIUM items 7, 8 and 9 (fresh-eyes QA, 23 Dec 2026).

- Item 7: Per-job staging keys. Two jobs for the same clinic get different staging keys; purging
  job A's key leaves job B decryptable; a purge that cannot be verified is recorded and blocks
  destruction confirmation. Alembic 0004 upgrade/downgrade is clean.
- Item 8: Patient SIN is encrypted at rest (enc:v1: ciphertext) in staging and in the enclave,
  round-trips through the enclave clinic key, and is never written to logs.
- Item 9: Decrypted PHI in job detail and the sample chart is limited to clinic_clinician; clinic_uploader
  and northstar_operator get redacted values / 403. Every decrypted PHI view writes a PHI-free audit row.

All fixtures use synthetic data only (zero real PHI).
"""

from __future__ import annotations

import io
import logging
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.core.auth import AuthenticatedUser, create_clinic_and_user, hash_password
from app.core.cutover_writer import execute_cutover
from app.core.encryption import ENC_PREFIX, FieldEncryptor
from app.core.jobs import create_job, get_job
from app.core.pipeline import run_dry_run_pipeline
from app.core.secrets import (
    LocalEnvSecretProvider,
    SecretProviderError,
    get_secret_provider,
    reset_secret_provider_cache,
)
from app.core.staging_wipe import WipeBlockedError, confirm_staging_destruction, execute_staging_wipe
from app.core.upload import store_original_file
from app.core.validator import record_cutover_signoff, record_final_acceptance
from app.db.session import close_pools, enclave_conn, staging_conn
from app.main import app

REPO_ROOT = Path(__file__).resolve().parents[2]
PASSWORD = "StrongPass123!"
SIN_MARKER = "987654321"
WARNING_MARKER = "Unmapped synthetic note item7to9"
REDACTED = "[Redacted — clinical role required]"


def _cds_zip(*, patient_id: str, hin: str, sin: str | None = SIN_MARKER) -> bytes:
    sin_node = f"<SIN>{sin}</SIN>" if sin else ""
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{patient_id}</UniqueVendorIdSequence>
      <Names>
        <cdsd:LegalName>
          <cdsd:FirstName>Riley</cdsd:FirstName>
          <cdsd:LastName>SyntheticM9</cdsd:LastName>
        </cdsd:LegalName>
      </Names>
      <DateOfBirth>1979-03-02</DateOfBirth>
      <Gender>M</Gender>
      <HealthCard>
        <cdsd:Number>{hin}</cdsd:Number>
        <cdsd:ProvinceCode>ON</cdsd:ProvinceCode>
      </HealthCard>
      {sin_node}
      <PhoneNumber phoneNumberType="C"><cdsd:phoneNumber>416-555-0142</cdsd:phoneNumber></PhoneNumber>
      <CustomVendorNote>{WARNING_MARKER}</CustomVendorNote>
    </Demographics>
  </PatientRecord>
</OmdCds>""".encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(f"{patient_id}.xml", xml)
    return buf.getvalue()


def _seed_user(slug: str, email: str, role: str = "clinic_clinician") -> tuple[str, AuthenticatedUser]:
    with staging_conn() as sconn:
        cid, uid = create_clinic_and_user(
            sconn,
            clinic_slug=slug,
            clinic_name=f"Clinic {slug}",
            enclave_identifier=f"enclave-{slug}",
            user_email=email,
            user_full_name=f"User {slug}",
            role=role,
            password=PASSWORD,
        )
        sconn.commit()
    return str(cid), AuthenticatedUser(id=uid, clinic_id=cid, email=email, full_name=f"User {slug}", role=role)


def _add_user(clinic_id: str | None, email: str, role: str) -> None:
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO public.migration_users (clinic_id, email, full_name, role, password_hash)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (clinic_id, email, f"User {role}", role, hash_password(PASSWORD)),
            )
        sconn.commit()


def _login(email: str) -> tuple[TestClient, dict[str, str]]:
    client = TestClient(app)
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return client, {"X-CSRF-Token": r.json()["csrf_token"]}


def _new_job_with_zip(sconn, clinic_id: str, user: AuthenticatedUser, zip_bytes: bytes, name: str) -> str:
    job = create_job(
        sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
        created_by=user.id, actor_role=user.role,
    )
    store_original_file(
        sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
        original_filename=name, data=zip_bytes, uploaded_by=user.id, actor_role=user.role,
    )
    sconn.commit()
    return str(job["id"])


def _staged_warning_ciphertexts(job_id: str) -> list[str]:
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT encrypted_raw_text FROM public.migration_warnings WHERE job_id = %s AND encrypted_raw_text IS NOT NULL",
                (job_id,),
            )
            return [r["encrypted_raw_text"] for r in cur.fetchall()]


def _drive_to_accepted(clinic_id: str, clin: AuthenticatedUser, email: str, zip_bytes: bytes) -> str:
    client, headers = _login(email)
    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
        headers=headers,
    )
    assert r_job.status_code in (200, 201), r_job.text
    job_id = r_job.json()["id"]
    r_up = client.post(
        f"/api/jobs/{job_id}/upload",
        data={"file_role": "cds_zip"},
        files={"file": ("m79.zip", zip_bytes, "application/zip")},
        headers=headers,
    )
    assert r_up.status_code == 200, r_up.text
    r_dr = client.post(f"/api/jobs/{job_id}/dry-run", headers=headers)
    assert r_dr.status_code == 200, r_dr.text
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (job_id,))
            cur.execute("UPDATE public.migration_warnings SET resolved = true WHERE job_id = %s", (job_id,))
        sconn.commit()
    r_so = client.post(
        f"/api/jobs/{job_id}/cutover-signoff",
        json={"acknowledged_scope_limits": r_dr.json()["scope_gaps"]},
        headers=headers,
    )
    assert r_so.status_code == 200, r_so.text
    r_co = client.post(f"/api/jobs/{job_id}/cutover", headers=headers)
    assert r_co.status_code == 200, r_co.text
    r_fa = client.post(f"/api/jobs/{job_id}/final-acceptance", json={"notes": "ok"}, headers=headers)
    assert r_fa.status_code == 200, r_fa.text
    return job_id


# ===========================================================================
# ITEM 7: per-job staging keys + purge verification
# ===========================================================================


def test_item7_two_jobs_same_clinic_get_distinct_staging_keys(clean_databases):
    clinic_id, clin = _seed_user("m7-keys", "dr.m7.keys@clinic.test")
    with staging_conn() as sconn:
        job_a = _new_job_with_zip(sconn, clinic_id, clin, _cds_zip(patient_id="M7-A", hin="9911100001"), "a.zip")
        job_b = _new_job_with_zip(sconn, clinic_id, clin, _cds_zip(patient_id="M7-B", hin="9911100002"), "b.zip")
        enc_a = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job_a)
        enc_b = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job_b)
        clinic_scoped = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id)
        enclave = FieldEncryptor.for_clinic_id(sconn, clinic_id)

    assert enc_a.key_fingerprint != enc_b.key_fingerprint
    assert enc_a.key_fingerprint != clinic_scoped.key_fingerprint
    assert enc_b.key_fingerprint != clinic_scoped.key_fingerprint
    enc_a.assert_distinct_key(enclave)
    enc_b.assert_distinct_key(enclave)

    token_a = enc_a.encrypt_str("synthetic-job-a-value")
    with pytest.raises(Exception):
        enc_b.decrypt_str(token_a)


def test_item7_pipeline_encrypts_each_job_with_its_own_key(clean_databases):
    clinic_id, clin = _seed_user("m7-pipe", "dr.m7.pipe@clinic.test")
    with staging_conn() as sconn, enclave_conn() as econn:
        job_a = _new_job_with_zip(sconn, clinic_id, clin, _cds_zip(patient_id="M7-PA", hin="9911100003"), "a.zip")
        job_b = _new_job_with_zip(sconn, clinic_id, clin, _cds_zip(patient_id="M7-PB", hin="9911100004"), "b.zip")
        run_dry_run_pipeline(sconn, econn, job_id=job_a, actor_id=clin.id, actor_role=clin.role)
        run_dry_run_pipeline(sconn, econn, job_id=job_b, actor_id=clin.id, actor_role=clin.role)
        sconn.commit()
        enc_a = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job_a)
        enc_b = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job_b)

    ct_a = _staged_warning_ciphertexts(job_a)
    ct_b = _staged_warning_ciphertexts(job_b)
    assert ct_a and ct_b
    assert any(WARNING_MARKER in (enc_a.decrypt_str(c) or "") for c in ct_a)
    assert any(WARNING_MARKER in (enc_b.decrypt_str(c) or "") for c in ct_b)
    # Job B's key must not decrypt Job A's staged PHI and vice versa.
    for c in ct_a:
        with pytest.raises(Exception):
            enc_b.decrypt_str(c)


def test_item7_wiping_job_a_key_leaves_job_b_decryptable(clean_databases):
    email = "dr.m7.wipe@clinic.test"
    clinic_id, clin = _seed_user("m7-wipe", email)
    reset_secret_provider_cache()
    job_a = _drive_to_accepted(clinic_id, clin, email, _cds_zip(patient_id="M7-WA", hin="9911100005"))

    # Second job for the SAME clinic, staged but not wiped.
    with staging_conn() as sconn, enclave_conn() as econn:
        job_b = _new_job_with_zip(sconn, clinic_id, clin, _cds_zip(patient_id="M7-WB", hin="9911100006"), "b.zip")
        run_dry_run_pipeline(sconn, econn, job_id=job_b, actor_id=clin.id, actor_role=clin.role)
        sconn.commit()
    ct_b_before = _staged_warning_ciphertexts(job_b)
    assert ct_b_before

    with staging_conn() as sconn, enclave_conn() as econn:
        execute_staging_wipe(
            sconn, econn, job_id=job_a, actor_id=clin.id, actor_role=clin.role,
            confirm_key_purged=True,
        )
        sconn.commit()
        econn.commit()
        confirm_staging_destruction(
            sconn, econn, job_id=job_a, actor_id=clin.id, actor_role=clin.role,
            confirm_key_purged=True, confirm_backup_retention_expired=True,
        )
        sconn.commit()
        econn.commit()

    provider = get_secret_provider()
    # Job A's per-job key is gone (fails closed) ...
    with staging_conn() as sconn:
        with pytest.raises(SecretProviderError):
            FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job_a)
        # ... while Job B's per-job key still decrypts Job B's staged PHI.
        enc_b = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job_b)
    assert any(WARNING_MARKER in (enc_b.decrypt_str(c) or "") for c in _staged_warning_ciphertexts(job_b))

    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT status, key_purge_verified, key_purge_error, staging_key_scope FROM public.migration_destruction_records WHERE job_id = %s",
                (job_a,),
            )
            rec = cur.fetchone()
    assert rec["status"] == "destruction_confirmed"
    assert rec["key_purge_verified"] is True
    assert rec["key_purge_error"] is None
    assert rec["staging_key_scope"] == f"staging:m7-wipe:job:{job_a}"
    assert provider is not None


class _UnverifiablePurgeProvider:
    """Wraps the real provider but reports that the purge could not be verified."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def verify_staging_key_purged(self, *args: Any, **kwargs: Any) -> tuple[bool, str | None]:
        return (False, "key_still_active")


def test_item7_purge_verification_failure_is_recorded_and_blocks_confirmation(clean_databases):
    email = "dr.m7.verify@clinic.test"
    clinic_id, clin = _seed_user("m7-verify", email)
    job_id = _drive_to_accepted(clinic_id, clin, email, _cds_zip(patient_id="M7-VF", hin="9911100007"))

    with staging_conn() as sconn, enclave_conn() as econn:
        execute_staging_wipe(
            sconn, econn, job_id=job_id, actor_id=clin.id, actor_role=clin.role,
            confirm_key_purged=True,
        )
        sconn.commit()
        econn.commit()

    failing = _UnverifiablePurgeProvider(get_secret_provider())
    with staging_conn() as sconn, enclave_conn() as econn:
        with pytest.raises(WipeBlockedError, match="staging_key_purge_verification_failed"):
            confirm_staging_destruction(
                sconn, econn, job_id=job_id, actor_id=clin.id, actor_role=clin.role,
                confirm_key_purged=True, confirm_backup_retention_expired=True,
                secret_provider=failing, purge_verify_poll_interval=0,
            )

    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT status, key_purge_verified, key_purge_error, confirmed_at FROM public.migration_destruction_records WHERE job_id = %s",
                (job_id,),
            )
            rec = cur.fetchone()
            cur.execute(
                "SELECT details FROM public.audit_logs WHERE job_id = %s AND event_type = 'staging_key_purge_verification_failed'",
                (job_id,),
            )
            audits = cur.fetchall()
    assert rec["status"] == "deletion_requested"
    assert rec["key_purge_verified"] is False
    assert rec["key_purge_error"]
    assert rec["confirmed_at"] is None
    assert len(audits) >= 1


def _alembic(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.setdefault(
        "ALEMBIC_DATABASE_URL",
        "postgresql://migration_user:migration_local_password@localhost:5433/migration_staging",
    )
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args], cwd=REPO_ROOT, env=env, capture_output=True, text=True
    )


def _destruction_columns() -> set[str]:
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name = 'migration_destruction_records'"
            )
            return {r["column_name"] for r in cur.fetchall()}


def test_item7_alembic_0004_upgrade_and_downgrade_are_clean(clean_databases):
    new_cols = {"key_purge_verified", "key_purge_verified_at", "key_purge_error"}
    # Discard pooled connections before DDL so stale psycopg3 prepared plans cannot
    # survive Alembic downgrade/upgrade (which drops and re-adds columns in 0005/0006,
    # changing RETURNING * result types on fresh databases).
    close_pools()
    try:
        down = _alembic("downgrade", "0003_staging_key_separation")
        assert down.returncode == 0, down.stderr
        cur = _alembic("current")
        assert "0003_staging_key_separation" in cur.stdout
        assert not (new_cols & _destruction_columns())

        up = _alembic("upgrade", "0004_per_job_staging_key_purge_verification")
        assert up.returncode == 0, up.stderr
        cur = _alembic("current")
        assert "0004_per_job_staging_key_purge_verification" in cur.stdout
        assert new_cols <= _destruction_columns()

        # Upgrading to head (0006) stays clean and idempotent.
        assert _alembic("upgrade", "head").returncode == 0
        assert "0006_duplicate_resolution_lock" in _alembic("current").stdout
        assert _alembic("upgrade", "head").returncode == 0
    finally:
        _alembic("upgrade", "head")
        close_pools()


# ===========================================================================
# ITEM 8: SIN encrypted at rest
# ===========================================================================


def test_item8_sin_encrypted_at_rest_in_staging_and_enclave_and_round_trips(clean_databases, caplog):
    caplog.set_level(logging.DEBUG)
    clinic_id, clin = _seed_user("m8-sin", "dr.m8.sin@clinic.test")
    with staging_conn() as sconn, enclave_conn() as econn:
        job_id = _new_job_with_zip(
            sconn, clinic_id, clin, _cds_zip(patient_id="M8-SIN", hin="9911100008", sin=SIN_MARKER), "sin.zip"
        )
        run_dry_run_pipeline(sconn, econn, job_id=job_id, actor_id=clin.id, actor_role=clin.role)
        sconn.commit()
        stg_enc = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job_id)
        enclave_enc = FieldEncryptor.for_clinic_id(sconn, clinic_id)
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT encrypted_row_json FROM public.migration_records WHERE job_id = %s AND target_table = 'fhir_patients'",
                (job_id,),
            )
            rows = cur.fetchall()
        assert rows
        for r in rows:
            assert SIN_MARKER not in r["encrypted_row_json"]
            staged = stg_enc.decrypt_json(r["encrypted_row_json"])
            assert staged["sin"], "SIN missing from staged patient row"
            assert staged["sin"].startswith(ENC_PREFIX)
            assert SIN_MARKER not in staged["sin"]
            assert enclave_enc.decrypt_str(staged["sin"]) == SIN_MARKER

        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (job_id,))
            cur.execute("UPDATE public.migration_warnings SET resolved = true WHERE job_id = %s", (job_id,))
        sconn.commit()
        scope_gaps = (get_job(sconn, job_id)["reconciliation_json"] or {}).get("scope_gaps") or []
        record_cutover_signoff(sconn, job_id=job_id, user=clin, acknowledged_scope_limits=scope_gaps)
        sconn.commit()
        execute_cutover(sconn, econn, job_id=job_id, actor_id=clin.id, actor_role=clin.role)
        sconn.commit()
        econn.commit()

    with enclave_conn() as econn:
        with econn.cursor() as cur:
            cur.execute("SELECT sin FROM public.fhir_patients WHERE migration_job_id = %s", (job_id,))
            sins = [r["sin"] for r in cur.fetchall()]
    assert sins
    for stored in sins:
        assert stored.startswith(ENC_PREFIX)
        assert SIN_MARKER not in stored
        assert enclave_enc.decrypt_str(stored) == SIN_MARKER

    # SIN never appears in logs.
    assert SIN_MARKER not in caplog.text


# ===========================================================================
# ITEM 9: PHI role restriction + audit logging
# ===========================================================================


def _phi_audit_rows(job_id: str) -> list[dict[str, Any]]:
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT actor_role, event_type, action, details
                FROM public.audit_logs
                WHERE job_id = %s AND action = 'view_decrypted_phi'
                ORDER BY id
                """,
                (job_id,),
            )
            return [dict(r) for r in cur.fetchall()]


def test_item9_non_clinical_roles_cannot_see_decrypted_phi_and_views_are_audited(clean_databases):
    email = "dr.m9.phi@clinic.test"
    clinic_id, clin = _seed_user("m9-phi", email)
    _add_user(clinic_id, "up.m9.phi@clinic.test", "clinic_uploader")
    _add_user(None, "ops.m9.phi@northstar.test", "northstar_operator")

    client, headers = _login(email)
    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
        headers=headers,
    )
    job_id = r_job.json()["id"]
    assert client.post(
        f"/api/jobs/{job_id}/upload",
        data={"file_role": "cds_zip"},
        files={"file": ("m9.zip", _cds_zip(patient_id="M9-PHI", hin="9911100009"), "application/zip")},
        headers=headers,
    ).status_code == 200
    assert client.post(f"/api/jobs/{job_id}/dry-run", headers=headers).status_code == 200
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute("SELECT id FROM public.migration_patients WHERE job_id = %s LIMIT 1", (job_id,))
            patient_id = str(cur.fetchone()["id"])
    assert _staged_warning_ciphertexts(job_id), "fixture must produce at least one warning"

    # Authorized clinician sees decrypted PHI and each view is audited.
    before = len(_phi_audit_rows(job_id))
    r_detail = client.get(f"/ui/jobs/{job_id}")
    assert r_detail.status_code == 200
    assert WARNING_MARKER in r_detail.text
    r_chart = client.get(f"/ui/jobs/{job_id}/patients/{patient_id}")
    assert r_chart.status_code == 200
    assert SIN_MARKER in r_chart.text
    after_first = _phi_audit_rows(job_id)
    assert len(after_first) == before + 2
    view_types = {row["details"].get("view_type") for row in after_first[before:]}
    assert view_types == {"job_detail", "sample_chart"}
    for row in after_first[before:]:
        assert row["actor_role"] == "clinic_clinician"
        blob = str(row["details"])
        assert WARNING_MARKER not in blob and SIN_MARKER not in blob
        assert row["details"].get("patient_ref")

    # A second clinician view writes another audit row (every view is logged).
    assert client.get(f"/ui/jobs/{job_id}").status_code == 200
    assert len(_phi_audit_rows(job_id)) == before + 3

    # Non-clinical roles: redacted job detail, 403 on sample chart, nothing decrypted or audited.
    baseline = len(_phi_audit_rows(job_id))
    for other_email in ("up.m9.phi@clinic.test", "ops.m9.phi@northstar.test"):
        other, _ = _login(other_email)
        r_d = other.get(f"/ui/jobs/{job_id}")
        assert r_d.status_code == 200, r_d.text
        assert WARNING_MARKER not in r_d.text
        assert REDACTED in r_d.text
        r_c = other.get(f"/ui/jobs/{job_id}/patients/{patient_id}")
        assert r_c.status_code == 403, r_c.text
        assert SIN_MARKER not in r_c.text
    assert len(_phi_audit_rows(job_id)) == baseline
