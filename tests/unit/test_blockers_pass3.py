"""Pass 3 regression tests: SAS TOCTOU/TTL & SHA-256 verification (#9), staging/enclave key separation
and two-phase destruction confirmation (#10), and CI workflow completeness (#11).

All tests use strictly synthetic data (zero real PHI).
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
import yaml
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from app.config import Settings, get_settings, reset_settings_cache
from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.cutover_writer import PreflightError, execute_cutover, run_cutover_preflight
from app.core.encryption import ENC_PREFIX, FieldEncryptor
from app.core.jobs import create_job, get_job
from app.core.pipeline import run_dry_run_pipeline
from app.core.secrets import AzureKeyVaultSecretProvider, SecretProviderError, reset_secret_provider_cache
from app.core.staging_wipe import (
    WipeBlockedError,
    confirm_staging_destruction,
    execute_staging_wipe,
)
from app.core.upload import (
    EICAR_SIGNATURE,
    MAX_SAS_TTL_MINUTES,
    MIN_SAS_TTL_MINUTES,
    AzureBlobStorageBackend,
    LocalFSStorageBackend,
    SecurityScanError,
    get_storage,
    prepare_sas_upload,
    scan_job_files,
    store_original_file,
    validate_sas_ttl_minutes,
)
from app.core.validator import record_cutover_signoff, record_final_acceptance
from app.db.session import enclave_conn, staging_conn
from app.main import app

REPO_ROOT = Path(__file__).resolve().parents[2]
VALID_MINIMAL_PDF = (
    b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
    b"2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n"
    b"3 0 obj<</Type/Page/MediaBox[0 0 200 200]/Parent 2 0 R>>endobj\n"
    b"xref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n"
    b"0000000054 00000 n \n0000000105 00000 n \n"
    b"trailer<</Size 4/Root 1 0 R>>\nstartxref\n170\n%%EOF\n"
)


def _seed_user(slug: str, email: str, role: str = "clinic_clinician", password: str = "StrongPass123!"):
    with staging_conn() as sconn:
        cid, uid = create_clinic_and_user(
            sconn,
            clinic_slug=slug,
            clinic_name=f"Clinic {slug}",
            enclave_identifier=f"enclave-{slug}",
            user_email=email,
            user_full_name=f"Dr. {slug}",
            role=role,
            password=password,
        )
        sconn.commit()
    return cid, AuthenticatedUser(id=uid, clinic_id=cid, email=email, full_name=f"Dr. {slug}", role=role)


def _login(email: str, password: str = "StrongPass123!") -> tuple[TestClient, str]:
    client = TestClient(app)
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return client, r.json()["csrf_token"]


def _make_clean_cds_zip(
    *,
    patient_id: str = "P3-1001",
    hin: str = "9912345678",
    phone: str = "416-555-0199",
    include_unmapped_warning: bool = True,
    include_pdf_report: bool = True,
) -> bytes:
    unmapped_node = "<CustomVendorNote>Unmapped synthetic clinic note for warning test</CustomVendorNote>" if include_unmapped_warning else ""
    report_node = (
        """
    <Reports>
      <ReportID>RPT-P3-1</ReportID>
      <Class>Other Letter</Class>
      <SubClass>Consult</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
      <FilePath>consult.pdf</FilePath>
    </Reports>"""
        if include_pdf_report
        else ""
    )
    xml_bytes = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{patient_id}</UniqueVendorIdSequence>
      <Names>
        <cdsd:LegalName>
          <cdsd:FirstName>Jordan</cdsd:FirstName>
          <cdsd:LastName>SyntheticP3</cdsd:LastName>
        </cdsd:LegalName>
      </Names>
      <DateOfBirth>1984-06-15</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard>
        <cdsd:Number>{hin}</cdsd:Number>
        <cdsd:ProvinceCode>ON</cdsd:ProvinceCode>
      </HealthCard>
      <PhoneNumber phoneNumberType="C"><cdsd:phoneNumber>{phone}</cdsd:phoneNumber></PhoneNumber>
      {unmapped_node}
    </Demographics>
    {report_node}
  </PatientRecord>
</OmdCds>""".encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(f"{patient_id}.xml", xml_bytes)
        if include_pdf_report:
            zf.writestr("consult.pdf", VALID_MINIMAL_PDF)
    return buf.getvalue()


def _make_eicar_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("evil.xml", EICAR_SIGNATURE)
    return buf.getvalue()


# ===========================================================================
# FIX 9: SAS TTL cap, immutable server-only path on complete, SHA-256 verification
# ===========================================================================


def test_fix9_sas_ttl_minutes_capped_at_api_service_and_backend(clean_databases):
    assert MIN_SAS_TTL_MINUTES == 1
    assert MAX_SAS_TTL_MINUTES == 60
    assert validate_sas_ttl_minutes(1) == 1
    assert validate_sas_ttl_minutes(60) == 60

    for bad_ttl in (0, -5, 61, 5256000, True, False):
        with pytest.raises(ValueError, match="invalid_sas_ttl_minutes"):
            validate_sas_ttl_minutes(bad_ttl)  # type: ignore[arg-type]

    # Backend-level enforcement
    settings = get_settings()
    backend = AzureBlobStorageBackend(settings.azure_storage_connection_string)
    with pytest.raises(ValueError, match="invalid_sas_ttl_minutes"):
        backend.generate_upload_sas(settings.staging_container, "jobs/test/sas_inbox/cds_zip/a.zip", ttl_minutes=61)
    with pytest.raises(ValueError, match="invalid_sas_ttl_minutes"):
        backend.generate_upload_sas(settings.staging_container, "jobs/test/sas_inbox/cds_zip/a.zip", ttl_minutes=0)

    # API-level Pydantic validation + service-level validation
    clinic_id, clin = _seed_user("p3-sas-ttl", "dr.p3.ttl@clinic.test")
    client, csrf = _login("dr.p3.ttl@clinic.test")
    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_job.status_code == 200
    job_id = r_job.json()["id"]

    for bad_ttl in (0, -1, 61, 5256000):
        r_bad = client.post(
            f"/api/jobs/{job_id}/uploads/sas",
            json={
                "file_role": "cds_zip",
                "original_filename": "export.zip",
                "expected_size_bytes": 128,
                "ttl_minutes": bad_ttl,
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert r_bad.status_code == 422, f"Expected 422 for ttl_minutes={bad_ttl}, got {r_bad.status_code}"

    # Service-level rejection
    with staging_conn() as sconn:
        with pytest.raises(ValueError, match="invalid_sas_ttl_minutes"):
            prepare_sas_upload(
                sconn,
                job_id=job_id,
                clinic_id=clinic_id,
                file_role="cds_zip",
                original_filename="export.zip",
                expected_size_bytes=128,
                created_by=clin.id,
                actor_role=clin.role,
                ttl_minutes=120,
            )
        sconn.rollback()

    # Valid max boundary (60 minutes) succeeds and expiry is tightly bounded
    before = datetime.now(timezone.utc)
    r_ok = client.post(
        f"/api/jobs/{job_id}/uploads/sas",
        json={
            "file_role": "cds_zip",
            "original_filename": "export.zip",
            "expected_size_bytes": 128,
            "ttl_minutes": MAX_SAS_TTL_MINUTES,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert r_ok.status_code == 200, r_ok.text
    expires_at = datetime.fromisoformat(r_ok.json()["expires_at"])
    assert expires_at <= before + timedelta(minutes=MAX_SAS_TTL_MINUTES + 1)


def test_fix9_sas_complete_seals_to_immutable_path_blocking_toctou_overwrite(clean_databases):
    clinic_id, _ = _seed_user("p3-sas-toctou", "dr.p3.toctou@clinic.test")
    client, csrf = _login("dr.p3.toctou@clinic.test")
    clean_zip = _make_clean_cds_zip(patient_id="P3-TOCTOU-1")
    clean_sha = hashlib.sha256(clean_zip).hexdigest()

    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_job.status_code == 200
    job_id = r_job.json()["id"]

    # 1. Mint SAS URL (must target client-writable sas_inbox, NOT originals/)
    r_sas = client.post(
        f"/api/jobs/{job_id}/uploads/sas",
        json={
            "file_role": "cds_zip",
            "original_filename": "clinic_export.zip",
            "expected_size_bytes": len(clean_zip),
            "ttl_minutes": 15,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert r_sas.status_code == 200, r_sas.text
    sas = r_sas.json()
    sas_blob_path = sas["blob_path"]
    assert sas_blob_path.startswith(f"jobs/{job_id}/sas_inbox/cds_zip/")

    # 2. Client PUTs clean ZIP to SAS URL and calls complete
    put_clean = httpx.put(sas["upload_url"], content=clean_zip, headers=sas["required_headers"], timeout=30.0)
    assert put_clean.status_code in (200, 201), put_clean.text

    r_comp = client.post(
        f"/api/jobs/{job_id}/uploads/sas/{sas['session_id']}/complete",
        headers={"X-CSRF-Token": csrf},
    )
    assert r_comp.status_code == 200, r_comp.text
    assert r_comp.json()["sha256"] == clean_sha

    # 3. Verify migration_files.storage_path moved to an immutable server-only path != sas_blob_path
    settings = get_settings()
    storage = get_storage()
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute("SELECT storage_path, sha256 FROM public.migration_files WHERE job_id = %s", (job_id,))
            mf = cur.fetchone()
    sealed_path = mf["storage_path"]
    assert sealed_path != sas_blob_path
    assert sealed_path.startswith(f"jobs/{job_id}/originals/cds_zip/")
    assert mf["sha256"] == clean_sha
    assert not storage.exists(settings.staging_container, sas_blob_path)
    assert storage.exists(settings.staging_container, sealed_path)

    # 4. TOCTOU attack: client re-PUTs malicious EICAR ZIP to the still-valid SAS URL!
    eicar_zip = _make_eicar_zip()
    put_evil = httpx.put(sas["upload_url"], content=eicar_zip, headers=sas["required_headers"], timeout=30.0)
    assert put_evil.status_code in (200, 201), put_evil.text

    # 5. Dry-run reads strictly from the immutable sealed_path, so clean ZIP parses and EICAR is never opened
    r_dr = client.post(f"/api/jobs/{job_id}/dry-run", headers={"X-CSRF-Token": csrf})
    assert r_dr.status_code == 200, r_dr.text
    assert r_dr.json()["parsed_patients"] == 1


def test_fix9_sha256_mismatch_rejected_in_scan_pipeline_and_cutover(clean_databases, tmp_path: Path):
    clinic_id, clin = _seed_user("p3-sha-verify", "dr.p3.sha@clinic.test")
    staging_store = LocalFSStorageBackend(str(tmp_path / "staging"))
    enclave_store = LocalFSStorageBackend(str(tmp_path / "enclave"))
    settings = get_settings()
    clean_zip = _make_clean_cds_zip(patient_id="P3-SHA-1")

    with staging_conn() as sconn, enclave_conn() as econn:
        # Case A: Tamper BEFORE scan_job_files() -> rejected with file_integrity_sha256_mismatch
        job_a = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clin.id, actor_role=clin.role,
        )
        mf_a = store_original_file(
            sconn, job_id=job_a["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="a.zip", data=clean_zip,
            uploaded_by=clin.id, actor_role=clin.role, storage=staging_store,
        )
        sconn.commit()
        staging_store.put_bytes(settings.staging_container, mf_a["storage_path"], b"tampered-before-scan")

        with pytest.raises(SecurityScanError, match="file_integrity_sha256_mismatch"):
            scan_job_files(
                sconn, job_id=job_a["id"], clinic_id=clinic_id,
                actor_id=clin.id, actor_role=clin.role, storage=staging_store,
            )
        with sconn.cursor() as cur:
            cur.execute("SELECT scan_status, scan_reason_code FROM public.migration_files WHERE id = %s", (str(mf_a["id"]),))
            row_a = cur.fetchone()
            assert row_a["scan_status"] == "rejected"
            assert row_a["scan_reason_code"] == "file_integrity_sha256_mismatch"

        # Case B: Tamper AFTER scan_job_files() (status='scanned') BEFORE Stage 2 parse -> pipeline rejects
        job_b = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clin.id, actor_role=clin.role,
        )
        mf_b = store_original_file(
            sconn, job_id=job_b["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="b.zip", data=clean_zip,
            uploaded_by=clin.id, actor_role=clin.role, storage=staging_store,
        )
        sconn.commit()
        scan_job_files(
            sconn, job_id=job_b["id"], clinic_id=clinic_id,
            actor_id=clin.id, actor_role=clin.role, storage=staging_store,
        )
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_jobs SET status = 'scanned' WHERE id = %s", (str(job_b["id"]),))
        sconn.commit()

        # Tamper with scanned ZIP on storage before Stage 2 opens it
        staging_store.put_bytes(settings.staging_container, mf_b["storage_path"], _make_eicar_zip())
        with pytest.raises(SecurityScanError, match="file_integrity_sha256_mismatch"):
            run_dry_run_pipeline(
                sconn, econn, job_id=job_b["id"], actor_id=clin.id, actor_role=clin.role, storage=staging_store
            )
        sconn.rollback()

        # Case C: Tamper with staged attachment blob BEFORE execute_cutover() -> cutover rejects & writes nothing
        job_c = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clin.id, actor_role=clin.role,
        )
        store_original_file(
            sconn, job_id=job_c["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="c.zip", data=clean_zip,
            uploaded_by=clin.id, actor_role=clin.role, storage=staging_store,
        )
        sconn.commit()
        recon_c = run_dry_run_pipeline(
            sconn, econn, job_id=job_c["id"], actor_id=clin.id, actor_role=clin.role, storage=staging_store
        )
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job_c["id"]),))
        record_cutover_signoff(sconn, job_id=job_c["id"], user=clin, acknowledged_scope_limits=recon_c["scope_gaps"])
        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT blob_staging_path, blob_target_path
                FROM public.migration_records
                WHERE job_id = %s AND blob_staging_path IS NOT NULL
                LIMIT 1
                """,
                (str(job_c["id"]),),
            )
            blob_rec = cur.fetchone()
        sconn.commit()

        # Tamper with the staged PDF blob bytes after sign-off
        staging_store.put_bytes(settings.staging_container, blob_rec["blob_staging_path"], b"%PDF-1.4\nTAMPERED")

        with pytest.raises(SecurityScanError, match="file_integrity_sha256_mismatch"):
            execute_cutover(
                sconn,
                econn,
                job_id=job_c["id"],
                actor_id=clin.id,
                actor_role=clin.role,
                storage=staging_store,
                enclave_storage=enclave_store,
            )
        assert not enclave_store.exists(settings.enclave_container, blob_rec["blob_target_path"])
        failed_job = get_job(sconn, job_c["id"])
        assert failed_job["status"] == "failed"
        assert failed_job["error_code"] == "file_integrity_sha256_mismatch"


# ===========================================================================
# FIX 10: Staging/Enclave key separation & separated key-purge vs backup-expiry
# ===========================================================================


class _FakeKVSecret:
    def __init__(self, value: str):
        self.value = value


class _FakeKVClient:
    def __init__(self, secrets: dict[str, str]):
        self.secrets = dict(secrets)
        self.calls: list[str] = []

    def get_secret(self, name: str):
        self.calls.append(name)
        if name not in self.secrets:
            raise KeyError(name)
        return _FakeKVSecret(self.secrets[name])


def test_fix10_staging_and_enclave_keys_separated_in_local_and_keyvault(monkeypatch):
    # 1. Local dev without STAGING_FIELD_ENCRYPTION_KEY automatically derives a distinct staging key
    monkeypatch.delenv("STAGING_FIELD_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("STAGING_BLIND_INDEX_KEY", raising=False)
    reset_settings_cache()
    try:
        enclave_enc = FieldEncryptor.for_clinic(clinic_slug="oak-clinic")
        staging_enc = FieldEncryptor.for_staging(clinic_slug="oak-clinic")
        assert enclave_enc.key_scope == "enclave"
        assert staging_enc.key_scope == "staging"
        assert enclave_enc.key_fingerprint != staging_enc.key_fingerprint
        staging_enc.assert_distinct_key(enclave_enc)

        ct_stg = staging_enc.encrypt_str("staging-phi")
        assert staging_enc.decrypt_str(ct_stg) == "staging-phi"
        with pytest.raises(InvalidTag):
            enclave_enc.decrypt_str(ct_stg)

        ct_enc = enclave_enc.encrypt_str("enclave-phi")
        assert enclave_enc.decrypt_str(ct_enc) == "enclave-phi"
        with pytest.raises(InvalidTag):
            staging_enc.decrypt_str(ct_enc)

        # Settings refuses identical STAGING_FIELD_ENCRYPTION_KEY and FIELD_ENCRYPTION_KEY
        with pytest.raises(ValueError, match="STAGING_FIELD_ENCRYPTION_KEY must be distinct"):
            Settings(
                APP_ENV="local",
                FIELD_ENCRYPTION_KEY="same-key-material-32-bytes-test!",
                STAGING_FIELD_ENCRYPTION_KEY="same-key-material-32-bytes-test!",
            )
    finally:
        reset_settings_cache()

    # 2. AzureKeyVaultSecretProvider fetches staging-field-encryption-key separately & never falls back
    kv_client_missing = _FakeKVClient(
        {
            "clinic-maple-field-encryption-key": "enclave-maple-key-material-32-byt",
            "clinic-maple-blind-index-key": "enclave-maple-blind-key-material!",
        }
    )
    kv_missing = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-kv.vault.azure.net", client=kv_client_missing
    )
    with pytest.raises(SecretProviderError):
        FieldEncryptor.for_staging(clinic_slug="maple", secret_provider=kv_missing)

    kv_client = _FakeKVClient(
        {
            "clinic-maple-field-encryption-key": "enclave-maple-key-material-32-byt",
            "clinic-maple-blind-index-key": "enclave-maple-blind-key-material!",
            "clinic-maple-staging-field-encryption-key": "staging-maple-key-material-32-byt",
        }
    )
    kv = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-kv.vault.azure.net", client=kv_client, cache_ttl_seconds=300
    )
    kv_enclave = FieldEncryptor.for_clinic(clinic_slug="maple", secret_provider=kv)
    kv_staging = FieldEncryptor.for_staging(clinic_slug="maple", secret_provider=kv)
    kv_staging.assert_distinct_key(kv_enclave)

    # Invalidating staging keys ONLY clears staging secret cache, leaving enclave key cached
    calls_before = list(kv_client.calls)
    kv.invalidate_staging_keys(clinic_slug="maple")
    _ = FieldEncryptor.for_clinic(clinic_slug="maple", secret_provider=kv)
    assert kv_client.calls == calls_before  # enclave key served from cache (untouched!)
    _ = FieldEncryptor.for_staging(clinic_slug="maple", secret_provider=kv)
    assert kv_client.calls[-2:] == [
        "clinic-maple-staging-field-encryption-key",
        "clinic-maple-staging-blind-index-key",
    ]


def test_fix10_e2e_staging_key_purge_preserves_live_enclave_phi_and_warnings(
    clean_databases, tmp_path: Path, monkeypatch
):
    monkeypatch.setenv("STAGING_FIELD_ENCRYPTION_KEY", "staging-ephemeral-key-v1-32-bytes!!")
    reset_settings_cache()
    try:
        clinic_id, clin = _seed_user("p3-key-sep", "dr.p3.keysep@clinic.test")
        staging_store = LocalFSStorageBackend(str(tmp_path / "staging"))
        enclave_store = LocalFSStorageBackend(str(tmp_path / "enclave"))
        settings = get_settings()

        hin_val = "7744556677"
        phone_val = "647-555-0188"
        zip_bytes = _make_clean_cds_zip(
            patient_id="P3-KSEP-1",
            hin=hin_val,
            phone=phone_val,
            include_unmapped_warning=True,
        )

        with staging_conn() as sconn, enclave_conn() as econn:
            enclave_enc = FieldEncryptor.for_clinic_id(sconn, clinic_id)

            job = create_job(
                sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
                created_by=clin.id, actor_role=clin.role,
            )
            staging_enc = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job["id"])
            staging_enc.assert_distinct_key(enclave_enc)
            store_original_file(
                sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
                original_filename="ksep.zip", data=zip_bytes,
                uploaded_by=clin.id, actor_role=clin.role, storage=staging_store,
            )
            sconn.commit()

            recon = run_dry_run_pipeline(
                sconn, econn, job_id=job["id"], actor_id=clin.id, actor_role=clin.role, storage=staging_store
            )
            assert recon["parsed_patients"] == 1

            # Capture staging ciphertexts (simulating a staging DB backup taken before Stage 6)
            with sconn.cursor() as cur:
                cur.execute(
                    "SELECT encrypted_demographics, encrypted_raw_xml_path FROM public.migration_patients WHERE job_id = %s",
                    (str(job["id"]),),
                )
                pat_stg = cur.fetchone()
                cur.execute(
                    "SELECT encrypted_row_json FROM public.migration_records WHERE job_id = %s AND target_table = 'fhir_patients'",
                    (str(job["id"]),),
                )
                rec_stg = cur.fetchone()
                cur.execute(
                    "SELECT encrypted_raw_text FROM public.migration_warnings WHERE job_id = %s LIMIT 1",
                    (str(job["id"]),),
                )
                warn_stg = cur.fetchone()

            raw_xml_ct = staging_store.get_bytes(
                settings.staging_container, pat_stg["encrypted_raw_xml_path"]
            ).decode("ascii")

            # All staging-table & staging-blob ciphertexts are under the STAGING key, NOT enclave key
            assert staging_enc.decrypt_json(pat_stg["encrypted_demographics"])["health_card_number"] == hin_val
            assert staging_enc.decrypt_str(raw_xml_ct).startswith("<?xml")
            staged_pat_row = staging_enc.decrypt_json(rec_stg["encrypted_row_json"])
            assert staged_pat_row["health_card_number"].startswith(ENC_PREFIX)
            assert enclave_enc.decrypt_str(staged_pat_row["health_card_number"]) == hin_val
            assert enclave_enc.decrypt_str(staged_pat_row["phone"]) == phone_val
            stg_warn_plain = staging_enc.decrypt_str(warn_stg["encrypted_raw_text"])
            assert "CustomVendorNote" in stg_warn_plain

            for stg_ct in (
                pat_stg["encrypted_demographics"],
                rec_stg["encrypted_row_json"],
                warn_stg["encrypted_raw_text"],
                raw_xml_ct,
            ):
                with pytest.raises(InvalidTag):
                    enclave_enc.decrypt_str(stg_ct)

            # Preflight refuses if caller passes identical staging and enclave keys
            with sconn.cursor() as cur:
                cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job["id"]),))
            record_cutover_signoff(sconn, job_id=job["id"], user=clin, acknowledged_scope_limits=recon["scope_gaps"])
            sconn.commit()
            with pytest.raises(PreflightError, match="staging_and_enclave_keys_must_be_separate"):
                run_cutover_preflight(
                    sconn, econn, job_id=job["id"], encryptor=enclave_enc, staging_encryptor=enclave_enc
                )

            # Cutover writes live enclave data encrypted strictly under the ENCLAVE key
            execute_cutover(
                sconn, econn, job_id=job["id"], actor_id=clin.id, actor_role=clin.role,
                storage=staging_store, enclave_storage=enclave_store,
            )

            # Final acceptance -> Stage 6 wipe
            record_final_acceptance(sconn, job_id=job["id"], user=clin, notes="Verified")
            sconn.commit()
            execute_staging_wipe(
                sconn, econn, job_id=job["id"], actor_id=clin.id, actor_role=clin.role,
                storage=staging_store, enclave_storage=enclave_store, confirm_key_purged=True,
            )

            # Simulate purging/rotating the staging key after Stage 6 + restart (fresh provider cache):
            # the wiped job's staging key MUST fail closed durably, and any new/rotated staging key
            # cannot decrypt the old staging backup ciphertexts.
            monkeypatch.setenv("STAGING_FIELD_ENCRYPTION_KEY", "rotated-new-staging-key-v2-32-byt!")
            reset_settings_cache()
            reset_secret_provider_cache()
            with pytest.raises(SecretProviderError, match="staging_job_key_purged"):
                FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job["id"])
            new_staging_enc = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=uuid4())
            live_enclave_enc = FieldEncryptor.for_clinic_id(sconn, clinic_id)

            # Old staging backup ciphertexts are permanently undecryptable with new staging key OR enclave key
            with pytest.raises(InvalidTag):
                new_staging_enc.decrypt_str(pat_stg["encrypted_demographics"])
            with pytest.raises(InvalidTag):
                live_enclave_enc.decrypt_str(pat_stg["encrypted_demographics"])

            # Live enclave fhir_patients AND enclave.migration_warnings remain 100% decryptable under enclave key!
            with econn.cursor() as ecur:
                ecur.execute("SELECT health_card_number, phone FROM public.fhir_patients WHERE migration_job_id = %s", (str(job["id"]),))
                epat = ecur.fetchone()
                ecur.execute("SELECT encrypted_raw_text FROM public.migration_warnings WHERE migration_job_id = %s", (str(job["id"]),))
                ewarns = ecur.fetchall()

            assert live_enclave_enc.decrypt_str(epat["health_card_number"]) == hin_val
            assert live_enclave_enc.decrypt_str(epat["phone"]) == phone_val
            assert len(ewarns) >= 1
            decrypted_enclave_warns = [live_enclave_enc.decrypt_str(w["encrypted_raw_text"]) for w in ewarns]
            assert any("CustomVendorNote" in t for t in decrypted_enclave_warns)
            # And enclave warnings are NOT decryptable with the old staging key
            with pytest.raises(InvalidTag):
                staging_enc.decrypt_str(ewarns[0]["encrypted_raw_text"])
    finally:
        reset_settings_cache()
        reset_secret_provider_cache()


def test_fix10_single_wipe_cannot_certify_backup_retention_expired(clean_databases):
    clinic_id, clin = _seed_user("p3-wipe-sep", "dr.p3.wipesep@clinic.test")
    client, csrf = _login("dr.p3.wipesep@clinic.test")
    headers = {"X-CSRF-Token": csrf}

    # Drive job to 'accepted'
    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
        headers=headers,
    )
    job_id = r_job.json()["id"]
    clean_zip = _make_clean_cds_zip(patient_id="P3-WIPE-1", include_unmapped_warning=False)
    r_up = client.post(
        f"/api/jobs/{job_id}/upload",
        data={"file_role": "cds_zip"},
        files={"file": ("wipe.zip", clean_zip, "application/zip")},
        headers=headers,
    )
    assert r_up.status_code == 200
    r_dr = client.post(f"/api/jobs/{job_id}/dry-run", headers=headers)
    assert r_dr.status_code == 200
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (job_id,))
        sconn.commit()
    assert client.post(
        f"/api/jobs/{job_id}/cutover-signoff",
        json={"acknowledged_scope_limits": r_dr.json()["scope_gaps"]},
        headers=headers,
    ).status_code == 200
    assert client.post(f"/api/jobs/{job_id}/cutover", headers=headers).status_code == 200
    assert client.post(f"/api/jobs/{job_id}/final-acceptance", json={"notes": "ok"}, headers=headers).status_code == 200

    # Phase 1 wipe WITH confirm_key_purged=true MUST still record deletion_requested & backup_retention_expired=False
    r_wipe = client.post(f"/api/jobs/{job_id}/wipe?confirm_key_purged=true", headers=headers)
    assert r_wipe.status_code == 200, r_wipe.text
    wdata = r_wipe.json()
    assert wdata["status"] == "deletion_requested"
    assert wdata["destruction_confirmed"] is False
    assert wdata["key_purged"] is True
    assert wdata["backup_retention_expired"] is False
    assert wdata["staging_key_scope"] == f"staging:p3-wipe-sep:job:{job_id}"

    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT status, key_purged, key_purged_at, backup_retention_expired,
                       backup_retention_expired_at, confirmed_at, staging_key_scope, verification_json
                FROM public.migration_destruction_records
                WHERE job_id = %s
                """,
                (job_id,),
            )
            rec = cur.fetchone()
            assert rec["status"] == "deletion_requested"
            assert rec["key_purged"] is True
            assert rec["key_purged_at"] is not None
            assert rec["backup_retention_expired"] is False
            assert rec["backup_retention_expired_at"] is None
            assert rec["confirmed_at"] is None
            assert rec["staging_key_scope"] == f"staging:p3-wipe-sep:job:{job_id}"
            assert rec["verification_json"]["backup_retention_expired"] is False
            assert rec["verification_json"]["destruction_confirmed"] is False
            assert rec["verification_json"]["enclave_key_untouched"] is True

            # Audit log preserves separated confirmation booleans
            cur.execute(
                "SELECT details FROM public.audit_logs WHERE job_id = %s AND event_type = 'staging_wiped' ORDER BY id DESC LIMIT 1",
                (job_id,),
            )
            audit_wipe = cur.fetchone()["details"]
            assert audit_wipe["key_purged"] is True
            assert audit_wipe["backup_retention_expired"] is False
            assert audit_wipe["destruction_confirmed"] is False
            assert audit_wipe["staging_key_scope"] == f"staging:p3-wipe-sep:job:{job_id}"

    # Phase 2 without backup retention expiry MUST fail with 409 even though key_purged is already True
    r_block = client.post(
        f"/api/jobs/{job_id}/confirm-destruction",
        json={"confirm_key_purged": True, "confirm_backup_retention_expired": False},
        headers=headers,
    )
    assert r_block.status_code == 409

    # Phase 2 with confirm_backup_retention_expired=True transitions to destruction_confirmed
    r_conf = client.post(
        f"/api/jobs/{job_id}/confirm-destruction",
        json={"confirm_key_purged": False, "confirm_backup_retention_expired": True},
        headers=headers,
    )
    assert r_conf.status_code == 200, r_conf.text
    cdata = r_conf.json()
    assert cdata["status"] == "destruction_confirmed"
    assert cdata["destruction_confirmed"] is True
    assert cdata["key_purged"] is True
    assert cdata["backup_retention_expired"] is True
    assert cdata["confirmed_at"] is not None

    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT status, key_purged, backup_retention_expired, backup_retention_expired_at, confirmed_at
                FROM public.migration_destruction_records
                WHERE job_id = %s
                """,
                (job_id,),
            )
            rec2 = cur.fetchone()
            assert rec2["status"] == "destruction_confirmed"
            assert rec2["key_purged"] is True
            assert rec2["backup_retention_expired"] is True
            assert rec2["backup_retention_expired_at"] is not None
            assert rec2["confirmed_at"] is not None


# ===========================================================================
# FIX 11: CI workflow provisions ClamAV, least-privilege roles, Alembic, env vars
# ===========================================================================


def test_fix11_ci_workflow_valid_yaml_and_provisions_all_test_dependencies():
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    workflow = yaml.safe_load(ci_path.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict)
    test_job = workflow["jobs"]["test"]

    # Services: staging-db, enclave-db, azurite
    services = test_job["services"]
    assert {"staging-db", "enclave-db", "azurite"}.issubset(services.keys())

    steps = test_job["steps"]
    run_blocks = "\n".join(str(s.get("run", "")) for s in steps)

    # ClamAV container built from docker/clamav on port 3310 with zPING/PONG readiness check
    assert "docker/clamav" in run_blocks
    assert "3310:3310" in run_blocks
    assert "zPING" in run_blocks and "PONG" in run_blocks

    # Alembic upgrade head + least-privilege role init scripts
    assert "alembic upgrade head" in run_blocks
    assert "app/db/init/099_init_staging_roles.sh" in run_blocks
    assert "app/db/init/099_init_enclave_roles.sh" in run_blocks

    # Enclave schemas loaded & PHIPA copy hygiene check preserved
    assert "northstar_staging_chart_subset.sql" in run_blocks
    assert "required_enclave_overlay.sql" in run_blocks
    assert any(s.get("name") == "PHIPA copy hygiene check" for s in steps)
    assert ("phipa " + "compliant") in run_blocks.lower()

    # Pytest step has required env vars
    pytest_steps = [s for s in steps if "pytest" in str(s.get("run", ""))]
    assert len(pytest_steps) == 1
    pytest_env = pytest_steps[0]["env"]
    assert pytest_env["APP_ENV"] == "local"
    assert "5433/migration_staging" in pytest_env["STAGING_DATABASE_URL"]
    assert "5434/clinic_enclave" in pytest_env["ENCLAVE_DATABASE_URL"]
    assert pytest_env["STORAGE_BACKEND"] == "azure"
    assert pytest_env["CLAMAV_HOST"] == "127.0.0.1"
    assert str(pytest_env["CLAMAV_PORT"]) == "3310"
