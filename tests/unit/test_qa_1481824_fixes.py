"""Regression tests for QA items from commit 1481824 (Medium 1-4 + Low 1-3).

All tests use strictly synthetic data (zero real PHI) and fake/injected Azure Key Vault clients.
"""

from __future__ import annotations

import base64
import io
import threading
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.core.attachments import resolve_companion_file
from app.core.auth import AuthenticatedUser, hash_password
from app.core.cutover_writer import run_cutover_preflight
from app.core.encryption import FieldEncryptor
from app.core.jobs import create_job
from app.core.pipeline import run_dry_run_pipeline
from app.core.secrets import (
    AzureKeyVaultSecretProvider,
    LocalEnvSecretProvider,
    SecretProviderError,
)
from app.core.upload import LocalFSStorageBackend, store_original_file
from app.core.validator import record_cutover_signoff
from app.db.session import enclave_conn, staging_conn

SYNTHETIC_PDF = b"%PDF-1.4\n% Synthetic QA 1481824 Fixture\n1 0 obj <<>> endobj\ntrailer <<>>\n%%EOF\n"
SYNTHETIC_PDF_ALT = b"%PDF-1.4\n% Synthetic Alt PDF Fixture\n1 0 obj <<>> endobj\ntrailer <<>>\n%%EOF\n"


class _NotFoundError(Exception):
    status_code = 404


class _ThreadSafeFakeKVClient:
    """Thread-safe fake Azure Key Vault SecretClient with optional artificial delay on set_secret."""

    def __init__(
        self,
        initial: dict[str, str] | None = None,
        *,
        set_delay_seconds: float = 0.0,
    ) -> None:
        self._lock = threading.Lock()
        self.active: dict[str, str] = dict(initial or {})
        self.soft_deleted: dict[str, str] = {}
        self.set_calls: list[str] = []
        self.get_calls: list[str] = []
        self._set_delay = set_delay_seconds

    def get_secret(self, name: str):
        with self._lock:
            self.get_calls.append(name)
            if name not in self.active:
                raise _NotFoundError(name)
            return SimpleNamespace(value=self.active[name])

    def set_secret(self, name: str, value: str):
        if self._set_delay > 0:
            time.sleep(self._set_delay)
        with self._lock:
            self.set_calls.append(name)
            self.active[name] = value
            return SimpleNamespace(value=value)

    def get_deleted_secret(self, name: str):
        with self._lock:
            if name not in self.soft_deleted:
                raise _NotFoundError(name)
            return SimpleNamespace(name=name)


def _make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _seed_clinician(slug: str, email: str) -> tuple[str, AuthenticatedUser]:
    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO public.migration_clinics (slug, name, enclave_identifier)
                VALUES (%s, %s, %s) RETURNING id
                """,
                (slug, f"Synthetic QA1481824 Clinic {slug}", f"enclave-{slug}"),
            )
            clinic_id = str(cur.fetchone()["id"])
            cur.execute(
                """
                INSERT INTO public.migration_users (clinic_id, email, full_name, role, password_hash)
                VALUES (%s, %s, %s, 'clinic_clinician', %s)
                RETURNING id, clinic_id, email, full_name, role
                """,
                (clinic_id, email, f"Dr. {slug}", hash_password("TestPass123!")),
            )
            u = cur.fetchone()
        conn.commit()
    return clinic_id, AuthenticatedUser(
        id=u["id"],
        clinic_id=u["clinic_id"],
        email=u["email"],
        full_name=u["full_name"],
        role=u["role"],
    )


def _patient_xml(
    *,
    vendor_id: str,
    first: str,
    last: str,
    hin: str,
    dob: str = "1984-06-15",
    gender: str = "F",
    body_xml: str = "",
) -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{vendor_id}</UniqueVendorIdSequence>
      <Names>
        <cdsd:LegalName>
          <cdsd:FirstName>{first}</cdsd:FirstName>
          <cdsd:LastName>{last}</cdsd:LastName>
        </cdsd:LegalName>
      </Names>
      <DateOfBirth>{dob}</DateOfBirth>
      <Gender>{gender}</Gender>
      <HealthCard>
        <cdsd:Number>{hin}</cdsd:Number>
        <cdsd:ProvinceCode>ON</cdsd:ProvinceCode>
      </HealthCard>
    </Demographics>
    {body_xml}
  </PatientRecord>
</OmdCds>""".encode("utf-8")


# ===========================================================================
# Medium 1: Explicit cross-patient relative paths blocked; own & shared allowed
# ===========================================================================


def test_medium1_explicit_cross_patient_relative_paths_blocked_and_legitimate_paths_allowed():
    members = [
        "Export/a.xml",
        "Export/b.xml",
        "Export/Doe_Jane/lab.pdf",
        "Export/1002/lab.pdf",
        "Export/PAT-002/lab.pdf",
        "Doe_Jane/root_lab.pdf",
        "1002/root_lab.pdf",
        "PAT-002/root_lab.pdf",
        "Export/PAT-001/own_report.pdf",
        "Export/PAT-001/sub/nested_own.pdf",
        "Export/attachments/consent.pdf",
        "Export/shared/intake_form.pdf",
        "documents/clinic_brochure.pdf",
        "Export/attachments/Doe_Jane/nested_leak.pdf",
    ]
    idx = {m.lower(): m for m in members}

    # Explicit cross-patient relative paths MUST return None (fail closed)
    assert resolve_companion_file("Doe_Jane/lab.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("1002/lab.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("PAT-002/lab.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("Export/Doe_Jane/lab.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("Export/1002/lab.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("Export/PAT-002/lab.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("Doe_Jane/root_lab.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("1002/root_lab.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("PAT-002/root_lab.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a") is None
    assert (
        resolve_companion_file(
            "attachments/Doe_Jane/nested_leak.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a"
        )
        is None
    )

    # Legitimate own-folder and own-subfolder explicit paths MUST still resolve
    assert (
        resolve_companion_file("PAT-001/own_report.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a")
        == "Export/PAT-001/own_report.pdf"
    )
    assert (
        resolve_companion_file("PAT-001/sub/nested_own.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a")
        == "Export/PAT-001/sub/nested_own.pdf"
    )
    assert (
        resolve_companion_file("sub/nested_own.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a")
        == "Export/PAT-001/sub/nested_own.pdf"
    )

    # Legitimate shared-asset-folder explicit paths MUST still resolve
    assert (
        resolve_companion_file("attachments/consent.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a")
        == "Export/attachments/consent.pdf"
    )
    assert (
        resolve_companion_file("shared/intake_form.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a")
        == "Export/shared/intake_form.pdf"
    )
    assert (
        resolve_companion_file("documents/clinic_brochure.pdf", idx, patient_id="PAT-001", source_dir="Export", source_stem="a")
        == "documents/clinic_brochure.pdf"
    )


def test_medium1_pipeline_refuses_explicit_cross_patient_paths(clean_databases, tmp_path: Path):
    clinic_id, clinician = _seed_clinician("qa148-m1", "dr.qa148.m1@clinic.test")
    storage = LocalFSStorageBackend(str(tmp_path))

    xml_a = _patient_xml(
        vendor_id="PAT-001",
        first="Alice",
        last="Alpha",
        hin="7300000001",
        body_xml="""
        <Reports>
          <ReportID>R-LEAK-NAME</ReportID>
          <Class>Lab</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>Doe_Jane/lab.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-03-01</cdsd:FullDate></EventDateTime>
        </Reports>
        <Reports>
          <ReportID>R-LEAK-NUM</ReportID>
          <Class>Lab</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>1002/lab.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-03-02</cdsd:FullDate></EventDateTime>
        </Reports>
        <Reports>
          <ReportID>R-LEAK-ID</ReportID>
          <Class>Lab</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>PAT-002/lab.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-03-03</cdsd:FullDate></EventDateTime>
        </Reports>
        <Reports>
          <ReportID>R-OWN-OK</ReportID>
          <Class>Lab</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>PAT-001/own.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-03-04</cdsd:FullDate></EventDateTime>
        </Reports>
        """,
    )
    xml_b = _patient_xml(
        vendor_id="PAT-002",
        first="Jane",
        last="Doe",
        hin="7300000002",
    )
    z_bytes = _make_zip(
        {
            "Export/a.xml": xml_a,
            "Export/b.xml": xml_b,
            "Export/Doe_Jane/lab.pdf": SYNTHETIC_PDF,
            "Export/1002/lab.pdf": SYNTHETIC_PDF,
            "Export/PAT-002/lab.pdf": SYNTHETIC_PDF,
            "Export/PAT-001/own.pdf": SYNTHETIC_PDF_ALT,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="m1_explicit_paths.zip", data=z_bytes,
            uploaded_by=clinician.id, actor_role=clinician.role, storage=storage,
        )
        sconn.commit()
        run_dry_run_pipeline(
            sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role, storage=storage
        )

        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT r.source_record_key, r.blob_staging_path
                FROM public.migration_records r
                JOIN public.migration_patients p ON p.id = r.patient_staging_id
                WHERE r.job_id = %s AND p.source_patient_key = 'PAT-001' AND r.target_table = 'fhir_documents'
                """,
                (str(job["id"]),),
            )
            docs = {row["source_record_key"]: row["blob_staging_path"] for row in cur.fetchall()}

        assert docs["document:PAT-001:R-LEAK-NAME"] is None
        assert docs["document:PAT-001:R-LEAK-NUM"] is None
        assert docs["document:PAT-001:R-LEAK-ID"] is None
        assert docs["document:PAT-001:R-OWN-OK"] is not None


# ===========================================================================
# Medium 2 + Low 3: Symmetric shared companion rejection & clinic chart PDF collision
# ===========================================================================


def test_medium2_shared_companion_symmetric_rejection_neither_patient_keeps_file(clean_databases, tmp_path: Path):
    clinic_id, clinician = _seed_clinician("qa148-m2", "dr.qa148.m2@clinic.test")
    storage = LocalFSStorageBackend(str(tmp_path))

    xml_1 = _patient_xml(
        vendor_id="SYM-1",
        first="First",
        last="Patient",
        hin="7310000001",
        body_xml="""
        <Reports>
          <ReportID>R1</ReportID>
          <Class>Consult</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>attachments/shared_report.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-03-10</cdsd:FullDate></EventDateTime>
        </Reports>
        """,
    )
    xml_2 = _patient_xml(
        vendor_id="SYM-2",
        first="Second",
        last="Patient",
        hin="7310000002",
        body_xml="""
        <Reports>
          <ReportID>R2</ReportID>
          <Class>Consult</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>attachments/shared_report.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-03-11</cdsd:FullDate></EventDateTime>
        </Reports>
        """,
    )
    z_bytes = _make_zip(
        {
            "Export/p1.xml": xml_1,
            "Export/p2.xml": xml_2,
            "Export/attachments/shared_report.pdf": SYNTHETIC_PDF,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="m2_sym.zip", data=z_bytes,
            uploaded_by=clinician.id, actor_role=clinician.role, storage=storage,
        )
        sconn.commit()
        report = run_dry_run_pipeline(
            sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role, storage=storage
        )
        assert report["warning_counts"].get("shared_companion_multiple_patients") == 2

        stg_enc = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job["id"])
        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT p.source_patient_key, r.blob_staging_path, r.encrypted_row_json
                FROM public.migration_records r
                JOIN public.migration_patients p ON p.id = r.patient_staging_id
                WHERE r.job_id = %s AND r.target_table = 'fhir_documents' AND r.source_record_key LIKE 'document:%%'
                """,
                (str(job["id"]),),
            )
            doc_rows = cur.fetchall()
            cur.execute(
                """
                SELECT p.source_patient_key, w.severity
                FROM public.migration_warnings w
                JOIN public.migration_patients p ON p.id = w.patient_staging_id
                WHERE w.job_id = %s AND w.warning_code = 'shared_companion_multiple_patients'
                """,
                (str(job["id"]),),
            )
            warns = cur.fetchall()

        assert len(doc_rows) == 2
        for row in doc_rows:
            assert row["blob_staging_path"] is None
            decrypted = stg_enc.decrypt_json(row["encrypted_row_json"])
            assert decrypted["content_url"] is None
            assert decrypted["fhir_resource"].get("missingCompanionAttachment") is True
            assert decrypted["fhir_resource"].get("sharedCompanionConflict") is True

        assert {w["source_patient_key"] for w in warns} == {"SYM-1", "SYM-2"}
        assert all(w["severity"] == "blocking" for w in warns)


def test_low3_clinic_chart_pdf_collision_flags_both_patients(clean_databases, tmp_path: Path):
    clinic_id, clinician = _seed_clinician("qa148-low3", "dr.qa148.low3@clinic.test")
    storage = LocalFSStorageBackend(str(tmp_path))

    # Patient A has clinic chart PDF `CHART-A_chart.pdf` in shared Export/ root.
    # Patient B ALSO references `CHART-A_chart.pdf` in <Reports>.
    # Neither patient may silently keep it; BOTH must get blocking shared_companion_multiple_patients warnings.
    xml_a = _patient_xml(
        vendor_id="CHART-A",
        first="Alice",
        last="ChartOwner",
        hin="7320000001",
    )
    xml_b = _patient_xml(
        vendor_id="CHART-B",
        first="Bob",
        last="ChartCollider",
        hin="7320000002",
        body_xml="""
        <Reports>
          <ReportID>R-COLLIDE</ReportID>
          <Class>Summary</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>CHART-A_chart.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-03-15</cdsd:FullDate></EventDateTime>
        </Reports>
        """,
    )
    z_bytes = _make_zip(
        {
            "Export/a.xml": xml_a,
            "Export/b.xml": xml_b,
            "Export/CHART-A_chart.pdf": SYNTHETIC_PDF,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="low3_chart_collision.zip", data=z_bytes,
            uploaded_by=clinician.id, actor_role=clinician.role, storage=storage,
        )
        sconn.commit()
        report = run_dry_run_pipeline(
            sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role, storage=storage
        )
        assert report["warning_counts"].get("shared_companion_multiple_patients") == 2

        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT source_patient_key, archive_source
                FROM public.migration_patients
                WHERE job_id = %s
                """,
                (str(job["id"]),),
            )
            archive_sources = {r["source_patient_key"]: r["archive_source"] for r in cur.fetchall()}
            cur.execute(
                """
                SELECT p.source_patient_key, r.blob_staging_path
                FROM public.migration_records r
                JOIN public.migration_patients p ON p.id = r.patient_staging_id
                WHERE r.job_id = %s AND r.target_table = 'fhir_documents' AND r.source_record_key LIKE 'document:%%'
                """,
                (str(job["id"]),),
            )
            doc_rows = cur.fetchall()
            cur.execute(
                """
                SELECT p.source_patient_key, w.severity
                FROM public.migration_warnings w
                JOIN public.migration_patients p ON p.id = w.patient_staging_id
                WHERE w.job_id = %s AND w.warning_code = 'shared_companion_multiple_patients'
                """,
                (str(job["id"]),),
            )
            warns = cur.fetchall()

        # Patient A fell back to generated archive (did not silently keep the colliding PDF)
        assert archive_sources["CHART-A"] == "generated"
        assert archive_sources["CHART-B"] == "generated"
        # Patient B did not attach the colliding PDF
        assert len(doc_rows) == 1
        assert doc_rows[0]["source_patient_key"] == "CHART-B"
        assert doc_rows[0]["blob_staging_path"] is None
        # Both patients received blocking warnings
        assert {w["source_patient_key"] for w in warns} == {"CHART-A", "CHART-B"}
        assert all(w["severity"] == "blocking" for w in warns)


# ===========================================================================
# Medium 3 + Low 1: Purged Azure per-job key restart gap & local create_if_missing=False
# ===========================================================================


@pytest.mark.parametrize("purge_mode", ["destruction_record", "wiped_status"])
@pytest.mark.parametrize("allow_legacy_fallback", [False, True])
def test_medium3_purged_azure_job_key_fails_closed_after_restart_without_calling_set_secret(
    clean_databases, purge_mode: str, allow_legacy_fallback: bool
):
    clinic_id, clinician = _seed_clinician(
        f"qa148-m3-{purge_mode[:4]}-{int(allow_legacy_fallback)}",
        f"dr.qa148.m3.{purge_mode[:4]}.{int(allow_legacy_fallback)}@clinic.test",
    )
    enclave_enc = base64.b64encode(b"E" * 32).decode("ascii")
    enclave_blind = base64.b64encode(b"B" * 32).decode("ascii")
    legacy_enc = base64.b64encode(b"L" * 32).decode("ascii")
    legacy_blind = base64.b64encode(b"M" * 32).decode("ascii")

    with staging_conn() as sconn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        job_id = str(job["id"])
        with sconn.cursor() as cur:
            if purge_mode == "destruction_record":
                cur.execute(
                    """
                    INSERT INTO public.migration_destruction_records (
                        job_id, clinic_id, requested_by, status, key_purged, key_purge_verified
                    ) VALUES (%s, %s, %s, 'deletion_requested', true, true)
                    """,
                    (job_id, clinic_id, clinician.id),
                )
            else:
                cur.execute(
                    "UPDATE public.migration_jobs SET status = 'wiped' WHERE id = %s",
                    (job_id,),
                )
        sconn.commit()

        # Fresh provider instance (simulating post-restart / another process with empty _purged_secrets)
        slug = f"qa148-m3-{purge_mode[:4]}-{int(allow_legacy_fallback)}"
        fake_client = _ThreadSafeFakeKVClient(
            {
                f"clinic-{slug}-field-encryption-key": enclave_enc,
                f"clinic-{slug}-blind-index-key": enclave_blind,
                f"clinic-{slug}-staging-field-encryption-key": legacy_enc,
                f"clinic-{slug}-staging-blind-index-key": legacy_blind,
            }
        )
        fresh_kv = AzureKeyVaultSecretProvider(
            vault_url="https://northstar-qa148.vault.azure.net",
            client=fake_client,
            cache_ttl_seconds=300,
        )

        with pytest.raises(SecretProviderError, match="staging_job_key_purged"):
            FieldEncryptor.for_staging(
                clinic_slug=slug,
                job_id=job_id,
                secret_provider=fresh_kv,
                allow_legacy_fallback=allow_legacy_fallback,
                conn=sconn,
            )

        # Fake Key Vault client's set_secret MUST NOT have been called!
        assert fake_client.set_calls == []


def test_low1_local_provider_respects_create_if_missing_false():
    local_prov = LocalEnvSecretProvider()
    job_id = str(uuid4())

    # Not yet in active cache -> create_if_missing=False MUST fail with staging_job_key_not_found:
    with pytest.raises(SecretProviderError, match="^staging_job_key_not_found:"):
        local_prov.get_staging_encryption_keys(
            clinic_slug="maple", job_id=job_id, create_if_missing=False
        )

    # Once created, create_if_missing=False returns the cached key pair
    created = local_prov.get_staging_encryption_keys(
        clinic_slug="maple", job_id=job_id, create_if_missing=True
    )
    assert (
        local_prov.get_staging_encryption_keys(
            clinic_slug="maple", job_id=job_id, create_if_missing=False
        )
        == created
    )

    # Once purged, purged check runs first and raises staging_job_key_purged: even with create_if_missing=False
    local_prov.delete_and_purge_staging_key(clinic_slug="maple", job_id=job_id)
    with pytest.raises(SecretProviderError, match="^staging_job_key_purged:"):
        local_prov.get_staging_encryption_keys(
            clinic_slug="maple", job_id=job_id, create_if_missing=False
        )


# ===========================================================================
# Medium 4 + Low 2: Concurrent Azure key creation serialization & read-only preflight
# ===========================================================================


def test_medium4_concurrent_azure_job_key_creation_serializes_and_converges():
    enclave_enc = base64.b64encode(b"E" * 32).decode("ascii")
    enclave_blind = base64.b64encode(b"B" * 32).decode("ascii")
    shared_client = _ThreadSafeFakeKVClient(
        {
            "clinic-maple-field-encryption-key": enclave_enc,
            "clinic-maple-blind-index-key": enclave_blind,
        },
        set_delay_seconds=0.05,
    )
    # Two separate provider instances sharing the same backing Key Vault
    kv_a = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-race.vault.azure.net",
        client=shared_client,
        cache_ttl_seconds=0,
    )
    kv_b = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-race.vault.azure.net",
        client=shared_client,
        cache_ttl_seconds=0,
    )

    job_id = str(uuid4())
    num_threads = 6
    barrier = threading.Barrier(num_threads)
    results: list[tuple[str, str]] = []
    errors: list[Exception] = []
    res_lock = threading.Lock()

    def _worker(idx: int) -> None:
        prov = kv_a if idx % 2 == 0 else kv_b
        try:
            barrier.wait(timeout=5.0)
            keys = prov.get_staging_encryption_keys(clinic_slug="maple", job_id=job_id)
            with res_lock:
                results.append(keys)
        except Exception as exc:
            with res_lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(num_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    assert not errors
    assert len(results) == num_threads
    # All threads across both provider instances MUST converge on the exact same key pair
    assert len(set(results)) == 1
    # set_secret MUST be called exactly ONCE per secret (enc + blind = 2 total)
    assert len(shared_client.set_calls) == 2
    assert len(set(shared_client.set_calls)) == 2


def test_low2_cutover_preflight_is_read_only_and_never_calls_set_secret(
    clean_databases, tmp_path: Path, monkeypatch
):
    slug = "qa148-low2"
    clinic_id, clinician = _seed_clinician(slug, "dr.qa148.low2@clinic.test")
    storage = LocalFSStorageBackend(str(tmp_path))

    enclave_enc = base64.b64encode(b"E" * 32).decode("ascii")
    enclave_blind = base64.b64encode(b"B" * 32).decode("ascii")
    legacy_enc = base64.b64encode(b"L" * 32).decode("ascii")
    legacy_blind = base64.b64encode(b"M" * 32).decode("ascii")

    # Fake Azure KV has enclave keys + legacy clinic-level staging keys, but NO per-job key yet
    fake_client = _ThreadSafeFakeKVClient(
        {
            f"clinic-{slug}-field-encryption-key": enclave_enc,
            f"clinic-{slug}-blind-index-key": enclave_blind,
            f"clinic-{slug}-staging-field-encryption-key": legacy_enc,
            f"clinic-{slug}-staging-blind-index-key": legacy_blind,
        }
    )
    kv = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-low2.vault.azure.net",
        client=fake_client,
        cache_ttl_seconds=300,
    )

    xml_p = _patient_xml(vendor_id="LOW2-P1", first="Pat", last="Legacy", hin="7330000001")
    z_bytes = _make_zip({"Export/p1.xml": xml_p})

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="ps_suite", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="low2.zip", data=z_bytes,
            uploaded_by=clinician.id, actor_role=clinician.role, storage=storage,
        )
        sconn.commit()

        # Stage the job using the legacy clinic-level staging key (simulating a pre-per-job staged job)
        legacy_stg_enc = FieldEncryptor(key_material=legacy_enc, blind_key_material=legacy_blind, key_scope="staging")
        enclave_enc_obj = FieldEncryptor(key_material=enclave_enc, blind_key_material=enclave_blind, key_scope="enclave")
        recon = run_dry_run_pipeline(
            sconn,
            econn,
            job_id=job["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=storage,
            encryptor=enclave_enc_obj,
            staging_encryptor=legacy_stg_enc,
        )
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job["id"]),))
        record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"])
        sconn.commit()

        # Patch get_secret_provider so run_cutover_preflight resolves staging encryptor via fake Azure KV
        monkeypatch.setattr("app.core.secrets.get_secret_provider", lambda: kv)
        res = run_cutover_preflight(
            sconn,
            econn,
            job_id=job["id"],
            encryptor=enclave_enc_obj,
        )
        assert res["ok"] is True
        # Preflight MUST NOT create any Key Vault secret as a side effect
        assert fake_client.set_calls == []


# ===========================================================================
# Part B: Branded UI static assets, self-hosted Figtree, and copy hygiene
# ===========================================================================


def test_part_b_branded_ui_static_assets_and_copy_hygiene(clean_databases):
    from fastapi.testclient import TestClient

    from app.main import app

    client = TestClient(app)

    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.text
    assert "/static/styles.css" in body
    assert "/static/brand/NorthstarMedical_Lockup-Horizontal_For-Light-Backgrounds.svg" in body
    assert "Built to PHIPA requirements" in body
    assert ("PHIPA " + "compliant") not in body.lower()
    assert "Lighting the path" not in body
    assert "Sault-based" not in body
    assert "fonts.googleapis.com" not in body

    for static_path in (
        "/static/styles.css",
        "/static/brand/NorthstarMedical_Lockup-Horizontal_For-Light-Backgrounds.svg",
        "/static/brand/NorthstarMedical_Mark_For-Light-Backgrounds.svg",
        "/static/fonts/Figtree-Regular.ttf",
        "/static/fonts/Figtree-Medium.ttf",
        "/static/fonts/Figtree-SemiBold.ttf",
        "/static/fonts/Figtree-Bold.ttf",
    ):
        s_resp = client.get(static_path)
        assert s_resp.status_code == 200, f"Expected 200 for {static_path}"

