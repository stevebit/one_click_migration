"""Regression tests for the 7 confirmed QA findings (B1/M3, B2, M1, M2, MED-3, M4, M5).

All fixtures use strictly synthetic data (zero real PHI) and fake/injected Key Vault clients.
"""

from __future__ import annotations

import base64
import io
import zipfile
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4
from zoneinfo import ZoneInfo

import pytest
from cryptography.exceptions import InvalidTag
from PIL import Image

from app.config import reset_settings_cache
from app.core.attachments import normalize_attachment_path, resolve_companion_file
from app.core.auth import AuthenticatedUser, hash_password
from app.core.cds_parser import ParsedPatientChart, parse_cds_patient_xml
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import map_patient_chart
from app.core.jobs import create_job
from app.core.normalizer import normalize_vital_to_si
from app.core.pipeline import run_dry_run_pipeline
from app.core.secrets import (
    AzureKeyVaultSecretProvider,
    LocalEnvSecretProvider,
    SecretProviderError,
    reset_secret_provider_cache,
)
from app.core.upload import LocalFSStorageBackend, store_original_file
from app.db.session import enclave_conn, staging_conn

TORONTO_TZ = ZoneInfo("America/Toronto")
SYNTHETIC_PDF = b"%PDF-1.4\n% Synthetic QA Fixture PDF\n1 0 obj <<>> endobj\ntrailer <<>>\n%%EOF\n"


class _NotFoundError(Exception):
    status_code = 404


class _ForbiddenError(Exception):
    status_code = 403


class _FakeFullKVClient:
    """In-memory fake Azure Key Vault SecretClient supporting get/set/delete/purge/get_deleted."""

    def __init__(
        self,
        initial: dict[str, str] | None = None,
        *,
        soft_deleted: set[str] | None = None,
        fail_with: dict[str, Exception] | None = None,
        concurrent_override: dict[str, str] | None = None,
    ) -> None:
        self.active: dict[str, str] = dict(initial or {})
        self.soft_deleted: dict[str, str] = {k: "deleted-val" for k in (soft_deleted or set())}
        self.fail_with: dict[str, Exception] = dict(fail_with or {})
        self.concurrent_override: dict[str, str] = dict(concurrent_override or {})
        self.set_calls: list[str] = []
        self.get_calls: list[str] = []

    def get_secret(self, name: str):
        self.get_calls.append(name)
        if name in self.fail_with:
            raise self.fail_with[name]
        if name not in self.active:
            raise _NotFoundError(name)
        return SimpleNamespace(value=self.active[name])

    def set_secret(self, name: str, value: str):
        self.set_calls.append(name)
        if name in self.fail_with:
            raise self.fail_with[name]
        if name in self.soft_deleted:
            raise RuntimeError(f"Secret '{name}' is currently in a deleted but recoverable state")
        # Simulate another concurrent creator winning the write if configured
        stored = self.concurrent_override.get(name, value)
        self.active[name] = stored
        return SimpleNamespace(value=stored)

    def get_deleted_secret(self, name: str):
        if name in self.fail_with:
            raise self.fail_with[name]
        if name not in self.soft_deleted:
            raise _NotFoundError(name)
        return SimpleNamespace(name=name)

    def begin_delete_secret(self, name: str):
        if name in self.fail_with:
            raise self.fail_with[name]
        if name not in self.active:
            raise _NotFoundError(name)
        self.soft_deleted[name] = self.active.pop(name)
        return SimpleNamespace(wait=lambda: None)

    def purge_deleted_secret(self, name: str):
        if name in self.fail_with:
            raise self.fail_with[name]
        if name not in self.soft_deleted:
            raise _NotFoundError(name)
        self.soft_deleted.pop(name, None)


def _make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_synthetic_tiff() -> bytes:
    img = Image.new("RGB", (16, 16), color=(240, 240, 240))
    buf = io.BytesIO()
    img.save(buf, format="TIFF")
    return buf.getvalue()


def _seed_clinician(slug: str, email: str) -> tuple[str, AuthenticatedUser]:
    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO public.migration_clinics (slug, name, enclave_identifier)
                VALUES (%s, %s, %s) RETURNING id
                """,
                (slug, f"Synthetic QA7 Clinic {slug}", f"enclave-{slug}"),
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
        id=str(u["id"]),
        clinic_id=str(u["clinic_id"]),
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
    dob: str = "1982-05-10",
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
# 1. B1 / M3: Azure per-job staging keys auto-creation, convergence, fail-closed, purge
# ===========================================================================


def test_b1_m3_azure_per_job_staging_keys_create_retrieve_isolate_and_purge():
    enclave_enc = base64.b64encode(b"E" * 32).decode("ascii")
    enclave_blind = base64.b64encode(b"B" * 32).decode("ascii")
    client = _FakeFullKVClient(
        {
            "clinic-maple-field-encryption-key": enclave_enc,
            "clinic-maple-blind-index-key": enclave_blind,
        }
    )
    kv = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-qa7.vault.azure.net",
        client=client,
        cache_ttl_seconds=300,
    )

    job_a = str(uuid4())
    job_b = str(uuid4())

    # 1. First use creates both per-job secrets as 32-byte random base64 keys distinct from enclave key
    enc_a1, blind_a1 = kv.get_staging_encryption_keys(clinic_slug="maple", job_id=job_a)
    assert len(base64.b64decode(enc_a1)) == 32
    assert len(base64.b64decode(blind_a1)) == 32
    assert enc_a1 != enclave_enc
    assert blind_a1 != enclave_blind
    assert len(client.set_calls) == 2

    # 2. Later calls (even after cache invalidation) retrieve the exact same keys without re-creating
    kv.invalidate_staging_keys(clinic_slug="maple", job_id=job_a)
    enc_a2, blind_a2 = kv.get_staging_encryption_keys(clinic_slug="maple", job_id=job_a)
    assert (enc_a2, blind_a2) == (enc_a1, blind_a1)
    assert len(client.set_calls) == 2

    # 3. Different job gets distinct keys
    enc_b, blind_b = kv.get_staging_encryption_keys(clinic_slug="maple", job_id=job_b)
    assert enc_b != enc_a1
    assert blind_b != blind_a1

    # 4. Purge job A covers every created secret and verify_staging_key_purged confirms complete removal
    purge_res = kv.delete_and_purge_staging_key(clinic_slug="maple", job_id=job_a)
    assert purge_res["requested"] is True
    assert len(purge_res["secret_names"]) == 2
    verified, err = kv.verify_staging_key_purged(clinic_slug="maple", job_id=job_a)
    assert verified is True
    assert err is None

    # 5. Purged job A fails closed on subsequent lookup (never silently regenerates)
    with pytest.raises(SecretProviderError, match="staging_job_key_purged"):
        kv.get_staging_encryption_keys(clinic_slug="maple", job_id=job_a)

    # 6. Job B and live enclave keys are untouched
    assert kv.get_staging_encryption_keys(clinic_slug="maple", job_id=job_b) == (enc_b, blind_b)
    assert kv.get_clinic_encryption_keys(clinic_slug="maple") == (enclave_enc, enclave_blind)


def test_b1_m3_azure_per_job_keys_fail_closed_on_non404_soft_deleted_and_converge_on_reread():
    job_soft = "job-soft-del-1"
    job_err = "job-err-403"
    job_race = "job-race-1"
    winner_enc = base64.b64encode(b"W" * 32).decode("ascii")
    winner_blind = base64.b64encode(b"X" * 32).decode("ascii")

    client = _FakeFullKVClient(
        soft_deleted={f"clinic-maple-staging-job-{job_soft}-field-encryption-key"},
        fail_with={f"clinic-maple-staging-job-{job_err}-field-encryption-key": _ForbiddenError("403")},
        concurrent_override={
            f"clinic-maple-staging-job-{job_race}-field-encryption-key": winner_enc,
            f"clinic-maple-staging-job-{job_race}-blind-index-key": winner_blind,
        },
    )
    kv = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-qa7.vault.azure.net",
        client=client,
        cache_ttl_seconds=0,
    )

    # Soft-deleted secret fails closed without calling set_secret
    with pytest.raises(SecretProviderError, match="staging_job_key_soft_deleted"):
        kv.get_staging_encryption_keys(clinic_slug="maple", job_id=job_soft)
    assert f"clinic-maple-staging-job-{job_soft}-field-encryption-key" not in client.set_calls

    # Non-404 error fails closed without calling set_secret
    with pytest.raises(SecretProviderError, match="_ForbiddenError"):
        kv.get_staging_encryption_keys(clinic_slug="maple", job_id=job_err)
    assert f"clinic-maple-staging-job-{job_err}-field-encryption-key" not in client.set_calls

    # Concurrent creator convergence via re-read
    enc_r, blind_r = kv.get_staging_encryption_keys(clinic_slug="maple", job_id=job_race)
    assert enc_r == winner_enc
    assert blind_r == winner_blind

    # job_id=None preserves existing fail-closed behavior (never auto-creates clinic-level secret)
    with pytest.raises(SecretProviderError):
        kv.get_staging_encryption_keys(clinic_slug="maple", job_id=None)
    assert "clinic-maple-staging-field-encryption-key" not in client.set_calls


# ===========================================================================
# 2. B2: Leading ../ path traversal preservation in normalize_attachment_path
# ===========================================================================


def test_b2_normalize_attachment_path_preserves_parent_traversal_and_blocks_escape():
    assert normalize_attachment_path("../Doe_Jane/lab.pdf") == "../Doe_Jane/lab.pdf"
    assert normalize_attachment_path("./../foo.pdf") == "../foo.pdf"
    assert normalize_attachment_path("..\\Doe_Jane\\lab.pdf") == "../Doe_Jane/lab.pdf"
    assert normalize_attachment_path("/abs/path.pdf") == "abs/path.pdf"
    assert normalize_attachment_path("./a/b.pdf") == "a/b.pdf"
    assert normalize_attachment_path(".") == "."

    members = [
        "Export/a.xml",
        "Export/b.xml",
        "Doe_Jane/lab.pdf",
        "Export/Doe_Jane/lab.pdf",
        "root_doc.pdf",
    ]
    idx = {m.lower(): m for m in members}

    # All traversal variants MUST return None
    assert resolve_companion_file("../Doe_Jane/lab.pdf", idx, patient_id="PAT-A", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("./../Doe_Jane/lab.pdf", idx, patient_id="PAT-A", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("..\\Doe_Jane\\lab.pdf", idx, patient_id="PAT-A", source_dir="Export", source_stem="a") is None

    # source_dir="." still behaves as root
    assert resolve_companion_file("root_doc.pdf", idx, patient_id="PAT-A", source_dir=".", source_stem="a") == "root_doc.pdf"


# ===========================================================================
# 3. M1: Name-based patient folders never treated as shared asset folders
# ===========================================================================


def test_m1_name_based_patient_folders_blocked_for_bare_basename_fallback(tmp_path: Path):
    members = [
        "Export/a.xml",
        "Export/b.xml",
        "Export/Doe_Jane/lab.pdf",
        "Export/Jane_Doe/consult.pdf",
        "Export/Smith-John/note.pdf",
        "ClinicExport/shared_assets/consent.pdf",
        "imaging/shared_xray.pdf",
    ]
    idx = {m.lower(): m for m in members}

    # Bare basename MUST NOT fall through into Doe_Jane, Jane_Doe, or Smith-John for either patient
    assert resolve_companion_file("lab.pdf", idx, patient_id="PAT-A", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("lab.pdf", idx, patient_id="PAT-B", source_dir="Export", source_stem="b") is None
    assert resolve_companion_file("consult.pdf", idx, patient_id="PAT-A", source_dir="Export", source_stem="a") is None
    assert resolve_companion_file("note.pdf", idx, patient_id="PAT-A", source_dir="Export", source_stem="a") is None

    # Recognised shared asset folders still resolve
    assert (
        resolve_companion_file("consent.pdf", idx, patient_id="PAT-A", source_dir="ClinicExport", source_stem="a")
        == "ClinicExport/shared_assets/consent.pdf"
    )
    assert (
        resolve_companion_file("shared_xray.pdf", idx, patient_id="PAT-A", source_dir="Export", source_stem="a")
        == "imaging/shared_xray.pdf"
    )

    # Mapper-level check: a.xml referencing bare "lab.pdf" does NOT attach Export/Doe_Jane/lab.pdf
    xml_a = _patient_xml(
        vendor_id="PAT-A",
        first="Alice",
        last="Example",
        hin="7100000001",
        body_xml="""
        <Reports>
          <ReportID>R-A1</ReportID>
          <Class>Lab</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>lab.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-02-01</cdsd:FullDate></EventDateTime>
        </Reports>
        """,
    )
    storage = LocalFSStorageBackend(str(tmp_path))
    chart_a = parse_cds_patient_xml(xml_a, source_file="Export/a.xml", job_id="job-m1", storage=storage)
    bundle_a = map_patient_chart(
        chart_a,
        job_id="job-m1",
        source_system="ps_suite",
        encryptor=FieldEncryptor(),
        storage=storage,
        zip_member_index={"export/a.xml": "Export/a.xml", "export/b.xml": "Export/b.xml", "export/doe_jane/lab.pdf": "Export/Doe_Jane/lab.pdf"},
        companion_loader=lambda _: SYNTHETIC_PDF,
    )
    docs_a = [r for r in bundle_a.records if r.target_table == "fhir_documents"]
    assert len(docs_a) == 1
    assert docs_a[0].blob_staging_path is None
    assert docs_a[0].row["content_url"] is None
    assert any(w["code"] == "missing_companion_attachment" and w["severity"] == "blocking" for w in bundle_a.warnings)


# ===========================================================================
# 4. M2: Shared companion file referenced by two different patients
# ===========================================================================


def test_m2_shared_companion_blocked_for_second_patient_but_allowed_twice_for_same_patient(
    clean_databases, tmp_path: Path
):
    clinic_id, clinician = _seed_clinician("qa7-m2", "dr.qa7.m2@clinic.test")
    storage = LocalFSStorageBackend(str(tmp_path))

    # Patient A references own_only.pdf TWICE (same patient -> both allowed)
    # AND references shared lab.pdf which Patient B also references (both A and B blocked symmetrically)
    xml_a = _patient_xml(
        vendor_id="M2-PAT-A",
        first="Alex",
        last="FirstPatient",
        hin="7200000001",
        body_xml="""
        <Reports>
          <ReportID>R-A1</ReportID>
          <Class>Lab</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>own_only.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-02-10</cdsd:FullDate></EventDateTime>
        </Reports>
        <Reports>
          <ReportID>R-A2</ReportID>
          <Class>Lab</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>own_only.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-02-11</cdsd:FullDate></EventDateTime>
        </Reports>
        <Reports>
          <ReportID>R-A-SHARED</ReportID>
          <Class>Lab</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>lab.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-02-11</cdsd:FullDate></EventDateTime>
        </Reports>
        """,
    )
    # Patient B references the SAME Export/Attachments/lab.pdf (different patient -> blocked symmetrically)
    xml_b = _patient_xml(
        vendor_id="M2-PAT-B",
        first="Blake",
        last="SecondPatient",
        hin="7200000002",
        body_xml="""
        <Reports>
          <ReportID>R-B1</ReportID>
          <Class>Lab</Class>
          <Format>Binary</Format>
          <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
          <Content><FilePath>lab.pdf</FilePath></Content>
          <EventDateTime><cdsd:FullDate>2026-02-12</cdsd:FullDate></EventDateTime>
        </Reports>
        """,
    )
    z_bytes = _make_zip(
        {
            "Export/a.xml": xml_a,
            "Export/b.xml": xml_b,
            "Export/Attachments/own_only.pdf": SYNTHETIC_PDF,
            "Export/Attachments/lab.pdf": SYNTHETIC_PDF,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clinician.id,
            actor_role=clinician.role,
        )
        store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="m2_shared_companion.zip",
            data=z_bytes,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        sconn.commit()

        report = run_dry_run_pipeline(
            sconn,
            econn,
            job_id=job["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=storage,
        )
        assert report["warning_counts"].get("shared_companion_multiple_patients") == 2

        stg_enc = FieldEncryptor.for_staging_clinic_id(sconn, clinic_id, job_id=job["id"])
        with sconn.cursor() as cur:
            cur.execute(
                """
                SELECT p.source_patient_key, r.source_record_key, r.blob_staging_path, r.encrypted_row_json
                FROM public.migration_records r
                JOIN public.migration_patients p ON p.id = r.patient_staging_id
                WHERE r.job_id = %s AND r.target_table = 'fhir_documents'
                ORDER BY p.source_patient_key, r.source_record_key
                """,
                (str(job["id"]),),
            )
            doc_rows = cur.fetchall()

            cur.execute(
                """
                SELECT p.source_patient_key, w.warning_code, w.severity
                FROM public.migration_warnings w
                JOIN public.migration_patients p ON p.id = w.patient_staging_id
                WHERE w.job_id = %s AND w.warning_code = 'shared_companion_multiple_patients'
                """,
                (str(job["id"]),),
            )
            shared_warns = cur.fetchall()

        pat_a_own_docs = [
            r
            for r in doc_rows
            if r["source_patient_key"] == "M2-PAT-A"
            and r["source_record_key"] in {"document:M2-PAT-A:R-A1", "document:M2-PAT-A:R-A2"}
        ]
        pat_a_shared_docs = [
            r
            for r in doc_rows
            if r["source_patient_key"] == "M2-PAT-A"
            and r["source_record_key"] == "document:M2-PAT-A:R-A-SHARED"
        ]
        pat_b_docs = [
            r
            for r in doc_rows
            if r["source_patient_key"] == "M2-PAT-B" and r["source_record_key"].startswith("document:")
        ]
        assert len(pat_a_own_docs) == 2
        assert all(r["blob_staging_path"] is not None for r in pat_a_own_docs)

        assert len(pat_a_shared_docs) == 1
        assert pat_a_shared_docs[0]["blob_staging_path"] is None
        a_shared_row = stg_enc.decrypt_json(pat_a_shared_docs[0]["encrypted_row_json"])
        assert a_shared_row["content_url"] is None
        assert a_shared_row["fhir_resource"].get("sharedCompanionConflict") is True
        assert a_shared_row["fhir_resource"].get("missingCompanionAttachment") is True

        assert len(pat_b_docs) == 1
        assert pat_b_docs[0]["blob_staging_path"] is None
        b_row = stg_enc.decrypt_json(pat_b_docs[0]["encrypted_row_json"])
        assert b_row["content_url"] is None
        assert b_row["fhir_resource"].get("sharedCompanionConflict") is True
        assert b_row["fhir_resource"].get("missingCompanionAttachment") is True

        assert len(shared_warns) == 2
        assert {w["source_patient_key"] for w in shared_warns} == {"M2-PAT-A", "M2-PAT-B"}
        assert all(w["severity"] == "blocking" for w in shared_warns)


# ===========================================================================
# 5. MED-3: TIFF->PDF viewing copy document_date / receive_date timezone fidelity
# ===========================================================================


def test_med3_tiff_pdf_derivative_preserves_ontario_utc_dates_est_edt_and_datetime(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))
    tiff_bytes = _make_synthetic_tiff()
    chart = ParsedPatientChart(
        source_file="Export/tiff_pat.xml",
        content_hash="synthetic-tiff-hash",
        cds_version="5.2",
        demographics={"vendor_patient_id": "TIFF-1", "given_name": "Sam", "family_name": "Synthetic"},
        reports=[
            {
                "source_id": "R-WINTER",
                "report_class": "Diagnostic Imaging",
                "sub_class": "X-Ray",
                "file_ext": "tif",
                "media_path": "scan_winter.tif",
                "event_date": {"full": "2026-01-15", "year_month": None, "year_only": None},
                "received_date": {"full": "2026-01-16", "year_month": None, "year_only": None},
            },
            {
                "source_id": "R-SUMMER",
                "report_class": "Diagnostic Imaging",
                "sub_class": "Ultrasound",
                "file_ext": "tiff",
                "media_path": "scan_summer.tiff",
                "event_date": {"full": "2026-07-15", "year_month": None, "year_only": None},
                "received_date": {"full": "2026-07-16", "year_month": None, "year_only": None},
            },
            {
                "source_id": "R-DATETIME",
                "report_class": "Diagnostic Imaging",
                "sub_class": "CT",
                "file_ext": "tif",
                "media_path": "scan_dt.tif",
                "event_date": {"full": "2026-07-15T14:30:00", "year_month": None, "year_only": None},
                "received_date": {"full": "2026-07-15T16:45:00", "year_month": None, "year_only": None},
            },
        ],
    )
    z_idx = {
        "export/tiff_pat.xml": "Export/tiff_pat.xml",
        "export/scan_winter.tif": "Export/scan_winter.tif",
        "export/scan_summer.tiff": "Export/scan_summer.tiff",
        "export/scan_dt.tif": "Export/scan_dt.tif",
    }
    bundle = map_patient_chart(
        chart,
        job_id="job-med3",
        source_system="ps_suite",
        encryptor=FieldEncryptor(),
        storage=storage,
        zip_member_index=z_idx,
        companion_loader=lambda _: tiff_bytes,
    )

    by_key = {r.source_record_key: r.row for r in bundle.records if r.target_table == "fhir_documents"}
    expected = [
        ("document:TIFF-1:R-WINTER", "2026-01-15", "2026-01-16", None),
        ("document:TIFF-1:R-SUMMER", "2026-07-15", "2026-07-16", None),
        ("document:TIFF-1:R-DATETIME", "2026-07-15", "2026-07-15", (14, 30)),
    ]
    for orig_key, exp_doc_day, exp_rec_day, exp_hm in expected:
        orig = by_key[orig_key]
        deriv = by_key[f"{orig_key}:pdf_derivative"]
        assert deriv["document_type"] == "tiff_pdf_viewing_derivative"
        assert deriv["document_date"] == orig["document_date"]
        assert deriv["receive_date"] == orig["receive_date"]

        doc_local = datetime.fromisoformat(deriv["document_date"]).astimezone(TORONTO_TZ)
        rec_local = datetime.fromisoformat(deriv["receive_date"]).astimezone(TORONTO_TZ)
        assert doc_local.date().isoformat() == exp_doc_day
        assert rec_local.date().isoformat() == exp_rec_day
        if exp_hm is not None:
            assert (doc_local.hour, doc_local.minute) == exp_hm


# ===========================================================================
# 6. M4: Safe read-only legacy staging key fallback
# ===========================================================================


def test_m4_legacy_staging_fallback_local_and_azure_without_weakening_purge_or_isolation(monkeypatch):
    # --- A. LocalEnvSecretProvider ---
    monkeypatch.setenv("APP_ENV", "local")
    reset_settings_cache()
    reset_secret_provider_cache()
    try:
        local_prov = LocalEnvSecretProvider()
        legacy_job_id = str(uuid4())
        new_job_id = str(uuid4())
        other_job_id = str(uuid4())

        # Data encrypted with pre-7b7db9b clinic-level staging key (job_id=None)
        legacy_writer = FieldEncryptor.for_staging(clinic_slug="maple", job_id=None, secret_provider=local_prov)
        legacy_ct = legacy_writer.encrypt_json({"synthetic": "pre-7b7db9b"})

        # Strict per-job reader without fallback fails with InvalidTag
        strict_reader = FieldEncryptor.for_staging(clinic_slug="maple", job_id=legacy_job_id, secret_provider=local_prov)
        with pytest.raises(InvalidTag):
            strict_reader.decrypt_json(legacy_ct)

        # Fallback-enabled reader decrypts legacy ciphertext, while new writes use the per-job key
        fb_reader = FieldEncryptor.for_staging(
            clinic_slug="maple",
            job_id=legacy_job_id,
            secret_provider=local_prov,
            allow_legacy_fallback=True,
        )
        assert fb_reader.decrypt_json(legacy_ct) == {"synthetic": "pre-7b7db9b"}
        new_ct_on_legacy = fb_reader.encrypt_json({"synthetic": "post-7b7db9b"})
        assert strict_reader.decrypt_json(new_ct_on_legacy) == {"synthetic": "post-7b7db9b"}
        with pytest.raises(InvalidTag):
            legacy_writer.decrypt_json(new_ct_on_legacy)

        # New per-job encrypted data still decrypts with its per-job key, and Job B cannot decrypt Job A
        job_a_enc = FieldEncryptor.for_staging(clinic_slug="maple", job_id=new_job_id, secret_provider=local_prov)
        job_a_ct = job_a_enc.encrypt_str("job-a-only")
        job_b_fb = FieldEncryptor.for_staging(
            clinic_slug="maple", job_id=other_job_id, secret_provider=local_prov, allow_legacy_fallback=True
        )
        with pytest.raises(InvalidTag):
            job_b_fb.decrypt_str(job_a_ct)

        # Corrupted / wrong-key ciphertext still fails
        wrong_enc = FieldEncryptor(key_material="Z" * 32, blind_key_material="Y" * 32)
        with pytest.raises(InvalidTag):
            fb_reader.decrypt_str(wrong_enc.encrypt_str("wrong"))

        # Purged job MUST NOT fall back
        local_prov.delete_and_purge_staging_key(clinic_slug="maple", job_id=legacy_job_id)
        with pytest.raises(SecretProviderError, match="staging_job_key_purged"):
            FieldEncryptor.for_staging(
                clinic_slug="maple",
                job_id=legacy_job_id,
                secret_provider=local_prov,
                allow_legacy_fallback=True,
            )
    finally:
        reset_settings_cache()
        reset_secret_provider_cache()

    # --- B. AzureKeyVaultSecretProvider (per-job secret absent for legacy job) ---
    legacy_az_enc = base64.b64encode(b"L" * 32).decode("ascii")
    legacy_az_blind = base64.b64encode(b"M" * 32).decode("ascii")
    client = _FakeFullKVClient(
        {
            "clinic-cedar-staging-field-encryption-key": legacy_az_enc,
            "clinic-cedar-staging-blind-index-key": legacy_az_blind,
        }
    )
    kv = AzureKeyVaultSecretProvider(
        vault_url="https://northstar-m4.vault.azure.net",
        client=client,
        cache_ttl_seconds=0,
    )
    az_legacy_writer = FieldEncryptor.for_staging(clinic_slug="cedar", job_id=None, secret_provider=kv)
    az_legacy_ct = az_legacy_writer.encrypt_str("azure-legacy-row")

    # Read-only fallback reads legacy row WITHOUT creating a new per-job secret in Key Vault
    az_legacy_job = "legacy-az-job-1"
    az_ro = FieldEncryptor.for_staging(
        clinic_slug="cedar",
        job_id=az_legacy_job,
        secret_provider=kv,
        allow_legacy_fallback=True,
        read_only=True,
    )
    assert az_ro.decrypt_str(az_legacy_ct) == "azure-legacy-row"
    assert client.set_calls == []
    with pytest.raises(RuntimeError, match="read_only"):
        az_ro.encrypt_str("should-not-write")

    # Soft-deleted per-job secret in Azure MUST NOT fall back to legacy key
    az_soft_job = "purged-az-job-2"
    client.soft_deleted[f"clinic-cedar-staging-job-{az_soft_job}-field-encryption-key"] = "deleted"
    with pytest.raises(SecretProviderError, match="staging_job_key_soft_deleted"):
        FieldEncryptor.for_staging(
            clinic_slug="cedar",
            job_id=az_soft_job,
            secret_provider=kv,
            allow_legacy_fallback=True,
            read_only=True,
        )


def test_m4_purged_job_in_db_blocks_legacy_fallback(clean_databases):
    clinic_id, clinician = _seed_clinician("qa7-m4-db", "dr.qa7.m4@clinic.test")
    with staging_conn() as sconn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clinician.id,
            actor_role=clinician.role,
        )
        with sconn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO public.migration_destruction_records (
                    job_id, clinic_id, status, requested_by, verification_json
                ) VALUES (%s, %s, 'deletion_requested', %s, '{}'::jsonb)
                """,
                (str(job["id"]), clinic_id, str(clinician.id)),
            )
        sconn.commit()

        with pytest.raises(SecretProviderError, match="staging_job_key_purged"):
            FieldEncryptor.for_staging_clinic_id(
                sconn,
                clinic_id,
                job_id=job["id"],
                allow_legacy_fallback=True,
                read_only=True,
            )


# ===========================================================================
# 7. M5: Unlabelled labs/vitals never silently get default units
# ===========================================================================


@pytest.mark.parametrize(
    ("mtype", "val", "explicit_unit"),
    [
        ("FBG", "5.8", "mmol/L"),
        ("FBS", "105", "mg/dL"),
        ("EGFR", "78", "mL/min/1.73m2"),
        ("SPO2", "98", "%"),
        ("HR", "72", "bpm"),
        ("RR", "16", "/min"),
        ("BMI", "24.3", "kg/m2"),
        ("SYSTOLIC_BP", "124", "mmHg"),
        ("DIASTOLIC_BP", "82", "mmHg"),
    ],
)
def test_m5_loinc_map_unlabelled_vs_labelled_units(mtype: str, val: str, explicit_unit: str):
    # Without unit -> unit=None, unit_missing=True, missing_vital_unit warning
    unlabelled = normalize_vital_to_si(mtype, val, None)[0]
    assert unlabelled["value_numeric"] == float(val)
    assert unlabelled["unit"] is None
    assert unlabelled["unit_missing"] is True
    assert unlabelled["warning"]["code"] == "missing_vital_unit"

    unlabelled_empty = normalize_vital_to_si(mtype, val, "   ")[0]
    assert unlabelled_empty["unit"] is None
    assert unlabelled_empty["unit_missing"] is True
    assert unlabelled_empty["warning"]["code"] == "missing_vital_unit"

    # With unit -> preserves unit cleanly without warning or unit_missing
    labelled = normalize_vital_to_si(mtype, val, explicit_unit)[0]
    assert labelled["value_numeric"] == float(val)
    assert labelled["unit"] == explicit_unit
    assert "unit_missing" not in labelled
    assert "warning" not in labelled


def test_m5_combined_bp_unlabelled_vs_labelled():
    bp_missing = normalize_vital_to_si("BP", "128/84", None)
    assert len(bp_missing) == 2
    assert bp_missing[0]["unit"] is None and bp_missing[1]["unit"] is None
    assert bp_missing[0]["unit_missing"] is True and bp_missing[1]["unit_missing"] is True
    assert bp_missing[0]["warning"]["code"] == "missing_vital_unit"

    bp_ok = normalize_vital_to_si("BP", "128/84", "mmHg")
    assert len(bp_ok) == 2
    assert bp_ok[0]["unit"] == "mmHg" and bp_ok[1]["unit"] == "mmHg"
    assert "unit_missing" not in bp_ok[0]
    assert "warning" not in bp_ok[0]


def test_m5_care_elements_parsing_does_not_hardcode_default_units(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path))

    # 1. CareElements WITHOUT unit elements -> parsed unit is None, mapper emits missing_vital_unit
    xml_unlabelled = _patient_xml(
        vendor_id="M5-UNLABELLED",
        first="Casey",
        last="NoUnits",
        hin="7300000001",
        body_xml="""
        <CareElements>
          <BloodPressure>
            <cdsd:SystolicBP>122</cdsd:SystolicBP>
            <cdsd:DiastolicBP>78</cdsd:DiastolicBP>
            <cdsd:Date>2026-02-20</cdsd:Date>
          </BloodPressure>
          <BMI>
            <cdsd:BMI>23.5</cdsd:BMI>
            <cdsd:Date>2026-02-20</cdsd:Date>
          </BMI>
          <HeartRate>
            <cdsd:HeartRate>68</cdsd:HeartRate>
            <cdsd:Date>2026-02-20</cdsd:Date>
          </HeartRate>
          <OxygenSaturation>
            <cdsd:OxygenSaturation>99</cdsd:OxygenSaturation>
            <cdsd:Date>2026-02-20</cdsd:Date>
          </OxygenSaturation>
          <RespiratoryRate>
            <cdsd:RespiratoryRate>15</cdsd:RespiratoryRate>
            <cdsd:Date>2026-02-20</cdsd:Date>
          </RespiratoryRate>
        </CareElements>
        """,
    )
    chart_un = parse_cds_patient_xml(xml_unlabelled, source_file="m5_un.xml", job_id="job-m5", storage=storage)
    by_type = {m["type"]: m for m in chart_un.measurements}
    for mtype in ("BP", "BMI", "HR", "SPO2", "RR"):
        assert by_type[mtype]["unit"] is None

    bundle_un = map_patient_chart(
        chart_un,
        job_id="job-m5",
        source_system="ps_suite",
        encryptor=FieldEncryptor(),
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    vital_obs = [r.row for r in bundle_un.records if r.target_table == "fhir_observations" and r.row["category"] == "vital-signs"]
    assert len(vital_obs) == 6  # Sys BP, Dia BP, BMI, HR, SpO2, RR
    assert all(o["value_quantity_unit"] is None for o in vital_obs)
    assert all(o["fhir_resource"].get("unitMissing") is True for o in vital_obs)
    missing_warns = [w for w in bundle_un.warnings if w["code"] == "missing_vital_unit"]
    assert len(missing_warns) == 5  # 1 for combined BP + 4 for BMI, HR, SpO2, RR

    # 2. CareElements WITH explicit unit elements -> preserved cleanly with 0 missing_vital_unit warnings
    xml_labelled = _patient_xml(
        vendor_id="M5-LABELLED",
        first="Dana",
        last="WithUnits",
        hin="7300000002",
        body_xml="""
        <CareElements>
          <BloodPressure>
            <cdsd:SystolicBP>122</cdsd:SystolicBP>
            <cdsd:DiastolicBP>78</cdsd:DiastolicBP>
            <cdsd:BPUnit>mmHg</cdsd:BPUnit>
            <cdsd:Date>2026-02-20</cdsd:Date>
          </BloodPressure>
          <BMI>
            <cdsd:BMI>23.5</cdsd:BMI>
            <cdsd:BMIUnit>kg/m2</cdsd:BMIUnit>
            <cdsd:Date>2026-02-20</cdsd:Date>
          </BMI>
          <HeartRate>
            <cdsd:HeartRate>68</cdsd:HeartRate>
            <cdsd:HeartRateUnit>bpm</cdsd:HeartRateUnit>
            <cdsd:Date>2026-02-20</cdsd:Date>
          </HeartRate>
          <OxygenSaturation>
            <cdsd:OxygenSaturation>99</cdsd:OxygenSaturation>
            <cdsd:OxygenSaturationUnit>%</cdsd:OxygenSaturationUnit>
            <cdsd:Date>2026-02-20</cdsd:Date>
          </OxygenSaturation>
          <RespiratoryRate>
            <cdsd:RespiratoryRate>15</cdsd:RespiratoryRate>
            <cdsd:RespiratoryRateUnit>/min</cdsd:RespiratoryRateUnit>
            <cdsd:Date>2026-02-20</cdsd:Date>
          </RespiratoryRate>
        </CareElements>
        """,
    )
    chart_lb = parse_cds_patient_xml(xml_labelled, source_file="m5_lb.xml", job_id="job-m5", storage=storage)
    by_type_lb = {m["type"]: m for m in chart_lb.measurements}
    assert by_type_lb["BP"]["unit"] == "mmHg"
    assert by_type_lb["BMI"]["unit"] == "kg/m2"
    assert by_type_lb["HR"]["unit"] == "bpm"
    assert by_type_lb["SPO2"]["unit"] == "%"
    assert by_type_lb["RR"]["unit"] == "/min"

    bundle_lb = map_patient_chart(
        chart_lb,
        job_id="job-m5",
        source_system="ps_suite",
        encryptor=FieldEncryptor(),
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    assert [w for w in bundle_lb.warnings if w["code"] == "missing_vital_unit"] == []
