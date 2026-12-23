"""Targeted regression tests for the 4 clean-sweep high-value local blockers.

Blocker 1: Delta Lab/Radiology PDF presented_form_url preservation, initial cutover
           ordering, and Stage 6 wipe verification of presented_form_url.
Blocker 2: Staging/enclave blob path traversal (file_role allowlist, XML UniqueVendorIdSequence
           & ReportID sanitization, LocalFSStorageBackend._resolve boundary check, Azure blob
           key validation, and Stage 6 wipe prefix guard).
Blocker 3: Clinic-supplied {patient_key}_chart.pdf validation through validate_attachment_bytes()
           (executable, active-web/polyglot, invalid PDF, fail-closed scanner outage, valid PDF).
Blocker 4: Persistence of migration_files.scan_status='rejected', file_rejected audit_logs,
           and specific SecurityScanError reason_code across both API and worker rollbacks.
"""

from __future__ import annotations

import base64
import hashlib
import io
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.core.attachments import validate_attachment_bytes
from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.cds_parser import parse_cds_patient_xml
from app.core.cutover_writer import WRITE_ORDER, execute_cutover
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import map_patient_chart
from app.core.jobs import create_job, get_job, queue_dry_run
from app.core.pipeline import run_dry_run_pipeline
from app.core.staging_wipe import WipeBlockedError, execute_staging_wipe
from app.core.upload import (
    EICAR_SIGNATURE,
    AzureBlobStorageBackend,
    LocalFSStorageBackend,
    SecurityScanError,
    get_enclave_storage,
    init_chunked_upload,
    prepare_sas_upload,
    store_original_file,
    store_original_file_from_path,
    validate_blob_path,
)
from app.core.validator import record_cutover_signoff, record_final_acceptance
from app.db.session import enclave_conn, staging_conn
from app.main import app
from app.worker import process_next_queued_job


# ---------------------------------------------------------------------------
# Helpers (100% synthetic data — zero real PHI)
# ---------------------------------------------------------------------------

VALID_MINIMAL_PDF = (
    b"%PDF-1.4\n"
    b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
    b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
    b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n"
    b"trailer << /Root 1 0 R >>\n%%EOF\n"
)

VALID_MINIMAL_PDF_V2 = (
    b"%PDF-1.4\n"
    b"% Updated PDF bytes v2\n"
    b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
    b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
    b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n"
    b"trailer << /Root 1 0 R >>\n%%EOF\n"
)


class _SpyLocalStorage(LocalFSStorageBackend):
    """Local filesystem storage wrapper that records every put_bytes/put_file call."""

    def __init__(self, root: str) -> None:
        super().__init__(root)
        self.put_calls: list[tuple[str, str]] = []

    def put_bytes(
        self,
        container: str,
        path: str,
        data: bytes,
        content_type: str = "application/octet-stream",
    ) -> None:
        self.put_calls.append((container, path))
        super().put_bytes(container, path, data, content_type=content_type)

    def put_file(
        self,
        container: str,
        path: str,
        file_path: Path,
        content_type: str = "application/octet-stream",
    ) -> None:
        self.put_calls.append((container, path))
        super().put_file(container, path, file_path, content_type=content_type)


def _seed_user(
    slug: str,
    email: str,
    *,
    role: str = "clinic_clinician",
    enclave_id: str | None = None,
) -> tuple[Any, AuthenticatedUser]:
    with staging_conn() as conn:
        cid, uid = create_clinic_and_user(
            conn,
            clinic_slug=slug,
            clinic_name=f"Synthetic Clinic {slug}",
            enclave_identifier=enclave_id or f"enclave-{slug}",
            user_email=email,
            user_full_name="Dr. Sweep Test",
            role=role,
            password="StrongSweepPassword1!",
        )
        conn.commit()
    return cid, AuthenticatedUser(
        id=uid,
        clinic_id=cid,
        email=email,
        full_name="Dr. Sweep Test",
        role=role,
    )


def _login(email: str, password: str = "StrongSweepPassword1!") -> tuple[TestClient, str]:
    client = TestClient(app)
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    csrf = resp.json()["csrf_token"]
    return client, csrf


def _make_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _lab_rad_patient_xml(
    *,
    patient_key: str = "SYN-DR-01",
    lab_report_id: str = "RPT-LAB-1",
    rad_report_id: str = "RPT-RAD-1",
    lab_notes: str = "Initial lab note",
    rad_notes: str = "Initial imaging note",
    lab_facility: str = "LifeLabs Initial",
    rad_subclass: str = "Chest X-Ray",
    lab_media_path: str = "lab_report.pdf",
    rad_media_path: str = "rad_report.pdf",
) -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{patient_key}</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName><cds_dt:Part>Riley</cds_dt:Part></cds_dt:FirstName>
          <cds_dt:LastName><cds_dt:Part>Synthetic</cds_dt:Part></cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>1982-04-19</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard>
        <cds_dt:Number>9012345678</cds_dt:Number>
        <cds_dt:Version>AB</cds_dt:Version>
        <cds_dt:ProvinceCode>ON</cds_dt:ProvinceCode>
      </HealthCard>
    </Demographics>
    <Reports>
      <ReportID>{lab_report_id}</ReportID>
      <Class>Lab</Class>
      <SubClass>CBC Panel PDF</SubClass>
      <EventDateTime><cds_dt:FullDate>2025-11-01</cds_dt:FullDate></EventDateTime>
      <ReceivedDateTime><cds_dt:FullDate>2025-11-02</cds_dt:FullDate></ReceivedDateTime>
      <Format>Binary</Format>
      <FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion>
      <Content><MediaPath>{lab_media_path}</MediaPath></Content>
      <SourceFacility>{lab_facility}</SourceFacility>
      <Notes>{lab_notes}</Notes>
    </Reports>
    <Reports>
      <ReportID>{rad_report_id}</ReportID>
      <Class>Diagnostic Imaging Report</Class>
      <SubClass>{rad_subclass}</SubClass>
      <EventDateTime><cds_dt:FullDate>2025-11-05</cds_dt:FullDate></EventDateTime>
      <ReceivedDateTime><cds_dt:FullDate>2025-11-06</cds_dt:FullDate></ReceivedDateTime>
      <Format>Binary</Format>
      <FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion>
      <Content><MediaPath>{rad_media_path}</MediaPath></Content>
      <SourceFacility>Toronto Imaging</SourceFacility>
      <Notes>{rad_notes}</Notes>
    </Reports>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")


def _run_staged_to_cutover(
    sconn,
    econn,
    *,
    clinic_id,
    clinician: AuthenticatedUser,
    zip_bytes: bytes,
    filename: str,
    mode: str,
    storage: LocalFSStorageBackend,
    enclave_storage: LocalFSStorageBackend,
):
    job = create_job(
        sconn,
        clinic_id=clinic_id,
        adapter_name="ps_suite",
        mode=mode,
        created_by=clinician.id,
        actor_role=clinician.role,
    )
    store_original_file(
        sconn,
        job_id=job["id"],
        clinic_id=clinic_id,
        file_role="cds_zip",
        original_filename=filename,
        data=zip_bytes,
        uploaded_by=clinician.id,
        actor_role=clinician.role,
        storage=storage,
    )
    sconn.commit()
    recon = run_dry_run_pipeline(
        sconn,
        econn,
        job_id=job["id"],
        actor_id=clinician.id,
        actor_role=clinician.role,
        storage=storage,
    )
    with sconn.cursor() as cur:
        cur.execute(
            "UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s",
            (str(job["id"]),),
        )
    record_cutover_signoff(
        sconn,
        job_id=job["id"],
        user=clinician,
        acknowledged_scope_limits=recon["scope_gaps"],
    )
    sconn.commit()
    res = execute_cutover(
        sconn,
        econn,
        job_id=job["id"],
        actor_id=clinician.id,
        actor_role=clinician.role,
        storage=storage,
        enclave_storage=enclave_storage,
    )
    return job, recon, res


# ===========================================================================
# BLOCKER 1: Delta Lab/Radiology PDF presented_form_url & Stage 6 wipe checks
# ===========================================================================


def test_blocker1_diagnostic_report_carries_blob_metadata_and_write_order(tmp_path: Path):
    assert WRITE_ORDER.index("fhir_documents") < WRITE_ORDER.index("fhir_diagnostic_reports")

    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    xml_bytes = _lab_rad_patient_xml()
    chart = parse_cds_patient_xml(
        xml_bytes,
        source_file="SYN-DR-01.xml",
        job_id="job-b1-unit",
        storage=storage,
    )
    companions = {"lab_report.pdf": VALID_MINIMAL_PDF, "rad_report.pdf": VALID_MINIMAL_PDF}
    bundle = map_patient_chart(
        chart,
        job_id="job-b1-unit",
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={k.lower(): k for k in companions},
        companion_loader=lambda name: companions[name],
    )

    expected_sha = hashlib.sha256(VALID_MINIMAL_PDF).hexdigest()
    dr_recs = [r for r in bundle.records if r.target_table == "fhir_diagnostic_reports"]
    assert len(dr_recs) == 2
    for dr in dr_recs:
        assert dr.blob_staging_path is not None
        assert dr.blob_target_path is not None
        assert dr.blob_content_type == "application/pdf"
        assert dr.blob_sha256 == expected_sha
        assert dr.row["presented_form_url"] == dr.blob_target_path
        assert dr.row["fhir_resource"]["sha256"] == expected_sha


def test_blocker1_delta_lab_rad_pdf_preserves_valid_presented_form_url_and_wipe_verifies(
    clean_databases, tmp_path: Path
):
    clinic_id, clinician = _seed_user("b1-delta", "dr.b1.delta@clinic.test")
    staging_store = _SpyLocalStorage(str(tmp_path / "staging"))
    enclave_store = _SpyLocalStorage(str(tmp_path / "enclave"))
    _, enclave_container = get_enclave_storage("enclave-b1-delta", clinic_slug="b1-delta")

    zip_j1 = _make_zip(
        {
            "SYN-DR-01.xml": _lab_rad_patient_xml(
                lab_notes="Initial lab note",
                rad_notes="Initial rad note",
                lab_facility="LifeLabs Initial",
                rad_subclass="Chest X-Ray",
            ),
            "lab_report.pdf": VALID_MINIMAL_PDF,
            "rad_report.pdf": VALID_MINIMAL_PDF,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        # 1. Initial cutover J1
        job1, _, res1 = _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_j1,
            filename="j1.zip",
            mode="initial",
            storage=staging_store,
            enclave_storage=enclave_store,
        )
        # 3 unique blobs: legacy archive + lab PDF + rad PDF (no duplicate upload between docs & DRs)
        assert res1["blobs_written"] == 3
        with econn.cursor() as ecur:
            ecur.execute(
                "SELECT source_record_key, presented_form_url, notes, performing_lab_name, report_sub_class, fhir_resource "
                "FROM public.fhir_diagnostic_reports ORDER BY source_record_key"
            )
            j1_drs = {r["source_record_key"]: dict(r) for r in ecur.fetchall()}
            ecur.execute(
                "SELECT source_record_key, content_url FROM public.fhir_documents "
                "WHERE document_type != 'legacy_chart_archive' ORDER BY source_record_key"
            )
            j1_docs = {r["source_record_key"]: r["content_url"] for r in ecur.fetchall()}

        assert len(j1_drs) == 2
        for dr in j1_drs.values():
            assert f"/{job1['id']}/" in dr["presented_form_url"]
            assert enclave_store.exists(enclave_container, dr["presented_form_url"])

        # 2. Metadata-only delta update J2 (PDF bytes identical, notes/facility/subclass changed)
        enclave_store.put_calls.clear()
        zip_j2 = _make_zip(
            {
                "SYN-DR-01.xml": _lab_rad_patient_xml(
                    lab_notes="Updated lab note after addendum",
                    rad_notes="Updated radiology impression",
                    lab_facility="LifeLabs Updated",
                    rad_subclass="Chest X-Ray 2-View",
                ),
                "lab_report.pdf": VALID_MINIMAL_PDF,
                "rad_report.pdf": VALID_MINIMAL_PDF,
            }
        )
        job2, _, res2 = _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_j2,
            filename="j2_delta.zip",
            mode="delta",
            storage=staging_store,
            enclave_storage=enclave_store,
        )

        # No duplicate PDF blobs uploaded to /{J2}/ for unchanged Lab/Rad PDFs
        j2_report_puts = [p for _, p in enclave_store.put_calls if "RPT-LAB-1" in p or "RPT-RAD-1" in p]
        assert j2_report_puts == []

        with econn.cursor() as ecur:
            ecur.execute(
                "SELECT source_record_key, presented_form_url, notes, performing_lab_name, report_sub_class "
                "FROM public.fhir_diagnostic_reports ORDER BY source_record_key"
            )
            j2_drs = {r["source_record_key"]: dict(r) for r in ecur.fetchall()}
            ecur.execute(
                "SELECT source_record_key, content_url FROM public.fhir_documents "
                "WHERE document_type != 'legacy_chart_archive' ORDER BY source_record_key"
            )
            j2_docs = {r["source_record_key"]: r["content_url"] for r in ecur.fetchall()}

        # Metadata updated AND presented_form_url still points to the existing valid J1 blob!
        assert j2_drs["pdf_lab:SYN-DR-01:RPT-LAB-1"]["notes"] == "Updated lab note after addendum"
        assert j2_drs["pdf_lab:SYN-DR-01:RPT-LAB-1"]["performing_lab_name"] == "LifeLabs Updated"
        assert j2_drs["rad_report:SYN-DR-01:RPT-RAD-1"]["notes"] == "Updated radiology impression"
        assert j2_drs["rad_report:SYN-DR-01:RPT-RAD-1"]["report_sub_class"] == "Chest X-Ray 2-View"

        for k, dr in j2_drs.items():
            assert dr["presented_form_url"] == j1_drs[k]["presented_form_url"]
            assert f"/{job2['id']}/" not in dr["presented_form_url"]
            assert enclave_store.exists(enclave_container, dr["presented_form_url"])
        assert j2_docs == j1_docs

        # 3. Stage 6 wipe on J2: first simulate a broken presented_form_url (with blob_target_path NULL)
        #    and confirm Stage 6 wipe BLOCKS instead of silently wiping!
        record_final_acceptance(sconn, job_id=job2["id"], user=clinician)
        sconn.commit()
        good_url = j2_drs["pdf_lab:SYN-DR-01:RPT-LAB-1"]["presented_form_url"]
        with sconn.cursor() as scur:
            scur.execute(
                """
                UPDATE public.migration_records
                SET blob_target_path = NULL
                WHERE job_id = %s AND target_table = 'fhir_diagnostic_reports'
                """,
                (str(job2["id"]),),
            )
        with econn.cursor() as ecur:
            ecur.execute(
                """
                UPDATE public.fhir_diagnostic_reports
                SET presented_form_url = %s
                WHERE source_record_key = 'pdf_lab:SYN-DR-01:RPT-LAB-1'
                """,
                (f"patient/missing/migrated/{job2['id']}/nonexistent.pdf",),
            )
        sconn.commit()
        econn.commit()

        with pytest.raises(WipeBlockedError, match="enclave_attachments_missing"):
            execute_staging_wipe(
                sconn,
                econn,
                job_id=job2["id"],
                actor_id=clinician.id,
                actor_role=clinician.role,
                storage=staging_store,
                enclave_storage=enclave_store,
            )

        # Restore valid presented_form_url -> Stage 6 wipe now succeeds cleanly
        with econn.cursor() as ecur:
            ecur.execute(
                """
                UPDATE public.fhir_diagnostic_reports
                SET presented_form_url = %s
                WHERE source_record_key = 'pdf_lab:SYN-DR-01:RPT-LAB-1'
                """,
                (good_url,),
            )
        econn.commit()
        dest = execute_staging_wipe(
            sconn,
            econn,
            job_id=job2["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=staging_store,
            enclave_storage=enclave_store,
        )
        assert dest["status"] == "deletion_requested"

        # 4. Delta update J3 where Lab PDF bytes ACTUALLY change -> new blob written & both tables updated
        zip_j3 = _make_zip(
            {
                "SYN-DR-01.xml": _lab_rad_patient_xml(
                    lab_notes="Revised PDF bytes",
                    rad_notes="Updated radiology impression",
                    lab_facility="LifeLabs Updated",
                    rad_subclass="Chest X-Ray 2-View",
                ),
                "lab_report.pdf": VALID_MINIMAL_PDF_V2,
                "rad_report.pdf": VALID_MINIMAL_PDF,
            }
        )
        job3, _, _ = _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_j3,
            filename="j3_new_pdf.zip",
            mode="delta",
            storage=staging_store,
            enclave_storage=enclave_store,
        )
        with econn.cursor() as ecur:
            ecur.execute(
                "SELECT presented_form_url FROM public.fhir_diagnostic_reports "
                "WHERE source_record_key = 'pdf_lab:SYN-DR-01:RPT-LAB-1'"
            )
            j3_dr_url = ecur.fetchone()["presented_form_url"]
            ecur.execute(
                "SELECT content_url FROM public.fhir_documents "
                "WHERE source_record_key = 'document:SYN-DR-01:RPT-LAB-1'"
            )
            j3_doc_url = ecur.fetchone()["content_url"]
        assert j3_dr_url == j3_doc_url
        assert f"/{job3['id']}/" in j3_dr_url
        assert enclave_store.exists(enclave_container, j3_dr_url)
        assert enclave_store.get_bytes(enclave_container, j3_dr_url) == VALID_MINIMAL_PDF_V2


# ===========================================================================
# BLOCKER 2: Staging/enclave blob path traversal & Stage 6 wipe escape
# ===========================================================================


def test_blocker2_file_role_allowlist_blocks_traversal_on_all_upload_endpoints(
    clean_databases, tmp_path: Path
):
    clinic_id, clinician = _seed_user("b2-role", "dr.b2.role@clinic.test")
    client, csrf = _login("dr.b2.role@clinic.test")
    headers = {"X-CSRF-Token": csrf}

    job_resp = client.post(
        "/api/jobs",
        json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
        headers=headers,
    )
    assert job_resp.status_code == 200
    job_id = job_resp.json()["id"]

    malicious_roles = [
        "../../victim-job/quarantine",
        "../other",
        "cds_zip/../../evil",
        "cds_zip\x00evil",
        "unlisted_role",
    ]
    for bad_role in malicious_roles:
        # 1. Multipart upload endpoint
        r1 = client.post(
            f"/api/jobs/{job_id}/upload",
            data={"file_role": bad_role},
            files={"file": ("export.zip", b"PK\x05\x06" + b"\x00" * 18, "application/zip")},
            headers=headers,
        )
        assert r1.status_code == 400, (bad_role, r1.text)
        assert r1.json()["detail"] == "invalid_file_role"

        # 2. Chunked upload init endpoint
        r2 = client.post(
            f"/api/jobs/{job_id}/uploads/init",
            json={"file_role": bad_role, "original_filename": "export.zip", "total_chunks": 1},
            headers=headers,
        )
        assert r2.status_code == 400, (bad_role, r2.text)
        assert r2.json()["detail"] == "invalid_file_role"

        # 3. Direct-to-Blob SAS upload prepare endpoint
        r3 = client.post(
            f"/api/jobs/{job_id}/uploads/sas",
            json={
                "file_role": bad_role,
                "original_filename": "export.zip",
                "expected_size_bytes": 64,
            },
            headers=headers,
        )
        assert r3.status_code == 400, (bad_role, r3.text)
        assert r3.json()["detail"] == "invalid_file_role"

    # 4. Direct helper calls must fail BEFORE touching storage
    spy = _SpyLocalStorage(str(tmp_path / "spy"))
    sample_file = tmp_path / "sample.zip"
    sample_file.write_bytes(b"test")
    with staging_conn() as sconn:
        with pytest.raises(SecurityScanError) as exc1:
            store_original_file_from_path(
                sconn,
                job_id=job_id,
                clinic_id=clinic_id,
                file_role="../../victim/quarantine",
                original_filename="export.zip",
                file_path=sample_file,
                size_bytes=4,
                sha256="a" * 64,
                uploaded_by=clinician.id,
                actor_role=clinician.role,
                storage=spy,
            )
        assert exc1.value.reason_code == "invalid_file_role"
        with pytest.raises(SecurityScanError) as exc2:
            store_original_file(
                sconn,
                job_id=job_id,
                clinic_id=clinic_id,
                file_role="../../victim/quarantine",
                original_filename="export.zip",
                data=b"test",
                uploaded_by=clinician.id,
                actor_role=clinician.role,
                storage=spy,
            )
        assert exc2.value.reason_code == "invalid_file_role"
        with pytest.raises(SecurityScanError) as exc3:
            init_chunked_upload(
                sconn,
                job_id=job_id,
                clinic_id=clinic_id,
                file_role="../../victim/quarantine",
                original_filename="export.zip",
                total_chunks=1,
                created_by=clinician.id,
            )
        assert exc3.value.reason_code == "invalid_file_role"
        with pytest.raises(SecurityScanError) as exc4:
            prepare_sas_upload(
                sconn,
                job_id=job_id,
                clinic_id=clinic_id,
                file_role="../../victim/quarantine",
                original_filename="export.zip",
                expected_size_bytes=10,
                created_by=clinician.id,
                actor_role=clinician.role,
                storage=spy,
            )
        assert exc4.value.reason_code == "invalid_file_role"
        assert spy.put_calls == []


def test_blocker2_local_fs_and_azure_blob_path_boundary_checks(tmp_path: Path):
    storage = LocalFSStorageBackend(str(tmp_path / "blobs"))

    # Sibling-prefix escape (previously bypassed str(target).startswith(str(base)))
    evil_paths = [
        "../migration-staging-evil/leak.bin",
        "../../etc/passwd",
        "/etc/passwd",
        "jobs/a/../../b/file.bin",
        "jobs/a/./file.bin",
        "jobs/a//file.bin",
        "jobs/a/file\x00.bin",
        "jobs\\a\\file.bin",
        "C:/Windows/win.ini",
        "",
    ]
    for bad_path in evil_paths:
        with pytest.raises(SecurityScanError) as e_fs:
            storage.put_bytes("migration-staging", bad_path, b"evil")
        assert e_fs.value.reason_code == "path_traversal"
        with pytest.raises(SecurityScanError) as e_vp:
            validate_blob_path(bad_path)
        assert e_vp.value.reason_code == "path_traversal"

    # Container name traversal must also be rejected
    for bad_container in ("../outside", "a/b", "a\\b", "..", "."):
        with pytest.raises(SecurityScanError) as e_ct:
            storage.put_bytes(bad_container, "jobs/1/ok.bin", b"evil")
        assert e_ct.value.reason_code == "path_traversal"

    # AzureBlobStorageBackend must reject '..' and traversal segments BEFORE calling SDK
    az = object.__new__(AzureBlobStorageBackend)
    az._connection_string = ""
    az._client = MagicMock()
    for bad_path in ("jobs/j1/../../j2/evil.bin", "/abs/path.bin", "jobs/j1/a\x00b.bin", "jobs\\j1\\x.bin"):
        with pytest.raises(SecurityScanError) as e1:
            az.put_bytes("migration-staging", bad_path, b"x")
        assert e1.value.reason_code == "path_traversal"
        with pytest.raises(SecurityScanError) as e2:
            az.exists("migration-staging", bad_path)
        assert e2.value.reason_code == "path_traversal"
        with pytest.raises(SecurityScanError) as e3:
            az.delete_blob("migration-staging", bad_path)
        assert e3.value.reason_code == "path_traversal"
        with pytest.raises(SecurityScanError) as e4:
            az.generate_upload_sas("migration-staging", bad_path)
        assert e4.value.reason_code == "path_traversal"
    az._client.get_container_client.assert_not_called()


def test_blocker2_xml_traversal_vendor_id_and_report_id_cannot_escape_job_or_enclave(
    clean_databases, tmp_path: Path
):
    clinic_id, clinician = _seed_user("b2-xml", "dr.b2.xml@clinic.test")
    staging_store = _SpyLocalStorage(str(tmp_path / "staging"))
    enclave_store = _SpyLocalStorage(str(tmp_path / "enclave"))
    settings = get_settings()

    b64_pdf = base64.b64encode(VALID_MINIMAL_PDF).decode("ascii")
    xml_bytes = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>../../victim-job/quarantine</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName><cds_dt:Part>Jordan</cds_dt:Part></cds_dt:FirstName>
          <cds_dt:LastName><cds_dt:Part>Traversal</cds_dt:Part></cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>1980-01-15</DateOfBirth>
      <Gender>M</Gender>
      <HealthCard>
        <cds_dt:Number>8123456789</cds_dt:Number>
        <cds_dt:Version>ON</cds_dt:Version>
        <cds_dt:ProvinceCode>ON</cds_dt:ProvinceCode>
      </HealthCard>
    </Demographics>
    <Reports>
      <ReportID>../../../../other-patient/evil</ReportID>
      <Class>Lab</Class>
      <SubClass>Chemistry</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion>
      <Content><MediaPath>companion.pdf</MediaPath></Content>
    </Reports>
    <Reports>
      <ReportID>..\\..\\windows\\evil</ReportID>
      <Class>Diagnostic Imaging Report</Class>
      <SubClass>Ultrasound</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion>
      <Content><Media>{b64_pdf}</Media></Content>
    </Reports>
    <Reports>
      <ReportID>../../quarantine/escape</ReportID>
      <Class>Consult</Class>
      <Format>Binary</Format>
      <FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion>
      <Content><MediaPath>spoofed_exe.pdf</MediaPath></Content>
    </Reports>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")

    zip_bytes = _make_zip(
        {
            "patient_traversal.xml": xml_bytes,
            "companion.pdf": VALID_MINIMAL_PDF,
            "spoofed_exe.pdf": b"MZ" + b"\x00" * 64,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        job, _, _ = _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_bytes,
            filename="traversal.zip",
            mode="initial",
            storage=staging_store,
            enclave_storage=enclave_store,
        )
        job_prefix = f"jobs/{job['id']}/"

        # Every single staging blob written MUST stay strictly under jobs/{job_id}/
        all_staging_blobs = staging_store.list_prefix(settings.staging_container, "")
        assert len(all_staging_blobs) > 0
        assert all(b.startswith(job_prefix) for b in all_staging_blobs), all_staging_blobs
        assert staging_store.list_prefix(settings.staging_container, "jobs/victim-job/") == []

        # Every enclave blob written MUST stay strictly under patient/{uuid}/migrated/{job_id}/
        _, enclave_container = get_enclave_storage("enclave-b2-xml", clinic_slug="b2-xml")
        all_enclave_blobs = enclave_store.list_prefix(enclave_container, "")
        assert len(all_enclave_blobs) >= 3
        for eb in all_enclave_blobs:
            assert ".." not in eb.split("/")
            assert eb.startswith("patient/")
            assert f"/migrated/{job['id']}/" in eb

        # Warning recorded for sanitized unsafe patient key
        with sconn.cursor() as scur:
            scur.execute(
                "SELECT warning_code FROM public.migration_warnings WHERE job_id = %s",
                (str(job["id"]),),
            )
            warn_codes = {r["warning_code"] for r in scur.fetchall()}
        assert "sanitized_unsafe_patient_key" in warn_codes

        # Stage 6 wipe deletes 100% of staging blobs (0 escapees left behind)
        record_final_acceptance(sconn, job_id=job["id"], user=clinician)
        sconn.commit()
        execute_staging_wipe(
            sconn,
            econn,
            job_id=job["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=staging_store,
            enclave_storage=enclave_store,
        )
        assert staging_store.list_prefix(settings.staging_container, "") == []


def test_blocker2_staging_wipe_blocks_if_recorded_path_escapes_job_scope(
    clean_databases, tmp_path: Path
):
    clinic_id, clinician = _seed_user("b2-wipe", "dr.b2.wipe@clinic.test")
    staging_store = LocalFSStorageBackend(str(tmp_path / "staging"))
    enclave_store = LocalFSStorageBackend(str(tmp_path / "enclave"))

    zip_bytes = _make_zip(
        {
            "SYN-W-01.xml": _lab_rad_patient_xml(patient_key="SYN-W-01"),
            "lab_report.pdf": VALID_MINIMAL_PDF,
            "rad_report.pdf": VALID_MINIMAL_PDF,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        job, _, _ = _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_bytes,
            filename="wipe_guard.zip",
            mode="initial",
            storage=staging_store,
            enclave_storage=enclave_store,
        )
        record_final_acceptance(sconn, job_id=job["id"], user=clinician)
        with sconn.cursor() as scur:
            scur.execute(
                "UPDATE public.migration_patients SET archive_blob_path = %s WHERE job_id = %s",
                ("jobs/other-job/escaped.pdf", str(job["id"])),
            )
        sconn.commit()

        with pytest.raises(WipeBlockedError, match="staging_blob_path_outside_job_scope"):
            execute_staging_wipe(
                sconn,
                econn,
                job_id=job["id"],
                actor_id=clinician.id,
                actor_role=clinician.role,
                storage=staging_store,
                enclave_storage=enclave_store,
            )


# ===========================================================================
# BLOCKER 3: Clinic-supplied {patient_key}_chart.pdf validation
# ===========================================================================


@pytest.mark.parametrize(
    ("label", "payload", "expected_code"),
    [
        ("pe_exe", b"MZ" + b"\x90" * 64, "hostile_executable_payload"),
        ("elf_bin", b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 32, "hostile_executable_payload"),
        ("html_script", b"<html><body><script>alert(1)</script></body></html>", "hostile_attachment_payload"),
        ("polyglot_html_pdf", b"<html><script>x()</script></html>%PDF-1.4\n%%EOF\n", "hostile_attachment_payload"),
        ("corrupt_non_pdf", b"This is plain corrupt garbage without PDF header.", "invalid_pdf_header"),
        ("empty_file", b"", "empty_attachment"),
    ],
)
def test_blocker3_clinic_supplied_chart_pdf_rejects_and_quarantines_hostile_files(
    clean_databases, tmp_path: Path, label: str, payload: bytes, expected_code: str
):
    clinic_id, clinician = _seed_user(f"b3-{label}", f"dr.b3.{label}@clinic.test")
    staging_store = LocalFSStorageBackend(str(tmp_path / "staging"))
    enclave_store = LocalFSStorageBackend(str(tmp_path / "enclave"))
    settings = get_settings()

    pkey = f"SYN-CH-{label.upper()}"
    xml_bytes = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{pkey}</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName><cds_dt:Part>Alex</cds_dt:Part></cds_dt:FirstName>
          <cds_dt:LastName><cds_dt:Part>Archive</cds_dt:Part></cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>1975-03-10</DateOfBirth>
      <Gender>M</Gender>
    </Demographics>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")

    zip_bytes = _make_zip(
        {
            f"{pkey}.xml": xml_bytes,
            f"{pkey}_chart.pdf": payload,
        }
    )

    with staging_conn() as sconn, enclave_conn() as econn:
        job, _, _ = _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_bytes,
            filename=f"{label}.zip",
            mode="initial",
            storage=staging_store,
            enclave_storage=enclave_store,
        )

        # Patient archive fell back to safely generated PDF; hostile bytes quarantined, never cut over
        with sconn.cursor() as scur:
            scur.execute(
                "SELECT archive_source, archive_blob_path, risk_reasons FROM public.migration_patients WHERE job_id = %s",
                (str(job["id"]),),
            )
            pat = scur.fetchone()
            scur.execute(
                "SELECT warning_code, severity FROM public.migration_warnings WHERE job_id = %s",
                (str(job["id"]),),
            )
            warns = scur.fetchall()

        assert pat["archive_source"] == "generated"
        assert "quarantined_clinic_chart_pdf" in pat["risk_reasons"]
        assert any(w["warning_code"] == expected_code for w in warns), warns

        q_blobs = staging_store.list_prefix(settings.staging_container, f"jobs/{job['id']}/quarantine/")
        assert len(q_blobs) == 1
        assert staging_store.get_bytes(settings.staging_container, q_blobs[0]) == payload

        # Enclave legacy_chart_archive must be a real %PDF- generated archive, NEVER the hostile payload
        _, enclave_container = get_enclave_storage(f"enclave-b3-{label}", clinic_slug=f"b3-{label}")
        with econn.cursor() as ecur:
            ecur.execute(
                "SELECT content_url, fhir_resource FROM public.fhir_documents WHERE document_type = 'legacy_chart_archive'"
            )
            arch_doc = ecur.fetchone()
        assert arch_doc["fhir_resource"]["archiveSource"] == "generated"
        enclave_pdf = enclave_store.get_bytes(enclave_container, arch_doc["content_url"])
        assert enclave_pdf.startswith(b"%PDF-")
        if payload:
            assert enclave_pdf != payload


def test_blocker3_clinic_supplied_chart_pdf_accepts_valid_pdf_and_fails_closed_on_scanner_outage(
    clean_databases, tmp_path: Path, monkeypatch
):
    clinic_id, clinician = _seed_user("b3-valid", "dr.b3.valid@clinic.test")
    staging_store = LocalFSStorageBackend(str(tmp_path / "staging"))
    enclave_store = LocalFSStorageBackend(str(tmp_path / "enclave"))

    pkey = "SYN-CH-VALID"
    xml_bytes = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cds_dt="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{pkey}</UniqueVendorIdSequence>
      <Names>
        <cds_dt:LegalName namePurpose="L">
          <cds_dt:FirstName><cds_dt:Part>Sam</cds_dt:Part></cds_dt:FirstName>
          <cds_dt:LastName><cds_dt:Part>Valid</cds_dt:Part></cds_dt:LastName>
        </cds_dt:LegalName>
      </Names>
      <DateOfBirth>1979-08-22</DateOfBirth>
      <Gender>F</Gender>
    </Demographics>
  </PatientRecord>
</OmdCds>
""".encode("utf-8")
    zip_bytes = _make_zip({f"{pkey}.xml": xml_bytes, f"{pkey}_chart.pdf": VALID_MINIMAL_PDF})

    # 1. Valid PDF is accepted as clinic_supplied
    with staging_conn() as sconn, enclave_conn() as econn:
        job, _, _ = _run_staged_to_cutover(
            sconn,
            econn,
            clinic_id=clinic_id,
            clinician=clinician,
            zip_bytes=zip_bytes,
            filename="valid_chart.zip",
            mode="initial",
            storage=staging_store,
            enclave_storage=enclave_store,
        )
        with sconn.cursor() as scur:
            scur.execute("SELECT archive_source FROM public.migration_patients WHERE job_id = %s", (str(job["id"]),))
            assert scur.fetchone()["archive_source"] == "clinic_supplied"

    # 2. Scanner outage during validate_attachment_bytes -> fail-closed blocking warning
    class _OutageScanner:
        def scan_bytes(self, _data: bytes):
            raise SecurityScanError("malware_scanner_unavailable", "clamd unreachable")

    monkeypatch.setattr("app.core.attachments.get_malware_scanner", lambda: _OutageScanner())
    res = validate_attachment_bytes(VALID_MINIMAL_PDF, declared_ext="pdf", filename=f"{pkey}_chart.pdf")
    assert res.accepted is False
    assert res.quarantine is True
    assert res.reason_code == "malware_scanner_unavailable"

    with staging_conn() as sconn, enclave_conn() as econn:
        job2 = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="delta",
            created_by=clinician.id,
            actor_role=clinician.role,
        )
        store_original_file(
            sconn,
            job_id=job2["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="outage_chart.zip",
            data=zip_bytes,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
            storage=staging_store,
        )
        sconn.commit()
        recon2 = run_dry_run_pipeline(
            sconn,
            econn,
            job_id=job2["id"],
            actor_id=clinician.id,
            actor_role=clinician.role,
            storage=staging_store,
        )
        assert recon2["blocking_unresolved_warnings"] >= 1
        with sconn.cursor() as scur:
            scur.execute(
                "SELECT warning_code, severity FROM public.migration_warnings WHERE job_id = %s",
                (str(job2["id"]),),
            )
            warns2 = scur.fetchall()
            scur.execute(
                "SELECT archive_source FROM public.migration_patients WHERE job_id = %s",
                (str(job2["id"]),),
            )
            assert scur.fetchone()["archive_source"] == "generated"
        assert any(
            w["warning_code"] == "malware_scanner_unavailable" and w["severity"] == "blocking"
            for w in warns2
        ), warns2


# ===========================================================================
# BLOCKER 4: Security rejection status & file_rejected audit log persistence
# ===========================================================================


def test_blocker4_api_dry_run_persists_rejected_file_and_audit_log_on_security_error(
    clean_databases,
):
    clinic_id, _ = _seed_user("b4-api", "dr.b4.api@clinic.test")
    client, csrf = _login("dr.b4.api@clinic.test")
    headers = {"X-CSRF-Token": csrf}

    # Test both zip-slip AND EICAR malware through the live API dry-run endpoint
    zip_slip_bytes = _make_zip({"../../etc/evil.xml": b"<OmdCds/>"})
    eicar_bytes = _make_zip({"patients/infected.xml": EICAR_SIGNATURE})

    for fname, payload, expected_prefix in [
        ("zip_slip.zip", zip_slip_bytes, "zip_slip"),
        ("eicar.zip", eicar_bytes, "malware_"),
    ]:
        job_id = client.post(
            "/api/jobs",
            json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
            headers=headers,
        ).json()["id"]

        up = client.post(
            f"/api/jobs/{job_id}/upload",
            data={"file_role": "cds_zip"},
            files={"file": (fname, payload, "application/zip")},
            headers=headers,
        )
        assert up.status_code == 200, up.text
        file_id = up.json()["file_id"]

        dr = client.post(f"/api/jobs/{job_id}/dry-run", headers=headers)
        assert dr.status_code == 400, dr.text
        reason_code = dr.json()["detail"]
        assert reason_code.startswith(expected_prefix), reason_code

        # Verify in a fresh DB connection that rejection status, audit_logs, and job failure persisted!
        with staging_conn() as sconn:
            with sconn.cursor() as cur:
                cur.execute(
                    "SELECT scan_status, scan_reason_code FROM public.migration_files WHERE id = %s",
                    (file_id,),
                )
                frow = cur.fetchone()
                cur.execute(
                    """
                    SELECT id, event_type, action, severity, resource_id, details
                    FROM public.audit_logs
                    WHERE job_id = %s AND event_type = 'file_rejected'
                    """,
                    (job_id,),
                )
                arow = cur.fetchone()
            jrow = get_job(sconn, job_id)

            assert frow["scan_status"] == "rejected"
            assert frow["scan_reason_code"] == reason_code
            assert arow is not None
            assert arow["action"] == "scan_rejected"
            assert arow["severity"] == "warning"
            assert arow["resource_id"] == file_id
            assert arow["details"]["scan_status"] == "rejected"
            assert arow["details"]["scan_reason_code"] == reason_code
            assert jrow["status"] == "failed"
            assert jrow["error_code"] == reason_code

            # Confirm append-only immutability on the persisted file_rejected audit row remains enforced
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                with sconn.cursor() as cur:
                    cur.execute("DELETE FROM public.audit_logs WHERE id = %s", (arow["id"],))
            sconn.rollback()


def test_blocker4_worker_persists_rejected_file_audit_and_specific_reason_code(
    clean_databases,
):
    clinic_id, clinician = _seed_user("b4-worker", "dr.b4.worker@clinic.test")

    # Build a zip-bomb payload (high compression ratio)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.txt", b"A" * (5 * 1024 * 1024))
    zip_bomb_bytes = buf.getvalue()

    with staging_conn() as sconn:
        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clinician.id,
            actor_role=clinician.role,
        )
        frec = store_original_file(
            sconn,
            job_id=job["id"],
            clinic_id=clinic_id,
            file_role="cds_zip",
            original_filename="bomb.zip",
            data=zip_bomb_bytes,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
        )
        queue_dry_run(sconn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        sconn.commit()

    # Worker claims and processes the queued job (if the live Docker worker container
    # already claimed it in the background, wait briefly for it to finish).
    worked = process_next_queued_job()
    if not worked:
        import time as _time

        for _ in range(20):
            with staging_conn() as check_conn:
                cur_j = get_job(check_conn, job["id"])
                if cur_j and cur_j["status"] == "failed":
                    break
            _time.sleep(0.1)

    # Fresh DB check: file rejected, audit persisted, and job error_code has specific reason_code!
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT scan_status, scan_reason_code FROM public.migration_files WHERE id = %s",
                (str(frec["id"]),),
            )
            frow = cur.fetchone()
            cur.execute(
                """
                SELECT event_type, action, resource_id, details
                FROM public.audit_logs
                WHERE job_id = %s AND event_type = 'file_rejected'
                """,
                (str(job["id"]),),
            )
            arow = cur.fetchone()
        jrow = get_job(sconn, job["id"])

    assert frow["scan_status"] == "rejected"
    assert frow["scan_reason_code"] == "zip_bomb_ratio_exceeded"
    assert arow is not None
    assert arow["resource_id"] == str(frec["id"])
    assert arow["details"]["scan_reason_code"] == "zip_bomb_ratio_exceeded"
    assert jrow["status"] == "failed"
    assert jrow["error_code"] == "zip_bomb_ratio_exceeded"
    assert jrow["error_code"] != "SecurityScanError"
