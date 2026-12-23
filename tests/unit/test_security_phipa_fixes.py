"""Targeted regression tests for Security & PHIPA Fixes (Bugs 4, 5, 6, 7, and 8)."""

from __future__ import annotations

import base64
import io
import zipfile
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.core.attachments import validate_attachment_bytes
from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.cds_parser import parse_cds_patient_xml
from app.core.cutover_writer import PreflightError, execute_cutover
from app.core.encryption import FieldEncryptor
from app.core.fhir_mapper import map_patient_chart
from app.core.jobs import create_job, get_job, transition_job
from app.core.pipeline import run_dry_run_pipeline, verify_enclave_clinic_binding
from app.core.staging_wipe import (
    WipeBlockedError,
    confirm_staging_destruction,
    execute_staging_wipe,
)
from app.core.upload import (
    LocalFSStorageBackend,
    MalwareScanner,
    SecurityScanError,
    UploadSessionScopeError,
    complete_sas_upload,
    get_storage,
    store_original_file,
)
from app.core.validator import record_cutover_signoff, record_final_acceptance
from app.db.session import enclave_conn, staging_conn
from app.main import app
from tests.fixtures.synthetic.generator import build_ps_suite_export_kit, make_synthetic_pdf_bytes


def _seed_user(
    slug: str,
    email: str,
    *,
    role: str = "clinic_clinician",
    enclave_id: str | None = None,
    password: str = "StrongPass123!",
) -> tuple[str, AuthenticatedUser]:
    with staging_conn() as conn:
        cid, uid = create_clinic_and_user(
            conn,
            clinic_slug=slug,
            clinic_name=f"Clinic {slug}",
            enclave_identifier=enclave_id or f"enclave-{slug}",
            user_email=email,
            user_full_name=f"User {slug}",
            role=role,
            password=password,
        )
        conn.commit()
    return str(cid), AuthenticatedUser(
        id=uid, clinic_id=cid, email=email, full_name=f"User {slug}", role=role
    )


def _login(email: str, password: str = "StrongPass123!") -> tuple[TestClient, str]:
    client = TestClient(app)
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return client, r.json()["csrf_token"]


def _make_dicom_bytes() -> bytes:
    return (b"\x00" * 128) + b"DICM" + b"\x02\x00\x00\x00UL\x04\x00\x00\x00\x00\x00"


def _make_single_patient_zip(
    *,
    patient_id: str = "SEC-101",
    hin: str = "9912345678",
    include_dicom: bool = False,
) -> bytes:
    dcm_xml = (
        """
    <Reports>
      <ReportID>R-DCM-1</ReportID>
      <Class>Diagnostic Imaging Report</Class>
      <SubClass>Raw DICOM</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>dcm</FileExtensionAndVersion>
      <FilePath>imaging/study.dcm</FilePath>
    </Reports>"""
        if include_dicom
        else ""
    )
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>{patient_id}</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Jordan</cdsd:FirstName><cdsd:LastName>Synthetic</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1984-06-15</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard><cdsd:Number>{hin}</cdsd:Number><cdsd:ProvinceCode>ON</cdsd:ProvinceCode></HealthCard>
    </Demographics>{dcm_xml}
  </PatientRecord>
</OmdCds>""".encode("utf-8")
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr(f"patients/{patient_id}.xml", xml)
        if include_dicom:
            zf.writestr("imaging/study.dcm", _make_dicom_bytes())
    return zbuf.getvalue()


def _advance_job_to_accepted(
    *,
    clinic_id: str,
    clinician: AuthenticatedUser,
    zip_bytes: bytes,
) -> str:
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
            original_filename="export.zip",
            data=zip_bytes,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
        )
        sconn.commit()
        recon = run_dry_run_pipeline(
            sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role
        )
        with sconn.cursor() as cur:
            cur.execute(
                "UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s",
                (str(job["id"]),),
            )
        record_cutover_signoff(
            sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"]
        )
        sconn.commit()
        execute_cutover(
            sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role
        )
        record_final_acceptance(sconn, job_id=job["id"], user=clinician, notes="Accepted for wipe test")
        sconn.commit()
        return str(job["id"])


# =============================================================================
# BUG 4 — Missing job-status guard on all 6 upload endpoints + pipeline guard
# =============================================================================


@pytest.mark.parametrize(
    "blocked_status",
    ["queued_dry_run", "scanned", "approved", "cut_over", "accepted", "wiped"],
)
def test_bug4_all_six_upload_endpoints_reject_non_uploadable_job_statuses(
    clean_databases, blocked_status: str
):
    clinic_id, _ = _seed_user(f"bug4-{blocked_status}", f"dr.bug4.{blocked_status}@clinic.test")
    client, csrf = _login(f"dr.bug4.{blocked_status}@clinic.test")
    headers = {"X-CSRF-Token": csrf}

    # Create job (starts in 'uploaded')
    r_job = client.post(
        "/api/jobs",
        json={"clinic_id": clinic_id, "adapter_name": "ps_suite", "mode": "initial"},
        headers=headers,
    )
    assert r_job.status_code == 200
    job_id = r_job.json()["id"]

    # Pre-initialize a chunked session and a SAS session while job is still 'uploaded'
    r_chunk_init = client.post(
        f"/api/jobs/{job_id}/uploads/init",
        json={"file_role": "cds_zip", "original_filename": "pre.zip", "total_chunks": 1},
        headers=headers,
    )
    assert r_chunk_init.status_code == 200
    chunk_session_id = r_chunk_init.json()["session_id"]

    r_sas_init = client.post(
        f"/api/jobs/{job_id}/uploads/sas",
        json={
            "file_role": "cds_zip",
            "original_filename": "pre_sas.zip",
            "expected_size_bytes": 16,
        },
        headers=headers,
    )
    assert r_sas_init.status_code == 200
    sas_session_id = r_sas_init.json()["session_id"]

    # Force job into blocked_status to verify EVERY upload endpoint enforces the status guard
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "UPDATE public.migration_jobs SET status = %s WHERE id = %s",
                (blocked_status, job_id),
            )
        sconn.commit()

    expected_detail = f"upload_not_allowed_in_status:{blocked_status}"

    # 1. Multipart upload: POST /api/jobs/{job_id}/upload
    r1 = client.post(
        f"/api/jobs/{job_id}/upload",
        data={"file_role": "address_book_csv"},
        files={"file": ("AddressBook.csv", b"name,phone\nA,123\n", "text/csv")},
        headers=headers,
    )
    assert r1.status_code == 409
    assert r1.json()["detail"] == expected_detail

    # 2. Chunked init: POST /api/jobs/{job_id}/uploads/init
    r2 = client.post(
        f"/api/jobs/{job_id}/uploads/init",
        json={"file_role": "cds_zip", "original_filename": "late.zip", "total_chunks": 1},
        headers=headers,
    )
    assert r2.status_code == 409
    assert r2.json()["detail"] == expected_detail

    # 3. Chunked PUT: PUT /api/uploads/{session_id}/chunks/{chunk_index}
    r3 = client.put(
        f"/api/uploads/{chunk_session_id}/chunks/0",
        content=b"late-chunk-bytes",
        headers=headers,
    )
    assert r3.status_code == 409
    assert r3.json()["detail"] == expected_detail

    # 4. Chunked complete: POST /api/uploads/{session_id}/complete
    r4 = client.post(
        f"/api/uploads/{chunk_session_id}/complete",
        headers=headers,
    )
    assert r4.status_code == 409
    assert r4.json()["detail"] == expected_detail

    # 5. SAS initiate: POST /api/jobs/{job_id}/uploads/sas
    r5 = client.post(
        f"/api/jobs/{job_id}/uploads/sas",
        json={
            "file_role": "cds_zip",
            "original_filename": "late_sas.zip",
            "expected_size_bytes": 32,
        },
        headers=headers,
    )
    assert r5.status_code == 409
    assert r5.json()["detail"] == expected_detail

    # 6. SAS complete: POST /api/jobs/{job_id}/uploads/sas/{session_id}/complete
    r6 = client.post(
        f"/api/jobs/{job_id}/uploads/sas/{sas_session_id}/complete",
        headers=headers,
    )
    assert r6.status_code == 409
    assert r6.json()["detail"] == expected_detail


def test_bug4_pipeline_refuses_scanned_job_with_unscanned_pending_files(clean_databases):
    clinic_id, clinician = _seed_user("bug4-pipe", "dr.bug4.pipe@clinic.test")
    zip_bytes = _make_single_patient_zip()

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
            original_filename="unscanned.zip",
            data=zip_bytes,
            uploaded_by=clinician.id,
            actor_role=clinician.role,
        )
        # Simulate a job marked 'scanned' while a 'pending' file sits unscanned
        transition_job(sconn, job_id=job["id"], to_status="scanned", actor_id=clinician.id, actor_role=clinician.role)
        sconn.commit()

        with pytest.raises(SecurityScanError, match="unscanned_files_present"):
            run_dry_run_pipeline(
                sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role
            )


# =============================================================================
# BUG 5 — Cross-tenant IDOR in SAS upload completion
# =============================================================================


def test_bug5_sas_upload_complete_blocks_cross_clinic_and_cross_job_idor(clean_databases):
    clinic_a_id, clin_a = _seed_user("idor-a", "dr.idor.a@clinic.test", enclave_id="enc-idor-a")
    clinic_b_id, clin_b = _seed_user("idor-b", "dr.idor.b@clinic.test", enclave_id="enc-idor-b")
    client_a, csrf_a = _login("dr.idor.a@clinic.test")
    client_b, csrf_b = _login("dr.idor.b@clinic.test")
    headers_a = {"X-CSRF-Token": csrf_a}
    headers_b = {"X-CSRF-Token": csrf_b}

    kit = build_ps_suite_export_kit()

    # Clinic A creates job_a; Clinic B creates job_b1 and job_b2
    job_a = client_a.post(
        "/api/jobs",
        json={"clinic_id": clinic_a_id, "adapter_name": "ps_suite", "mode": "initial"},
        headers=headers_a,
    ).json()["id"]
    job_b1 = client_b.post(
        "/api/jobs",
        json={"clinic_id": clinic_b_id, "adapter_name": "ps_suite", "mode": "initial"},
        headers=headers_b,
    ).json()["id"]
    job_b2 = client_b.post(
        "/api/jobs",
        json={"clinic_id": clinic_b_id, "adapter_name": "ps_suite", "mode": "initial"},
        headers=headers_b,
    ).json()["id"]

    # Clinic B initiates a SAS upload on job_b1 and uploads bytes directly to Azurite
    r_sas = client_b.post(
        f"/api/jobs/{job_b1}/uploads/sas",
        json={
            "file_role": "cds_zip",
            "original_filename": "clinic_b.zip",
            "expected_size_bytes": len(kit.cds_zip),
        },
        headers=headers_b,
    )
    assert r_sas.status_code == 200, r_sas.text
    sas_data = r_sas.json()
    session_b = sas_data["session_id"]

    put_res = httpx.put(
        sas_data["upload_url"],
        content=kit.cds_zip,
        headers=sas_data["required_headers"],
        timeout=30.0,
    )
    assert put_res.status_code in (200, 201), put_res.text

    # Attack 1 (Cross-tenant IDOR): Clinic A tries to complete Clinic B's SAS session using Clinic A's job_a
    r_cross_clinic = client_a.post(
        f"/api/jobs/{job_a}/uploads/sas/{session_b}/complete",
        headers=headers_a,
    )
    assert r_cross_clinic.status_code == 403
    assert r_cross_clinic.json()["detail"] == "sas_session_clinic_mismatch"

    # Attack 2 (Cross-job within same clinic): Clinic B tries to complete job_b1's session against job_b2
    r_cross_job = client_b.post(
        f"/api/jobs/{job_b2}/uploads/sas/{session_b}/complete",
        headers=headers_b,
    )
    assert r_cross_job.status_code == 403
    assert r_cross_job.json()["detail"] == "sas_session_job_mismatch"

    # Direct service-layer guard also enforces clinic & job ownership
    with staging_conn() as sconn:
        with pytest.raises(UploadSessionScopeError, match="sas_session_clinic_mismatch"):
            complete_sas_upload(
                sconn,
                session_id=session_b,
                actor_id=clin_a.id,
                actor_role=clin_a.role,
                expected_job_id=job_a,
                expected_clinic_id=clinic_a_id,
            )
        sconn.rollback()
        with pytest.raises(UploadSessionScopeError, match="sas_session_job_mismatch"):
            complete_sas_upload(
                sconn,
                session_id=session_b,
                actor_id=clin_b.id,
                actor_role=clin_b.role,
                expected_job_id=job_b2,
                expected_clinic_id=clinic_b_id,
            )
        sconn.rollback()

        # Verify no files were leaked onto job_a, job_b1, or job_b2 yet
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT count(*) AS cnt FROM public.migration_files WHERE job_id = ANY(%s::uuid[])",
                ([job_a, job_b1, job_b2],),
            )
            assert cur.fetchone()["cnt"] == 0

    # Legitimate completion by Clinic B on job_b1 succeeds
    r_ok = client_b.post(
        f"/api/jobs/{job_b1}/uploads/sas/{session_b}/complete",
        headers=headers_b,
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["size_bytes"] == len(kit.cds_zip)


# =============================================================================
# BUG 6 — Inline base64 <Media> bypasses ClamAV
# =============================================================================


class _SpyMalwareScanner(MalwareScanner):
    def __init__(self, *, clean: bool = True, reason: str | None = None, exc: Exception | None = None):
        self.clean = clean
        self.reason = reason
        self.exc = exc
        self.scanned_payloads: list[bytes] = []

    def scan_bytes(self, data: bytes) -> tuple[bool, str | None]:
        self.scanned_payloads.append(data)
        if self.exc is not None:
            raise self.exc
        return self.clean, self.reason


def test_bug6_validate_attachment_bytes_scans_with_malware_scanner_and_fails_closed(monkeypatch):
    valid_pdf = make_synthetic_pdf_bytes("Inline Report", ["Looks like a normal PDF header."])

    # 1. Scanner detects non-EICAR malware -> quarantined cleanly
    infected_scanner = _SpyMalwareScanner(clean=False, reason="malware_detected:Trojan.PDF.Synthetic")
    monkeypatch.setattr("app.core.attachments.get_malware_scanner", lambda: infected_scanner)
    res_inf = validate_attachment_bytes(valid_pdf, declared_ext="PDF 1.4", filename="report.pdf")
    assert infected_scanner.scanned_payloads == [valid_pdf]
    assert res_inf.accepted is False
    assert res_inf.quarantine is True
    assert res_inf.reason_code == "malware_detected:Trojan.PDF.Synthetic"

    # 2. Scanner unavailable (SecurityScanError) -> fails closed (quarantined)
    down_scanner = _SpyMalwareScanner(exc=SecurityScanError("malware_scanner_unavailable", "clamd down"))
    monkeypatch.setattr("app.core.attachments.get_malware_scanner", lambda: down_scanner)
    res_down = validate_attachment_bytes(valid_pdf, declared_ext="PDF 1.4", filename="report.pdf")
    assert down_scanner.scanned_payloads == [valid_pdf]
    assert res_down.accepted is False
    assert res_down.quarantine is True
    assert res_down.reason_code == "malware_scanner_unavailable"

    # 3. Scanner factory raises unexpected RuntimeError -> fails closed
    monkeypatch.setattr(
        "app.core.attachments.get_malware_scanner",
        lambda: (_ for _ in ()).throw(RuntimeError("scanner_not_configured")),
    )
    res_err = validate_attachment_bytes(valid_pdf, declared_ext="PDF 1.4", filename="report.pdf")
    assert res_err.accepted is False
    assert res_err.quarantine is True
    assert res_err.reason_code == "malware_scanner_unavailable"


def test_bug6_inline_base64_media_is_scanned_and_quarantined_on_malware_or_outage(
    tmp_path: Path, monkeypatch
):
    storage = LocalFSStorageBackend(str(tmp_path))
    encryptor = FieldEncryptor()
    settings = get_settings()
    pdf_bytes = make_synthetic_pdf_bytes("Inline Base64 PDF", ["Synthetic embedded content."])
    pdf_b64 = base64.b64encode(pdf_bytes).decode("ascii")

    xml_bytes = f"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>B6-101</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Alex</cdsd:FirstName><cdsd:LastName>Media</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1981-04-10</DateOfBirth>
      <Gender>M</Gender>
      <HealthCard><cdsd:Number>6123456789</cdsd:Number><cdsd:ProvinceCode>ON</cdsd:ProvinceCode></HealthCard>
    </Demographics>
    <Reports>
      <ReportID>R-INLINE-1</ReportID>
      <Class>Consultant</Class>
      <SubClass>Embedded PDF</SubClass>
      <Format>Binary</Format>
      <FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion>
      <Content><Media>{pdf_b64}</Media></Content>
    </Reports>
  </PatientRecord>
</OmdCds>""".encode("utf-8")

    # Case A: Scanner flags malware inside decoded inline base64 <Media>
    job_id_a = str(uuid4())
    spy_malware = _SpyMalwareScanner(clean=False, reason="malware_detected:Pdf.Trojan.Inline")
    monkeypatch.setattr("app.core.attachments.get_malware_scanner", lambda: spy_malware)

    chart_a = parse_cds_patient_xml(xml_bytes, source_file="B6-101.xml", job_id=job_id_a, storage=storage)
    bundle_a = map_patient_chart(
        chart_a,
        job_id=job_id_a,
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    assert spy_malware.scanned_payloads == [pdf_bytes]
    docs_a = [r for r in bundle_a.records if r.target_table == "fhir_documents"]
    assert len(docs_a) == 1
    assert docs_a[0].blob_staging_path is None
    assert docs_a[0].blob_target_path is None
    assert docs_a[0].row["content_url"] is None
    assert docs_a[0].row["fhir_resource"]["quarantined"] is True
    assert docs_a[0].row["fhir_resource"]["quarantineReason"] == "malware_detected:Pdf.Trojan.Inline"
    # Decoded extracted blob must be removed from extracted/ and moved to quarantine/
    assert storage.list_prefix(settings.staging_container, f"jobs/{job_id_a}/extracted/") == []
    assert len(storage.list_prefix(settings.staging_container, f"jobs/{job_id_a}/quarantine/")) == 1

    # Case B: Scanner unavailable during inline base64 <Media> validation -> fail closed with blocking warning
    job_id_b = str(uuid4())
    spy_down = _SpyMalwareScanner(exc=SecurityScanError("malware_scanner_unavailable"))
    monkeypatch.setattr("app.core.attachments.get_malware_scanner", lambda: spy_down)

    chart_b = parse_cds_patient_xml(xml_bytes, source_file="B6-101.xml", job_id=job_id_b, storage=storage)
    bundle_b = map_patient_chart(
        chart_b,
        job_id=job_id_b,
        source_system="ps_suite",
        encryptor=encryptor,
        storage=storage,
        zip_member_index={},
        companion_loader=lambda _: b"",
    )
    assert spy_down.scanned_payloads == [pdf_bytes]
    docs_b = [r for r in bundle_b.records if r.target_table == "fhir_documents"]
    assert docs_b[0].row["content_url"] is None
    assert docs_b[0].row["fhir_resource"]["quarantined"] is True
    assert storage.list_prefix(settings.staging_container, f"jobs/{job_id_b}/extracted/") == []
    assert any(
        w["code"] == "malware_scanner_unavailable" and w["severity"] == "blocking"
        for w in bundle_b.warnings
    )


# =============================================================================
# BUG 7 — Two-phase destruction confirmation + DICOM pre-wipe gate
# =============================================================================


def test_bug7_wipe_ui_template_has_no_hardcoded_confirm_key_purged():
    tpl_path = Path(__file__).resolve().parents[2] / "app" / "templates" / "job_detail.html"
    tpl_text = tpl_path.read_text(encoding="utf-8")
    assert "confirm_key_purged=true" not in tpl_text
    assert "/confirm-destruction" in tpl_text
    assert "confirm-dicom-disposition" in tpl_text


def test_bug7_two_phase_destruction_without_dicom_proceeds_then_confirms(clean_databases):
    clinic_id, clinician = _seed_user("bug7-nodcm", "dr.bug7.nodcm@clinic.test")
    job_id = _advance_job_to_accepted(
        clinic_id=clinic_id,
        clinician=clinician,
        zip_bytes=_make_single_patient_zip(patient_id="B7-NO-DCM", include_dicom=False),
    )
    client, csrf = _login("dr.bug7.nodcm@clinic.test")
    headers = {"X-CSRF-Token": csrf}

    # Phase 1: Default wipe (no confirm_key_purged, no DICOM present -> succeeds without blocking)
    r_wipe = client.post(f"/api/jobs/{job_id}/wipe", headers=headers)
    assert r_wipe.status_code == 200, r_wipe.text
    wipe_data = r_wipe.json()
    assert wipe_data["status"] == "deletion_requested"
    assert wipe_data["destruction_confirmed"] is False
    assert wipe_data["key_purged"] is False

    # Verify DB record is NOT falsely marked destruction_confirmed
    with staging_conn() as sconn:
        assert get_job(sconn, job_id)["status"] == "wiped"
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT status, key_purged, confirmed_at, verification_json FROM public.migration_destruction_records WHERE job_id = %s",
                (job_id,),
            )
            rec = cur.fetchone()
            assert rec["status"] == "deletion_requested"
            assert rec["key_purged"] is False
            assert rec["confirmed_at"] is None
            assert rec["verification_json"]["destruction_confirmed"] is False

    # UI now renders Phase 2 confirmation action (never hardcoded key purge on Phase 1)
    r_ui = client.get(f"/ui/jobs/{job_id}")
    assert r_ui.status_code == 200
    assert "confirmDestruction()" in r_ui.text

    # Phase 2: Partial confirmations MUST be rejected with 409
    r_p1 = client.post(
        f"/api/jobs/{job_id}/confirm-destruction",
        json={"confirm_key_purged": True, "confirm_backup_retention_expired": False},
        headers=headers,
    )
    assert r_p1.status_code == 409
    r_p2 = client.post(
        f"/api/jobs/{job_id}/confirm-destruction",
        json={"confirm_key_purged": False, "confirm_backup_retention_expired": True},
        headers=headers,
    )
    assert r_p2.status_code == 409

    # Phase 2: Explicit confirmation of BOTH key purge & backup expiry marks destruction_confirmed=True
    r_confirm = client.post(
        f"/api/jobs/{job_id}/confirm-destruction",
        json={"confirm_key_purged": True, "confirm_backup_retention_expired": True},
        headers=headers,
    )
    assert r_confirm.status_code == 200, r_confirm.text
    cdata = r_confirm.json()
    assert cdata["status"] == "destruction_confirmed"
    assert cdata["destruction_confirmed"] is True
    assert cdata["key_purged"] is True
    assert cdata["confirmed_at"] is not None

    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT status, key_purged, confirmed_at FROM public.migration_destruction_records WHERE job_id = %s",
                (job_id,),
            )
            rec2 = cur.fetchone()
            assert rec2["status"] == "destruction_confirmed"
            assert rec2["key_purged"] is True
            assert rec2["confirmed_at"] is not None


def test_bug7_dicom_pre_wipe_gate_blocks_until_explicit_disposition_confirmed(clean_databases):
    clinic_id, clinician = _seed_user("bug7-dcm", "dr.bug7.dcm@clinic.test")
    job_id = _advance_job_to_accepted(
        clinic_id=clinic_id,
        clinician=clinician,
        zip_bytes=_make_single_patient_zip(patient_id="B7-DCM", include_dicom=True),
    )
    client, csrf = _login("dr.bug7.dcm@clinic.test")
    headers = {"X-CSRF-Token": csrf}

    # UI renders DICOM disposition checkbox while in 'accepted' status
    r_ui = client.get(f"/ui/jobs/{job_id}")
    assert r_ui.status_code == 200
    assert 'id="confirm-dicom-disposition"' in r_ui.text

    # Confirm-destruction cannot run before Phase 1 wipe
    r_early_confirm = client.post(
        f"/api/jobs/{job_id}/confirm-destruction",
        json={"confirm_key_purged": True, "confirm_backup_retention_expired": True},
        headers=headers,
    )
    assert r_early_confirm.status_code == 409

    # Phase 1 wipe WITHOUT confirm_dicom_disposition=true MUST block with 409 and preserve staging blobs
    r_blocked = client.post(f"/api/jobs/{job_id}/wipe", headers=headers)
    assert r_blocked.status_code == 409
    assert "dicom_disposition_confirmation_required" in r_blocked.json()["detail"]

    settings = get_settings()
    storage = get_storage()
    assert len(storage.list_prefix(settings.staging_container, f"jobs/{job_id}/quarantine/")) >= 1

    # Phase 1 wipe WITH confirm_dicom_disposition=true succeeds and records deletion_requested (not confirmed!)
    r_ok = client.post(
        f"/api/jobs/{job_id}/wipe?confirm_dicom_disposition=true",
        headers=headers,
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["status"] == "deletion_requested"
    assert r_ok.json()["destruction_confirmed"] is False
    assert r_ok.json()["key_purged"] is False
    assert storage.list_prefix(settings.staging_container, f"jobs/{job_id}/") == []

    # Direct service-layer confirm_staging_destruction transitions to destruction_confirmed
    with staging_conn() as sconn, enclave_conn() as econn:
        with pytest.raises(WipeBlockedError):
            confirm_staging_destruction(
                sconn,
                econn,
                job_id=job_id,
                actor_id=clinician.id,
                actor_role=clinician.role,
                confirm_key_purged=True,
                confirm_backup_retention_expired=False,
            )
        sconn.rollback()
        confirmed = confirm_staging_destruction(
            sconn,
            econn,
            job_id=job_id,
            actor_id=clinician.id,
            actor_role=clinician.role,
            confirm_key_purged=True,
            confirm_backup_retention_expired=True,
        )
        assert confirmed["status"] == "destruction_confirmed"
        assert confirmed["key_purged"] is True


# =============================================================================
# BUG 8 — Dry-run skips enclave_clinic_binding check
# =============================================================================


def test_bug8_dry_run_verifies_enclave_clinic_binding_before_querying_patients(
    clean_databases, monkeypatch
):
    clinic_a_id, clin_a = _seed_user("b8-clinic-a", "dr.b8.a@clinic.test", enclave_id="enc-b8-a")
    clinic_b_id, clin_b = _seed_user("b8-clinic-b", "dr.b8.b@clinic.test", enclave_id="enc-b8-b")
    shared_zip = _make_single_patient_zip(patient_id="B8-PAT-1", hin="8812345678")

    # Clinic A completes cutover -> binds enclave_clinic_binding to Clinic A & writes patient to fhir_patients
    with staging_conn() as sconn, enclave_conn() as econn:
        job_a = create_job(
            sconn,
            clinic_id=clinic_a_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clin_a.id,
            actor_role=clin_a.role,
        )
        store_original_file(
            sconn,
            job_id=job_a["id"],
            clinic_id=clinic_a_id,
            file_role="cds_zip",
            original_filename="clinic_a.zip",
            data=shared_zip,
            uploaded_by=clin_a.id,
            actor_role=clin_a.role,
        )
        sconn.commit()
        recon_a = run_dry_run_pipeline(
            sconn, econn, job_id=job_a["id"], actor_id=clin_a.id, actor_role=clin_a.role
        )
        with sconn.cursor() as cur:
            cur.execute(
                "UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s",
                (str(job_a["id"]),),
            )
        record_cutover_signoff(
            sconn, job_id=job_a["id"], user=clin_a, acknowledged_scope_limits=recon_a["scope_gaps"]
        )
        sconn.commit()
        execute_cutover(
            sconn, econn, job_id=job_a["id"], actor_id=clin_a.id, actor_role=clin_a.role
        )

        # Clinic B creates a job with the exact same patient HIN/DOB and runs dry-run against Clinic A's enclave
        job_b = create_job(
            sconn,
            clinic_id=clinic_b_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=clin_b.id,
            actor_role=clin_b.role,
        )
        store_original_file(
            sconn,
            job_id=job_b["id"],
            clinic_id=clinic_b_id,
            file_role="cds_zip",
            original_filename="clinic_b.zip",
            data=shared_zip,
            uploaded_by=clin_b.id,
            actor_role=clin_b.role,
        )
        sconn.commit()

        # Spy on match_patient_in_enclave to prove fhir_patients is NEVER queried on mismatch
        dedup_called = False

        def _forbid_enclave_patient_lookup(*args, **kwargs):
            nonlocal dedup_called
            dedup_called = True
            raise AssertionError("match_patient_in_enclave must not be called when enclave_clinic_binding mismatches")

        monkeypatch.setattr("app.core.pipeline.match_patient_in_enclave", _forbid_enclave_patient_lookup)

        with pytest.raises(PreflightError, match="enclave_clinic_identity_mismatch"):
            run_dry_run_pipeline(
                sconn, econn, job_id=job_b["id"], actor_id=clin_b.id, actor_role=clin_b.role
            )
        sconn.rollback()
        assert dedup_called is False

        # Verify zero patient rows were staged for job_b (no match info leaked)
        with sconn.cursor() as cur:
            cur.execute(
                "SELECT count(*) AS cnt FROM public.migration_patients WHERE job_id = %s",
                (str(job_b["id"]),),
            )
            assert cur.fetchone()["cnt"] == 0

        # Also verify API endpoint rejects Clinic B's dry-run with enclave_clinic_identity_mismatch
        client_b, csrf_b = _login("dr.b8.b@clinic.test")
        r_api = client_b.post(
            f"/api/jobs/{job_b['id']}/dry-run",
            headers={"X-CSRF-Token": csrf_b},
        )
        assert r_api.status_code == 400
        assert r_api.json()["detail"] == "enclave_clinic_identity_mismatch"

        # Same clinic (Clinic A) passes binding verification cleanly
        meta_ok = verify_enclave_clinic_binding(sconn, econn, clinic_id=clinic_a_id)
        assert meta_ok["enclave_identifier"] == "enc-b8-a"
