"""Integration tests for Workstream 1 (imaging + bulk_pdf dedup) and Workstream 2 (sessions/CSRF + append-only audit_logs)."""

from __future__ import annotations

import csv
import io
import zipfile

import psycopg
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from app.config import get_settings, reset_settings_cache
from app.core.auth import AuthenticatedUser, create_clinic_and_user
from app.core.cutover_writer import execute_cutover
from app.core.jobs import create_job
from app.core.pipeline import run_dry_run_pipeline
from app.core.upload import get_storage, store_original_file
from app.core.validator import record_cutover_signoff, resolve_duplicate_patient
from app.db.session import enclave_conn, staging_conn
from app.main import app
from tests.fixtures.synthetic.generator import make_synthetic_pdf_bytes, make_synthetic_tiff_bytes


def _seed_user(slug: str, email: str, password: str = "StrongPass123!"):
    with staging_conn() as conn:
        cid, uid = create_clinic_and_user(
            conn,
            clinic_slug=slug,
            clinic_name=f"Clinic {slug}",
            enclave_identifier=f"enclave-{slug}",
            user_email=email,
            user_full_name="Dr. Security",
            role="clinic_clinician",
            password=password,
        )
        conn.commit()
    return cid, AuthenticatedUser(
        id=uid, clinic_id=cid, email=email, full_name="Dr. Security", role="clinic_clinician"
    )


def test_session_cookie_flags_csrf_403_and_server_side_logout_revocation(clean_databases, monkeypatch):
    clinic_id, _ = _seed_user("sec-clinic", "dr.sec@clinic.test")
    client = TestClient(app)

    # 1. Login in local mode -> HttpOnly, SameSite=lax (no Secure in local)
    r_login = client.post(
        "/api/auth/login",
        json={"email": "dr.sec@clinic.test", "password": "StrongPass123!"},
    )
    assert r_login.status_code == 200
    login_data = r_login.json()
    csrf_token = login_data["csrf_token"]
    bearer_token = login_data["access_token"]
    assert csrf_token

    set_cookies = r_login.headers.get_list("set-cookie")
    session_cookie_hdr = [c for c in set_cookies if c.startswith("migration_session=")][0]
    assert "httponly" in session_cookie_hdr.lower()
    assert "samesite=lax" in session_cookie_hdr.lower()
    assert "secure" not in session_cookie_hdr.lower()

    # 2. Verify Secure flag IS enforced when APP_ENV != local
    fake_prod_settings = get_settings().model_copy(update={"app_env": "production"})
    monkeypatch.setattr("app.main.get_settings", lambda: fake_prod_settings)
    prod_client = TestClient(app)
    r_prod_login = prod_client.post(
        "/api/auth/login",
        json={"email": "dr.sec@clinic.test", "password": "StrongPass123!"},
    )
    assert r_prod_login.status_code == 200
    prod_cookie_hdr = [c for c in r_prod_login.headers.get_list("set-cookie") if c.startswith("migration_session=")][0]
    assert "httponly" in prod_cookie_hdr.lower()
    assert "samesite=lax" in prod_cookie_hdr.lower()
    assert "secure" in prod_cookie_hdr.lower()
    monkeypatch.undo()

    # 3. Cookie-authenticated state-changing POST WITHOUT CSRF token -> 403
    r_no_csrf = client.post(
        "/api/jobs",
        json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
    )
    assert r_no_csrf.status_code == 403
    assert r_no_csrf.json()["detail"] == "csrf_token_invalid"

    # 4. Cookie-authenticated state-changing POST WITH INVALID CSRF token -> 403
    r_bad_csrf = client.post(
        "/api/jobs",
        json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
        headers={"X-CSRF-Token": "wrong-token"},
    )
    assert r_bad_csrf.status_code == 403

    # 5. Cookie-authenticated state-changing POST WITH VALID CSRF token -> 200
    r_ok = client.post(
        "/api/jobs",
        json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
        headers={"X-CSRF-Token": csrf_token},
    )
    assert r_ok.status_code == 200
    job_id = r_ok.json()["id"]

    # 6. UI page renders meta csrf-token
    r_ui = client.get(f"/ui/jobs/{job_id}")
    assert r_ui.status_code == 200
    assert f'content="{csrf_token}"' in r_ui.text

    # 7. Save the logged-in cookie value so we can replay it AFTER logout
    saved_cookie = client.cookies.get("migration_session")
    assert saved_cookie

    # Logout without CSRF token -> 403
    assert client.post("/api/auth/logout").status_code == 403

    # Logout WITH valid CSRF token -> 200 and revokes server-side session
    r_logout = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_token})
    assert r_logout.status_code == 200

    # 8. Replaying the logged-out cookie MUST be rejected with 401
    replay_client = TestClient(app)
    replay_client.cookies.set("migration_session", saved_cookie)
    assert replay_client.get("/api/jobs").status_code == 401
    r_replay_ui = replay_client.get(f"/ui/jobs/{job_id}", follow_redirects=False)
    assert r_replay_ui.status_code == 303
    assert r_replay_ui.headers["location"].startswith("/ui/login")
    assert (
        replay_client.post(
            "/api/jobs",
            json={"clinic_id": str(clinic_id), "adapter_name": "ps_suite", "mode": "initial"},
            headers={"X-CSRF-Token": csrf_token},
        ).status_code
        == 401
    )

    # 9. Replaying the logged-out Bearer token MUST also be rejected with 401
    assert replay_client.get("/api/jobs", headers={"Authorization": f"Bearer {bearer_token}"}).status_code == 401


def test_audit_logs_append_only_on_staging_and_enclave_dbs(clean_databases):
    """Verify INSERT & SELECT succeed on audit_logs while UPDATE & DELETE fail on both staging & enclave DBs."""
    # 1. Check least-privilege role privileges AND actual SQL operations on staging DB
    with psycopg.connect(
        "postgresql://migration_app:migration_app_local_password@localhost:5433/migration_staging"
    ) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    has_table_privilege('migration_app', 'public.audit_logs', 'INSERT'),
                    has_table_privilege('migration_app', 'public.audit_logs', 'SELECT'),
                    has_table_privilege('migration_app', 'public.audit_logs', 'UPDATE'),
                    has_table_privilege('migration_app', 'public.audit_logs', 'DELETE'),
                    has_table_privilege('migration_app', 'public.audit_logs', 'TRUNCATE')
                """
            )
            can_ins, can_sel, can_upd, can_del, can_trunc = cur.fetchone()
            assert can_ins is True
            assert can_sel is True
            assert can_upd is False
            assert can_del is False
            assert can_trunc is False

            cur.execute(
                """
                INSERT INTO public.audit_logs (event_type, severity, resource_type, resource_id, action, details)
                VALUES ('security_test', 'info', 'test', 'stg-1', 'insert_check', '{}'::jsonb)
                RETURNING id
                """
            )
            row_id = cur.fetchone()[0]
            conn.commit()

            cur.execute("SELECT action FROM public.audit_logs WHERE id = %s", (row_id,))
            assert cur.fetchone()[0] == "insert_check"

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("UPDATE public.audit_logs SET action = 'tampered' WHERE id = %s", (row_id,))
            conn.rollback()

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("DELETE FROM public.audit_logs WHERE id = %s", (row_id,))
            conn.rollback()

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("TRUNCATE TABLE public.audit_logs")
            conn.rollback()

    # Also verify triggers block UPDATE, DELETE, AND TRUNCATE even via superuser/table owner connection
    with staging_conn() as sconn:
        with sconn.cursor() as cur:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("UPDATE public.audit_logs SET action = 'tampered' WHERE id = %s", (row_id,))
            sconn.rollback()
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("DELETE FROM public.audit_logs WHERE id = %s", (row_id,))
            sconn.rollback()
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("TRUNCATE TABLE public.audit_logs")
            sconn.rollback()

    # 2. Check least-privilege role privileges AND actual SQL operations on enclave DB
    with psycopg.connect(
        "postgresql://enclave_app:enclave_app_local_password@localhost:5434/clinic_enclave"
    ) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    has_table_privilege('enclave_app', 'public.audit_logs', 'INSERT'),
                    has_table_privilege('enclave_app', 'public.audit_logs', 'SELECT'),
                    has_table_privilege('enclave_app', 'public.audit_logs', 'UPDATE'),
                    has_table_privilege('enclave_app', 'public.audit_logs', 'DELETE'),
                    has_table_privilege('enclave_app', 'public.audit_logs', 'TRUNCATE')
                """
            )
            can_ins, can_sel, can_upd, can_del, can_trunc = cur.fetchone()
            assert can_ins is True
            assert can_sel is True
            assert can_upd is False
            assert can_del is False
            assert can_trunc is False

            cur.execute(
                """
                INSERT INTO public.audit_logs (event_type, severity, resource_type, resource_id, action, details)
                VALUES ('security_test', 'info', 'test', 'enc-1', 'insert_check', '{}'::jsonb)
                RETURNING id
                """
            )
            enc_row_id = cur.fetchone()[0]
            conn.commit()

            cur.execute("SELECT action FROM public.audit_logs WHERE id = %s", (enc_row_id,))
            assert cur.fetchone()[0] == "insert_check"

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("UPDATE public.audit_logs SET action = 'tampered' WHERE id = %s", (enc_row_id,))
            conn.rollback()

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("DELETE FROM public.audit_logs WHERE id = %s", (enc_row_id,))
            conn.rollback()

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("TRUNCATE TABLE public.audit_logs")
            conn.rollback()

    with enclave_conn() as econn:
        with econn.cursor() as cur:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("UPDATE public.audit_logs SET action = 'tampered' WHERE id = %s", (enc_row_id,))
            econn.rollback()
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("DELETE FROM public.audit_logs WHERE id = %s", (enc_row_id,))
            econn.rollback()
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("TRUNCATE TABLE public.audit_logs")
            econn.rollback()


def test_imaging_attachments_and_quarantine_end_to_end_cutover(clean_databases):
    clinic_id, clinician = _seed_user("img-clinic", "dr.img@clinic.test")
    settings = get_settings()
    storage = get_storage()

    jpg_buf = io.BytesIO()
    Image.new("RGB", (80, 60), color=(40, 60, 80)).save(jpg_buf, format="JPEG")
    png_buf = io.BytesIO()
    Image.new("RGB", (80, 60), color=(90, 110, 130)).save(png_buf, format="PNG")
    tif_bytes = make_synthetic_tiff_bytes(pages=2)
    xray_pdf = make_synthetic_pdf_bytes("Chest X-Ray Report", ["Clear lung fields."])
    mri_pdf = make_synthetic_pdf_bytes("Brain MRI Report", ["Normal synthetic MRI."])
    dcm_bytes = (b"\x00" * 128) + b"DICM" + b"\x02\x00\x00\x00UL\x04\x00\x00\x00\x00\x00"
    spoof_exe = b"MZ\x90\x00hostile_payload"

    xml_bytes = b"""<?xml version="1.0" encoding="UTF-8"?>
<OmdCds xmlns="cds" xmlns:cdsd="cds_dt" version="5.2">
  <PatientRecord>
    <Demographics>
      <UniqueVendorIdSequence>IMG-101</UniqueVendorIdSequence>
      <Names><cdsd:LegalName><cdsd:FirstName>Elena</cdsd:FirstName><cdsd:LastName>Imaging</cdsd:LastName></cdsd:LegalName></Names>
      <DateOfBirth>1976-08-20</DateOfBirth>
      <Gender>F</Gender>
      <HealthCard><cdsd:Number>5512345678</cdsd:Number><cdsd:ProvinceCode>ON</cdsd:ProvinceCode></HealthCard>
    </Demographics>
    <Reports><ReportID>R-XRAY-PDF</ReportID><Class>Diagnostic Imaging Report</Class><SubClass>Chest X-Ray</SubClass><Format>Binary</Format><FileExtensionAndVersion>PDF 1.4</FileExtensionAndVersion><FilePath>imaging/xray.pdf</FilePath></Reports>
    <Reports><ReportID>R-MRI-PDF</ReportID><Class>Radiology</Class><SubClass>Brain MRI</SubClass><Format>Binary</Format><FileExtensionAndVersion>pdf</FileExtensionAndVersion><FilePath>imaging/mri.pdf</FilePath></Reports>
    <Reports><ReportID>R-JPG</ReportID><Class>Imaging</Class><SubClass>Scanned X-Ray JPEG</SubClass><Format>Binary</Format><FileExtensionAndVersion>JPEG</FileExtensionAndVersion><FilePath>imaging/xray.jpg</FilePath></Reports>
    <Reports><ReportID>R-PNG</ReportID><Class>Imaging</Class><SubClass>Ultrasound PNG</SubClass><Format>Binary</Format><FileExtensionAndVersion>png</FileExtensionAndVersion><FilePath>imaging/us.png</FilePath></Reports>
    <Reports><ReportID>R-TIF</ReportID><Class>Imaging</Class><SubClass>Multi-Page TIFF</SubClass><Format>Binary</Format><FileExtensionAndVersion>TIFF 6.0</FileExtensionAndVersion><FilePath>imaging/scan.tiff</FilePath></Reports>
    <Reports><ReportID>R-DCM</ReportID><Class>Diagnostic Imaging Report</Class><SubClass>Raw DICOM</SubClass><Format>Binary</Format><FileExtensionAndVersion>dcm</FileExtensionAndVersion><FilePath>imaging/raw.dcm</FilePath></Reports>
    <Reports><ReportID>R-HOSTILE</ReportID><Class>Other</Class><SubClass>Spoofed JPEG</SubClass><Format>Binary</Format><FileExtensionAndVersion>jpg</FileExtensionAndVersion><FilePath>imaging/spoof.jpg</FilePath></Reports>
  </PatientRecord>
</OmdCds>"""

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("IMG-101.xml", xml_bytes)
        zf.writestr("imaging/xray.pdf", xray_pdf)
        zf.writestr("imaging/mri.pdf", mri_pdf)
        zf.writestr("imaging/xray.jpg", jpg_buf.getvalue())
        zf.writestr("imaging/us.png", png_buf.getvalue())
        zf.writestr("imaging/scan.tiff", tif_bytes)
        zf.writestr("imaging/raw.dcm", dcm_bytes)
        zf.writestr("imaging/spoof.jpg", spoof_exe)

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="telus_chr", mode="initial",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="imaging.zip", data=zbuf.getvalue(),
            uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()
        recon = run_dry_run_pipeline(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert recon["parsed_patients"] == 1
        assert recon["failed_patients"] == 0
        assert recon["warning_counts"].get("unsupported_attachment_format_dicom") == 1
        assert recon["warning_counts"].get("hostile_executable_payload") == 1

        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job["id"]),))
        record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"])
        sconn.commit()
        cres = execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert cres["reconciled_counts"]["fhir_patients"]["enclave"] == 1

        with econn.cursor() as cur:
            cur.execute(
                "SELECT source_record_key, content_type, content_url, visible_to_patient, fhir_resource FROM public.fhir_documents WHERE migration_job_id = %s",
                (str(job["id"]),),
            )
            docs = {r["source_record_key"]: r for r in cur.fetchall()}

            # Valid imaging PDFs + JPEG + PNG + TIFF + TIFF PDF derivative + Legacy archive are stored in enclave Azurite
            for k, expected_ct in [
                ("document:IMG-101:R-XRAY-PDF", "application/pdf"),
                ("document:IMG-101:R-MRI-PDF", "application/pdf"),
                ("document:IMG-101:R-JPG", "image/jpeg"),
                ("document:IMG-101:R-PNG", "image/png"),
                ("document:IMG-101:R-TIF", "image/tiff"),
                ("document:IMG-101:R-TIF:pdf_derivative", "application/pdf"),
                ("archive:IMG-101", "application/pdf"),
            ]:
                assert docs[k]["content_type"] == expected_ct
                assert docs[k]["content_url"] is not None
                assert docs[k]["visible_to_patient"] is False
                assert storage.exists(settings.enclave_container, docs[k]["content_url"])

            # Quarantined DICOM & spoofed EXE are NOT in enclave Azurite
            assert docs["document:IMG-101:R-DCM"]["content_url"] is None
            assert docs["document:IMG-101:R-DCM"]["fhir_resource"]["quarantined"] is True
            assert docs["document:IMG-101:R-HOSTILE"]["content_url"] is None
            assert docs["document:IMG-101:R-HOSTILE"]["fhir_resource"]["quarantined"] is True

            # Radiology diagnostic reports created and hidden/unreviewed
            cur.execute(
                "SELECT category, review_status, visible_to_patient FROM public.fhir_diagnostic_reports WHERE migration_job_id = %s",
                (str(job["id"]),),
            )
            drs = cur.fetchall()
            assert len(drs) == 5
            assert all(r["category"] == "RAD" and r["review_status"] == "unreviewed" and r["visible_to_patient"] is False for r in drs)


def test_bulk_pdf_intra_job_duplicates_block_signoff_and_resolve(clean_databases):
    clinic_id, clinician = _seed_user("bulk-dup-clinic", "dr.bulkdup@clinic.test")
    pl_buf = io.StringIO()
    w = csv.writer(pl_buf)
    w.writerow(["PatientID", "LastName", "FirstName", "DOB", "Gender", "HealthCardNumber", "Email"])
    w.writerow(["BP-10", "Nguyen", "Minh", "1983-05-12", "M", "7712345678", "minh@example.test"])
    w.writerow(["BP-11", "Nguyen", "Minh", "1983-05-12", "M", "7712345678", "minh@example.test"])
    w.writerow(["BP-12", "Clark", "Sara", "1991-09-03", "F", "7712345679", "sara@example.test"])

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("Minh_Nguyen_BP-10.pdf", make_synthetic_pdf_bytes("Minh 1", ["FIT 2025-03-01"]))
        zf.writestr("Minh_Nguyen_BP-11.pdf", make_synthetic_pdf_bytes("Minh 2", ["Duplicate chart"]))
        zf.writestr("Sara_Clark_BP-12.pdf", make_synthetic_pdf_bytes("Sara", ["PAP 2025-04-01"]))

    with staging_conn() as sconn, enclave_conn() as econn:
        job = create_job(
            sconn, clinic_id=clinic_id, adapter_name="bulk_pdf", mode="bulk_pdf",
            created_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="bulk_pdf_zip",
            original_filename="bulk_dup.zip", data=zbuf.getvalue(),
            uploaded_by=clinician.id, actor_role=clinician.role,
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="patient_list_csv",
            original_filename="PatientList.csv", data=pl_buf.getvalue().encode("utf-8"),
            uploaded_by=clinician.id, actor_role=clinician.role,
        )
        sconn.commit()
        recon = run_dry_run_pipeline(
            sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role,
            enable_ai_suggestions=True,
        )
        assert recon["parsed_patients"] == 3
        assert recon["blocking_unresolved_warnings"] == 1

        # Blocked until clinician resolves duplicate BP-11
        with pytest.raises(ValueError, match="unresolved_blocking_warnings"):
            record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"])

        with sconn.cursor() as cur:
            cur.execute(
                "SELECT id FROM public.migration_patients WHERE job_id = %s AND source_patient_key = 'BP-11'",
                (str(job["id"]),),
            )
            dup_id = cur.fetchone()["id"]

        resolve_duplicate_patient(sconn, job_id=job["id"], patient_staging_id=dup_id, action="skip_duplicate", user=clinician)
        with sconn.cursor() as cur:
            cur.execute("UPDATE public.migration_patients SET sample_reviewed = true WHERE job_id = %s", (str(job["id"]),))
        record_cutover_signoff(sconn, job_id=job["id"], user=clinician, acknowledged_scope_limits=recon["scope_gaps"])
        sconn.commit()
        cres = execute_cutover(sconn, econn, job_id=job["id"], actor_id=clinician.id, actor_role=clinician.role)
        assert cres["reconciled_counts"]["fhir_patients"]["enclave"] == 2
        assert cres["reconciled_counts"]["fhir_documents"]["enclave"] == 2
