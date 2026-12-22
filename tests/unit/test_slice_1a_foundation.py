"""Slice 1A Foundation tests: schemas, fixtures, auth, clinic scoping, state machine, encryption, fail-closed config."""

from __future__ import annotations

import hashlib
import pytest
from fastapi import HTTPException

from app.config import Settings
from app.core.auth import (
    AuthenticatedUser,
    authenticate_user,
    create_access_token,
    create_clinic_and_user,
    decode_access_token,
    enforce_clinic_scope,
    enforce_clinician_signoff_authority,
)
from app.core.encryption import ENC_PREFIX, FieldEncryptor
from app.core.jobs import IllegalStateTransitionError, create_job, transition_job
from app.db.session import enclave_conn, staging_conn
from tests.fixtures.synthetic.generator import PHI_MARKER_HIN, build_ps_suite_export_kit


def test_synthetic_fixtures_are_deterministic():
    kit_a = build_ps_suite_export_kit()
    kit_b = build_ps_suite_export_kit()
    assert kit_a.patient_count == 4
    assert kit_a.patient_list_txt == kit_b.patient_list_txt
    assert kit_a.appointments_csv == kit_b.appointments_csv
    assert kit_a.address_book_csv == kit_b.address_book_csv
    assert hashlib.sha256(kit_a.patient_list_txt).hexdigest() == hashlib.sha256(kit_b.patient_list_txt).hexdigest()


def test_field_encryption_and_blind_index():
    enc = FieldEncryptor()
    ct = enc.encrypt_str("416-555-0101")
    assert ct is not None and ct.startswith(ENC_PREFIX)
    assert enc.decrypt_str(ct) == "416-555-0101"
    # Blind index normalizes non-digits
    assert enc.health_card_blind_index(PHI_MARKER_HIN) == enc.health_card_blind_index("9981-234-567")


def test_fail_closed_outside_local_mode():
    with pytest.raises(ValueError, match="stub_local"):
        Settings(APP_ENV="production", MALWARE_SCANNER_BACKEND="stub_local")


def test_pinned_enclave_schema_and_overlay_loaded():
    with enclave_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT column_name, data_type
                FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'fhir_patients'
                """
            )
            cols = {r["column_name"]: r["data_type"] for r in cur.fetchall()}
            assert cols["phone"] == "text"
            assert "health_card_blind_index" in cols
            assert "migration_batch_id" in cols
            assert "source_record_key" in cols

            cur.execute(
                """
                SELECT column_name FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'fhir_encounters'
                """
            )
            enc_cols = {r["column_name"] for r in cur.fetchall()}
            assert "is_historical_import" in enc_cols


def test_auth_cross_clinic_and_state_machine(clean_databases):
    with staging_conn() as conn:
        clinic_a, user_a_id = create_clinic_and_user(
            conn,
            clinic_slug="clinic-a",
            clinic_name="Clinic A",
            enclave_identifier="enclave-a",
            user_email="clinician.a@example.test",
            user_full_name="Dr. A",
            role="clinic_clinician",
            password="StrongPassword123!",
        )
        clinic_b, _ = create_clinic_and_user(
            conn,
            clinic_slug="clinic-b",
            clinic_name="Clinic B",
            enclave_identifier="enclave-b",
            user_email="uploader.b@example.test",
            user_full_name="Staff B",
            role="clinic_uploader",
            password="StrongPassword123!",
        )
        _, op_id = create_clinic_and_user(
            conn,
            clinic_slug="clinic-a",
            clinic_name="Clinic A",
            enclave_identifier="enclave-a",
            user_email="operator@northstar.test",
            user_full_name="Northstar Ops",
            role="northstar_operator",
            password="StrongPassword123!",
        )
        conn.commit()

        user_a = authenticate_user(conn, "clinician.a@example.test", "StrongPassword123!")
        assert user_a is not None
        token = create_access_token(user_a)
        assert decode_access_token(token)["sub"] == str(user_a_id)

        # Cross-clinic access must fail
        with pytest.raises(HTTPException) as exc:
            enforce_clinic_scope(user_a, clinic_b)
        assert exc.value.status_code == 403

        # Northstar operator cannot sign for a clinic
        op_user = AuthenticatedUser(
            id=op_id, clinic_id=None, email="operator@northstar.test", full_name="Ops", role="northstar_operator"
        )
        with pytest.raises(HTTPException) as exc2:
            enforce_clinician_signoff_authority(op_user, clinic_a)
        assert exc2.value.status_code == 403

        # Job state machine enforces transitions
        job = create_job(
            conn,
            clinic_id=clinic_a,
            adapter_name="ps_suite",
            mode="initial",
            created_by=user_a.id,
            actor_role=user_a.role,
        )
        with pytest.raises(IllegalStateTransitionError):
            transition_job(conn, job_id=job["id"], to_status="cut_over")
        updated = transition_job(conn, job_id=job["id"], to_status="scanned")
        assert updated["status"] == "scanned"
        conn.commit()
