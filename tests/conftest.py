"""Pytest fixtures for local Docker Postgres (staging + enclave) and Azurite."""

from __future__ import annotations

import os
import pytest

from app.config import reset_settings_cache
from app.core.auth import reset_login_rate_limiter
from app.db.session import close_pools, enclave_conn, staging_conn


@pytest.fixture(scope="session", autouse=True)
def configure_local_env():
    os.environ.setdefault("APP_ENV", "local")
    os.environ.setdefault(
        "STAGING_DATABASE_URL",
        "postgresql://migration_user:migration_local_password@localhost:5433/migration_staging",
    )
    os.environ.setdefault(
        "ENCLAVE_DATABASE_URL",
        "postgresql://enclave_user:enclave_local_password@localhost:5434/clinic_enclave",
    )
    os.environ.setdefault("STORAGE_BACKEND", "azure")
    reset_settings_cache()
    yield
    close_pools()


@pytest.fixture()
def clean_databases():
    """Reset both local Docker staging and enclave tables between integration tests.

    NOTE: public.audit_logs is intentionally NOT truncated because BEFORE TRUNCATE triggers
    enforce append-only immutability on audit_logs even for superusers/table owners.
    """
    reset_login_rate_limiter()
    with staging_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                TRUNCATE TABLE
                    public.migration_destruction_records,
                    public.migration_ai_suggestions,
                    public.migration_prior_versions,
                    public.migration_signoffs,
                    public.migration_warnings,
                    public.migration_records,
                    public.migration_patients,
                    public.migration_upload_sessions,
                    public.migration_files,
                    public.migration_batches,
                    public.migration_jobs,
                    public.migration_sessions,
                    public.migration_users,
                    public.migration_clinics
                RESTART IDENTITY CASCADE
                """
            )
        conn.commit()
    with enclave_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                TRUNCATE TABLE
                    public.enclave_clinic_binding,
                    public.migration_warnings,
                    public.cdm_flowsheet_entries,
                    public.fhir_coverage,
                    public.fhir_locations,
                    public.fhir_organizations,
                    public.fhir_appointments,
                    public.fhir_documents,
                    public.fhir_observations,
                    public.fhir_diagnostic_reports,
                    public.fhir_immunizations,
                    public.fhir_family_history,
                    public.fhir_procedures,
                    public.fhir_conditions,
                    public.fhir_medication_requests,
                    public.fhir_medications,
                    public.fhir_allergies,
                    public.fhir_encounters,
                    public.fhir_patients
                RESTART IDENTITY CASCADE
                """
            )
        conn.commit()
    yield
    reset_login_rate_limiter()
