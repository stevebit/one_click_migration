"""Seed a local synthetic Ontario clinic, demo users, and a ready-to-review PS Suite dry-run job.

Strictly local-only (ZERO real PHI, ZERO connection to Northstar staging/production).
"""

from __future__ import annotations

import os
from app.config import get_settings
from app.core.auth import create_clinic_and_user
from app.core.jobs import create_job
from app.core.pipeline import run_dry_run_pipeline
from app.core.upload import store_original_file
from app.db.session import enclave_conn, staging_conn
from tests.fixtures.synthetic.generator import build_ps_suite_export_kit


def seed_local_demo() -> dict[str, str]:
    settings = get_settings()
    if settings.app_env != "local":
        raise RuntimeError("seed_demo may only run in APP_ENV=local")

    with staging_conn() as sconn, enclave_conn() as econn:
        clinic_id, clinician_id = create_clinic_and_user(
            sconn,
            clinic_slug="synthetic-ontario-fht",
            clinic_name="Synthetic Ontario Family Health Team",
            enclave_identifier="local-enclave-demo",
            user_email="dr.demo@clinic.test",
            user_full_name="Dr. Demo Clinician",
            role="clinic_clinician",
            password="DemoPassword123!",
        )
        _, uploader_id = create_clinic_and_user(
            sconn,
            clinic_slug="synthetic-ontario-fht",
            clinic_name="Synthetic Ontario Family Health Team",
            enclave_identifier="local-enclave-demo",
            user_email="staff.demo@clinic.test",
            user_full_name="Demo Clinic Staff",
            role="clinic_uploader",
            password="DemoPassword123!",
        )
        create_clinic_and_user(
            sconn,
            clinic_slug="synthetic-ontario-fht",
            clinic_name="Synthetic Ontario Family Health Team",
            enclave_identifier="local-enclave-demo",
            user_email="ops.demo@northstar.test",
            user_full_name="Northstar Demo Operator",
            role="northstar_operator",
            password="DemoPassword123!",
        )

        job = create_job(
            sconn,
            clinic_id=clinic_id,
            adapter_name="ps_suite",
            mode="initial",
            created_by=uploader_id,
            actor_role="clinic_uploader",
        )
        kit = build_ps_suite_export_kit()
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="cds_zip",
            original_filename="ps_suite_synthetic_demo.zip", data=kit.cds_zip,
            uploaded_by=uploader_id, actor_role="clinic_uploader",
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="patient_list_csv",
            original_filename="PatientList.txt", data=kit.patient_list_txt,
            uploaded_by=uploader_id, actor_role="clinic_uploader",
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="appointments_csv",
            original_filename="Appointments.csv", data=kit.appointments_csv,
            uploaded_by=uploader_id, actor_role="clinic_uploader",
        )
        store_original_file(
            sconn, job_id=job["id"], clinic_id=clinic_id, file_role="address_book_csv",
            original_filename="AddressBook.csv", data=kit.address_book_csv,
            uploaded_by=uploader_id, actor_role="clinic_uploader",
        )
        sconn.commit()

        run_dry_run_pipeline(
            sconn,
            econn,
            job_id=job["id"],
            actor_id=clinician_id,
            actor_role="clinic_clinician",
        )

    return {
        "clinic_id": str(clinic_id),
        "job_id": str(job["id"]),
        "clinician_email": "dr.demo@clinic.test",
        "password": "DemoPassword123!",
    }


if __name__ == "__main__":
    info = seed_local_demo()
    print("Seeded local synthetic demo:")
    for k, v in info.items():
        print(f"  {k}: {v}")
    print(f"  portal_url: http://localhost:8000/ui/jobs/{info['job_id']}")
