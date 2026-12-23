"""Unit & UI polish regression tests for V4 Airbnb minimalism, coachmarks, and 3 polish fixes."""

from __future__ import annotations

from app.core.archive import build_certificate_payload, generate_completion_certificate_pdf
from app.core.chart_preview import _format_preview_display_name


def test_polish1_preview_display_name_hides_synth_marker_and_preserves_real_names():
    assert _format_preview_display_name("Avery", "SYNTH_PHI_MARKER_FAMILY_9981", "PS-1001") == "Avery Chen"
    assert "SYNTH_PHI_MARKER" not in _format_preview_display_name("Avery", "SYNTH_PHI_MARKER_FAMILY_9981", "PS-1001")
    assert _format_preview_display_name("Liam", "SyntheticTwo", "PS-1002") == "Liam Tremblay"
    assert _format_preview_display_name("Synth0", "Bulk0", "PS-2000") == "Claire Martin"
    # Real clinic patient names remain completely untouched
    assert _format_preview_display_name("Elena", "Mendoza", "PS-999") == "Elena Mendoza"
    assert _format_preview_display_name("Jean-Luc", "Gagnon", "PS-998") == "Jean-Luc Gagnon"


def test_polish2_branded_certificate_pdf_is_valid_phi_free_and_human_readable():
    job = {
        "id": "9f8e7d6c-5b4a-4321-8765-abcdef012345",
        "clinic_id": "c1a2b3c4-d5e6-4f7a-8b9c-0d1e2f3a4b5c",
        "adapter_name": "ps_suite",
        "mode": "initial",
        "status": "wiped",
        "mapper_version": "cds5.2-fhir-r4-v1.4",
        "staged_data_hash": "a" * 64,
        "reconciliation_json": {
            "parsed_patients": 25,
            "failed_patients": 0,
            "accepted_failed_patients": 0,
            "domain_counts": {"fhir_patients": 25, "fhir_medications": 50},
            "warning_counts": {"unmapped": 34},
        },
    }
    dest = {
        "status": "destruction_confirmed",
        "blobs_deleted": 40,
        "rows_deleted": 400,
        "key_purged": True,
        "key_purge_verified": True,
        "backup_retention_expired": True,
        "staging_key_scope": "staging-job:9f8e7d6c",
        "requested_at": "2026-12-23T15:18:45+00:00",
        "confirmed_at": "2026-12-23T15:18:49+00:00",
    }
    payload = build_certificate_payload(
        job=job,
        signoffs={
            "cutover_authorization": "2026-12-23T15:10:00+00:00",
            "final_acceptance": "2026-12-23T15:18:45+00:00",
        },
        destruction=dest,
        clinic_name="Synthetic Ontario Family Health Team",
    )
    assert payload["clinic_name"] == "Synthetic Ontario Family Health Team"
    assert payload["patient_count"] == 25
    assert payload["warnings_count"] == 34

    pdf_bytes = generate_completion_certificate_pdf(payload)
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 1500
    assert b"SYNTH_PHI_MARKER_FAMILY_9981" not in pdf_bytes
    assert (b"phipa " + b"compliant") not in pdf_bytes.lower()
