"""Generate 4 ready-to-upload synthetic test kits in exports/ for manual UI testing (ZERO REAL PHI)."""

from __future__ import annotations

from pathlib import Path

from tests.fixtures.synthetic.generator import (
    build_bulk_pdf_fallback_kit,
    build_ps_suite_export_kit,
)


def generate_all_kits(base_dir: Path | None = None) -> Path:
    root = base_dir or (Path(__file__).resolve().parent.parent.parent / "exports")
    root.mkdir(parents=True, exist_ok=True)

    # Kit 1: Standard 25-patient PS Suite CDS 5.2 + CSV/TXT supplements
    k1_dir = root / "01_ps_suite_25_patients"
    k1_dir.mkdir(exist_ok=True)
    k1 = build_ps_suite_export_kit(extra_patients=21)
    (k1_dir / "ps_suite_cds_5_2_25patients.zip").write_bytes(k1.cds_zip)
    (k1_dir / "PatientList.txt").write_bytes(k1.patient_list_txt)
    (k1_dir / "Appointments.csv").write_bytes(k1.appointments_csv)
    (k1_dir / "AddressBook.csv").write_bytes(k1.address_book_csv)

    # Kit 2: Milestone 2 Delta update (edited clinical note on PS-1001)
    k2_dir = root / "02_delta_update"
    k2_dir.mkdir(exist_ok=True)
    k2 = build_ps_suite_export_kit(delta_edit_note=True)
    (k2_dir / "ps_suite_delta_update.zip").write_bytes(k2.cds_zip)
    (k2_dir / "Appointments_delta.csv").write_bytes(k2.appointments_csv)

    # Kit 3: Blocking conflict (NKDA + recorded allergy) + corrupt patient XML
    k3_dir = root / "03_conflict_and_corrupt"
    k3_dir.mkdir(exist_ok=True)
    k3 = build_ps_suite_export_kit(include_nkda_conflict=True, include_corrupt_patient=True)
    (k3_dir / "ps_suite_conflict_and_corrupt.zip").write_bytes(k3.cds_zip)

    # Kit 4: Milestone 3 Bulk PDF Chart Fallback
    k4_dir = root / "04_bulk_pdf_fallback"
    k4_dir.mkdir(exist_ok=True)
    pdf_zip, pl_csv = build_bulk_pdf_fallback_kit()
    (k4_dir / "bulk_chart_pdfs.zip").write_bytes(pdf_zip)
    (k4_dir / "PatientList.csv").write_bytes(pl_csv)

    return root


if __name__ == "__main__":
    out = generate_all_kits()
    print(f"Generated 4 synthetic UI test kits under: {out}")
    for sub in sorted(out.iterdir()):
        if sub.is_dir():
            files = ", ".join(sorted(f.name for f in sub.iterdir()))
            print(f"  - {sub.name}/: {files}")
