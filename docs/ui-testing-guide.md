# UI Testing Guide — Northstar One-Click EMR Migration Platform

> **Important:** Everything in this guide runs **100% locally in Docker** using **synthetic test data only (zero real PHI)**. Never upload real patient data into a local test instance. This platform is **built to PHIPA requirements** and has zero runtime coupling to `northstar-backend` staging or production.

---

## 1. Quick Start (5 Minutes)

### Prerequisites
- Docker Desktop running
- Python 3.11+ (or `uv`)

### Start the Local Stack
```bash
# 1. Start local staging Postgres (5433), simulated enclave Postgres (5434),
#    Azurite Blob Storage (10000), FastAPI Web UI (8000), and background Worker
docker compose up -d --build

# 2. Seed synthetic demo clinic, users, and a ready-to-review PS Suite job
docker compose exec web python -m app.scripts.seed_demo

# 3. Generate 4 ready-to-upload synthetic test kits in ./exports/
python3 -m app.scripts.generate_test_kits
# (or if using the local venv: .venv/bin/python -m app.scripts.generate_test_kits)
```

Open the portal at **`http://localhost:8000/`** (Swagger API docs at `http://localhost:8000/docs`).

### Local Demo Accounts (All use password: `DemoPassword123!`)
| Email | Role | What They Can Do |
|---|---|---|
| `dr.demo@clinic.test` | `clinic_clinician` | Full clinic workflow + **only role allowed to sign Sign-Off 1 & Sign-Off 2** |
| `staff.demo@clinic.test` | `clinic_uploader` | Create jobs, upload files, run dry-runs (cannot sign off) |
| `ops.demo@northstar.test` | `northstar_operator` | Monitor jobs, execute cutover/rollback/wipe after clinician sign-off (cannot sign for a clinic) |

---

## 2. Step-by-Step UI Test Scenarios

### Scenario 1: Pre-Seeded PS Suite Full Lifecycle (Fastest Walkthrough)
1. Sign in at `http://localhost:8000/` as **`dr.demo@clinic.test`** / `DemoPassword123!`.
2. Under **Recent Migration Jobs**, click **Open** on the pre-seeded `ps_suite` job (status: `awaiting_signoff`).
3. **Verify Stage 4 Reconciliation Summary:**
   - Parsed Patients: `4` (Failed: `0`), Sample Charts Selected: `4`.
   - Uncoded allergies, missing-DIN active meds, and orphaned attachments are all surfaced.
4. **Verify Side-by-Side Clinician Review:**
   - Click **Side-by-side review** on patient `PS-1001`.
   - Confirm raw CDS XML appears on the left and mapped Northstar FHIR R4 rows appear on the right (`fhir_patients`, `fhir_allergies`, `fhir_medications`, `fhir_conditions`, `fhir_encounters`, `fhir_diagnostic_reports`, `fhir_observations`, `fhir_documents`, `fhir_appointments`).
   - Confirm **Zero-Drop Warnings** at the bottom preserve planted unmapped XML elements (`CustomClinicTag`, `UnmappedProblemMeta`, `UnknownSectionFromPSSuite`).
5. **Sign-Off 1 (Cutover Authorization):**
   - Return to the job page, check every scope-limit acknowledgement box (including the non-injection cancer screening gap notice), add a non-PHI note, and click **Approve Sample Charts & Authorize Cutover**.
   - Status transitions to `approved`.
6. **One-Click Cutover & Rollback Test:**
   - Click **One-Click Cutover to Enclave** → status transitions to `cut_over`.
   - Click **Rollback Batch** to verify clean reversal → status transitions to `rolled_back`.
   - *(Optional)* Re-run a fresh job in Scenario 2 to continue through Final Acceptance & Wipe.
7. **Sign-Off 2 (Final Acceptance) & Verified Staging Wipe:**
   - From a `cut_over` job, click **Sign-Off 2: Final Acceptance** → status transitions to `accepted` (rollback button disappears).
   - Click **Execute Verified Staging Wipe** → status transitions to `wiped`.
   - Click **Completion Certificate PDF** → downloads a PHI-free PDF audit summary.

---

### Scenario 2: Upload From Scratch (25-Patient PS Suite Kit)
Uses `exports/01_ps_suite_25_patients/`:
1. On the Dashboard, create a new job: **Adapter = `ps_suite`**, **Mode = `Initial Full Migration`**.
2. Upload all 4 files one by one:
   - `CDS 5.1/5.2 XML ZIP` → `ps_suite_cds_5_2_25patients.zip`
   - `Patient List CSV / .txt` → `PatientList.txt`
   - `Appointments CSV` → `Appointments.csv`
   - `Address Book CSV` → `AddressBook.csv`
3. Click **Run Dry-Run Pipeline**.
4. Verify:
   - `25` patients parsed, `5` high-risk + random sample charts selected (5–30 rule).
   - Domain counts include `fhir_organizations` and `fhir_locations` from `AddressBook.csv` and future visits from `Appointments.csv`.

---

### Scenario 3: Delta Cutover Upsert (Milestone 2)
Uses `exports/02_delta_update/` (run after Scenario 1 or 2 has been cut over):
1. Create a new job: **Adapter = `ps_suite`**, **Mode = `Delta Cutover Upsert`**.
2. Upload `ps_suite_delta_update.zip` and `Appointments_delta.csv`.
3. Click **Run Dry-Run Pipeline** → sign Sign-Off 1 → click **One-Click Cutover to Enclave**.
4. Verify that `PS-1001`'s edited clinical note updates in place (no duplicate row) and clicking **Rollback Batch** restores the original pre-delta note text.

---

### Scenario 4: Blocking Conflict & Corrupt XML Handling
Uses `exports/03_conflict_and_corrupt/`:
1. Create a new job: **Adapter = `ps_suite`**, **Mode = `Initial Full Migration`**.
2. Upload `ps_suite_conflict_and_corrupt.zip` and click **Run Dry-Run Pipeline**.
3. Verify:
   - The job completes dry-run without crashing despite 1 corrupt XML file (`Failed: 1`).
   - Patient `PS-1005` raises a red **`blocking`** warning (`nkda_with_recorded_allergy_conflict`).
   - Attempting Sign-Off 1 is **blocked** until unresolved blocking warnings and failed patients are addressed.
   - Click **Resolve** on the blocking warning as `dr.demo@clinic.test` to verify clinician warning resolution.

---

### Scenario 5: Bulk PDF Chart Fallback & Clinician-Gated AI Suggestions (Milestone 3)
Uses `exports/04_bulk_pdf_fallback/`:
1. Create a new job: **Adapter = `bulk_pdf`**, **Mode = `Bulk PDF Chart Fallback`**.
2. Upload `bulk_chart_pdfs.zip` (`Bulk PDF Charts ZIP`) and `PatientList.csv` (`Patient List CSV / .txt`).
3. Trigger dry-run (or via API `POST /api/jobs/{job_id}/dry-run?enable_ai_suggestions=true` to generate unverified screening recall suggestions).
4. Verify:
   - Patients are keyed from `PatientList.csv` with their PDF attached as `clinic_supplied` Legacy Chart Archives.
   - Any AI screening suggestions appear in the **Clinician-Gated AI / OCR Suggestions** table with status `unverified` and **Approve / Reject** buttons (never auto-written to clinical tables).

---

### Scenario 6: RBAC & Safety Checks
1. Sign out and sign in as **`ops.demo@northstar.test`** (`northstar_operator`).
2. Open an `awaiting_signoff` job → confirm the **Sign-Off 1** clinician authorization box is **hidden** (and API rejects operator sign-off with `403`).
3. Sign out and sign in as **`staff.demo@clinic.test`** (`clinic_uploader`) → confirm uploader can upload files and run dry-run, but cannot sign off.

---

## 3. Team QA Sign-Off Checklist
- [ ] Login / logout works across all 3 roles (`clinic_clinician`, `clinic_uploader`, `northstar_operator`)
- [ ] Pre-seeded PS Suite job renders reconciliation metrics and side-by-side XML vs FHIR R4 view
- [ ] Zero-drop warnings display unmapped elements cleanly
- [ ] Sign-Off 1 requires clinician role and scope-limit checkboxes
- [ ] Cutover, Rollback, Sign-Off 2 (Final Acceptance), Verified Staging Wipe, and Completion Certificate PDF all succeed
- [ ] Blocking NKDA conflict & corrupt XML prevent premature sign-off
- [ ] Bulk PDF fallback attaches clinic-supplied PDFs and keeps AI suggestions strictly clinician-gated

---

## 4. Resetting Local State
To wipe local Docker databases and start fresh:
```bash
docker compose down -v
docker compose up -d --build
docker compose exec web python -m app.scripts.seed_demo
```
