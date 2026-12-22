# BUILD_SPEC.md — Northstar Multi-EMR One-Click Migration Platform

**Revision 3 (22 Dec 2026).** Section 10 lists what changed from the first draft and why. Where this file and `docs/` disagree on engineering design, this file governs. `AGENTS.md` guardrails always govern. The live staging schema is mapped in `docs/target-schema-map.md`.

## 1. Objective & Product Experience
Build a standalone **Guided Drop-Your-Export EMR Migration Platform** in Python 3.11 + FastAPI (with a lightweight web UI for clinic onboarding staff and clinicians) that makes switching from Ontario's top EMRs into Northstar Medical feel as close to one-click as legally and technically possible, while staying 100% isolated from Northstar's live production site.

"One-click" describes the cutover step after sign-off. UI and sales copy must not imply that Northstar pulls data from the old EMR automatically.

**Not in scope:** live EMR API pulls, RPA or scraping, direct source-database access, OHIP billing history import, internal messages/tasks, fillable form templates, and AI extraction (optional, Milestone 3 at the earliest).

## 2. Target Multi-Tenant Integration Context
The assumed target is a **shared application tier on Azure Canada** above **isolated per-clinic data planes**:
- Dedicated **Azure PostgreSQL** database per clinic
- Dedicated **Azure Blob Storage** container per clinic
- Dedicated **Azure Key Vault** per clinic (AES-256-GCM field-level encryption keys for `health_card_number` and `phone`, plus HMAC blind index on health card number)

This topology is **not confirmed**. A schema-only read of staging on 22 Dec 2026 found one shared database, `northstar`, with no `clinic_id`, no `tenant_id`, and no Row-Level Security. See `docs/target-schema-map.md` and gate G2.

The current staging schema is the direct-to-consumer application schema. Local tests use that chart-table subset. A real clinic cutover must not write to the shared staging or production databases.

This migration service runs in its **own repo and Azure Canada stack** (own upload portal, encrypted staging Blob container, parser/validation worker, staging Postgres DB). It connects to a clinic's enclave **only at final cutover, rollback, and post-cutover verification** (as an Azure Container Apps job inside the private VNet using short-lived, clinic-scoped Key Vault credentials, revoked after final acceptance or rollback).

### 2.1 Target Schema Contract
- `app/db/schema/target/northstar_staging_chart_subset.sql` is the pinned chart-table subset from staging, captured 22 Dec 2026. It is a copy. This repo never connects to `northstar-backend` at runtime.
- `app/db/schema/target/required_enclave_overlay.sql` adds the columns staging does not have. Local tests apply the overlay. A real enclave must receive the same changes from its owner before cutover.
- Keep target column names inside `fhir_mapper.py` and `cutover_writer.py`.
- Provenance columns required on every migrated table: `migration_job_id`, `migration_batch_id`, `source_system`, `source_record_key`, `source_content_hash`. Encounters also need `is_historical_import`.
- The writer must set every safety column explicitly. Live defaults are unsafe for import. The override list is in `docs/target-schema-map.md`.
- The enclave owner applies schema changes through its own migrations. This service never runs DDL on an enclave.
- Cutover preflight compares the live enclave schema with the pinned version plus the required overlay and **refuses to write on any mismatch**.

## 3. Repository Layout (Pluggable Multi-EMR Architecture)
```text
one_click_migration/
├── app/
│   ├── main.py                  # FastAPI entry point (Upload Portal + Validation UI + API)
│   ├── config.py                # Env/Key Vault config (local Docker + Azure Canada)
│   ├── worker.py                # Background job runner, separate process from the web app
│   ├── core/
│   │   ├── auth.py              # Named accounts, roles, clinic scoping
│   │   ├── jobs.py              # Job state machine (section 4.1)
│   │   ├── upload.py            # Chunked upload, zip-bomb/zip-slip & malware scan, staging Blob
│   │   ├── cds_parser.py        # Streaming parser for OntarioMD EMR Data Migration 5.1 / 5.2 XML
│   │   ├── attachments.py       # Inline base64 + companion files, TIFF -> PDF derivative
│   │   ├── normalizer.py        # UTF-8/CP1252 cleanup, SI unit normalization, DIN/LOINC/ICD-9
│   │   ├── deduplicator.py      # Tiered patient matching; never merges probable matches
│   │   ├── fhir_mapper.py       # CDS -> Northstar FHIR R4 schema mapping + zero-drop warnings
│   │   ├── archive.py           # Legacy PDF Chart Archive (clinic-supplied or generated)
│   │   ├── encryption.py        # AES-256-GCM field encryption + HMAC blind index on HIN
│   │   ├── audit.py             # Append-only audit events, no PHI
│   │   ├── validator.py         # Reconciliation counts, checksums, 5-30 sample-chart pack
│   │   ├── cutover_writer.py    # Preflight, idempotent batch writer, rollback
│   │   └── staging_wipe.py      # Verified staging deletion + destruction record
│   ├── adapters/
│   │   ├── base.py              # Abstract EMRAdapter interface
│   │   ├── ps_suite/            # Milestone 1: TELUS PS Suite (CDS quirks + CSV/TXT supplements)
│   │   ├── accuro/              # Milestone 2: QHR Accuro EMR
│   │   ├── oscar/               # Milestone 2: WELLSTAR OSCAR Pro / OSCAR
│   │   ├── telus_chr/           # Milestone 3: TELUS Collaborative Health Record
│   │   └── avaros/              # Milestone 3: Avaros
│   ├── db/
│   │   ├── schema/
│   │   │   ├── staging/         # migration_* tables owned by this service
│   │   │   └── target/          # Pinned staging chart subset + required enclave overlay
│   │   └── session.py           # Separate pools: staging DB, target enclave writer
│   └── templates/               # Clean clinician validation & migration progress UI
├── schemas/ontariomd/           # Official 5.1 and 5.2 XSDs, source URL + checksum recorded
├── tests/
│   ├── fixtures/synthetic/      # Synthetic OntarioMD CDS 5.2 generator (zero real PHI)
│   ├── unit/
│   └── integration/             # Full dry-run -> sign-off -> cutover -> rollback -> wipe tests
├── docker-compose.yml           # Two Postgres DBs (staging, enclave) + Azurite + web + worker
├── Dockerfile
├── pyproject.toml
├── AGENTS.md
└── docs/                        # Technical, Compliance, and Legal reference memos
```

## 4. Six-Stage Pipeline Requirements

### 4.1 Job States
```text
uploaded -> scanned -> parsed -> mapped -> awaiting_signoff -> approved
         -> cutting_over -> cut_over -> accepted -> wiped
Side exits: failed (resumable), rejected (new dry run), rolled_back
```
- Transitions are enforced in one place and audited.
- **Sign-off 1 (Cutover Authorization)** moves `awaiting_signoff` to `approved`. It is bound to a hash of the staged data and mapper version. Any change to either voids it.
- **Sign-off 2 (Final Acceptance)** moves `cut_over` to `accepted`, after the clinic checks the live enclave. Rollback is available until this point; staging wipe is only available after it.

### 4.2 Stages
1. **Stage 1 — Encrypted Upload & Intake:** Resumable chunked HTTPS upload of the clinic export kit (CDS XML ZIP + optional Patient List / Appointments / Address Book CSVs + optional chart PDFs) into encrypted staging storage.
   - In Azure, the browser uploads directly to Blob using short-lived, single-job SAS tokens. File bodies do not pass through FastAPI.
   - Before unpacking: file-type validation, malware scan, zip-slip check, and limits on ratio, entry count, nesting, and extracted size.
   - Record a SHA-256 for every original file. Originals are never modified.

2. **Stage 2 — Parse & Normalize:** Process one patient XML at a time; never load a full archive into RAM.
   - **Large attachments:** by default `lxml` rejects any text node over about 10 MB, and `iterparse` holds the whole node in memory. Extract inline base64 to staging Blob with a chunked pass *before* structural parsing. If `huge_tree=True` is ever used, enforce our own byte limits.
   - **XML security:** disable DTD loading, entity resolution, and network access.
   - **Sanitizing:** clean invalid XML 1.0 control characters and Windows-1252 bytes in a working copy. Log each change as a warning; the original bytes stay in staging.
   - **Schemas:** accept 5.1 and 5.2. Soft-validate against the official XSDs, which are the source of truth for element names (the memos are inconsistent on some). XSD errors become warnings, not rejections.
   - **Attachments:** support inline and companion files. TIFF → PDF creates a viewing copy; keep the original.
   - **Values:** normalize units to SI, keeping the raw value and unit. Preserve partial dates as text; never invent a day or month.
   - One unreadable patient file must not stop the job. It is listed as failed and blocks sign-off until resolved or explicitly accepted by the clinic.

3. **Stage 3 — Map & Zero-Drop Audit:** Map the domains in section 5 into the tables named in `docs/target-schema-map.md`.
   - **Accounting rule:** every source element and attribute ends as `mapped`, `preserved_unmapped`, or `structural`. The totals must equal the parsed total, or the job fails.
   - Unmapped content is grouped by clinical category, not placed in a notes field.
   - `migration_warnings` holds raw clinical text, so it **is PHI**. Encrypt it, never log it, and copy it into the enclave at cutover. Otherwise the staging wipe would destroy the only copy.
   - **Patient matching:** exact HIN + DOB is a match only if name and sex do not conflict. Name + DOB + sex without HIN is a *probable* match for human review. Never merge probable matches automatically.
   - **Allergies:** keep NKDA, blank, and uncoded as three separate states. NKDA alongside a recorded allergy is a blocking conflict.
   - **Medications:** ambiguous active/past status is flagged for review, not guessed.
   - **Legacy PDF Chart Archive:** one per patient, immutable, with a checksum. Use the clinic-supplied chart PDF if present; otherwise generate one from the export and label it "Generated by Northstar from the clinic's export", because it is not an original source-EMR chart.

4. **Stage 4 — Dry-Run Reconciliation & Clinician Sign-Off:**
   - Reconcile patient counts against `ReadMe.txt`, the export log, and the Patient List manifest (each if supplied), plus counts per domain and attachment.
   - Flag uncoded allergies, missing-DIN active meds, orphaned attachments, and non-injection cancer screening gaps (PAP/FIT/mammogram/colonoscopy).
   - Render a **5–30 sample-chart side-by-side clinician validation UI** requiring explicit written sign-off before cutover unlocks. Select charts by risk (allergies, many active meds, abnormal labs, warnings, large attachments, minors) plus a random share. Small clinics with fewer than 5 patients review all of them.
   - Only a named user with the clinician role for that clinic can sign. Northstar staff cannot sign for a clinic.
   - Sign-off records the scope limits acknowledged, including missing screening data.

5. **Stage 5 — Idempotent Enclave Cutover:**
   - **Preflight:** valid sign-off hash, matching schema, active encryption key, correct clinic identity, and confirmation that enclave triggers and jobs will not send notifications, start AI triage, or start payments for imported rows.
   - Resumable batch writer with bounded transactions. Write blobs first, then rows, so no row points to a missing file.
   - **Safety defaults:** set every column in the override list in `docs/target-schema-map.md`. Imported labs, documents, and conditions stay hidden from patients. `notify_patient_on_release = FALSE`. Imported appointments set `requires_payment = FALSE`. Encounters are finished historical notes, not open AI visits. `is_historical_import = TRUE`. `source_system` on every row. No patient or practitioner login accounts.
   - AES-256-GCM encryption on `health_card_number` and phone fields, using the `enc:v1:` format already used by `northstar-backend`, plus a blind index on `health_card_number`. Each clinic has its own keys. Current phone columns are `varchar(50)` and cannot store that ciphertext until the enclave widens them.
   - **Identity:** `source_record_key` identifies the record across exports (source ID where available, otherwise a documented fallback per domain). `source_content_hash` detects changes. A content hash alone is not a key: an edited note would hash differently and be inserted twice. Unique constraint: `(source_system, source_record_key)` within a clinic enclave.
   - **IDs:** a *job* is one clinic migration. A *batch* is one cutover run within it. A later delta is a new batch.
   - **Rollback by batch:** delete rows and blobs the batch inserted. If a row was edited in the enclave after import, stop and report it; never delete clinician work silently. Batches that update rows (Milestone 2) must save the prior version first.
   - After the write, re-read the enclave and reconcile counts and hashes against staging.

6. **Stage 6 — Audit & Verified Staging Wipe:**
   - Record the immutable completion report and sign-off chain in `audit_logs`, in this service and in the enclave. Audit rows hold IDs, counts, and hashes, never PHI, and survive the wipe.
   - Wipe only after Final Acceptance **and** confirmation that warnings, archives, and attachments exist in the enclave. An expiry timer may send reminders; it must not delete unaccepted data.
   - Wipe covers originals, unpacked files, derivatives, staging rows, and temp files.
   - Blob soft delete, versions, and database backups keep data after a delete. The destruction record states `deletion_requested` until those windows expire or the job's encryption key is destroyed and purged; only then `destruction_confirmed`.

### 4.3 Access & Logging
- Named accounts only. Roles: clinic uploader, clinic clinician, Northstar migration operator. Every query is scoped to one clinic and tested for cross-clinic access.
- Log IDs and error codes only. Do not log exception text from parsers or database drivers, which can contain PHI. Tests plant marker values in fixtures and fail if they appear in logs or audit rows.
- Audit every upload, chart view, sign-off, cutover, rollback, and wipe.

## 5. Domain Coverage
The technical memo lists 15 domains. Not all of them exist in the CDS export, so "map all 15" is not achievable from XML alone.

| Domain | Source | Handling |
|---|---|---|
| Demographics | CDS XML | `fhir_patients`. Required `display_id`. Missing email stored as NULL. |
| Allergies | CDS XML | `fhir_allergies`. `LT` maps to `severe` plus high criticality. |
| Medications | CDS XML | `fhir_medications`. Prescriptions may also write `fhir_medication_requests`. |
| Problem list | CDS XML | `fhir_conditions`. Set `visible_to_patient = FALSE`. |
| Past, surgical & family history, risk factors | CDS XML | `fhir_conditions`, `fhir_procedures`, `fhir_family_history`, `fhir_observations` |
| Immunizations | CDS XML (injections only) | `fhir_immunizations`; screening gaps reported |
| Encounter notes | CDS XML | `fhir_encounters`, with live AI-visit defaults overridden |
| Labs | CDS XML, discrete + PDF | `fhir_diagnostic_reports`, `fhir_observations`, `fhir_documents`. Do not write `clinical_result_packages`. |
| Documents & attachments | CDS XML + files | `fhir_documents.content_url` + Blob |
| Vitals & measurements | CDS XML | `fhir_observations`, `cdm_flowsheet_entries` |
| Appointments | CDS XML (often stale) + CSV | `fhir_appointments`; CSV wins for future visits. `requires_payment = FALSE`. |
| Address book | CSV only | `fhir_organizations`, `fhir_locations` |
| Completed eForms | PDF in export | `fhir_documents` |
| Billing history | Not in CDS | Not imported; clinic keeps its own archive |
| Internal messages & tasks | Not in CDS | Not imported; clinic clears them before cutover |

The source EMR's own audit log is also outside the core export. Each clinic must agree how it stays accessible (compliance memo, item C5).

## 6. Phased Milestones

### Milestone 1 — Local MVP (Build Now)
Build in this order. Each slice ends with passing tests.

| Slice | Deliverable | Done when |
|---|---|---|
| **1A Foundation** | Docker Compose, staging schema, pinned target subset plus overlay, job states, auth, audit, synthetic fixture generator, CI | Fixtures generate deterministically; cross-clinic and illegal-transition tests pass; pinned schema loads |
| **1B Thin end-to-end** | Demographics + allergies through all six stages, basic UI | Dry-run → sign-off → cutover → rollback → re-cutover → acceptance → wipe passes |
| **1C Clinical core** | Medications, conditions, history, immunizations, encounters, documents, archive | Zero-drop accounting balances on every fixture |
| **1D Labs & supplements** | Labs, vitals, Patient List, Appointments, Address Book | Reconciliation matches known fixture counts |
| **1E Hardening** | Crash recovery, hostile files, large attachments, sign-off UI polish | All criteria below pass |

Fixtures must include realistic PS Suite quirks: mixed namespaces, Windows-1252 chars, inline & folder PDFs/TIFFs, NKDA/uncoded allergies, missing-DIN meds, imperial vitals, partial dates, duplicate and conflicting patients, and one attachment over 10 MB. Unknown elements are planted deliberately to prove zero-drop.

**Milestone 1 acceptance criteria**
1. The worker can be killed at any batch and resumed with no duplicate or missing rows.
2. Running the same cutover twice changes nothing.
3. Rollback returns the enclave to its pre-cutover contents, except audit rows.
4. No planted PHI marker appears in any log or audit row.
5. Zip-bomb, zip-slip, and XML entity attacks are rejected.
6. Memory stays under a fixed limit on a synthetic archive larger than that limit.
7. Cutover cannot run without a valid sign-off, and wipe cannot run before Final Acceptance.

Milestone 1 proves the pipeline works on **our model** of a PS Suite export. It does not prove it works on a real one. See gate G1.

### Milestone 2
`adapters/accuro/` and `adapters/oscar/` (81.6% Ontario market coverage per the README) + delta cutover upsert for weekend go-lives, with prior-version capture for rollback.

Delta cutover is required for most live clinics, since they keep charting between the test export and go-live. **Build it before the adapters** if a PS Suite pilot is the next goal. Records missing from a later export are flagged, never auto-deleted.

### Milestone 3
`adapters/telus_chr/` and `adapters/avaros/` (90.7% Ontario coverage per the README) + Bulk PDF Chart fallback + optional clinician-gated AI/OCR PDF tagging.

## 7. Gates Before Any Real Clinic Data
None of these block Milestone 1 on synthetic data. **All of them block a pilot.**

| Gate | Requirement | Owner |
|---|---|---|
| **G1** | Parser proven on a genuine PS Suite export containing **fictional patients only** (for example, a clinic or partner enters test patients and exports them) | Steven |
| **G2** | Hosting topology confirmed. Staging schema is pinned, but it is a shared database, not a clinic enclave | Steven |
| **G3** | Enclave has the overlay columns, phone columns wide enough for `enc:v1:` ciphertext, a blind index, field-encryption read paths, and suppression of alerts, AI triage, and payments for imported rows | Backend team |
| **G4** | Clinic agreement and migration addendum reviewed by counsel; PHIPA role decided | Counsel |
| **G5** | Signed PIA and TRA covering the platform and this pipeline | Privacy officer |
| **G6** | Staging wipe and backup restore tested in Azure, not only in Azurite | Engineering |
| **G7** | Written disclosure to the clinic: not OntarioMD-certified, integrations lost (OLIS, HRM, DHDR), data not migrated | Northstar |

The clinic also keeps read-only PS Suite access until Final Acceptance. The legal memo suggests 60–90 days after cutover. The full checklist is in `docs/ps-suite-emr-migration-compliance.md`, section 6.

## 8. Local Development Limits
- Azurite does not reproduce private networking, managed identity, customer-managed keys, or malware scanning. Put these behind interfaces with local stand-ins, and test the real ones in Azure (G6).
- Local stand-ins must fail closed: outside local mode, the app refuses to start with a stub scanner or a local key.

## 9. Open Decisions
1. Hosting topology (G2). Staging today is one shared database with no clinic column. The writer assumes one database per clinic. A shared database would need clinic scoping added to every key and query.
2. Rollback window length, and who may trigger a rollback.
3. Whether generated chart PDFs satisfy the clinic's archive needs when no clinic-supplied PDFs exist.
4. Retention period for this service's PHI-free audit records.

## 10. Changes From the First Draft
| Change | Reason |
|---|---|
| Two sign-offs instead of one | The first draft had no point where rollback ends and wipe becomes safe |
| `migration_warnings` copied to the enclave and treated as PHI | Wiping staging would have deleted the only copy of unmapped data |
| Stable record key + content hash | The technical memo's hash-only key duplicates edited records in a delta |
| Base64 extracted before XML parsing | Tested: default `lxml` 6.2.1 fails on a 12 MB text node |
| Domain table replaces "map all 15" | Billing, messages, and address book are not in the CDS export |
| Labs-only visibility default extended to documents and encounters | Matches the technical memo; closes a patient-alert gap |
| Destruction confirmed only after backup and soft-delete expiry | A delete call alone does not destroy the data |
| Rollback stops on clinician-edited rows | Prevents loss of new clinical work |
| Milestone 1 split into five slices | Tests the riskiest path early, on two domains |
| Pilot gates added | Synthetic tests cannot validate real PS Suite behaviour |
| Avaros adapter, auth, audit, archive, and worker added to layout | Required by the spec but missing from it |
| Staging schema pinned and mapped | A schema-only read showed the live defaults and missing columns the first draft assumed were already present |
