# TELUS Health PS Suite EMR → Northstar Medical: Technical & Engineering Migration Feasibility Assessment

**Prepared:** Tuesday, 22 Dec 2026 (Perth, UTC+8)  
**Target Platform:** Northstar Medical B2B Clinic Platform (`stevebit/northstar-backend`, audited strictly read-only)  
**Scope:** Technical feasibility, OntarioMD CDS-S 5.2 data mapping, codebase gap analysis, end-to-end migration pipeline architecture, and realistic engineering roadmap. *(Parallel PHIPA/CPSO regulatory and TELUS vendor-contract legal memos are tracked separately with NS Compliance Desk and NS Legal Desk; technical security/compliance hooks are noted here.)*

---

## 1. Executive Technical Verdict: "One-Click" Reality vs. Achievable UX

### The Short Answer
A **true zero-touch "one-click" API pull** directly from TELUS Health PS Suite into Northstar is **not technically feasible** for an independent vendor. TELUS restricts PS Suite APIs and Partner Connect access to vetted, affiliated integration partners (and does not expose a self-service bulk chart-extraction API for competitors). In practice, extracting full patient charts from PS Suite requires either the clinic running PS Suite's OntarioMD Core Data Set (CDS) export utility (where enabled on their tier/setup) or opening a support ticket with TELUS Health for a bulk CDS XML / PDF extraction — which frequently involves vendor lead time and export fees.

What **is** very buildable — and can still feel like a **"one-click" experience inside Northstar** — is a **Guided Drop-Your-Export Importer**:
1. Northstar provides the clinic with a concise, step-by-step **PS Suite Export Checklist** (covering the CDS XML chart archive plus PS Suite's native menu CSV/TXT exports for Patient Lists, Appointments, and Address Books).
2. The clinic (or Northstar onboarding specialist) drags and drops the exported ZIP/CSV package into Northstar's encrypted **Clinic Migration Portal**.
3. Northstar runs an automated **parse → normalize → deduplicate → dry-run validation** pipeline, presents **5–30 complex sample charts** side-by-side for clinician sign-off (matching OntarioMD's EMR Data Migration Guide), and then executes an **idempotent, resumable one-click cutover** directly into Northstar's FHIR R4 PostgreSQL schema and Azure Blob Storage.

### Why Northstar Has a Head Start
Our read-only audit of `stevebit/northstar-backend` uncovered a major engineering advantage: **Northstar's database schema is already partially aligned to OntarioMD CDS-S v5.1 and FHIR R4.** Specifically:
- `database/migrations/001_cds_s_compliance.sql` already created `fhir_organizations`, `fhir_locations`, `fhir_diagnostic_reports`, `fhir_coverage`, `cdm_flowsheet_entries`, and added DIN (`din VARCHAR(8)`), `drug_strength`, `drug_form`, `is_long_term`, `is_past_medication`, `reference_range_low/high`, `abnormal_flag`, and `diagnostic_report_id` to core FHIR tables.
- `services/ontariomd_export_service.py` already implements an OntarioMD XML **export** mapping (`EMR_Data_Migration_Schema.xsd v5.1`) across 15+ Northstar `fhir_*` tables. Building the **importer** is largely the inverse mapping — with added parser hardening, deduplication, attachment handling, and validation UI.

However, **three platform prerequisites** outside the importer itself must be resolved first or in parallel:
1. **Multi-clinic architecture decision:** `stevebit/northstar-backend` currently has **zero** `clinic_id` or `tenant_id` columns (single-tenant). The 20 Dec 2026 White-Label Clinic Platform Build Plan assumes **isolated per-clinic Azure stacks** (separate Postgres DB, Blob Storage, and Key Vault per clinic), which makes migration isolation cleaner. If leadership instead opts for a shared multi-tenant Azure stack (as Kevin Bernardo asked on 22 Dec 2026), tenant scoping must be added to every `fhir_*` table before any clinic migration.
2. **Activating field-level encryption:** `services/field_encryption.py` (AES-256-GCM for `health_card_number` and `phone`) is built but **not yet activated** (`ENCRYPTION_GUIDE.md` lists 15 read paths still needing `.decrypt()`). The importer must write encrypted values once activated.
3. **Clinic scheduling & OHIP billing parity:** Northstar's appointment system is currently virtual-only (no physical clinic locations/exam rooms) and OHIP billing (`ohip_claims`) is single-line only. Clinics migrating off PS Suite expect day-one continuity for in-person scheduling and OHIP billing.

### How Modern Competitors Handle PS Suite Migrations

| Vendor / Service | PS Suite Migration Method | What Migrates | Typical Friction / Cost |
|---|---|---|---|
| **Jane App** | Guided self-export + free white-glove import by Jane support. Clinic exports **Patient List** (`Reports → List → Patient List → Save as CSV`, outputs `.txt`) and **Appointments** (`Appointments → Utilities → Export Appointments` per provider/date range), and requests **bulk charts** from TELUS Health support (labelled by name + DOB/HIN/patient ID). | Patient demographics, past & future appointments, chart documents/notes. | No automated pull from PS Suite; clinic must coordinate chart export with TELUS support. |
| **Avaros (OSCAR-based)** | Clinic emails `support@avaros.ca` with a **full OntarioMD CDS extract**, optional database extract, and PDF forms for a staged **test migration** before cutover. | Demographics, medications, allergies, lab results (PDF), encounter notes, injection-only preventions, documents, completed eForms (PDF), measurements, appointments. | Explicitly excludes billing history, fillable eForms, internal messages, consults, address books, note templates, and non-injection preventions (PAP, FIT, colonoscopy, mammogram) unless vendor-extracted at extra cost. |
| **TELUS CHR** *(TELUS's own successor EMR)* | TELUS-managed migration tools (self-service tier or paid professional services). Even TELUS does **not** offer lossless one-click migration from PS Suite to CHR. | Demographics, medications, allergies, prescriptions, past medical history, results, clinical notes, forms, appointments. | Even within TELUS, custom address books, some scanned attachments, open tasks/messages/letters, waitlists, templates/macros, and editable billing history do not transfer cleanly; self-service includes no customization. |
| **OceanMD** | Not an EMR replacement — integrates into PS Suite via an installed **Custom Form (`.cfm`), Toolbar, and Attachment Exporter** plus Cloud Connect (requires TELUS partner/clinic-side plugin setup). | Bi-directional eReferrals, forms, attachments for active workflows (not bulk chart migration). | Demonstrates that third-party live PS Suite integration requires clinic-side toolbar/form installation and TELUS compatibility maintenance. |
| **EMRTransfer / ClinicIQ** *(Third-party migrators)* | Managed ETL services ingesting OntarioMD CDS XML or full database dumps (when vendor cooperates) and loading into target EMR. | CDS clinical core (standard) or full DB (including billing/templates only if outgoing vendor cooperates). | Flat-fee or per-provider pricing (e.g., EMRTransfer advertises US$1,499 flat, ~14-day turnaround); highlights that clinics will pay for reliability and low staff burden. |

**Strategic takeaway:** Because even TELUS's own PS Suite → CHR migration drops templates, tasks, address books, and editable billing, Northstar does **not** need lossless 100% database cloning to win clinics. A fast, transparent, clinician-verified **CDS 5.2 + Native CSV Guided Importer** with honest gap handling matches or beats every Ontario competitor.

---

## 2. PS Suite Export Formats & OntarioMD CDS-S 5.2 / EMR Data Migration 5.2 Deep Dive

### 2.1 OntarioMD Specifications Baseline
Per the [OntarioMD EMR Specifications Library](https://www.ontariomd.ca/emr-certification/library/specifications), the two governing standards for Ontario EMR chart portability are:
- **EMR Core Data Set Standard (CDS-S) v5.2** (Status: Final) — defines the canonical clinical data elements, code systems, and cardinalities.
- **EMR Data Migration v5.2** (Status: Final) — defines the physical export/import packaging, XML schema, logging, encryption, and validation workflow for moving patient records between EMR offerings.

**Package Structure & XML Schema:**
- **Schemas:** Two XSD files — `ontariomd_cds.xsd` (element definitions) and `ontariomd_cds_dt.xsd` (data types).
- **Root & Namespaces:** Root element `<OmdCds>` using a default `cds` namespace for record elements (`<PatientRecord>`, `<Demographics>`, `<MedicationsAndTreatments>`, etc.) and a prefixed `cds_dt` namespace for complex data types (`LegalName`, `FirstName`, `HealthCard`, `DateFullOrPartial`, etc.).
- **One XML File per Patient:** Each patient chart is exported as an individual XML file following the naming convention `PatientFN_PatientLN_PatientUniqueID_DOB.xml` (exact sanitization of spaces/special characters varies by EMR version), accompanied by linked binary attachments (PDFs, TIFFs, JPEGs, RTFs) either in a companion folder or base64-encoded inside `<Reports>` / `<Content>` nodes.
- **Mandatory Manifest & Logs:**
  - `ReadMe.txt`: Physician group/clinic name, exporting EMR vendor/product/version, export date/timestamp, and total patient file count.
  - Export event log & error log (and the importing EMR must generate corresponding batch import event and error logs).
  - Encrypted transit/media requirement for the exported package.

### 2.2 PS Suite Native Menu Exports (Essential Supplements to CDS XML)
Because CDS XML omits operational directories and sometimes exports incomplete future schedules, clinics can self-export three supplemental files directly from PS Suite's desktop UI without waiting on TELUS support:
1. **Patient List CSV/TXT:** `Reports → List → Patient List` (wait for full patient count to load in bottom-left) → `Report → Utilities → Save as CSV`. *(PS Suite quirk: downloads with a `.txt` extension despite being delimited text.)* Useful as a **reconciliation manifest** to verify zero missing patients against the CDS XML count.
2. **Appointments Export:** `Appointments → Utilities → Export Appointments` → select provider and date range (`Starting From` / `Until`) → `Export`. Essential for **delta cutover** of future appointments booked between the initial CDS test extract and go-live day.
3. **Address Book / Specialist Directory CSV:** Exported separately from PS Suite's address book utilities to populate Northstar's referral network (`fhir_organizations` / `healthcare_providers`).
4. **Bulk Chart PDF Export (Fallback):** When a clinic cannot obtain a clean CDS XML package quickly, TELUS Health support can provide bulk PDF charts labelled by `FirstName_LastName_Identifier`. Northstar should support this as a **Phase 2 fallback** (attaching historical charts as read-only `fhir_documents` per patient while keying demographics from the Patient List CSV).

### 2.3 Known PS Suite CDS Export Quirks & Data Edge Cases
Engineering must design the parser defensively for well-documented PS Suite export behaviours:

| Area | Known PS Suite / CDS Quirk | Required Importer Mitigation |
|---|---|---|
| **XML Namespaces & Encoding** | Mixed default `cds` namespace and prefixed `cds_dt:` elements; occasional unescaped control characters (`0x00–0x1F`), Windows-1252 smart quotes, or missing XML declarations in legacy notes. | Pre-sanitize byte stream (strip invalid XML 1.0 control chars, detect/normalize UTF-8/CP1252), parse via streaming `lxml.etree.iterparse` with namespace-agnostic fallback helpers, and validate against bundled XSDs in non-fatal warning mode. |
| **Attachment Naming & Inline vs. External Blobs** | Documents and labs may appear as external files in a subfolder OR base64-encoded inside `<Reports><Content><Media>`. Filenames can collide across patients or contain Windows path separators (`\\`) and URL-encoded characters. | Normalize path separators, resolve attachments by relative path + case-insensitive filename + patient prefix, stream base64 payloads directly to Azure Blob Storage without loading whole XML trees into RAM, and log orphaned/missing files in the validation report. |
| **Lab Results (PDF vs. Discrete OLIS/HL7)** | While CDS-S defines discrete `<LaboratoryResults>` elements (LOINC, value, unit, reference range, abnormal flag), PS Suite frequently exports many historical labs and imaging reports as **flat PDFs** under `<Reports>` rather than discrete numeric rows. | Ingest discrete `<LaboratoryResults>` into `fhir_diagnostic_reports` + `fhir_observations`; ingest PDF labs into `fhir_diagnostic_reports` (`presented_form_url`) + `fhir_documents`. Never lose the original PDF even when discrete values exist. |
| **Medications & DIN Coding** | Prescription medications often carry an 8-digit Health Canada **DIN**, but OTC items, compounded meds, and older free-text Rx frequently lack a DIN or have unstructured dosage/frequency strings (e.g., *"1 tab PO BID PRN"*). | Preserve raw text alongside parsed fields; normalize 8-digit zero-padded DINs into `fhir_medications.din`; flag missing-DIN active meds for clinician review so Northstar's `allergy_cross_check_service.py` isn't silently bypassed. |
| **Allergies & NKDA** | Severity maps to CDS codes (`LT` Life-Threatening, `MO` Moderate, `MI` Mild, `NO` None/Unknown), but allergen names are often free text, and "No Known Drug Allergies" (NKDA) may be recorded as an allergy row or omitted entirely. | Explicitly normalize NKDA status vs. "unverified/blank"; preserve original allergen text + reaction + severity; never drop an uncoded allergy row. |
| **CPP (Problem List, Past & Family History)** | PS Suite clinicians mix structured ICD-9 problem entries with long free-text CPP notes, custom stamps, and toolbar macros. Partial dates (`YYYY` or `YYYY-MM`) are common in historical onset dates. | Support partial-date preservation (`onset_string` / text fallback alongside nullable `DATE` columns); map ICD-9 where present without rejecting uncoded free-text problems. |
| **Preventions (Injection vs. Non-Injection)** | Standard PS Suite CDS exports include **injection-only preventions** (flu, COVID-19, Tdap, etc.) under `<Immunizations>`, but **omit non-injection screening preventions** (PAP, FIT, colonoscopy, mammogram, gastroscopy). | Map `<Immunizations>` cleanly to `fhir_immunizations`; explicitly warn clinics in the pre-migration checklist and validation report that cancer-screening recall dates must either be requested as a paid custom extract from TELUS or reconstructed from imported PDF/lab reports (candidate for Phase 3 AI-assisted extraction with clinician sign-off). |
| **Measurements / Vitals** | Mixed metric/imperial units (lbs vs kg, in vs cm, °F vs °C) and combined BP strings (`"128/82"`) vs separate systolic/diastolic elements. | Normalize units to SI/metric on import while storing original value/unit in JSONB metadata; split combined BP strings into paired systolic/diastolic `fhir_observations`. |
| **Encounter Notes & Custom Forms** | Completed PS Suite eForms export as flattened PDFs; **fillable `.cfm` eForm templates, PS Suite stamps, and note macros do not export**. Multi-page encounter notes can be large narrative blobs. | Store historical encounter notes as immutable read-only `fhir_encounters` with an explicit `source_system = 'ps_suite_cds'` / `is_historical_import = true` marker so they do not trigger Northstar's 5-phase AI diagnostic workflow. |
| **Excluded Categories** | **Billing history, internal clinic messages/tasks, consults/referrals workflow state, encounter templates, and address books** are not in standard CDS 5.2 XML. | Address explicitly via supplement CSVs (Address Book, Appointments), archived read-only billing export from PS Suite/TELUS, and Northstar onboarding template setup. |

---

## 3. Read-Only Codebase Mapping Against `stevebit/northstar-backend`

### 3.1 Verified Current Backend Architecture
Direct read-only inspection of `stevebit/northstar-backend` confirmed the following baseline:
- **Stack:** Single FastAPI monolith (`main.py`, 238 route modules in `routes/`, 27 Pydantic model modules in `models/`, 464 SQL migrations in `database/migrations/`) backed by **Azure Database for PostgreSQL** (65+ tables, `asyncpg` pool via `services/database.py`), **Redis**, and **Azure Blob Storage** (`services/storage.py`).
- **FHIR R4 + CDS-S Foundation:** Core clinical tables use `fhir_*` naming with dual IDs (internal SQL PK + business-facing/UUID `fhir_id`). `database/migrations/001_cds_s_compliance.sql` explicitly aligns the schema with OntarioMD CDS-S v5.1, and `services/ontariomd_export_service.py` already reads 15 clinical tables to generate `<OmdCds>` XML.
- **Document Storage (`services/storage.py`):** Uses Azure Blob Storage (`BlobServiceClient`) with a staging-to-permanent lifecycle pattern (`inbox/{type}/{timestamp}` → verified release → `patient/{id}/{category}/doctor/released/`).
- **Audit Logging (`services/audit_logger.py`):** Structured `AuditService` writing to `audit_logs` (`event_type`, `severity`, `user_email`, `user_role`, `resource_type`, `resource_id`, `action`, `details`, `ip_address`, `actor_id`, `actor_type`, `timestamp`) with fail-loud exception callbacks so audit write failures cannot vanish silently.
- **Field-Level Encryption (`services/field_encryption.py`, `ENCRYPTION_GUIDE.md`):** AES-256-GCM encryption for `health_card_number` and `phone` is implemented, **but currently inactive** (no-op unless `FIELD_ENCRYPTION_KEY` is set) and missing `.decrypt()` wiring in 15 files (including `routes/doctor.py`, `routes/patient_api.py`, `services/ontariomd_export_service.py`, and `services/ohip_billing_service.py`).
- **Multi-Tenancy State:** Global code search for `clinic_id OR tenant_id` across `stevebit/northstar-backend` returned **0 matches**. The codebase is strictly single-tenant today. Per the 20 Dec 2026 White-Label Clinic Platform Build Plan (`/workspace/northstar-team/docs/white-label-codebase-deep-dive-2026-12-20.md`), each clinic gets an **isolated Azure stack** (dedicated Postgres, Blob Storage, Key Vault), which naturally isolates migrated PHI per Health Information Custodian (HIC).
- **OHIP & Scheduling Gaps:** `ohip_claims` supports only a single `fee_code` per row (no multi-line T-records yet), `/api/ontario/hcv` is currently a mock (`MOCK-VALID-77`), and appointment scheduling has no physical `clinic_locations` / `clinic_rooms` tables and couples patient booking to Stripe payment gates.

### 3.2 CDS-S 5.2 Element → Northstar Data Model / FHIR R4 Mapping Matrix

| # | Data Category | In PS Suite CDS 5.2? | Verified Northstar Backend Target (`stevebit/northstar-backend`) | Mapping Complexity & Edge Cases | Practical Workaround for Gaps / Non-Migrating Items |
|---|---|---|---|---|---|
| **1** | **Demographics** *(Name, DOB, Sex, HIN/Version, Address, Phone, Email, Emergency Contact, PCP, Roster Status)* | **Yes** (`<Demographics>`) | `fhir_patients` (plus `middle_name`, `name_prefix`, `name_suffix`, `health_card_province`, `primary_care_provider_id` from `001_cds_s_compliance.sql`), `fhir_coverage`, `patients` (portal auth). | **Low–Medium.** Must handle missing emails (many legacy PS Suite patients have no email → cannot auto-create active `patients` login accounts without an invite/claim flow), encrypted `health_card_number`/`phone` once `FIELD_ENCRYPTION_KEY` is active, and Ontario HIN deduplication. | Create `fhir_patients` record without forcing portal credentials; invite patients to claim accounts via email/SMS or front-desk verification. Reconcile total count against PS Suite Patient List CSV/TXT. |
| **2** | **Appointments** *(Past & Future Schedule)* | **Partial** (`<Appointments>` in CDS; often stale by cutover) | `fhir_appointments`, `appointment_slots`, `appointment_types` (**GAP:** no `clinic_locations` / `clinic_rooms` yet; virtual-only defaults). | **Medium.** Provider name/CPSO matching to `fhir_practitioners`; mapping PS Suite appointment reasons/statuses to Northstar `appointment_types`; timezone normalization; avoiding Stripe payment hooks on imported visits. | Import historical visits as read-only `fhir_appointments`; use PS Suite's native `Appointments → Utilities → Export Appointments` CSV right before cutover for future schedule delta sync. Requires White-Label Phase 2D (`clinic_locations`/`clinic_rooms`) for in-person clinics. |
| **3** | **Allergies & Adverse Reactions** | **Yes** (`<AllergiesAndAdverseReactions>`) | `fhir_allergies`, `allergy_override_audit`, `services/fhir/allergy_cross_check_service.py`. | **Medium (High Safety Impact).** CDS severity codes (`LT`/`MO`/`MI`/`NO`) already have an inverse map in `services/ontariomd_export_service.py`. Free-text allergens won't match DIN cross-check rules automatically. | Preserve verbatim allergen/reaction text, map severity codes, explicitly flag uncoded allergens for clinician review during first visit, and distinguish NKDA from blank. |
| **4** | **Medications & Prescriptions** | **Yes** (`<MedicationsAndTreatments>`) | `fhir_medications` (`din`, `drug_strength`, `drug_form`, `is_long_term`, `is_past_medication`, `prescriber_id`), `fhir_medication_requests` (`quantity`, `number_of_refills`, `dispense_interval`, `target_pharmacy_id`). | **Medium–High.** Active vs. past/discontinued status inference; 8-digit DIN normalization; unstructured sig/dosage strings; external prescriber names not in `fhir_practitioners`. | Map active + past meds to `fhir_medications` with `is_past_medication` flag; store raw CDS sig/instructions verbatim; resolve pharmacies into `fhir_organizations`. |
| **5** | **Problem List** | **Yes** (`<ProblemList>`) | `fhir_conditions` (`active` / `resolved`, ICD/SNOMED codes, onset dates). | **Low–Medium.** Mix of ICD-9 codes and uncoded free text; partial dates (`YYYY` / `YYYY-MM`). | Accept uncoded text in display/notes; store partial dates in text fallback column so no historical problem is rejected on date parse errors. |
| **6** | **Past Medical, Surgical & Family History** | **Yes** (`<PastHealth>`, `<FamilyHistory>`, `<RiskFactors>`) | `fhir_conditions`, `fhir_procedures`, `fhir_family_history`. | **Low–Medium.** PS Suite sometimes blurs surgical history (`PastHealth`) vs. procedures; family relationship codes need normalization; free-text risk factors (smoking/alcohol) need structured mapping. | Map surgical/past events to `fhir_procedures` / resolved `fhir_conditions`; map `<FamilyHistory>` to `fhir_family_history`; route `<RiskFactors>` to `fhir_observations` (social history category). |
| **7** | **Immunizations & Preventions** | **Partial** (`<Immunizations>` = injections only; **NO** PAP/FIT/mammogram/colonoscopy) | `fhir_immunizations`; `services/fhir/preventative_service.py` & `services/fhir/screening_modules/` (for screenings). | **Medium.** Injection immunizations map cleanly (vaccine name, lot, date, route, site, refusal flag). Non-injection preventions are missing from PS Suite's standard CDS output. | Import all `<Immunizations>` into `fhir_immunizations`. For non-injection screenings: advise clinic to request paid custom extract from TELUS if critical, or surface a Phase 3 AI-assisted PDF-to-screening suggestion workflow with clinician sign-off. |
| **8** | **Encounter Notes / Clinical Notes** | **Yes** (`<ClinicalNotes>` / `<EncounterNotes>`) | `fhir_encounters` (**GAP:** currently designed around Northstar's 5-phase virtual diagnostic workflow; needs a `historical_import` type/flag). | **Medium.** Historical PS Suite notes are narrative blobs (SOAP, phone notes, signed/unsigned, addenda) tied to dates and authors rather than Northstar's 5-phase intake/AI structure. | Add `source_system` / `is_historical_import` columns (or dedicated `imported_clinical_notes` view/table linked to `fhir_encounters`) rendered cleanly in the chart timeline, bypassing AI pipelines and 5-phase completion checks. |
| **9** | **Lab Results** | **Yes** (`<LaboratoryResults>` + PDF `<Reports>`) | `fhir_diagnostic_reports` (strictly written via `services/fhir/diagnostic_report_writer.py`, `clinical_result_packages`, `clinical_result_package_links`), `fhir_observations` (`reference_range_low/high/text`, `abnormal_flag`, `lab_notes`, `diagnostic_report_id`). | **High.** PS Suite exports a mix of discrete values and flat PDF lab reports. `diagnostic_report_writer.py` enforces `visible_to_patient = FALSE` by default (good safety alignment). Reference ranges often arrive as non-numeric text (e.g., `"< 5.0"`, `"Negative"`). | Route discrete results into `fhir_diagnostic_reports` + `fhir_observations` (using `reference_range_text` when non-numeric); route PDF labs into `fhir_diagnostic_reports` (`presented_form_url`) + `fhir_documents`. Keep `visible_to_patient = FALSE` until clinic policy releases historical results. |
| **10** | **HRM / Consults / Documents / Attachments** | **Partial** (Documents & received HRM/consult PDFs in `<Reports>`; open consult tracking state = **No**) | `fhir_documents` + Azure Blob Storage (`services/storage.py`), `fhir_service_requests`. (**GAP:** zero native OntarioMD HRM/OLIS ingestion code currently exists in `stevebit/northstar-backend`.) | **Medium–High.** Large binary payloads (tens of GB per clinic), mixed MIME types (PDF, TIFF, JPG, RTF, DOC), inconsistent document class/subclass labels, and multi-page TIFFs that browsers cannot render natively. | Stream attachments to Azure Blob (`patient/{id}/migrated/{category}/`), convert TIFF→PDF during ingestion for browser viewing, link via `fhir_documents` (and `fhir_diagnostic_reports` for clinical reports). Log active/pending referrals via a manual clinic cutover checklist. |
| **11** | **Measurements / Vitals** | **Yes** (`<Measurements>`) | `fhir_observations`, `cdm_flowsheet_entries` (created in `001_cds_s_compliance.sql`). | **Low–Medium.** Unit conversion (imperial → metric), combined BP splitting, LOINC mapping for vitals (BP, HR, Temp, Weight, Height, BMI, SpO2, Waist). | Map standard vitals to LOINC-coded `fhir_observations`; map chronic-disease flowsheet items (HbA1c, eGFR, ACR, foot exam) to `cdm_flowsheet_entries` / `fhir_observations`. |
| **12** | **Billing History (OHIP / Private)** | **No** (excluded from standard CDS 5.2) | `ohip_claims`, `ohip_batches`, `ohip_remittances` (**GAP:** single `fee_code` per row; White-Label Phase 2C adds `ohip_claim_items` + MC EDT/clearinghouse). | **N/A for CDS.** Standard CDS intentionally omits financial/billing ledgers. | Clinic exports a read-only billing archive (PDF/CSV) from PS Suite/TELUS for CRA/MOH audit retention (7–10 years) and starts clean billing in Northstar on cutover day. |
| **13** | **eForms & Encounter Templates** | **Partial** (Completed eForms = **Yes** as PDF; Fillable `.cfm` templates & note macros = **No**) | `pdf_templates`, `medical_forms/`, `routes/*_custom_forms.py`. | **Low** for completed PDFs; **Blocked** for proprietary PS Suite `.cfm` templates. | Import completed eForm PDFs into `fhir_documents`; rebuild the clinic's top 10–15 active forms/templates in Northstar's form builder during onboarding. |
| **14** | **Internal Clinic Messages / Tasks** | **No** (excluded from standard CDS 5.2) | `message_threads`, `thread_messages`, `thread_participants` (patient-doctor messaging), `provider_tasks`, `ops_tasks`. | **N/A for CDS.** PS Suite internal staff messages/sticky notes do not export in CDS. | Operational cutover rule: clinic staff clear/close open PS Suite messages and tasks during the 1–2 week parallel cutover window and log any critical pending follow-ups manually in `provider_tasks` / `ops_tasks`. |
| **15** | **Address Book / Specialist Directory** | **No** (excluded from standard CDS 5.2) | `fhir_organizations`, `fhir_locations`, `fhir_practitioners`, `cpso_doctors`, `healthcare_providers`, `routes/ops_referral_network.py` + `services/ops/referral_network_import_normalizers.py`. | **Low.** Northstar already has `referral_network_import_normalizers.py` and `cpso_doctors.csv`. | Ingest PS Suite's standalone Address Book CSV export through a lightweight adapter into `fhir_organizations` / `ops_referral_network`, deduplicating against CPSO numbers and fax numbers. |

---

## 4. Proposed End-to-End Migration Pipeline Architecture

To make migration safe, repeatable, and **built to PHIPA requirements**, the importer should run as an isolated, auditable background pipeline within each clinic's dedicated Northstar stack (or tenant-scoped enclave if a shared stack is later chosen).

```text
[Clinic Export Kit]          [Stage 1: Encrypted Upload]        [Stage 2: Parse & Normalize]
PS Suite CDS 5.2 ZIP   ───►  Chunked HTTPS (TLS 1.3)      ───►  Streaming lxml iterparse
+ Patient List CSV/TXT       Azure Blob Staging Container       XSD v5.1/5.2 soft-validate
+ Appointments CSV           (SSE-CMK, private endpoint)        Encoding & unit cleanup
+ Address Book CSV           Malware / zip-bomb scan            HIN + DOB + Name dedup
                                                                       │
                                                                       ▼
[Stage 6: Audit & Wipe]      [Stage 5: Idempotent Cutover]      [Stage 3: Map & Optional AI]
Immutable migration report◄──Resumable batch worker       ◄──── Deterministic CDS→FHIR map
audit_logs sign-off chain    migration_batch_id rollback        TIFF→PDF normalization
Verified staging blob wipe   Delta appointments/notes sync      [Optional Ph3] AI PDF tagger
TELUS closeout checklist     visible_to_patient = FALSE         (strictly clinician-gated)
                                      ▲
                                      │
                             [Stage 4: Dry-Run & Clinician Sign-Off]
                             5–30 complex sample charts (OntarioMD guide)
                             Side-by-side raw CDS XML/PDF vs Northstar chart
                             Unmapped-field, orphan-file & missing-DIN report
                             Mandatory clinician approval gate in audit_logs
```

### Stage-by-Stage Technical Design & Compliance Hooks

1. **Stage 1 — Clinic Upload Portal & Encrypted Staging:**
   - **UX:** Admin-only route inside the clinic's `/ops` portal (RBAC-gated to Clinic Admin / authorized migration operator) supporting resumable chunked uploads (multi-GB ZIPs via Azure Blob Block API + short-lived scoped SAS tokens, never proxying 50 GB through FastAPI RAM).
   - **Security & Isolation:** Dedicated private Azure Blob container `migration-staging/{migration_job_id}/` with Azure SSE / Customer-Managed Keys (Key Vault), private networking, strict zip-slip / zip-bomb limits (max compression ratio & extracted file size), and Microsoft Defender for Storage / ClamAV malware scanning before unpacking.
   - **Audit:** Every upload start, completion, and operator identity is written to `audit_logs` via `services/audit_logger.py`.

2. **Stage 2 — Streaming Parser, Normalizer & Deduplicator:**
   - **Memory-Safe Parsing:** Never load a clinic's entire ZIP or massive base64-embedded XML into memory. Stream ZIP entries one patient XML at a time using `lxml.etree.iterparse`, immediately streaming base64 attachments to staging blobs and freeing XML elements (`elem.clear()`).
   - **Schema & Manifest Verification:** Parse `ReadMe.txt` and compare patient XML count against both `ReadMe.txt` and the clinic's PS Suite Patient List CSV/TXT. Surface any discrepancy immediately.
   - **Deterministic Patient Deduplication:** Match against existing `fhir_patients` using a tiered key:
     1. Exact 10-digit Ontario Health Card Number (decrypted/hashed blind index when `field_encryption` is active) + DOB.
     2. Normalized Last Name + First Name + DOB + Sex (flagged as *probable duplicate* for human review, never silently merged).
   - **Metadata Tables:** Add lightweight migration tracking tables (`migration_jobs`, `migration_patient_records`, `migration_warnings`) to track status per patient XML, source file checksums, and unmapped XML tags.

3. **Stage 3 — Deterministic FHIR Mapping + Optional AI-Assisted Fallback:**
   - **Deterministic Core (Phases 1–2):** 100% deterministic mapping for all structured CDS elements into `fhir_*` tables, reusing Northstar's existing validation/writer boundaries (e.g., `services/fhir/diagnostic_report_writer.py` for `fhir_diagnostic_reports`, `services/storage.py` for permanent patient blob paths `patient/{id}/migrated/{category}/`).
   - **Optional AI-Assisted Fallback (Phase 3 Only):** For clinics with thousands of unlabelled scanned PDFs, flat PDF lab reports, or missing non-injection screening dates (PAP/FIT/mammogram), an **opt-in** MedGemma/OCR pass can suggest document categories, dates, and candidate screening recall dates.
   - **Hard Safety Guardrail:** AI-extracted fields are stored strictly as **unverified suggestions** with source-PDF page citations and **never** written into active clinical tables (`fhir_observations`, `fhir_allergies`, `fhir_medications`, `fhir_conditions`) without explicit clinician review and sign-off.

4. **Stage 4 — Dry-Run & Sample-Chart Validation UI (OntarioMD Standard):**
   - Mirrors the [OntarioMD EMR Data Migration Guide](https://www.ontariomd.ca/emrcertification/emr%20data%20migration%20guide.pdf): before full commit, the pipeline runs a **dry-run** and selects **5–30 complex patients** (high medication counts, allergies, multi-page notes, labs, PDFs, immunizations, minors, inactive patients).
   - **Validation UI:** Side-by-side view comparing the raw PS Suite CDS XML/PDF against the staged Northstar chart rendering, accompanied by an automated **Exception & Gap Report** (unmapped XML nodes, missing attachments, meds without DINs, uncoded allergies, patient count delta vs. Patient List CSV).
   - **Mandatory Sign-Off Gate:** Bulk production commit stays locked until the clinic's designated clinician/HIC clicks **Approve Sample Charts & Authorize Cutover**, recording user ID, timestamp (UTC + Perth display), job hash, and sample chart IDs in `audit_logs`.

5. **Stage 5 — Idempotent Bulk Import, Cutover & Rollback:**
   - **Idempotency & Resumability:** Background worker processes patients in bounded batches (e.g., 50 patients per transaction). Each imported row carries `migration_job_id` and `source_record_hash` (unique index), so a crashed worker can resume cleanly with zero duplicate rows.
   - **Patient Visibility Safety:** All imported `fhir_diagnostic_reports`, `fhir_documents`, and historical `fhir_encounters` default to `visible_to_patient = FALSE` (matching `diagnostic_report_writer.py`) so patients don't suddenly receive unreviewed legacy lab notifications or alerts on day one.
   - **Delta Cutover:** Clinics typically run a test export 2–4 weeks before go-live, then a final **cutover weekend** export. Because every record is keyed by `source_record_hash`, re-running the importer with a final CDS extract + fresh PS Suite Appointments CSV performs an **incremental delta upsert** for new/modified records without duplicating the initial load.
   - **Rollback:** Because every inserted row is tagged with `migration_job_id` (and blobs live under `patient/{id}/migrated/{job_id}/`), a failed or aborted migration can be cleanly rolled back before clinic go-live without touching non-migrated data.

6. **Stage 6 — Post-Import Audit Trail & Verified Staging Wipe:**
   - Generates a downloadable **Migration Completion & Reconciliation Certificate** (PDF/JSON) for the clinic's HIC compliance binder: total patients imported, item counts per FHIR resource, error/warning log, clinician sign-off timestamp, and SHA-256 manifest.
   - **Cryptographic / Verified Wipe:** Upon clinician post-cutover confirmation (or automated TTL, e.g., 14 days post-cutover), permanently purges all raw ZIPs, unpacked XMLs, and temporary CSVs from `migration-staging/{migration_job_id}/`, verifies zero remaining blobs, and logs the destruction event in `audit_logs`.
   - Prompts the clinic with a closeout reminder to obtain written confirmation from TELUS Health upon decommissioning their PS Suite instance.

---

## 5. Realistic Engineering Lift, Phased Roadmap & Risk Drivers

### 5.1 Prerequisites (From White-Label Clinic Build Plan)
Before a real Ontario family clinic can go live on Northstar after migrating from PS Suite, these platform dependencies must be in place:
1. **Clinic Isolation / Multi-Tenancy Decision:** Confirm whether B2B clinics deploy on **isolated per-clinic Azure stacks** (White-Label Build Plan v2) or a **shared multi-tenant stack** (requires adding `clinic_id` + RLS/query scoping to 65+ tables). *Recommendation:* Keep isolated per-clinic stacks for v1 — faster to build, cleaner PHIPA HIC boundary, and eliminates cross-clinic migration blast radius.
2. **Activate `services/field_encryption.py`:** Finish wiring `.decrypt()` across the 15 files documented in `ENCRYPTION_GUIDE.md` and add a deterministic blind index (HMAC-SHA256) for `health_card_number` so the importer can deduplicate patients without decrypting the entire table.
3. **Working OHIP Billing & In-Person Scheduling (White-Label Phases 2C & 2D):** Multi-line `ohip_claim_items`, live HCV, clearinghouse/MC EDT submission, and `clinic_locations` / `clinic_rooms` + non-Stripe booking.

### 5.2 Phased Engineering Roadmap & Effort Estimates
*Assumes 1–2 senior full-stack/backend engineers familiar with `northstar-backend` (FastAPI + asyncpg + Azure Blob + Jinja2/JS).*

| Phase | Scope & Deliverables | Estimated Lift | Key Exit Criteria |
|---|---|---|---|
| **Phase 0: Discovery & Sample Validation** | Acquire 1–2 real de-identified (or synthetic) **PS Suite CDS 5.2 export packages** + native CSV exports from a friendly Ontario clinic or partner. Validate actual PS Suite XML namespaces, attachment layouts, lab PDFs, and edge cases against `ontariomd_cds.xsd`. Finalize isolated-stack vs. shared-DB decision. | **1–2 engineer-weeks** *(plus clinic/partner lead time)* | Real PS Suite CDS fixture suite checked into private test storage; zero guesswork on XML quirks. |
| **Phase 1: MVP Guided Importer (Clinical Core)** | Schema migration (`migration_jobs`, `migration_patient_records`, `migration_warnings`, `is_historical_import` on `fhir_encounters`, blind index on HIN). Encrypted chunked upload portal + staging Blob container + zip-bomb/malware scan. Streaming CDS XML parser + deterministic mappers for **Demographics, Allergies, Medications, Problem List, Past/Family History, Immunizations, Encounter Notes, and PDF/Image Documents** (with TIFF→PDF conversion). Dry-run **5–30 sample chart validation UI**, clinician sign-off gate, idempotent bulk worker, `audit_logs` integration, and verified staging wipe. | **6–8 engineer-weeks** | End-to-end dry-run + commit of a 2,500-patient PS Suite CDS package with 100% patient reconciliation, clinician sign-off, and clean staging wipe. |
| **Phase 2: Operational Continuity & Delta Cutover** | **Appointments** importer (CDS + PS Suite `Export Appointments` CSV), **discrete Lab Results & Vitals/CDM flowsheets** (`fhir_diagnostic_reports` + `fhir_observations` + `cdm_flowsheet_entries`), **Address Book CSV** importer (into `fhir_organizations` / `ops_referral_network`), **delta cutover upsert**, and **Bulk PDF Chart fallback** (for clinics without CDS XML). | **4–5 engineer-weeks** | Full cutover dry-run including weekend delta sync of new appointments/notes and discrete + PDF lab continuity. |
| **Phase 3: AI-Assisted Unstructured Rescue & Self-Serve Polish** | Optional MedGemma/OCR pass to classify unlabelled scanned PDFs and suggest non-injection screening recall dates (PAP/FIT/mammogram) into a **clinician-gated review queue**; clinic-facing self-serve export wizard & progress tracker; automated Migration Completion Certificate PDF. | **4–6 engineer-weeks** | Clinicians can optionally review and approve AI-suggested document tags and screening dates with full source-PDF citations. |

**Total Estimated Engineering Lift:**
- **MVP Pilot-Ready Importer (Phases 0 + 1):** ~**7–10 engineer-weeks**
- **Full Production Clinic Migration Suite (Phases 0 + 1 + 2):** ~**11–15 engineer-weeks**
- **With AI-Assisted PDF/Screening Rescue (Phase 3):** ~**15–21 engineer-weeks**

### 5.3 Top Technical Risks & Mitigations

1. **Building Blind Without a Real PS Suite CDS Export (Highest Risk):** OntarioMD's XSD leaves room for vendor-specific conventions (date formats, custom `<Reports>` subclasses, attachment folder paths, character encoding). *Mitigation:* **Do not start Phase 1 parser coding until Phase 0 secures a real de-identified or synthetic PS Suite CDS 5.2 export sample.**
2. **Large Clinic Payload Scale (20–100+ GB Attachments):** A 5-physician Ontario family clinic with 10+ years of scanned PDFs and TIFFs can easily exceed 50 GB. *Mitigation:* Direct-to-Blob chunked uploads via SAS, streaming `iterparse`, bounded worker concurrency, and async TIFF→PDF conversion in a dedicated worker container so the web app stays responsive.
3. **Silent Clinical Data Loss or Safety Regressions:** Dropping an uncoded allergy, misparsing an active vs. discontinued medication, or letting imported labs auto-notify patients could cause clinical harm. *Mitigation:* Mandatory 5–30 sample-chart clinician sign-off, `visible_to_patient = FALSE` default, zero-drop policy (every unmapped XML node is captured in `migration_warnings` and viewable as raw text), and explicit UI flags on uncoded allergies/missing-DIN medications.
4. **Incomplete Field-Level Encryption Wiring:** Migrating thousands of real Ontario Health Card Numbers before `services/field_encryption.py` is activated across all 15 read paths creates rework and compliance exposure. *Mitigation:* Finish `ENCRYPTION_GUIDE.md` activation and add a blind index on `health_card_number` as a hard prerequisite to Pilot #1.
5. **TELUS Extraction Bottleneck Outside Northstar's Control:** Even with a slick Northstar importer, TELUS support delays or fees can stall a clinic's switch. *Mitigation:* Support PS Suite's self-service CSV/TXT exports + Bulk PDF fallback (Phase 2), and set realistic clinic expectations during sales onboarding (typically 2–6 weeks lead time to obtain the CDS package from TELUS).

---

## 6. Recommended Immediate Next Steps

1. **Source a real PS Suite CDS 5.2 sample export** (de-identified or synthetic) from a friendly Ontario physician or clinic manager — this is the single highest-leverage de-risking step before writing code.
2. **Lock the B2B hosting topology decision** (isolated per-clinic Azure stacks vs. shared multi-tenant DB) before scoping migration storage and DB schemas.
3. **Combine this technical assessment with NS Compliance Desk's PHIPA/CPSO checklist and NS Legal Desk's TELUS contract review** so all three tracks inform the final Go/No-Go and pricing model for clinic onboarding.
