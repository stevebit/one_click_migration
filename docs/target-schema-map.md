# Target Schema Map

**Captured:** 22 Dec 2026  
**Source:** schema-only dump of staging database `northstar` on `northstar-stg-psql-6e47` (Canada Central, PostgreSQL 16).  
**Not inspected:** production databases, and no table rows.  
**Pinned subset:** `app/db/schema/target/northstar_staging_chart_subset.sql`

Azure MCP was not available in the session that produced this map. The schema was read with the Azure CLI and `pg_dump --schema-only`.

## What the live schema is

The current Northstar database is one shared staging schema with 298 tables. It is the direct-to-consumer clinic application schema.

| Check | Result |
|---|---|
| `clinic_id` or `tenant_id` | Absent |
| Row-Level Security | Absent |
| `migration_job_id` / `migration_batch_id` | Absent |
| `is_historical_import` | Absent |
| `source_system` on chart tables | Absent |
| Blind index on health card | Absent |
| Separate `patients` table | Absent. `fhir_patients` is the patient record |

This schema can be used to build and test the importer locally. It cannot receive a real clinic migration until the missing columns exist and the hosting topology is confirmed.

## Tables the importer writes

| Domain | Table | Notes from the live schema |
|---|---|---|
| Demographics | `fhir_patients` | `display_id` is required and unique. `email` is unique, so a missing email must be stored as NULL. Do not create a password or portal account. |
| Allergies | `fhir_allergies` | `substance_text` is required. `severity` allows only `mild`, `moderate`, or `severe`. |
| Medications | `fhir_medications` | `medication_text` is required. `din` is `varchar(8)`. Use `is_past_medication` and `needs_reconciliation`. |
| Prescriptions | `fhir_medication_requests` | Write only when the export has a discrete prescription. `visible_to_patient` defaults to false. |
| Problems and past history | `fhir_conditions` | `code_text` is required. `onset_string` can hold a partial date. `visible_to_patient` defaults to **true**. |
| Surgical history | `fhir_procedures` | `code_text` is required. `performed_string` can hold a partial date. |
| Family history | `fhir_family_history` | Free-text relationship and condition fields exist. |
| Immunizations | `fhir_immunizations` | `vaccine_name` is required. Partial dates use `administered_date_precision` (`day`, `month`, `year`). |
| Encounter notes | `fhir_encounters` | Defaults describe a live AI virtual visit. See the override list below. `display_id` is required. |
| Labs | `fhir_diagnostic_reports`, `fhir_observations` | Reports default `visible_to_patient` to false. There is **no** review-status column. `status` defaults to `final`. |
| Documents | `fhir_documents` | `visible_to_patient` defaults to false. `notify_patient_on_release` defaults to **true**. Store files in Blob and put the path in `content_url`. Do not put file bytes in `content_data`. |
| Appointments | `fhir_appointments` | `display_id` is required. `requires_payment` defaults to **true**. `auto_assigned_doctor` defaults to true. |
| Address book | `fhir_organizations`, `fhir_locations` | `name` is required. |
| Coverage | `fhir_coverage` | Use when the export has roster or coverage data. |
| Vitals flowsheet | `cdm_flowsheet_entries` | Also write standard vitals to `fhir_observations`. |
| Audit | `audit_logs` | `details` must not contain PHI. |

`fhir_practitioners` requires `email`, `password_hash`, and `display_id`. The importer must not create practitioner login accounts for historical authors. Store the source author name in text fields such as `recorder_reference`, `performer_name`, or `ordering_practitioner_name`. Link `practitioner_id` only when a clinic practitioner was matched by licence number.

## Do not use these tables for import

| Table | Reason |
|---|---|
| `clinical_result_packages` | `incoming_clinical_document_id` is required. That table is the live incoming-document workflow. |
| `incoming_clinical_documents` | Live intake path. Imported labs must not enter it. |
| `fhir_practitioners` | Login accounts. Match existing rows only. |
| `ohip_claims` and billing tables | Billing history is out of scope. |

## Defaults the writer must override

If the writer omits these columns, PostgreSQL applies the live defaults.

| Table | Column | Live default | Import value |
|---|---|---|---|
| `fhir_encounters` | `status` | `in-progress` | `finished` |
| `fhir_encounters` | `class_code` / `class_display` | `VR` / `virtual` | source class, or a historical value agreed with the backend team |
| `fhir_encounters` | `type_code` / `type_display` | `enhanced-diagnostic` / `Enhanced Diagnostic Session` | historical note type |
| `fhir_encounters` | `current_phase` | `1` | leave unused; do not start phase workflow |
| `fhir_encounters` | `physician_review_required` | `true` | `false` |
| `fhir_encounters` | `physician_review_status` | `pending` | a non-queue value agreed with the backend team |
| `fhir_encounters` | `doctor_status` | `pending_review` | a non-queue value agreed with the backend team |
| `fhir_encounters` | `can_resume` | `true` | `false` |
| `fhir_encounters` | `expires_at` | now + 48 hours | NULL |
| `fhir_encounters` | `service_provider_reference` | `Organization/ai-doctor-platform` | source system reference |
| `fhir_conditions` | `visible_to_patient` | `true` | `false` |
| `fhir_documents` | `visible_to_patient` | `false` | `false` |
| `fhir_documents` | `notify_patient_on_release` | `true` | `false` |
| `fhir_documents` | `reviewed_at` | NULL | leave NULL |
| `fhir_diagnostic_reports` | `visible_to_patient` | `false` | `false` |
| `fhir_appointments` | `requires_payment` | `true` | `false` |
| `fhir_appointments` | `auto_assigned_doctor` | `true` | `false` |
| `fhir_patients` | `sms_notifications`, `email_notifications`, `push_notifications` | `true` | `false` |
| `fhir_patients` | `password_hash` | NULL | leave NULL |

`fhir_diagnostic_reports` has no `unreviewed` status. Until the enclave adds a review column, imported reports stay hidden from patients and `fhir_documents.reviewed_at` stays NULL. The backend team must confirm that a NULL review does not count as reviewed.

## Allergy severity

CDS severity `LT` (life-threatening) cannot be stored in `fhir_allergies.severity`. Map it to `severity = severe` and `criticality = high`, and keep the source code in `original_text` or `fhir_resource`. `MO` maps to `moderate`. `MI` maps to `mild`. `NO` stays unmapped to a severity and is flagged for review.

## Clinical dates and `timestamptz` timezone convention

Plain SQL `date` columns (`birth_date`, `health_card_expiry_date`, `enrollment_termination_date`, `fhir_coverage.period_start`/`period_end`, `fhir_immunizations.administered_date`/`expiration_date`) are stored as plain `YYYY-MM-DD` strings without shifting.

All clinical `timestamp with time zone` (`timestamptz`) columns use the centralized `to_ontario_utc_timestamp()` helper in `app/core/normalizer.py`: date-only values are stored at `clinic_day_start_utc()` (`00:00 America/Toronto`, DST-aware, converted to UTC) so they never display one day early in Ontario; naive Ontario `FullDateTime` values preserve their time of day in `America/Toronto`; explicit offsets/`Z` are preserved unchanged. See `docs/clinical-dates-and-timezones.md`.

## Encryption fit

`northstar-backend` stores encrypted values as text with the prefix `enc:v1:`.

| Column | Type | Fits `enc:v1:` ciphertext? |
|---|---|---|
| `fhir_patients.health_card_number` | `text` | Yes |
| `fhir_patients.sin` | `varchar(20)` | No |
| `fhir_patients.phone` | `varchar(50)` | No |
| `fhir_patients.phone_residence`, `phone_cell`, `phone_work` | `varchar(50)` | No |
| `fhir_patients.emergency_contact_phone` and related phone columns | `varchar(50)` | No |

There is no blind-index column. Health-card lookup today uses plaintext indexes, including a digits-only expression index. The importer must not depend on those indexes after encryption is required.

Widening the phone columns, adding a blind index, and adding provenance columns are enclave changes. This service does not run that DDL.

### Staging vs Enclave Key Separation & Stage 6 Cryptographic Erasure

Staging tables (`migration_patients`, `migration_records`, `migration_warnings`, `migration_prior_versions`, `migration_ai_suggestions`) and encrypted staging blobs (`raw_xml/*.xml.enc`) are encrypted under a **staging-scoped key** (`staging-field-encryption-key` / `STAGING_FIELD_ENCRYPTION_KEY`, derived locally with domain separation if unset in `APP_ENV=local`). Live enclave PHI (`fhir_patients.health_card_number`, `fhir_patients.phone*`, `fhir_patients.emergency_contact_*`, and `enclave.migration_warnings.encrypted_raw_text`) is encrypted under the clinic's **enclave key** (`field-encryption-key` / `FIELD_ENCRYPTION_KEY`).

At cutover, staging `migration_warnings` are decrypted with the staging key and re-encrypted under the enclave clinic key before insertion into `enclave.migration_warnings`. In Stage 6, purging the staging-scoped key never impacts live enclave data. Phase 1 wipe (`POST /api/jobs/{id}/wipe`) always records `status = 'deletion_requested'` with `backup_retention_expired = false`; Phase 2 (`POST /api/jobs/{id}/confirm-destruction`) requires separate explicit confirmation of both staging-key purge and backup-retention expiry before transitioning to `destruction_confirmed`.

## Columns the enclave must add before a pilot

Add these on every table the importer inserts into:

- `migration_job_id`
- `migration_batch_id`
- `source_system`
- `source_record_key`
- `source_content_hash`

Also add:

- `fhir_encounters.is_historical_import`
- a lab review status, or a documented rule that imported reports with no review are unreviewed
- `fhir_patients.health_card_blind_index`
- phone columns wide enough for `enc:v1:` ciphertext

Local Milestone 1 tests apply `app/db/schema/target/required_enclave_overlay.sql` on top of the pinned subset. That overlay is a test stand-in. It is not evidence that staging already has these columns.

## Write order

1. `fhir_patients`
2. `fhir_encounters` if a note or result points at one
3. Allergies, medications, conditions, procedures, family history, immunizations
4. Diagnostic reports, then observations
5. Documents, after the Blob object exists
6. Appointments, organizations, coverage, flowsheet entries
7. `audit_logs`

Rollback deletes in the reverse order, and only rows whose `migration_batch_id` matches the batch.

## External foreign keys omitted from the pinned subset

- `fhir_patients.test_created_by_internal_user_id` → `internal_users`
- `fhir_practitioners` internal-user columns → `internal_users`
- `fhir_appointments.messaging_thread_id` → `message_threads`
- `appointment_types.fee_code` → `ohip_fee_codes`

Leave those columns NULL on import.
