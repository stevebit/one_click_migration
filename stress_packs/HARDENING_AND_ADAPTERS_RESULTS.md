# Hardening & Remaining EMR Adapters — Implementation & Verification Summary

**Date:** 2026-12-22  
**Environment:** Local Docker stack only (`APP_ENV=local`, local Postgres staging/enclave + Azurite) — zero Azure staging/production or `northstar-backend` changes; not pushed to GitHub.

---

## 1. Workstream 1 — Remaining EMR Adapters & Imaging Attachments

### Changes Implemented
- **Attachment MIME/Magic Validation & Safe Quarantine (`app/core/attachments.py`, `app/core/fhir_mapper.py`, `app/core/pipeline.py`):**
  - Added `normalize_file_extension()` and hardened `guess_content_type()` to handle OntarioMD `FileExtensionAndVersion` strings (e.g., `PDF 1.4`, `PDF/A`, `TIFF 6.0`, `JPEG 1.02`, `DCM`, `application/dicom`) and fallback filename suffixes cleanly.
  - Added `validate_attachment_bytes()` verifying magic bytes and structural integrity (PDF `%PDF-` header, Pillow verification for JPEG/PNG/TIFF, executable signature detection for PE `MZ` / ELF / Mach-O / `#!`, active web content detection, EICAR detection on decoded inline `<Media>`, and DICOM Part 10 `DICM` detection).
  - Clinically valid radiology PDFs and scanned JPEG/PNG/TIFF images are accepted, stored in Azurite staging, and cut over to enclave `fhir_documents` (`visible_to_patient = FALSE`, `notify_patient_on_release = FALSE`, `reviewed_at = NULL`). Accepted Lab and Diagnostic Imaging/Radiology reports also stage `fhir_diagnostic_reports` (`category = 'RAD'` / `'LAB'`, `review_status = 'unreviewed'`, `visible_to_patient = FALSE`).
  - Supported inline `<Media>` TIFFs in addition to companion TIFFs for browser-viewable `tiff_pdf_viewing_derivative` PDF generation, and added 16-bit medical grayscale TIFF (`I;16`) affine scaling in `convert_tiff_to_pdf()`.
  - Unallowed/hostile files (`.exe`, `.sh`, `.html`, spoofed `.jpg`/`.png`, corrupt PDFs) and PACS-only `.dcm` DICOM binaries are safely quarantined under `jobs/{job_id}/quarantine/...` in staging, flagged in `migration_warnings` with SHA-256 metadata preserved (zero-drop), kept out of the enclave Azurite container (`content_url = NULL`, `fhir_resource.quarantined = true`), and never crash the job.
- **CDS Parser & Remaining Adapters (`app/core/cds_parser.py`, `app/core/normalizer.py`, `app/adapters/*`):**
  - Extracted full untruncated OSCAR/Avaros `<ResidualInfo>` overflow text in `FamilyHistory` (eliminating silent `... (see residual)` truncation).
  - Parsed nested OntarioMD `<ReferenceRange><LowLimit>/<HighLimit>/<ReferenceRangeText>` in `LaboratoryResults` and `<SmokingStatus>` in `CareElements`.
  - Expanded `OscarAdapter` / `AvarosAdapter` quirk normalization (`NOSK` smoking risk factors, `WAIS`/`O2`/`FBG`/`PULSE` aliases, `DI`/`eDocument` report classes, `archived`/`deleted`/`inactive` past meds).
  - Expanded `TelusCHRAdapter` quirk normalization (`Qnaire`/`Questionnaire` -> `eForm`, `Medical Imaging`/`Radiology`/`DI` -> `Diagnostic Imaging Report`, verbose vital labels `Body Weight`/`Body Height`/`Heart Rate`/`O2 Sat`, `Current`/`Ended`/`Historical` med statuses).
  - Hardened `BulkPDFAdapter` + `pipeline.py` `bulk_pdf` branch: added full `IntraJobPatientIndex` duplicate detection (blocking sign-off until clinician resolution), enclave dedup warnings, multi-file-per-patient support (PDF + JPEG/PNG/TIFF + TIFF->PDF derivative without `UniqueViolation`), `gender` CSV parsing, unmatched PDF / missing-PDF CSV warnings, and safe quarantine of `.dcm` and hostile files inside `bulk_pdf_zip`.

### Bugs Found & Fixed
1. **OntarioMD `FileExtensionAndVersion` version suffix bug:** Values like `"PDF 1.4"` or `"TIFF 6.0"` broke `guess_content_type()` (saw `.4`/`.0` as suffix) and skipped TIFF->PDF derivative generation; fixed via `normalize_file_extension()` and alphabetic-suffix handling.
2. **Inline base64 `<Media>` TIFF missing PDF derivative:** `fhir_mapper.py` skipped `convert_tiff_to_pdf()` whenever `raw_bytes` was `None` (true for all inline `<Media>` payloads); now loads extracted bytes and generates the viewing derivative for both inline and companion TIFFs.
3. **16-bit medical TIFF conversion crash in Pillow:** `frame.point(lambda p: ...)` failed with `TypeError` on `ImagePointTransform` for `I;16` images; replaced with valid affine scaling `p * scale + offset`.
4. **`lxml` empty-element truthiness bug on `<MediaExtracted/>`:** `elem or fallback` evaluated `bool(elem) == False` for childless `<MediaExtracted/>` markers, silently dropping inline media references; replaced with explicit `is None` checks (eliminating both the bug and `FutureWarning`).
5. **OSCAR/Avaros `<ResidualInfo>` silent truncation:** `<ResidualInfo>` tags were whitelisted in `KNOWN_SECTION_TAGS["FamilyHistory"]` without reading their `<Content>`, silently dropping overflow clinical history text; now extracted and restored.
6. **Nested `<ReferenceRange>` in `LaboratoryResults`:** `<ReferenceRange><LowLimit>/<HighLimit>` emitted spurious `unmapped_xml_element` warnings and left `reference_range_low`/`high` null; now parsed cleanly.
7. **`BulkPDFAdapter` missing intra-job dedup & multi-file crash:** `bulk_pdf` skipped `IntraJobPatientIndex`, silently ignored non-PDF/hostile files, and threw `UniqueViolation` on multi-file patients; fixed with full intra-job dedup, multi-file document staging, and safe quarantine.

---

## 2. Workstream 2 — Pre-Pilot Security Hardening

### 2.1 Session & CSRF Hardening
- Added `public.migration_sessions` table in `app/db/schema/staging/001_staging_schema.sql`.
- `POST /api/auth/login` creates a server-side session (`jti` + `csrf_token`), sets `migration_session` with `HttpOnly`, `SameSite=Lax`, and `Secure` (enforced whenever `APP_ENV != "local"`), and sets `migration_csrf` + returns `csrf_token`.
- `POST /api/auth/logout` enforces CSRF for cookie-authenticated callers, marks the session `revoked_at = CURRENT_TIMESTAMP` in `public.migration_sessions` (checked on every authenticated request via `get_current_user` / `get_optional_user`), audits the event PHI-free, and clears cookies.
- State-changing endpoints (`POST`/`PUT`/`PATCH`/`DELETE`) authenticated via session cookie require a matching `X-CSRF-Token` header and return HTTP `403` (`csrf_token_invalid`) when missing or invalid. UI templates (`base.html`, `dashboard.html`, `job_detail.html`) embed `<meta name="csrf-token">` and attach `X-CSRF-Token` to all state-changing `fetch()` requests.

### 2.2 Per-Clinic Azure Key Vault & Live ClamAV Scanner
- Added `app/core/secrets.py` implementing `KeyVaultSecretProvider`, `AzureKeyVaultSecretProvider` (supporting both per-clinic vault URL templates `https://kv-{clinic_slug}.vault.azure.net` and clinic-scoped secret prefixes, strict HTTPS/Azure host validation, TTL caching + invalidation, and fail-closed errors), and `LocalEnvSecretProvider` (forbidden outside `APP_ENV=local`).
- Updated `app/config.py` fail-closed validator to refuse startup outside `APP_ENV=local` when `SECRET_PROVIDER_BACKEND=local_env` or `AZURE_KEY_VAULT_URL`/`AZURE_KEY_VAULT_URL_TEMPLATE` is missing. Added `FieldEncryptor.for_clinic()` in `app/core/encryption.py`.
- Added `ClamAVMalwareScanner` in `app/core/upload.py` implementing the real `clamd` TCP `zPING` / `zINSTREAM` protocol; verified against the standard EICAR test string and fail-closed (`SecurityScanError("malware_scanner_unavailable")`) when `clamd` is unreachable.

### 2.3 Append-Only `audit_logs` DB Permissions
- Updated both `app/db/schema/staging/001_staging_schema.sql` and `app/db/schema/target/required_enclave_overlay.sql` with:
  1. `BEFORE UPDATE OR DELETE` trigger (`trg_audit_logs_append_only` -> `ERRCODE = '42501'`, `insufficient_privilege`) on `public.audit_logs`.
  2. Dedicated non-superuser application DB roles (`migration_app` on staging, `enclave_app` on enclave) granted `SELECT, INSERT` **only** on `public.audit_logs` (with `UPDATE`, `DELETE`, `TRUNCATE` revoked).
- Updated `docker-compose.yml` so local `web` and `worker` containers connect using the least-privilege `migration_app` and `enclave_app` roles.

---

## 3. Verification Results

### Automated Pytest Suite (`.venv/bin/pytest -v`)
- **Result:** **39 passed, 0 failed** (14.52s) against rebuilt local Docker stack (`staging-db`, `enclave-db`, `azurite`, `web`, `worker`).
- New test suites added:
  - `tests/unit/test_attachments_and_adapters.py` (5 tests)
  - `tests/unit/test_security_hardening_unit.py` (4 tests — Key Vault per-clinic/fail-closed + mock `clamd` TCP server EICAR & unreachable fail-closed)
  - `tests/integration/test_security_hardening_integration.py` (4 tests — cookie flags / CSRF 403 / logout revocation, append-only `audit_logs` privileges + triggers on both staging & enclave DBs, end-to-end imaging & quarantine cutover, Bulk PDF intra-job dedup)
- **Live Docker `web` smoke test (`http://localhost:8000`):** Verified login cookie flags (`HttpOnly`, `SameSite=Lax`), CSRF 403 rejection, CSRF-authorized job creation, logout revocation, and 401 rejection on cookie replay under least-privilege `migration_app` DB role.

### Synthetic Adapter & Imaging Stress Runs (`stress_packs/results_remaining_and_imaging.json`)
Generated via `stress_packs/build_remaining_and_imaging_packs.py` and executed end-to-end (dry-run -> duplicate sign-off block check -> duplicate resolution -> clinician sign-off -> full enclave cutover -> Azurite & quarantine verification) via `stress_packs/run_remaining_and_imaging_stress.py`:

| Pack | Adapter / Mode | Parsed / Failed | Duplicates Flagged & Blocked Sign-Off | Enclave Patients | Rows Written | Azurite Blobs Verified / Missing | RAD Reports (Hidden & Unreviewed) | Quarantined in Staging / Leaked to Enclave | Final Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `avaros_35` | `avaros` / `initial` | 35 / 0 | 3 (blocked: `true`) | 32 | 633 | 46 / 0 | 8 / 8 | 0 / 0 | `cut_over` |
| `telus_chr_35` | `telus_chr` / `initial` | 35 / 0 | 3 (blocked: `true`) | 32 | 796 | 82 / 0 | 18 / 18 | 0 / 0 | `cut_over` |
| `bulk_pdf_35` | `bulk_pdf` / `bulk_pdf` | 36 / 0 | 3 (blocked: `true`) | 33 | 69 | 36 / 0 | 0 / 0 (36 `unverified` AI suggestions, 0 direct clinical obs) | 2 (`.dcm`, `.exe`) / 0 | `cut_over` |
| `imaging_stress_30` | `telus_chr` / `initial` | 30 / 0 | 2 (blocked: `true`) | 28 | 395 | 103 / 0 (77 PDF incl. X-ray, MRI, 7 TIFF->PDF; 10 JPEG; 10 PNG; 7 TIFF incl. 16-bit & inline) | 68 / 68 | 9 (4 `.dcm`, 3 hostile exe/spoof/sh, 1 `.html`, 1 corrupt `.png`) / 0 | `cut_over` |

All clinical safety invariants passed with zero violations across all four packs (`unsafe_patient_visible_docs = 0`, `enclave_blobs_missing_in_azurite = 0`, `quarantined_leaked_to_enclave_url = 0`).
