# Full Local Build Verification Results

- **Environment:** Strictly local (`APP_ENV=local`, MacBook Pro Docker Compose stack: `staging-db`, `enclave-db`, `azurite`, `clamav`, `web`, `worker`).
- **Isolation:** Zero contact with Azure staging/production or `northstar-backend`; synthetic fixtures only; built to PHIPA requirements.
- **Git actions:** None (`git commit` / `git push` not run).

## Summary

| Check / Suite | Result | Counts / Details |
|---|---|---|
| Full `pytest` suite (`.venv/bin/pytest -v`) | **PASS** | **103 passed, 0 failed** in 29.29s (58 baseline + 30 targeted bug-fix tests + 15 clean-sweep blocker regression tests) |
| Live >256 MB ClamAV ZIP + EICAR verification | **PASS** | 270.00 MiB (`283,116,783` bytes, 10 entries) ZIP scanned clean against live `clamav` container (`StreamMaxLength=1024M`, `MaxFileSize=1024M`, `MaxScanSize=2048M`); EICAR blocked (`malware_detected:Eicar-Test-Signature`) |
| Live Docker `/ready` probe (`http://localhost:8000/ready`) | **PASS** | HTTP `200`, `{"status":"ready","checks":{"staging_db":"ok","blob_storage":"ok","malware_scanner":"ok"}}` |
| Azure Key Vault SDK imports (`.venv` & Docker `web`) | **PASS** | `azure.keyvault.secrets` & `azure.identity` import cleanly in both `.venv` and `one_click_migration-web-1` |
| Alembic head check (`.venv/bin/alembic current`) | **PASS** | `0002_hardening_and_queue_columns (head)` |
| Local Validation Check 1 (Stage 6 combo wipe) | **PASS** | Skipped duplicates + quarantined `.dcm`/hostile files wiped cleanly; `certificate.pdf` generated (2,025 bytes); 0 remaining staging/quarantine blobs; 0 PHI markers |
| Local Validation Check 2 (Least-privilege roles) | **PASS** | Full 6-stage lifecycle strictly as `migration_app` (`rolsuper=false`) & `enclave_app` (`rolsuper=false`); 0 missing `GRANT`s |
| Local Validation Check 3 (E2E Cookie + CSRF HTTP/UI) | **PASS** | Full live HTTP/UI workflow against `http://127.0.0.1:8000`: login, CSRF 403 check, multipart `/upload`, 3-chunk `/uploads/*`, dry-run, duplicate resolution, sample review gate, sign-off, cutover, acceptance, wipe, certificate, logout + 401 replay |

## 13-Item Test Verification Matrix

| Item | Scope Verified | Test Coverage | Verdict |
|---|---|---|---|
| **1** | Stage 6 `execute_staging_wipe()` on job with BOTH skipped duplicates (`cutover_status='skipped'`) AND quarantined `.dcm`/hostile files; `certificate.pdf` generation; quarantine blob cleanup; zero-PHI check on `audit_logs` & `migration_destruction_records` | `tests/integration/test_full_local_build_integration.py::test_item1_stage6_wipe_with_skipped_duplicates_and_quarantined_files` | **PASS** |
| **2** | Worker ignores `status='uploaded'` jobs until explicitly queued to `queued_dry_run`; persists and honours `enable_ai_suggestions=True` | `tests/integration/test_full_local_build_integration.py::test_item2_worker_ignores_uploaded_and_honours_enable_ai_suggestions` | **PASS** |
| **3** | `POST /api/jobs/{id}/patients/{pid}/accept-failed` & UI `Accept Failed` button unblock cutover; UI `Skip Duplicate` / `Keep Separate` buttons present; warning pagination (`warning_page`, `warning_page_size`) & severity/category filtering (`warning_severity`, `warning_category`) on `/ui/jobs/{id}` | `tests/integration/test_full_local_build_integration.py::test_item3_and_4_accept_failed_ui_buttons_warning_pagination_and_sample_review` | **PASS** |
| **4** | Viewing `/ui/jobs/{id}/patients/{pid}` as `clinic_clinician` sets `sample_reviewed=true` (non-clinician does not); sign-off blocks with `unreviewed_sample_charts` until reviewed; `ALLOWED_DETAIL_KEYS` preserves `resolution`, `skipped_records`, `warnings_resolved`, `email_cleared`, `previous_parse_status`, `new_parse_status`, `accepted_failed_count` in `audit_logs` while stripping PHI | `tests/unit/test_full_local_build_unit.py::test_item4_allowed_detail_keys_preserves_resolution_and_accept_failed_and_strips_phi` & `tests/integration/test_full_local_build_integration.py::test_item3_and_4_accept_failed_ui_buttons_warning_pagination_and_sample_review` | **PASS** |
| **5** | `max_upload_bytes` returns HTTP `413` on oversized multipart `/upload`, cumulative chunked `PUT /api/uploads/{sid}/chunks/{idx}`, and SAS prepare without leaving scratch files; security headers (`Cache-Control: no-store`, `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and HSTS when `APP_ENV != 'local'`) | `tests/integration/test_full_local_build_integration.py::test_item5_max_upload_bytes_413_and_security_headers` | **PASS** |
| **6** | `KeyVaultSecretProvider` wired into `FieldEncryptor.for_clinic` (isolated keys + blind indices per clinic) and auth token signing/rotation; `azure-keyvault-secrets` + `azure-identity` importable in `.venv` and Docker `web` | `tests/unit/test_full_local_build_unit.py::test_item6_azure_keyvault_sdk_importable_and_wired_into_encryptor_and_auth` + `docker exec one_click_migration-web-1 python -c "import azure.keyvault.secrets, azure.identity"` | **PASS** |
| **7** | Live `ClamAVMalwareScanner` against real local `clamd` container (`127.0.0.1:3310`): `ping()` true, clean PDF passes (`scan_bytes` & disk-streaming `scan_file`), standard EICAR rejected (`malware_detected:*EICAR*`), fail-closed `SecurityScanError("malware_scanner_unavailable")` when unreachable | `tests/unit/test_full_local_build_unit.py::test_item7_clamav_fail_closed_when_unreachable` & `tests/integration/test_full_local_build_integration.py::test_item7_live_clamav_container_clean_eicar_and_fail_closed` | **PASS** |
| **8** | `TRUNCATE TABLE public.audit_logs` raises `InsufficientPrivilege` on BOTH staging DB and enclave DB (both least-privilege roles and superusers `migration_user` / `enclave_user`) | `tests/integration/test_full_local_build_integration.py::test_item8_and_9_truncate_audit_logs_blocked_and_least_privilege_roles_clean` & `tests/integration/test_security_hardening_integration.py::test_audit_logs_append_only_on_staging_and_enclave_dbs` | **PASS** |
| **9** | Zero hardcoded local passwords or `CREATE/ALTER ROLE ... PASSWORD` in `001_staging_schema.sql` or `required_enclave_overlay.sql`; `099_init_staging_roles.sh` & `099_init_enclave_roles.sh` create non-superuser `migration_app` & `enclave_app` cleanly | `tests/unit/test_full_local_build_unit.py::test_item9_no_hardcoded_passwords_in_schema_sql_and_init_scripts_present` & `tests/integration/test_full_local_build_integration.py::test_item8_and_9_truncate_audit_logs_blocked_and_least_privilege_roles_clean` | **PASS** |
| **10** | Per-clinic enclave DB URL & Blob storage routing (`resolve_enclave_database_url`, `get_enclave_storage`); Clinic B cutover against Clinic A's enclave fails preflight with `PreflightError("enclave_clinic_identity_mismatch")` both via `enclave_clinic_binding` and via `fhir_patients.migration_job_id` fallback | `tests/unit/test_full_local_build_unit.py::test_item10_per_clinic_enclave_db_and_blob_routing` & `tests/integration/test_full_local_build_integration.py::test_item10_clinic_identity_mismatch_blocks_cutover_preflight` | **PASS** |
| **11** | Disk-backed streaming ZIP scan cleans up all ephemeral scratch files (on clean & zip-slip error); direct-to-Blob SAS upload (`POST /api/jobs/{id}/uploads/sas` -> direct HTTP `PUT` to Azurite -> `POST .../complete`) registers verified SHA-256 and dry-runs cleanly | `tests/unit/test_full_local_build_unit.py::test_item11_disk_backed_zip_scan_cleans_up_scratch_files` & `tests/integration/test_full_local_build_integration.py::test_item11_direct_to_blob_sas_upload_against_azurite` | **PASS** |
| **12** | Login brute-force lockout (`429 account_locked` + `Retry-After`), PHI-free `user_login_failed` audit logs, idle session timeout (`401 session_idle_timeout` based on `last_activity_at`), and password complexity policy enforcement | `tests/unit/test_full_local_build_unit.py::test_item12_password_policy_enforcement` & `tests/integration/test_full_local_build_integration.py::test_item12_login_lockout_failed_audit_idle_timeout_and_password_policy` | **PASS** |
| **13** | Alembic `upgrade head` / `current` reaches `0002_hardening_and_queue_columns`; `/ready` returns `200 ready` when healthy and `503 degraded` when ClamAV is unreachable; `python -m app.worker` exits cleanly (`returncode == 0`, logs `worker_shutdown_signal` + `worker_stopped`) on `SIGTERM` | `tests/integration/test_full_local_build_integration.py::test_item13_alembic_ready_probe_and_worker_sigterm` | **PASS** |

## Local Validation Checks (Exact Recorded Output)

### Check 1 — Full Stage 6 Combo Wipe (Skipped Duplicates + Quarantined `.dcm`/Hostile Files)
- **Verdict:** **PASS**
- **Job ID:** `ebd41b5c-f925-42af-b212-1550d08136dd`
- **Details:**
  - `quarantine_blobs_before_wipe`: `2` (`.dcm` + spoofed `MZ` executable `.jpg`)
  - `quarantine_blobs_after_wipe`: `0`
  - `remaining_staging_blobs`: `0`
  - `skipped_records`: `2` (`cutover_status='skipped'` from duplicate resolution)
  - `enclave_patients_written`: `1`
  - `destruction_status`: `destruction_confirmed` (`blobs_deleted`: `9`, `rows_deleted`: `19`)
  - `certificate_pdf_bytes`: `2025` (valid `%PDF` returned from `GET /api/jobs/{id}/certificate.pdf`)
  - `phi_markers_in_audit`: `[]` (zero PHI markers leaked)

### Check 2 — Full 6-Stage Lifecycle Strictly as Least-Privilege Roles (`migration_app` & `enclave_app`)
- **Verdict:** **PASS** (zero missing `GRANT`s discovered; no Docker rebuild required)
- **Active DB Roles Verified:**
  - Staging: `current_user = 'migration_app'`, `rolsuper = false`
  - Enclave: `current_user = 'enclave_app'`, `rolsuper = false`
- **Details:**
  - Combo job (Check 1) + full 4-file PS Suite synthetic kit (`cds_zip`, `patient_list_csv`, `appointments_csv`, `address_book_csv`) executed end-to-end through Stages 1–6 using live ClamAV (`127.0.0.1:3310`) and Azurite (`localhost:10000`).
  - Full kit results: `kit_patients_written = 4`, `kit_wipe_status = 'destruction_confirmed'`, `kit_blobs_deleted = 16`, `kit_rows_deleted = 69`.
  - Also permanently codified in `tests/integration/test_full_local_build_integration.py::test_validation_check2_full_six_stage_lifecycle_as_least_privilege_roles`.

### Check 3 — End-to-End Cookie + CSRF HTTP/UI Workflow Against Live Docker `web` (`http://127.0.0.1:8000`)
- **Verdict:** **PASS**
- **Job ID:** `89491d35-5414-4f86-9b44-6a2aec5c2621`
- **Steps Verified Over Live HTTP:**
  1. `GET /ready` -> `200` (`staging_db: ok`, `blob_storage: ok`, `malware_scanner: ok`)
  2. `POST /api/auth/login` -> `200` (HttpOnly session cookie + CSRF token)
  3. `POST /api/jobs` without `X-CSRF-Token` -> `403` (`csrf_token_invalid`)
  4. `GET /` dashboard HTML -> `200`
  5. `POST /api/jobs` with `X-CSRF-Token` -> `200`
  6. Multipart `POST /api/jobs/{id}/upload` (`AddressBook.csv`) -> `200`
  7. Chunked `POST /api/jobs/{id}/uploads/init` -> `PUT /api/uploads/{sid}/chunks/0..2` -> `POST /api/uploads/{sid}/complete` (combo ZIP, SHA-256 verified) -> `200`
  8. `POST /api/jobs/{id}/dry-run` (scanned via live `clamav` container) -> `200` (`parsed_patients: 2`)
  9. `GET /ui/jobs/{id}` -> `200` (`Skip Duplicate` button rendered)
  10. `POST /api/jobs/{id}/patients/{dup_id}/resolve-duplicate` (`skip_duplicate`) -> `200`
  11. `POST /api/jobs/{id}/cutover-signoff` before viewing samples -> `400` (`unreviewed_sample_charts`)
  12. `GET /ui/jobs/{id}/patients/{sample_id}` -> `200` (sets `sample_reviewed=true`)
  13. `POST /api/jobs/{id}/cutover-signoff` -> `200`
  14. `POST /api/jobs/{id}/cutover` -> `200` (`enclave_patients_written: 1`)
  15. `POST /api/jobs/{id}/final-acceptance` -> `200`
  16. `POST /api/jobs/{id}/wipe?confirm_key_purged=true` -> `200` (`destruction_confirmed`, `blobs_deleted: 10`, `rows_deleted: 25`)
  17. `GET /api/jobs/{id}/certificate.pdf` -> `200` (`2020` bytes, `%PDF`)
  18. `POST /api/auth/logout` -> `200`, followed by replaying saved session cookie on `GET /api/jobs` -> `401`
- Also permanently codified in `tests/integration/test_full_local_build_integration.py::test_validation_check3_e2e_cookie_csrf_http_ui_workflow`.

## 9 High-Value Bug Fixes & Regression Verification

All 9 high-value clinical safety, security/PHIPA-requirement, and deployment/ClamAV/Key Vault fixes are verified locally with 30 targeted regression tests across 3 dedicated unit suites (**88 passed, 0 failed** total in `.venv/bin/pytest -v`).

| Bug | Summary of Fix | Regression Suite & Exact Count | Verdict |
|---|---|---|---|
| **Bug 1** | Preserves CDS deceased status, emergency contacts, preferred language, PRN medication flag, allergy offending agent codes, and emits `migration_warnings` for unmapped nodes (zero-drop policy) | `tests/unit/test_clinical_safety_fixes.py` (3 tests) | **PASS** |
| **Bug 2** | Keeps future medication `EndDate` active vs past `EndDate` completed; preserves undated/partial clinical dates as `NULL` instead of fabricating `NOW()` in mapper and enclave cutover | `tests/unit/test_clinical_safety_fixes.py` (3 tests) | **PASS** |
| **Bug 3** | Detects clinician edits in delta cutover and preserves them with conflict warnings; prevents duplicate delta blobs; accepts initial archive `job_id` during Stage 6 wipe | `tests/unit/test_clinical_safety_fixes.py` (3 tests) | **PASS** |
| **Bug 4** | Enforces `UPLOADABLE_JOB_STATUSES` guard on all 6 upload endpoints (`queued_dry_run`, `scanned`, `approved`, `cut_over`, `accepted`, `wiped` rejected) and blocks pipeline execution if unscanned pending files exist | `tests/unit/test_security_phipa_fixes.py` (7 tests) | **PASS** |
| **Bug 5** | Enforces clinic and job scope checks in `complete_sas_upload()` to block cross-clinic and cross-job IDOR | `tests/unit/test_security_phipa_fixes.py` (1 test) | **PASS** |
| **Bug 6** | Scans inline base64 `<Media>` and all attachment bytes through the configured malware scanner and fails closed/quarantines on malware detection or scanner outage | `tests/unit/test_security_phipa_fixes.py` (2 tests) | **PASS** |
| **Bug 7** | Removes hardcoded `confirm_key_purged` from UI template; enforces two-phase destruction confirmation and explicit DICOM disposition pre-wipe gate | `tests/unit/test_security_phipa_fixes.py` (3 tests) | **PASS** |
| **Bug 8** | Verifies `enclave_clinic_binding` during dry-run before querying target enclave patients to prevent cross-clinic data exposure | `tests/unit/test_security_phipa_fixes.py` (1 test) | **PASS** |
| **Bug 9** | Raises ClamAV `StreamMaxLength`/`MaxFileSize` to `1024M` and `MaxScanSize` to `2048M` (`ReadTimeout 300`, `MaxFiles 50000`), eliminates outer/nested ZIP double-streaming, classifies ClamAV size-limit errors as `malware_scan_size_limit_exceeded` (distinct from `malware_scanner_unavailable` and EICAR), removes non-local Key Vault plaintext env-key contradiction in `app/config.py`, and resolves `AZURE_KEY_VAULT_URL_TEMPLATE`-only global `auth-secret-key` lookups (`clinic_slug=None`) cleanly via `AZURE_KEY_VAULT_PLATFORM_SLUG` (default `"platform"`) | `tests/unit/test_deployment_clamav_kv_fixes.py` (7 tests) | **PASS** |

### New Regression Test Files & Exact Pytest Breakdown

- **`tests/unit/test_clinical_safety_fixes.py`:** **9 passed** (Bugs 1, 2, 3)
- **`tests/unit/test_security_phipa_fixes.py`:** **14 passed** (Bugs 4, 5, 6, 7, 8)
- **`tests/unit/test_deployment_clamav_kv_fixes.py`:** **7 passed** (Bug 9)
- **`tests/unit/test_clean_sweep_blockers.py`:** **15 passed** (Clean-sweep Blockers 1, 2, 3, 4)
- **Full suite total (`.venv/bin/pytest -v`):** **103 passed, 0 failed** in `29.29s` (`4` `test_bug_regressions.py` + `12` `test_full_local_build_integration.py` + `1` `test_milestone1_end_to_end.py` + `5` `test_milestone1_hardening.py` + `6` `test_milestone2_and_3.py` + `4` `test_security_hardening_integration.py` + `5` `test_attachments_and_adapters.py` + `5` `test_cds_parser_and_mapper_regressions.py` + `15` `test_clean_sweep_blockers.py` + `9` `test_clinical_safety_fixes.py` + `7` `test_deployment_clamav_kv_fixes.py` + `7` `test_full_local_build_unit.py` + `4` `test_security_hardening_unit.py` + `14` `test_security_phipa_fixes.py` + `5` `test_slice_1a_foundation.py`).

## 4 Clean-Sweep Local Blocker Fixes & Verification

All 4 remaining genuine high-value local blockers (clinical safety, staging/enclave blob isolation, archive validation, and security-rejection audit persistence, built to PHIPA requirements) are fixed and verified with 15 targeted regression tests in `tests/unit/test_clean_sweep_blockers.py` (**103 passed, 0 failed** total in `.venv/bin/pytest -v`).

| Blocker | Summary of Fix | Regression Tests (`tests/unit/test_clean_sweep_blockers.py`) | Verdict |
|---|---|---|---|
| **Blocker 1** | Carries `blob_staging_path`, `blob_target_path`, `blob_content_type`, `blob_sha256`, and `fhir_resource["sha256"]` on `fhir_diagnostic_reports` rows for Lab/Radiology PDFs; orders `fhir_documents` before `fhir_diagnostic_reports` in `WRITE_ORDER`; preserves valid existing `presented_form_url` on metadata-only delta updates (including backward-compatible SHA-256 fallback); verifies every `presented_form_url` exists in enclave blob storage before Stage 6 wipe proceeds | 2 tests (`test_blocker1_diagnostic_report_carries_blob_metadata_and_write_order`, `test_blocker1_delta_lab_rad_pdf_preserves_valid_presented_form_url_and_wipe_verifies`) | **PASS** |
| **Blocker 2** | Enforces strict `ALLOWED_FILE_ROLES` allowlist (`validate_file_role`) across `/api/jobs/{id}/upload`, `/uploads/init`, `/uploads/sas`, and upload helpers before touching storage; sanitizes XML-derived segments (`UniqueVendorIdSequence`, `ReportID`, `patient_key`, filenames) via `sanitize_path_segment`/`sanitize_blob_filename`; fixes `LocalFSStorageBackend._resolve()` with `Path.resolve()` + `Path.is_relative_to(base)`; enforces `validate_blob_path`/`validate_blob_prefix` in `AzureBlobStorageBackend`; adds Stage 6 wipe scope check blocking wipe if any recorded staging path escapes `jobs/{job_id}/` | 4 tests (`test_blocker2_file_role_allowlist_blocks_traversal_on_all_upload_endpoints`, `test_blocker2_local_fs_and_azure_blob_path_boundary_checks`, `test_blocker2_xml_traversal_vendor_id_and_report_id_cannot_escape_job_or_enclave`, `test_blocker2_staging_wipe_blocks_if_recorded_path_escapes_job_scope`) | **PASS** |
| **Blocker 3** | Validates clinic-supplied `{patient_key}_chart.pdf` bytes through `validate_attachment_bytes()` (magic bytes/PDF header, executable detection, active HTML/script/SVG + polyglot detection, fail-closed malware scanning); quarantines invalid/hostile payloads under `jobs/{job_id}/quarantine/...` with warning records (blocking on scanner outage) and falls back to generated immutable Legacy PDF Chart Archive so hostile payloads never enter `fhir_documents` | 7 tests (`test_blocker3_clinic_supplied_chart_pdf_rejects_and_quarantines_hostile_files` × 6 payloads + `test_blocker3_clinic_supplied_chart_pdf_accepts_valid_pdf_and_fails_closed_on_scanner_outage`) | **PASS** |
| **Blocker 4** | Commits `migration_files.scan_status = 'rejected'`, `scan_reason_code`, and append-only `audit_logs` (`event_type = 'file_rejected'`) before raising `SecurityScanError` in `scan_job_files` so rollbacks in `app/main.py` and `app/worker.py` never erase security rejections; transitions rejected jobs cleanly to `'failed'` with specific `exc.reason_code` (preserving `audit_logs` append-only immutability) instead of generic `'SecurityScanError'` | 2 tests (`test_blocker4_api_dry_run_persists_rejected_file_and_audit_log_on_security_error`, `test_blocker4_worker_persists_rejected_file_audit_and_specific_reason_code`) | **PASS** |

### Post-Fix Docker & Readiness Verification
- **Docker rebuild:** `docker compose up -d --build --wait` succeeded cleanly; all 6 containers (`staging-db`, `enclave-db`, `azurite`, `clamav`, `web`, `worker`) Up/healthy.
- **Readiness probe:** `GET http://localhost:8000/ready` returned HTTP `200` (`{"status":"ready","version":"0.1.0","checks":{"staging_db":"ok","blob_storage":"ok","malware_scanner":"ok"}}`).
- **Full test suite:** `.venv/bin/pytest -v` -> **103 passed, 0 failed** in `29.29s`.
- **Git HEAD:** `3d46565` (untouched; no git history or remote operations executed).

### Live >256 MB ClamAV Container Verification (Bug 9)

- **Docker stack:** Rebuilt and restarted via `docker compose up -d --build --wait`; all 6 containers (`staging-db`, `enclave-db`, `azurite`, `clamav`, `web`, `worker`) Up/healthy; `GET http://localhost:8000/ready` returned HTTP `200` (`staging_db: ok`, `blob_storage: ok`, `malware_scanner: ok`).
- **Active `clamd` limits verified via `clamconf`:** `StreamMaxLength = 1073741824` (`1024M`), `MaxFileSize = 1073741824` (`1024M`), `MaxScanSize = 2048M`, `MaxFiles = 50000`, `ReadTimeout = 300`.
- **>256 MB ZIP scan:** Synthetic `270.00 MiB` (`283,116,783` bytes, 10 entries: 1 CDS XML + 9 × 30 MiB random incompressible blobs) scanned clean via both `ClamAVMalwareScanner.scan_file()` (`8.94s`) and full disk-backed single-pass `scan_uploaded_file_path()` (`3.50s`, `entry_count = 10`, `total_extracted_bytes = 283,115,553`, zero leftover scratch files).
- **EICAR verification:** Standard EICAR payload still blocked by the live `clamav` container both directly (`malware_detected:Eicar-Test-Signature`) and embedded inside a ZIP (`SecurityScanError: malware_detected:Eicar-Test-Signature`).

## Commands Executed

```bash
docker compose up -d --build --wait && docker compose ps
curl -sS -w "\nHTTP %{http_code}\n" http://localhost:8000/ready
docker exec one_click_migration-clamav-1 clamconf | grep -iE "StreamMaxLength|MaxFileSize|MaxScanSize|MaxFiles|ReadTimeout"
# Live 270.00 MiB ZIP + EICAR scan against real local clamav container (127.0.0.1:3310)
.venv/bin/pytest -v
```

## 11 Fresh-Eyes Blocker Fixes & Verification (23 Dec 2026, local only, HEAD 9a2f489, uncommitted)

| # | Blocker | Fix | Regression tests | Result |
|---|---|---|---|---|
| 1 | Attachments could go to the wrong patient (attachments.py) | Cross-patient basename fallback removed; missing companion file raises a blocking warning instead | test_blockers_pass1.py: test_fix1_* (2) | PASS |
| 2 | Duplicate patient keys overwrote each other (pipeline.py) | Same-stem XMLs, duplicate vendor IDs and colliding Bulk PDF names are disambiguated with blocking warnings; never merge/overwrite | test_fix2_* (3) | PASS |
| 3 | Only last upload per file role kept (pipeline.py) | All files per role are processed (e.g. per-provider appointment CSVs) | test_fix3_* (1) | PASS |
| 4 | Plain Resolve bypassed duplicate-patient warnings (main.py) | api_resolve_warning locks the row, rejects duplicate-patient codes with 409 duplicate_warning_requires_duplicate_resolution, status-gated; UI shows Skip Duplicate / Keep Separate badge | test_blockers_pass2.py: test_fix4_* (2) | PASS |
| 5 | Rollback could race a live cutover (cutover_writer.py) | rollback_batch takes the per-job advisory lock + SELECT FOR UPDATE, rejects cutting_over/accepted/wiped; cutting_over -> rolled_back transition removed; API maps to 409 | test_fix5_* (2) | PASS |
| 6 | Rollback safety ignored physician-approved records; arrays stringified | Clinician-edit check covers physician_approved*/review/signed fields; TEXT[]/ARRAY columns preserved as native lists on cutover and restore | test_fix6_* (2) | PASS |
| 7 | Ontario appointment times stamped as UTC | Local times localized to America/Toronto (EST/EDT) before UTC conversion | test_fix7_* (1) | PASS |
| 8 | Vitals relabelled without unit conversion | Known units converted; unknown/missing units never relabelled and emit a warning | test_fix8_* (2) | PASS |
| 9 | SAS upload uncapped and writable after scan; no hash re-verify | SAS TTL capped at API/service/backend; complete seals blob to immutable path; SHA-256 re-verified in scan, pipeline and cutover | test_blockers_pass3.py: test_fix9_* (3) | PASS |
| 10 | One key for staging and enclave; single wipe expired backup retention | Separate staging and enclave keys (local + Key Vault, Alembic 0003_staging_key_separation); staging key purge preserves enclave PHI; single wipe cannot certify backup retention expired | test_fix10_* (3) | PASS |
| 11 | GitHub CI red (98/103) | ci.yml provisions ClamAV, both Postgres services, least-privilege roles, Alembic upgrade, enclave schema | test_fix11_* (1) | PASS |

### Independent QA after fixes (Docker rebuilt with docker compose up -d --build)
- pytest default local: 125 passed, 0 failed
- pytest with exact ci.yml env vars: 125 passed, 0 failed
- Containers: clamav, staging-db, enclave-db healthy; web, worker, azurite running
- /ready: HTTP 200
- SHA-256 parity of app/ and alembic/ (62 files) host vs web vs worker: 0 mismatches
- Alembic: 0003_staging_key_separation (head)
- TRUNCATE public.audit_logs refused on staging-db and enclave-db ("audit_logs is append-only; UPDATE, DELETE, and TRUNCATE are prohibited")
- .github/workflows/ci.yml: valid YAML (yaml.safe_load OK)
- git HEAD 9a2f489 = origin/main; nothing committed or pushed; no Azure or northstar-backend changes
