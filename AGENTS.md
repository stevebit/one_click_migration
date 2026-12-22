# AGENTS.md — Northstar One-Click EMR Migration Platform

## Purpose
This repository is a **standalone, decoupled multi-EMR ingestion service** targeting **Azure Canada** that migrates Ontario clinic records (starting with TELUS PS Suite, then Accuro, OSCAR Pro, TELUS CHR, and Avaros) into a target clinic's isolated Northstar Medical FHIR R4 enclave (dedicated Postgres DB with RLS, dedicated Azure Blob Storage container, dedicated Key Vault).

## Hard Guardrails
1. **Zero coupling to `northstar-backend` production:** Never modify, call live patient endpoints on, or share runtime databases with Northstar's D2C production site. At cutover, the worker writes strictly to the target clinic's dedicated enclave using short-lived, clinic-scoped credentials.
2. **Never use real PHI in development or tests:** All tests and fixtures must use synthetic data generated under `tests/fixtures/synthetic/`. Never log PHI (names, DOBs, health card numbers, clinical notes) to stdout, application logs, or error trackers.
3. **Clinical safety invariants (non-negotiable):**
   - **Zero-drop policy:** Never silently discard unmapped XML nodes, uncoded allergies, or missing-DIN medications. Capture every unmapped element in `migration_warnings` and preserve raw source text.
   - **No premature patient alerts:** All imported diagnostic/lab reports must default to `visible_to_patient = FALSE` and ambiguous lab statuses must default to `unreviewed`.
   - **No AI triage triggers on historical charts:** Every migrated encounter must carry `is_historical_import = TRUE` and `source_system` metadata so AI triage workflows never fire on historical records.
   - **Dual-layer preservation:** Preserve both structured FHIR R4 records and an immutable, searchable Legacy PDF Chart Archive per patient.
   - **Idempotent & reversible cutover:** Every inserted row must carry `migration_batch_id` so any cutover batch can be cleanly rolled back before final sign-off.
4. **Regulatory & copy hygiene:**
   - Never use the phrase "PHIPA compliant" in UI or docs — use "built to PHIPA requirements".
   - Never build unauthorized RPA, UI scraping, or direct PS Suite database extraction tools; ingest strictly clinic-initiated exports (OntarioMD CDS 5.1/5.2 XML + native menu CSV/TXT + clinic-supplied PDFs).
   - Always log migration events, sample-chart clinician sign-offs, and staging-container secure wipes to `audit_logs`.
