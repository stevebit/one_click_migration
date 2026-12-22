# Northstar One-Click EMR Migration Platform (`one_click_migration`)

Standalone, pluggable multi-EMR migration service for onboarding Ontario clinics onto Northstar Medical's multi-tenant FHIR R4 platform — built to PHIPA and CPSO requirements, with zero runtime coupling to `northstar-backend`.

## Architecture at a Glance
- **80% Shared Core:** Encrypted chunked upload portal, Azure Blob staging + malware/zip-bomb check, streaming OntarioMD CDS 5.1/5.2 XML parser, deduplication, FHIR R4 Postgres mapper, 5–30 sample-chart side-by-side clinician sign-off UI, and idempotent per-clinic enclave cutover writer.
- **20% Pluggable EMR Adapters (`adapters/`):** Thin, isolated modules handling each EMR's XML quirks, attachment paths, and supplemental CSV exports (Patient List, Appointments, Address Book).
- **Target Ontario Market Coverage:**
  - **Milestone 1:** Core pipeline + **TELUS PS Suite** adapter (33.8% of Ontario clinicians)
  - **Milestone 2:** **QHR Accuro** (28.8%) + **WELLSTAR OSCAR Pro** (19.1%) → **81.6%** Ontario coverage
  - **Milestone 3:** **TELUS CHR** (4.2%) + **Avaros** (4.9%) → **90.7%** Ontario coverage + Bulk PDF fallback

## Reference Docs Included
- `BUILD_SPEC.md` — Full engineering and milestone specification for local build kickoff
- `AGENTS.md` — Guardrails and architecture invariants for coding agents
- `docs/ps-suite-migration-technical.md` — Technical feasibility, CDS 5.2 quirks, and `northstar-backend` schema alignment
- `docs/ps-suite-emr-migration-compliance.md` — Ontario PHIPA, O. Reg. 329/04, O. Reg. 114/94, CPSO, and 43-item pre-launch checklist
- `docs/ps-suite-emr-migration-legal.md` — TELUS contract boundaries, CMPA/liability mitigations, and counsel prep
- `docs/target-schema-map.md` — Staging schema map and the columns a clinic enclave must add before cutover
