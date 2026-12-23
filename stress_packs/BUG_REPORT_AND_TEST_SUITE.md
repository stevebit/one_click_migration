# one_click_migration: Stress-Test Bug Report and Test Suite

Scope: three synthetic 100-patient OntarioMD CDS 5.2 export packs that mimic TELUS PS Suite, QHR Accuro and OSCAR. They were run through the local Docker stack (staging-db, enclave-db, Azurite, web, worker) on 22 Dec 2026, around 5:25 PM Perth time. All data is synthetic.

This folder is untracked. Nothing in it is committed, and no git-tracked file was changed while the report was written.

**For the fixing agent:** fix all 10 bugs below in one pass. Each bug lists its severity, verified `file:line` references (repo at commit `03645cf`), a real snippet from the packs, the impact, a fix spec and acceptance criteria. Then run the verification steps in section 3.4. Keep the existing safety rules: local only, no PHI in logs, never auto-merge probable duplicates.

---

## 1. Overview and run summary

### 1.1 Results (`results_stress2.json`)

| Metric | PS Suite | Accuro | OSCAR |
|---|---|---|---|
| Job ID | `73206b9b-aad5-4b18-968d-566a480b6dad` | `7ffd13bf-52bd-46ad-b705-df579f629989` | `ed4a2e31-d77b-4221-afaa-132e2dc82079` |
| UI | [PS Suite job](http://localhost:8000/ui/jobs/73206b9b-aad5-4b18-968d-566a480b6dad) | [Accuro job](http://localhost:8000/ui/jobs/7ffd13bf-52bd-46ad-b705-df579f629989) | [OSCAR job](http://localhost:8000/ui/jobs/ed4a2e31-d77b-4221-afaa-132e2dc82079) |
| Dry-run time | 17.73 s | 17.25 s | 17.15 s |
| Status after dry-run | awaiting_signoff | awaiting_signoff | awaiting_signoff |
| Patients parsed | 100 / 100 | 100 / 100 | 100 / 100 |
| Duplicates flagged (of 4 planted) | 0 | 0 | 0 |
| Records staged | 15,884 | 15,963 | 15,897 |
| Attachments stored (not counting generated chart archives) | 37 (includes the 10.5 MB PDF) | **0 of 126 PDFs** | 24 PDFs |
| `unmapped_xml_element` warnings | 60,596 | 60,663 | 60,671 |
| `unmapped_xml_section` warnings | 864 | 864 | 764 |
| `xsd_validation_skipped` (info) | 100 | 100 | 100 |
| `ambiguous_medication_status` | 1,177 | 1,177 | 1,177 |
| `missing_din_active_medication` (expected, see note) | 1,177 | 1,177 | 1,177 |
| `orphaned_attachment` | 1 (ExportEvent.log) | 127 (126 PDFs + log) | 1 (ExportEvent.log) |
| Clinician sign-off | ok | ok | ok |
| Cutover | **Failed**: `fhir_patients_email_key`, key `carola.lindgren2@example.test` | **Failed**: `fhir_patients_email_key`, key `willard.erdman34@example.test` | **Failed**: `fhir_patients_email_key`, key `willard.erdman34@example.test` |
| Final job status | cutting_over | cutting_over | cutting_over |
| Enclave rows for the job | 0 | 0 | **50 patients, 0 clinical records** |

Patient demographics, checked by decrypting the staged rows: in all three jobs, 0 of 100 staged patients have `given_name`, `family_name` or `address_postal_code`. All 1,177 medications per job have status `unknown`, and none has `drug_strength`. All 3,198 lab observations per job have no value, unit or abnormal flag. There are no vital-sign observations; the only non-lab observations are 118 social-history risk factors.

### 1.2 Local database state (checked 22 Dec 2026, about 5:45 PM Perth)

- staging-db: the three stress2 jobs above are all `cutting_over`. Each has one `migration_batches` row with status `running`.
- staging-db: `migration_records.cutover_status` is `staged` for every PS Suite record (15,884) and every Accuro record (15,963). For OSCAR, 50 records are `written` and 15,847 are `staged`.
- enclave-db: `fhir_patients` holds 50 rows, all from OSCAR job `ed4a2e31-...`. No other enclave table has rows for these jobs.
- The earlier stress1 PS Suite job `8cef2da7-e3a3-43d4-9bbc-b953be1d072f` is now `awaiting_signoff`. Its direct dry-run hit the worker deadlock (bug 10), and the background worker then processed it.
- Other jobs in staging-db (`clinic-a`, `synthetic-ontario-fht`) are demo jobs. Leave them alone.

### 1.3 Large inline PDF (PS Suite)

The PS Suite pack has one inline base64 PDF of 10,501,796 bytes (about 10.5 MB), in `Jesusa_Bartell_1008_23071991.xml` (report "Medical Records Report / Scanned historical chart"). The dry-run streamed it into the Azurite staging container intact. `results_stress2.json` → `large_pdf_check` shows `staging_bytes: 10501796`, `staging_pdf_header: true` (`%PDF-`), `staging_pdf_eof: true` (`%%EOF`) and `staging_sha_matches: true`. It has not reached the enclave container yet (`enclave_blob_present: false`), because cutover failed before the documents were written. After the fixes, the enclave copy must be byte-identical.

### 1.4 Bug index

| # | Bug | Severity |
|---|---|---|
| 1 | Duplicates inside one export are never checked; cutover crashes on `fhir_patients_email_key`, leaving jobs stuck in `cutting_over` and 50 partial OSCAR patients | P0 Blocker |
| 2 | All 300 patient names parse blank (`<FirstName><Part>`) | P1 Data Loss |
| 3 | Postal codes parse blank (`<PostalZipCode><PostalCode>`) | P1 Data Loss |
| 4 | All 3,198 lab results per pack lose value, unit and abnormal flag (`<Result><Value>`) | P1 Data Loss |
| 5 | All vitals dropped (`<CareElements>` treated as an unknown section) | P1 Data Loss |
| 6 | All 1,177 medications per pack get status `unknown` and lose strength | P1 Data Loss |
| 7 | All 126 Accuro linked PDFs orphaned (`<FilePath>` at `<Reports>` level) | P1 Data Loss |
| 8 | Bundled XSD does not compile, so XSD validation is skipped for every chart | P2 Noise/Hardening |
| 9 | About 60,600 `unmapped_xml_element` warnings per job on standard nested CDS tags | P2 Noise/Hardening |
| 10 | Background worker deadlocks against direct `run_dry_run_pipeline` calls | P1 (can stall a dry-run) |

> Not a bug: the 1,177 `missing_din_active_medication` warnings per pack are expected. The source data comes from Synthea, which uses RxNorm codes and has no Canadian Drug Identification Numbers.

---

## 2. Detailed bug report

### Bug 1: Duplicates inside one export are never checked, and cutover crashes mid-write (P0 Blocker)

**Where**
- `app/core/deduplicator.py:29-95` (`match_patient_in_enclave`) only queries `public.fhir_patients` in the enclave. It never compares charts within the same job.
- `app/core/pipeline.py:324-332` calls that enclave-only match for each chart. `seen_patient_keys` (`pipeline.py:274`, `:350`) records keys but never checks for duplicates.
- `app/core/pipeline.py:434-436` builds `demographic_match_key` from family name, given name, DOB and gender. It is NULL for every chart because the names are blank (bug 2).
- `app/core/cutover_writer.py:159-161` commits the move to `cutting_over`. Lines `:174-191` create the batch as `running` and commit it.
- `app/core/cutover_writer.py:212` splits writes into chunks of `cutover_batch_size` (default 50, `app/config.py:60`). Lines `:305-306` commit each chunk.
- `app/core/cutover_writer.py:249-258` inserts with `ON CONFLICT (source_system, source_record_key) ... DO NOTHING`. That does not cover the separate unique constraint on email.
- `app/db/schema/target/northstar_staging_chart_subset.sql:1113`: `ADD CONSTRAINT fhir_patients_email_key UNIQUE (email);`
- `app/core/cutover_writer.py:137-414`: `execute_cutover` has no error handler. On failure nothing moves the job to `failed`, marks the batch `failed`, or cleans up rows already committed.
- `app/worker.py:47-57`: if the worker runs the cutover, its failure handler tries to move the job to `failed`.

**Planted duplicates (same in all three packs, see `verification_report.json` → `duplicates`)**

| Duplicate | Original | Kind | Detail |
|---|---|---|---|
| 5000 | 1002 (Carola Lindgren) | HIN | Same HIN, nickname first name "Car", **same email** `carola.lindgren2@example.test` |
| 5001 | 1015 (Stacee Thiel) | name + DOB | Same name and DOB, no HIN on the duplicate |
| 5002 | 1034 (Willard Erdman) | HIN | Same HIN and name, **same email** `willard.erdman34@example.test` |
| 5003 | 1060 (Cristopher Johns) | name + DOB | Same name and DOB, same HIN, version code differs (ZZ) |

Snippet from `ps_suite_100/Car_Lindgren_5000_17092021.xml`:
```xml
<cds_dt:LegalName namePurpose="L">
  <cds_dt:FirstName>
    <cds_dt:Part>Car</cds_dt:Part>
    <cds_dt:PartType>GIV</cds_dt:PartType>
  </cds_dt:FirstName>
  <cds_dt:LastName>
    <cds_dt:Part>Lindgren</cds_dt:Part>
    <cds_dt:PartType>FAMC</cds_dt:PartType>
  </cds_dt:LastName>
</cds_dt:LegalName>
<DateOfBirth>2021-09-17</DateOfBirth>
<HealthCard>
  <cds_dt:Number>8553461396</cds_dt:Number>
  ...
</HealthCard>
<UniqueVendorIdSequence>5000</UniqueVendorIdSequence>
<Email>carola.lindgren2@example.test</Email>
```

**What happened**
- Dry-run: `probable_duplicate_patients: 0`, `conflicting_patients: 0`, and every patient has `dedup_status = new`. The runner's own check still found 3 same-HIN pairs per job (1002/5000, 1034/5002, 1060/5003). It found 0 same-demographic-key pairs, because the key is NULL while names are blank.
- Cutover raised `psycopg.errors.UniqueViolation: duplicate key value violates unique constraint "fhir_patients_email_key"` at `cutover_writer.py:258`.
- PS Suite and Accuro failed in the first 50-patient chunk, so they left 0 enclave rows. OSCAR's duplicate came in the second chunk, so the first chunk of 50 patients had already been committed. Those 50 patients have no clinical records.
- All three jobs stayed in `cutting_over` with their batch `running`. Sign-off had passed with `blocking_unresolved_warnings: 0`.

**Fix spec**
1. Add an intra-job duplicate pass after all charts are staged, or while streaming, keeping an in-memory index per job. Compare:
   - same HIN blind index + DOB: `exact_match`/`conflict` under the existing tier rules (HIN + DOB match only if name and sex don't conflict);
   - same family name + given name + DOB (+ sex), with or without HIN: `probable_match`, for human review, never auto-merged;
   - same non-null email: at least `probable_match`.
   Record the match against the other staged patient (`matched` staging id or a `risk_reasons` entry such as `intra_job_duplicate_hin`), not an enclave id.
2. Make unresolved intra-job duplicates **blocking** before sign-off, the same way enclave conflicts are handled, so a clinician resolves or accepts them first.
3. Fix bug 2 as well, otherwise name + DOB matching cannot work.
4. Make cutover fail safely:
   - Wrap the write loop in `try/except`. On error, roll back the open chunk, move the job `cutting_over → failed` with a PHI-free `error_code` (for example `cutover_unique_violation`), and set the batch to `failed`.
   - Before writing, check the staged `fhir_patients` rows for duplicate non-null emails, and for emails that already belong to a different patient in the enclave. Fail preflight with a clear code instead of hitting the constraint.
   - Keep resume idempotent: a retry after the duplicates are resolved must not duplicate rows.
5. Optional hardening: if product rules allow, store a duplicate email as NULL and add a warning. Do not do this silently.

**Acceptance criteria**
- Each pack's dry-run flags all 4 planted duplicates (5000, 5001, 5002, 5003) as probable, exact or conflict, and sign-off is blocked until they are resolved.
- With duplicates left unresolved, cutover never ends with a job stuck in `cutting_over` or a batch stuck in `running`.
- After duplicates are resolved in staging, all three packs cut over to `cut_over`. Enclave `fhir_patients` for each job equals the staged patient count after resolution, and every clinical table reconciles.
- No partial patients are left without their clinical records.

---

### Bug 2: All 300 patient names parse blank (P1 Data Loss)

**Where**
- `app/core/cds_parser.py:36-43`: `_child_text` returns only `child.text`. It ignores text inside nested children.
- `app/core/cds_parser.py:386` (given name) and `:388` (family name) read `FirstName`/`LastName` as flat text. Lines `:385`, `:387` and `:389` read prefix, middle name and suffix.
- `app/core/fhir_mapper.py:126-130` copies the blank values into the staged patient row.
- Knock-on effect: `app/core/pipeline.py:434-436` and `app/core/encryption.py:80-84` return no demographic key when names are missing. `deduplicator.py:73` skips the name + DOB tier when names are missing.

**Snippet** (`ps_suite_100/Abby_Weber_1063_02031952.xml`; Accuro and OSCAR use the same structure, and OSCAR uses the `cdsd:` prefix)
```xml
<Names>
  <cds_dt:NamePrefix>Mrs</cds_dt:NamePrefix>
  <cds_dt:LegalName namePurpose="L">
    <cds_dt:FirstName>
      <cds_dt:Part>Abby</cds_dt:Part>
      <cds_dt:PartType>GIV</cds_dt:PartType>
    </cds_dt:FirstName>
    <cds_dt:LastName>
      <cds_dt:Part>Weber</cds_dt:Part>
      <cds_dt:PartType>FAMC</cds_dt:PartType>
    </cds_dt:LastName>
  </cds_dt:LegalName>
  ...
</Names>
```

**What happened:** 0 of 100 staged patients per job have `given_name` or `family_name`. The staged `fhir_resource` is only `{"cdsVersion": "5.2", "resourceType": "Patient", "sourceSystem": ...}`.

**Fix spec:** Add a helper that reads a name part in both forms: flat text (`<FirstName>Abby</FirstName>`), or nested `<Part>` children, joined with spaces and ignoring `PartType`. Use it for `FirstName`, `LastName` and `MiddleName` under `LegalName`, falling back to `Names` directly if there is no `LegalName`. Match on local names so the `cds_dt:`/`cdsd:` prefixes both work. Don't pick up names from `Contact`, `PrimaryPhysician` or `OtherNames`.

**Acceptance criteria:** 100 of 100 patients per pack have non-blank `given_name` and `family_name` matching the XML. For example, 1063 gives "Abby" / "Weber" and 5000 gives "Car" / "Lindgren". `demographic_match_key` is non-null for every patient with a name and DOB. Existing flat-name fixtures still pass.

---

### Bug 3: Postal codes parse blank (P1 Data Loss)

**Where:** `app/core/cds_parser.py:401` reads `PostalZipCode` as flat text. `app/core/fhir_mapper.py:145` stores it.

**Snippet**
```xml
<cds_dt:PostalZipCode>
  <cds_dt:PostalCode>L5M3X7</cds_dt:PostalCode>
</cds_dt:PostalZipCode>
```

**What happened:** 0 of 100 staged patients per job have `address_postal_code`, while city, line and province are filled for all 100.

**Fix spec:** Read `PostalZipCode` as flat text, or from its nested `PostalCode` (or `USZipCode`) child. Keep the value as written.

**Acceptance criteria:** 100 of 100 patients per pack have `address_postal_code` (1063 gives `L5M3X7`).

---

### Bug 4: Lab results lose value, unit and abnormal flag (P1 Data Loss)

**Where**
- `app/core/cds_parser.py:529` reads `Result` as flat text. Line `:530` reads a top-level `Unit`, and `:534` reads a top-level `AbnormalFlag`.
- `app/core/fhir_mapper.py:679` parses `lab["result"]`. Lines `:704-706` fill `value_quantity_value`/`value_string`, `:705` fills the unit, and `:711` fills `abnormal_flag`.
- The real tag names show up as unmapped elements: `Value` 3,198, `UnitOfMeasure` 3,051, `ResultNormalAbnormalFlag` 3,198.

**Snippet** (`accuro_100/.../Esteban_Amador_1067_03121964.xml`; PS Suite and OSCAR are the same)
```xml
<LaboratoryResults>
  <LaboratoryName>LifeLabs</LaboratoryName>
  <TestNameReportedByLab>Creatinine [Mass/volume] in Blood</TestNameReportedByLab>
  <LabTestCode>38483-4</LabTestCode>
  <TestName>Creatinine [Mass/volume] in Blood</TestName>
  <Result>
    <Value>3.24</Value>
    <UnitOfMeasure>mg/dL</UnitOfMeasure>
  </Result>
  <CollectionDateTime>
    <cds_dt:FullDateTime>2025-02-06T06:39:03</cds_dt:FullDateTime>
  </CollectionDateTime>
  <ResultNormalAbnormalFlag>
    <cds_dt:resultNormalAbnormalFlagAsEnum>N</cds_dt:resultNormalAbnormalFlagAsEnum>
  </ResultNormalAbnormalFlag>
</LaboratoryResults>
```

**What happened:** All 3,198 laboratory observations per job have no `value_quantity_value`, `value_string`, unit or abnormal flag. Per pack, 3,051 results are numeric with a unit and 147 are text without a unit.

**Fix spec**
- Value: `Result/Value`, falling back to flat `Result` text.
- Unit: `Result/UnitOfMeasure`, falling back to top-level `Unit`.
- Abnormal flag: `ResultNormalAbnormalFlag/resultNormalAbnormalFlagAsEnum` (or its text), falling back to `AbnormalFlag`.
- Also map `LabTestCode` to LOINC when `LOINC` is absent, and `LaboratoryName` to the lab name.
- Numeric values go to `value_quantity_value`; text values go to `value_string`.

**Acceptance criteria:** In each pack, 3,198 of 3,198 lab observations have a value: 3,051 numeric with a unit, 147 text. Abnormal flags are populated. The creatinine example above gives 3.24 mg/dL.

---

### Bug 5: All vitals dropped, `<CareElements>` treated as an unknown section (P1 Data Loss)

**Where**
- `app/core/cds_parser.py:71-135`: `KNOWN_SECTION_TAGS` has no `CareElements`.
- `app/core/cds_parser.py:340-357` treats it as an unknown section and writes one `unmapped_xml_section` warning per element.
- `chart.measurements` (`:156`) is only filled from `<Measurements>` (`:561-571`). `app/core/fhir_mapper.py:872-926` maps measurements to vital observations.

**Snippet** (`ps_suite_100/Abby_Weber_1063_02031952.xml`)
```xml
<CareElements>
  <Weight>
    <cds_dt:Weight>76.8</cds_dt:Weight>
    <cds_dt:WeightUnit>kg</cds_dt:WeightUnit>
    <cds_dt:Date>2026-03-29</cds_dt:Date>
  </Weight>
  <Height>
    <cds_dt:Height>167.1</cds_dt:Height>
    <cds_dt:HeightUnit>cm</cds_dt:HeightUnit>
    <cds_dt:Date>2026-03-29</cds_dt:Date>
  </Height>
  <BloodPressure>
    <cds_dt:SystolicBP>113</cds_dt:SystolicBP>
    <cds_dt:DiastolicBP>90</cds_dt:DiastolicBP>
    <cds_dt:BPUnit>mmHg</cds_dt:BPUnit>
    <cds_dt:Date>2026-03-29</cds_dt:Date>
  </BloodPressure>
</CareElements>
```

**What happened:** Each pack has 764 `CareElements` sections, and some are empty (`<CareElements/>`). None became observations. They account for 764 of the `unmapped_xml_section` warnings per job (PS Suite 864 = 764 + 100 `PSSuiteCustomFields`; Accuro 864 = 764 + 100 `NewCategory`; OSCAR 764).

**Fix spec:** Parse `CareElements`. Turn each `Weight`, `Height` and `BloodPressure` (plus waist, BMI and so on if present) into measurement entries with type, value, unit and date, then reuse the existing vitals mapping and SI normalisation. Blood pressure gives systolic and diastolic, as one panel or two observations, following the target schema. Add the `CareElements` child tags to the known-tag accounting so they stop producing warnings. Empty `CareElements` should produce nothing.

**Acceptance criteria:** Each pack stages vital-sign observations for every non-empty `CareElements` entry, with values and units (1063 gives 76.8 kg, 167.1 cm, 113/90 mmHg, dated 2026-03-29). `unmapped_xml_section` no longer lists `CareElements`.

---

### Bug 6: Medications get status `unknown` and lose strength (P1 Data Loss)

**Where**
- `app/core/cds_parser.py:433` reads `LongTermMedication` as flat text, but the value sits in a nested `ynIndicatorsimple`.
- Line `:434` reads `PastMed`, but the packs use `PastMedications`.
- Line `:426` reads `Strength` as flat text, but it has nested `Amount` and `UnitOfMeasure`.
- `app/core/fhir_mapper.py:286-288` derives the flags. Lines `:300-312` fall through to `med_status = "unknown"` and add `ambiguous_medication_status`. Lines `:354` and `:388` store `drug_strength`.

**Snippet** (`ps_suite_100/Abby_Weber_1063_02031952.xml`)
```xml
<MedicationsAndTreatments>
  ...
  <DrugName>lisinopril 10 MG Oral Tablet</DrugName>
  <Strength>
    <cds_dt:Amount>10</cds_dt:Amount>
    <cds_dt:UnitOfMeasure>MG</cds_dt:UnitOfMeasure>
  </Strength>
  <Dosage>1</Dosage>
  <Form>Oral Tablet</Form>
  <Frequency>daily</Frequency>
  <LongTermMedication>
    <cds_dt:ynIndicatorsimple>N</cds_dt:ynIndicatorsimple>
  </LongTermMedication>
  <PastMedications>
    <cds_dt:ynIndicatorsimple>Y</cds_dt:ynIndicatorsimple>
  </PastMedications>
  ...
</MedicationsAndTreatments>
```

Per pack: 205 medications are long-term Y / past N with strength. 759 are long-term N / past Y with strength. 213 are long-term N / past Y without strength.

**What happened:** All 1,177 `fhir_medications` per job have `status = unknown`, with 1,177 `ambiguous_medication_status` warnings. No row has `drug_strength`. Note that the 1,174 `fhir_medication_requests` rows are staged with status `active`, so requests and medications disagree.

**Fix spec**
- Read Y/N from `LongTermMedication/ynIndicatorsimple` and `PastMedications/ynIndicatorsimple`, while still accepting flat `LongTermMedication` and `PastMed`.
- Status rules: `PastMedications = Y` means past/completed. `LongTermMedication = Y` with past N means active. `LongTermMedication = N` with `PastMedications = N` is a short-course prescription: decide active or completed from dates if possible, otherwise keep it flagged. Only flag truly ambiguous cases.
- Strength: join `Strength/Amount` and `Strength/UnitOfMeasure` (for example "10 MG"), while still accepting flat text.
- Keep `fhir_medications` and `fhir_medication_requests` statuses consistent.

**Acceptance criteria:** In each pack, 0 medications have status `unknown`. The 205 long-term medications are `active`, and the 972 past medications are completed/past. 964 of 1,177 have `drug_strength` (the count that carry `Strength`). `ambiguous_medication_status` drops to only genuinely ambiguous rows.

---

### Bug 7: All 126 Accuro linked PDFs orphaned (P1 Data Loss)

**Where**
- `app/core/cds_parser.py:541-544` looks for the attachment only under `Content` (`MediaExtracted`, `MediaPath`, `TextContent`). Line `:554` stores `media_path`.
- `app/core/cds_parser.py:123-127`: `FilePath` is not in the known `Reports` tags, so it is also counted as unmapped (126 times).
- `app/core/fhir_mapper.py:740-758` resolves `media_path` with `resolve_companion_file` (`app/core/attachments.py:101-120`), which already matches by basename.
- `app/core/pipeline.py:506` marks attachment members that nothing referenced as orphaned.

**Snippet** (`accuro_100/Amador_Esteban_1067/Esteban_Amador_1067_03121964.xml`; the PDF is `Amador_Esteban_1067/Amador_Esteban_1067_chart_summary.pdf`)
```xml
<Reports>
  <Format>Binary</Format>
  <FileExtensionAndVersion>pdf</FileExtensionAndVersion>
  <FilePath>Amador_Esteban_1067_chart_summary.pdf</FilePath>
  <Class>Medical Records Report</Class>
  <SubClass>Chart Summary</SubClass>
  <EventDateTime>
    <cds_dt:FullDate>2026-12-01</cds_dt:FullDate>
  </EventDateTime>
</Reports>
```

**What happened:** Accuro staged 226 documents: 100 generated chart archives with blobs, and 126 report documents with **no blob**. It raised 127 `orphaned_attachment` warnings (126 PDFs plus ExportEvent.log). PS Suite and OSCAR embed files inline and are not affected.

**Fix spec:** Also read `Reports/FilePath` (and `Content/FilePath` if present) as the companion path. Resolve it relative to the patient's folder in the zip first, then fall back to the existing basename match. Store the bytes in Azurite like other attachments. If the file is really missing, warn with `missing_companion_attachment`.

**Acceptance criteria:** Accuro stores 126 of 126 linked PDFs as document blobs with the correct size and SHA-256. `orphaned_attachment` for Accuro drops to 1 (ExportEvent.log).

---

### Bug 8: Bundled XSD does not compile, so validation is skipped for every chart (P2 Noise/Hardening)

**Where**
- `schemas/ontariomd/ontariomd_cds_5_2.xsd:29-30`: `<xs:element name="CareElements" ... minOccurs="0" maxOccurs="unbounded"/>` is followed by `<xs:any namespace="##any" processContents="lax" minOccurs="0" maxOccurs="unbounded"/>`. The wildcard can also match `CareElements`, so the content model is non-deterministic. `ontariomd_cds_5_1.xsd` has the same pattern.
- `app/core/cds_parser.py:170-173` compiles the schema. Lines `:186-195` catch the failure and write `xsd_validation_skipped`.
- `schemas/ontariomd/SOURCES.md` says these are offline structural stand-ins for the official OntarioMD XSDs.

**Reproduced on the box (lxml 6.1.3):**
```
ontariomd_cds_5_2.xsd ERR XMLSchemaParseError local complex type: The content model is not determinist., line 14
ontariomd_cds_5_1.xsd ERR XMLSchemaParseError local complex type: The content model is not determinist., line 14
```

**What happened:** `xsd_validation_skipped` appears 100 times per job.

**Fix spec:** Make the wildcard not overlap `CareElements`, for example `<xs:any namespace="##other" processContents="lax" .../>`, or list the vendor extension sections explicitly. Better still, replace the stand-ins with the official OntarioMD CDS XSDs as `SOURCES.md` advises. Compile the schema once at startup and log a clear error if it fails, instead of silently skipping. Keep validation soft: never reject a chart for an XSD mismatch.

**Acceptance criteria:** Both XSDs compile. `xsd_validation_skipped` is 0 on all three packs. Real XSD mismatches appear as `xsd_soft_validation_warning`. For reference, the generator's own check found PS Suite charts invalid only because of the vendor `PSSuiteCustomFields` extension, and 77 of 100 valid in Accuro and in OSCAR.

---

### Bug 9: About 60,600 `unmapped_xml_element` warnings per job bury real warnings (P2 Noise/Hardening)

**Where:** `app/core/cds_parser.py:298-319` flags every descendant whose tag is not in `KNOWN_SECTION_TAGS[section]` (`:71-135`). Standard nested CDS tags are missing from those sets. Lines `:320-334` do the same for attributes.

**Largest sources per pack (counted from the pack XML)**

| Section | Tag | Count |
|---|---|---|
| LaboratoryResults | LaboratoryName, LabTestCode, Value, ResultNormalAbnormalFlag, resultNormalAbnormalFlagAsEnum | 3,198 each |
| LaboratoryResults | UnitOfMeasure | 3,051 |
| MedicationsAndTreatments | ynIndicatorsimple | 2,354 |
| MedicationsAndTreatments | PastMedications | 1,177 |
| MedicationsAndTreatments | Amount, UnitOfMeasure (strength) | 964 each |
| ClinicalNotes | ParticipatingProviders, Name, FirstName, LastName, DateTimeNoteCreated | 1,775 each |
| Immunizations | ImmunizationCode, CodingSystem, value, ynIndicatorsimple | 1,288 each |
| Appointments | FullDate, Provider, Name, FirstName, LastName, OHIPPhysicianId | 1,274 each |
| PastHealth | DiagnosisProcedureCode + StandardCoding* | 1,057 each |
| Demographics | Part, PartType | 278 each |
| Demographics | PostalCode | 100 |
| Reports (Accuro) | FilePath | 126 |

**What happened:** `unmapped_xml_element` totals 60,596 (PS Suite), 60,663 (Accuro) and 60,671 (OSCAR). That is about 95% of all warnings, which hides real ones such as `uncoded_allergy` (126) and `orphaned_attachment`.

**Fix spec:** Once bugs 2 to 7 are fixed, add every standard nested CDS tag and vendor structure that is now parsed to the known sets. Treat container and wrapper tags (`Part`, `PartType`, `Name`, `ynIndicatorsimple` and similar) as structural. Keep warnings for truly unknown tags. Consider grouping repeated unmapped tags into one warning per tag per chart, with a count. Keep the zero-drop accounting invariant (`cds_parser.py:587-590`) balanced.

**Acceptance criteria:** `unmapped_xml_element` per job falls to a small number that reflects only real vendor extensions. The zero-drop assertion still holds. Genuine clinical warnings stay visible.

---

### Bug 10: Background worker deadlocks against direct `run_dry_run_pipeline` calls (P1)

**Where**
- `app/worker.py:21-31`: the worker selects the next `uploaded` job that has files, using `FOR UPDATE SKIP LOCKED`, and holds that row lock in its transaction. Lines `:42-43` then run `run_dry_run_pipeline` on the same connection.
- `app/core/pipeline.py:129-139`: the pipeline scans files (updating `migration_files`) and then calls `transition_job(..., "scanned")`.
- `app/core/jobs.py:97`: `transition_job` runs `SELECT ... FOR UPDATE` on the job row.
- `docker-compose.yml:63-80`: the worker service runs `python -m app.worker` and polls every 2 s (`worker.py:63-65`).

**What happened** (first run, `results_stress1.json`, PS Suite job `8cef2da7-e3a3-43d4-9bbc-b953be1d072f`):
```
psycopg.errors.DeadlockDetected: deadlock detected
DETAIL:  Process 46870 waits for ShareLock on transaction 2019; blocked by process 40630.
Process 40630 waits for ShareLock on transaction 2020; blocked by process 46870.
CONTEXT:  while locking tuple (0,9) in relation "migration_jobs"
  File ".../app/core/pipeline.py", line 138, in run_dry_run_pipeline
    transition_job(staging_c, job_id=job_id, to_status="scanned", ...)
  File ".../app/core/jobs.py", line 97, in transition_job
    cur.execute("SELECT * FROM public.migration_jobs WHERE id = %s FOR UPDATE", ...)
```
The direct call died after 1.13 s with the job still `uploaded`. The worker processed it later. The worker was paused for the stress2 runs.

**Likely cause:** the worker locks the job row, then the scan updates `migration_files` rows that reference the job. Meanwhile the direct caller updates those file rows and then waits for the job row. Postgres breaks the cycle by aborting one side. Confirm with the Postgres log.

**Fix spec**
- Use one locking order everywhere. Claim the job row first with `SELECT ... FOR UPDATE` (or a status compare-and-set such as `UPDATE ... SET status='scanned' WHERE id=%s AND status='uploaded'`) before touching `migration_files`.
- Have the worker commit or hand off its claim, for example by moving the job to a `processing` state, before running the pipeline.
- Make direct pipeline calls and API dry-runs (`app/main.py:321`) skip or refuse jobs the worker has claimed, and return a clear "already processing" result.
- Retry once on `DeadlockDetected`.

**Acceptance criteria:** With the worker running, direct `run_dry_run_pipeline` calls on newly uploaded jobs finish without `DeadlockDetected`, across repeated runs of all three packs. Each job is processed exactly once.

---

## 3. Testing suite and how the bugs were found

### 3.1 How the packs were built (`build_stress_packs.py`)

- **Source data:** Synthea FHIR R4 sample bundles (`raw/synthea_latest/*.json`, US Massachusetts patients). Each bundle is turned into a vendor-neutral chart and normalised to Ontario: Ontario addresses and postal codes, synthetic Ontario HINs with version codes, Ontario labs (LifeLabs) and Ontario providers. Synthea carries RxNorm, not DIN, which is why the missing-DIN warnings are expected.
- **Deterministic:** fixed seeds and fixed ZIP timestamps, so the same input gives byte-identical packs.
- **Shared CDS core:** one XML file per patient, OntarioMD CDS 5.2, standard nested structures (`FirstName/Part`, `PostalZipCode/PostalCode`, `Result/Value`, `Strength/Amount`, `LongTermMedication/ynIndicatorsimple`, `CareElements`).
- **OSCAR** (`oscar_cds_quirks.md`, taken from OSCAR's `DemographicExportAction4.java`): files in per-provider folders `FirstName_LastName_OHIPNo/`, `ReadMe.txt` and `ExportEvent.log` at the root, the `cdsd` namespace prefix, 3-space indent, eDocs/HRM embedded inline, prevention procedures as `PastHealth`. 35 reports: 24 inline PDFs and 11 text documents.
- **PS Suite:** flat zip with XML files at the root, plus separate native exports `PatientList.txt`, `Appointments.csv` and `AddressBook.csv`. Inline base64 attachments (37), vendor extension `PSSuiteCustomFields` on every chart, and one **10.5 MB inline PDF** (patient 1008, scanned historical chart). 56 reports.
- **Accuro:** per-patient folders `LastName_FirstName_ID/` holding the XML plus **companion PDF files** referenced by `<FilePath>` at the `Reports` level. 126 linked PDFs. Custom forms exported as `NewCategory`.
- **Edge cases in every pack:** 4 duplicate charts (5000 to 5003, see bug 1), 6 patients without a HIN, patients without email, NKDA rows, LT/NO allergy severities, an uncoded free-text allergy, partial dates (YearMonth/YearOnly), OTC medications without DIN, and unmapped free-text blocks.

### 3.2 How the bugs were found

1. Built the three packs and checked them independently of the app (`verification_report.json`): 100 of 100 XML files parse per pack, ZIP CRCs are OK, record counts per section, attachment counts, and the large PDF's header and EOF.
2. Ran `run_stress_test.py` against the local stack only. It refuses to run unless `APP_ENV=local` and the database and storage endpoints are localhost. For each pack it creates a clinic and users, a job, uploads the files, runs `run_dry_run_pipeline`, records sign-off, runs `execute_cutover`, then collects staging, warning, dedup, enclave and large-blob checks.
3. The first run (`results_stress1.json`) hit the worker deadlock (bug 10). The worker was paused and the run repeated as `stress2`.
4. `collect_results.py` re-collected metrics for jobs the worker processed. `field_fill.txt` lists, per staged table, which columns are non-null, which exposed the blank names and postal codes, missing lab values, missing strengths and blob-less Accuro documents.
5. Each finding was traced to the parser, mapper, dedup, cutover or worker code, and compared with the actual XML in the packs.

### 3.3 File inventory: `/Users/stevendisano/Github/one_click_migration/stress_packs/`

| File | Purpose |
|---|---|
| `BUG_REPORT_AND_TEST_SUITE.md` | This report |
| `build_stress_packs.py` | Generator for the three packs (deterministic) |
| `oscar_cds_quirks.md` | OSCAR CDS export quirks from `DemographicExportAction4.java` |
| `verification_report.json` | Independent generator-side check of the packs (counts, duplicates, large PDF, XSD) |
| `ps_suite_100/ps_suite_cds_100.zip` | PS Suite pack (plus `PatientList.txt`, `Appointments.csv`, `AddressBook.csv`) |
| `accuro_100/accuro_cds_100.zip` | Accuro pack |
| `oscar_100/oscar_cds_100.zip` | OSCAR pack |
| `emr_stress_packs.tar.gz` | Archive the packs were delivered in |
| `run_stress_test.py` | End-to-end runner (upload → dry-run → sign-off → cutover → checks) |
| `collect_results.py` | Collects metrics for jobs already processed, for example by the worker |
| `results_stress1.json` | First run: worker deadlock on the PS Suite dry-run |
| `results_stress2.json`, `run_stress2.log` | Clean run of all three packs, with the cutover failures |
| `field_fill.txt` | Non-null column counts per staged table, per pack |
| `__pycache__/`, `.DS_Store` | Incidental |

### 3.4 Commands to verify the fixes

Run everything from the repo root on the MacBook Pro. Stop the worker first so it does not race the runner (bug 10), until that bug is fixed.

**Step 1: clean up the stuck stress jobs (local Docker only)**
```bash
cd /Users/stevendisano/Github/one_click_migration
docker compose ps

# Before: confirm the stuck state
docker compose exec -T staging-db psql -U migration_user -d migration_staging \
  -c "SELECT id, adapter_name, status FROM migration_jobs WHERE id IN ('73206b9b-aad5-4b18-968d-566a480b6dad','7ffd13bf-52bd-46ad-b705-df579f629989','ed4a2e31-d77b-4221-afaa-132e2dc82079');" \
  -c "SELECT job_id, status FROM migration_batches WHERE job_id IN ('73206b9b-aad5-4b18-968d-566a480b6dad','7ffd13bf-52bd-46ad-b705-df579f629989','ed4a2e31-d77b-4221-afaa-132e2dc82079');"
docker compose exec -T enclave-db psql -U enclave_user -d clinic_enclave \
  -c "SELECT migration_job_id, count(*) FROM fhir_patients GROUP BY 1;"

# Remove the 50 partial OSCAR patients (and anything else written for the three jobs) from the enclave
docker compose exec -T enclave-db psql -U enclave_user -d clinic_enclave <<'SQL'
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['fhir_observations','fhir_diagnostic_reports','fhir_documents','fhir_appointments',
                           'fhir_medication_requests','fhir_medications','fhir_allergies','fhir_conditions',
                           'fhir_procedures','fhir_family_history','fhir_immunizations','fhir_encounters',
                           'fhir_coverage','cdm_flowsheet_entries','migration_warnings','fhir_patients']
  LOOP
    IF EXISTS (SELECT 1 FROM information_schema.columns
               WHERE table_schema='public' AND table_name=t AND column_name='migration_job_id') THEN
      EXECUTE format('DELETE FROM public.%I WHERE migration_job_id IN (%L,%L,%L)', t,
        '73206b9b-aad5-4b18-968d-566a480b6dad','7ffd13bf-52bd-46ad-b705-df579f629989','ed4a2e31-d77b-4221-afaa-132e2dc82079');
    END IF;
  END LOOP;
END $$;
SQL

# Remove the three stuck jobs from staging (child rows cascade on job delete; audit_logs has no FK and is left as is)
docker compose exec -T staging-db psql -U migration_user -d migration_staging \
  -c "DELETE FROM migration_jobs WHERE id IN ('73206b9b-aad5-4b18-968d-566a480b6dad','7ffd13bf-52bd-46ad-b705-df579f629989','ed4a2e31-d77b-4221-afaa-132e2dc82079');"

# After: enclave fhir_patients should be empty for these jobs, and the three jobs gone
docker compose exec -T enclave-db psql -U enclave_user -d clinic_enclave -c "SELECT count(*) FROM fhir_patients;"
```
The runner creates a new clinic per run tag, so leftover `stress2-*` clinics and users don't block a re-run. To reset everything instead, including demo jobs, use `docker compose down -v && docker compose up -d`. That wipes all local data.

**Step 2: re-run the stress test**
```bash
docker compose pause worker          # avoid the bug 10 race until it is fixed
STRESS_RUN_TAG=stress3 .venv/bin/python stress_packs/run_stress_test.py
# results land in stress_packs/results_stress3.json

# Worker-race check for bug 10: run with the worker up, several times
docker compose unpause worker
STRESS_RUN_TAG=stress4 .venv/bin/python stress_packs/run_stress_test.py
```

Note: `stress2-*` slugs are not reused because each run tag creates new clinics, for example `stress3-ps-suite`.

If the worker processed a job instead of the runner, collect its metrics with:
```bash
.venv/bin/python stress_packs/collect_results.py ps_suite=<job_id> accuro=<job_id> oscar=<job_id>
```

**Step 3: existing test suite**
```bash
docker compose pause worker
.venv/bin/python -m pytest -q
```
Warning: the integration tests use the `clean_databases` fixture, which truncates the local staging and enclave tables. Run pytest after saving the stress results, or accept that it clears them.

**Step 4: pass criteria for the full re-run (each pack)**

| Check | Expected |
|---|---|
| Patients parsed | 100 / 100 |
| `given_name` / `family_name` filled | 100 / 100 |
| `address_postal_code` filled | 100 / 100 |
| Planted duplicates flagged (5000-5003) | 4 / 4, blocking until resolved |
| Lab observations with a value | 3,198 / 3,198 (3,051 numeric with unit, 147 text) |
| Vital-sign observations from `CareElements` | one set per non-empty `CareElements` (764 sections per pack) |
| Medications with status `unknown` | 0 |
| Medications with `drug_strength` | 964 |
| Attachments stored | PS Suite 37 incl. 10.5 MB PDF; Accuro 126 of 126; OSCAR 24 PDFs |
| `xsd_validation_skipped` | 0 |
| `unmapped_xml_element` | only real vendor extensions |
| Cutover | reaches `cut_over`; no job left in `cutting_over`; no batch left `running` |
| Enclave rows | reconcile with staging for every table; no partial patients |
| 10.5 MB PDF in enclave Azurite | present, byte-identical (SHA-256 matches) |
| Worker running during direct dry-runs | no `DeadlockDetected` |
