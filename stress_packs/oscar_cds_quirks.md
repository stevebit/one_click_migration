# OSCAR EMR: OntarioMD CDS XML export conventions and quirks

Source: open-source OSCAR (github.com/scoophealth/oscar), commit 0c61438 (16 Jul 2019), file
`src/main/java/oscar/oscarDemographic/pageUtil/DemographicExportAction4.java` (plus `DemographicExportHelper.java`).
All line references are to `DemographicExportAction4.java`.

## Package layout
- **One XML file per patient**, named `FirstName_LastName_DemographicNo_DDMMYYYY.xml` (comment: "Standard format for xml exported file : PatientFN_PatientLN_PatientUniqueID_DOB (DOB: ddmmyyyy)", lines 2458-2462). Names are not sanitised, so spaces, apostrophes or accents in names carry into file names.
- **Files are zipped into per-provider folders** `FirstName_LastName_OHIPNo/` of the patient's MRP (lines 2463, 3380-3392). Patients with no MRP go at the zip root.
- Zip name: `export_<ProviderFirst>_<ProviderLast>_<OHIPNo>_<yyyyMMddHHmmss>.zip` when exporting by MRP, or `export_<setName>_<timestamp>.zip` for a patient set (lines 2505-2511).
- `ReadMe.txt` and `ExportEvent.log` are added at the zip root (lines 2498-2502). ReadMe is tab-aligned `Label : value` lines: Physician Group, CMS Vendor Product & Version, Application Support Contact, Date and Time stamp (`yyyy-MM-dd hh:mm:ss aa`), Total patients files extracted, Number of errors (with "(See ExportEvent.log for detail)"), Patient ID range (lines 2700-2735).
- Export sections are selectable per run (e.g. `exPastHealth`, line 253), so whole CDS categories can be absent from an export.

## XML serialisation
- Pretty-printed with a **3-space indent** (line 318-319).
- The CDS data-types namespace `cds_dt` is emitted with the **prefix `cdsd`** (`suggestedPrefix.put("cds_dt","cdsd")`, line 323), with aggressive namespace declarations; default namespace is `cds`.

## Text truncation and ResidualInfo
Long free text is cut and the full value kept in `ResidualInfo/DataElement`. The truncated field ends with `"... (see residual)"`:
- Family history description: cut when longer than 250 chars (lines 811-814).
- Past medical history / PastHealth description: cut over 250 (lines 952-955).
- Problem list / ongoing concerns: cut over 250 (lines 970-973).
- Allergy reaction: cut over 120 (line 1321).
- Drug name: cut over 120 (line 1534).
- Alerts/reminders description and notes: cut over 250, kept to 1000 (lines 1178-1208).
- Risk factors: hard cut to 120 chars with no residual (line 1048).

## Clinical mapping quirks
- **Non-immunisation preventions** (Pap, mammogram, FIT, etc.) are exported as **`PastHealth`** entries with `ProcedureDate`, description = prevention type plus "Refused"/"Ineligible", "Result:" and "Reason:" lines (lines 1378-1418). Immunisations go to `Immunizations`.
- **Allergies:** OSCAR severity codes map 1 -> `MI`, 2 -> `MO`, 3 -> `LT`, 5 -> `NO` (no `SV`; code 4 is unused) (lines 1326-1334). `PropertyOfOffendingAgent` is `ND` for type 0, `DR` for type 13, otherwise `UK`; `ReactionType` is `AR` when a drug reference id exists, else `AL` (lines 1297-1342). Regional identifier is exported as a `DIN` drug code.
- **Health card:** `HealthCard` is written only when a HIN exists; province comes from hcType, falling back to "Asked, unknown" (`X_70`) and an export error if still null; version code only if present; expiry only if the renewal date parses (lines 596-606).
- **Primary physician CPSO** number is written only if it is exactly 5 characters (line 590 area).
- Partial dates (allergies start/recorded, prevention, drug written dates) are tracked in OSCAR's `partialDate` table and emitted as `YearOnly`/`YearMonth` where recorded.
- Clinical notes use `NoteType` = "Physician Progress Note" (line 1118).

## Documents and reports
- **eDocs** are embedded inline: text content types go to `Content/TextContent` with `Format` = Text; everything else is base64 `Content/Media` with `Format` = Binary. `FileExtensionAndVersion` comes from the MIME type, falling back to the file extension; missing extension is logged as an export error (lines 1980-1999).
- **HRM reports** are embedded inline the same way; if the HRM format is missing OSCAR infers Binary/Text from whether Media exists and logs an error (lines 2095-2138).
