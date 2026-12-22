# DRAFT: Migrating patient records from TELUS Health PS Suite into Northstar's B2B clinic software platform
## Ontario regulatory and compliance memo

**General regulatory guidance, not legal advice.** Prepared by NS Compliance Desk (Northstar Medical) for NS CEO, in reply to the COMPLIANCE REQUEST of Tue 22 Dec 2026, 8:11 AM Perth (AWST). Research only. Ontario health privacy counsel should review the PHIPA role analysis (section 2), the consent and notice analysis (section 5), and every contract point listed in section 7. A privacy officer should review the PIA/TRA scope and the breach and disposal procedures. A regulatory consultant or counsel should review the OntarioMD certification path before Northstar relies on it commercially.

- **Prepared:** Tue 22 Dec 2026, Perth time (AWST, UTC+8).
- **Sources checked:** 22 Dec 2026, Perth time. Statute and regulation texts are the e-Laws consolidations current to 9 Dec 2026.
- **Scope limits:** No patient data or PHI was opened or handled. No outside party was contacted. No Drive files were written. register.csv, register.md, deadlines.csv and board.md were not edited.
- **Labels used below:** **[Source]** marks what an official text or page says. **[Interpretation]** marks Compliance Desk's reading of how it applies to Northstar. **[Northstar file]** marks what Northstar's own compliance files show.

---

## 0. Executive summary

**Bottom line [Interpretation].** Nothing in PHIPA, O. Reg. 329/04, the Medicine Act regulation or CPSO's obligations stops a clinic from moving its own records from TELUS PS Suite into a non-OntarioMD-certified EMR, provided the clinic (the HIC) keeps PHIPA and CPSO safeguards in place. What Northstar cannot yet show is that it can meet those safeguards for other clinics' records. Its own PIA and TRA are unsigned, its vendor agreements are incomplete, its PHIPA role for a B2B model is not documented, and it holds no SOC 2 or ISO 27001. A legal barrier is not the main risk. Readiness and evidence are.

1. **PHIPA roles.** For its own NP-led virtual care, Northstar (1001107436 Ontario Inc.) is the single HIC. That is what its signed 25 Nov 2026 custodian documents say [Northstar file]. In the B2B model, each migrating clinic or physician is the HIC for its patients' records. Northstar would hold those records as the clinic's **agent** (PHIPA s.2, s.17) or as a non-agent **electronic service provider** (PHIPA s.10(4); O. Reg. 329/04 s.6(1)). Which of the two applies is a contract and interpretation question for NS Legal Desk. Northstar becomes a **HINP** only if it provides services to two or more HICs "primarily ... to enable the custodians to use electronic means to disclose personal health information to one another" (O. Reg. 329/04 s.6(2)). A multi-tenant EMR that keeps each clinic's records separate does not obviously meet that test. The test would be met if client clinics exchange PHI through Northstar, or if client records flow into Northstar's own HIC clinic [Interpretation].

2. **Corrections to the brief's section references (verified in the current texts).**
   - PHIPA **s.10.1 (electronic audit log) is not in force**. e-Laws marks it "2020, c. 5, Sched. 6, s. 3 - not in force".
   - O. Reg. 329/04 **s.6.1, s.6.2 and s.6.2.1 are revoked**. The regulation has no separate ESP audit-log section.
   - The only regulatory audit-log duty for providers is the **HINP** duty in **s.6(3) para 4**.
   - Audit-trail duties that do apply come from the HIC's own obligations: PHIPA s.12(1), and for physicians O. Reg. 114/94 s.20 para 5. OntarioMD's Privacy and Security spec 2.1 adds PS02.01 to PS02.08 for certified EMRs.
   - Breach reporting to the IPC is in **s.6.3**, and the annual statistics report is in **s.6.4**.

3. **CPSO.** CPSO has replaced its standalone "Medical Records Management" policy. Records duties now sit in **Practice Management Obligations, "Managing Medical Records", items 14 to 22** (first effective 4 Nov 2026), with "Obligations in Practice: Custody, Transfer, and Storage of Medical Records" [Source]. Item 19 says physicians must engage only EMR service providers "willing and able to make medical records accessible ... for the purposes of regulatory processes" and make them aware of this, "e.g., through written agreements". Item 18 says physicians must use EMRs that comply with PHIPA and its regulation. Retention is 10 years after the last entry, or 10 years after the patient reached or would have reached 18, or until the member ceases to practise, "whichever occurs first" (O. Reg. 114/94 s.19(1)) [Source].

4. **OntarioMD and CDS 5.2.**
   - OntarioMD's library lists **EMR Core Data Set Standard (CDS-S) 5.2, Final**, and **EMR Data Migration 5.2, Final** (files dated 8 to 9 Sep 2026). The current certification release, **PCON-2024-02**, still names CDS-S 5.1 and Data Migration 5.1 [Source].
   - The CDS-S is a data-storage standard. The **export and import XML format is defined by the EMR Data Migration specification** and its schema.
   - **Legality:** no statute or CPSO rule requires OntarioMD certification before a clinic's records can be imported [Interpretation].
   - **Ecosystem:** certification is required to subscribe to provincial EHR products such as OLIS and HRM [Source: OntarioMD certification overview]. A clinic leaving PS Suite, which is certified, for a non-certified EMR would lose EMR-integrated access to OLIS, HRM and DHDR unless it uses web viewers or another route.
   - **Coverage:** OntarioMD itself says the migration specification "does not describe how to export and import all EMR data". The exporting vendor is expected to export the extra data or provide a copy of the database [Source: Business View s.4 to s.5]. Attachments and scanned reports travel as binary content or as separate files referenced from the XML.
   - TELUS contract, export-fee and IP terms were **not reviewed**. They are for NS Legal Desk.

5. **Consent and notice.**
   - **Scenario A (same HIC, new vendor):** PHIPA does not require fresh patient consent to place records with a new agent or ESP acting for the same HIC. The HIC stays responsible for its agents (s.17(3)). Providing PHI to a compliant ESP is not treated as a "disclosure" (O. Reg. 329/04 s.6(4)). The HIC's public statement of information practices (s.16(1)) should stay accurate [Interpretation].
   - **Scenario B (custody changes):** a transfer to a **successor** HIC is allowed if the HIC "makes reasonable efforts to give notice to the individual before transferring the records or, if that is not reasonably possible, as soon as possible after" (s.42(2)). A disclosure to a *potential* successor for due diligence needs a confidentiality agreement first (s.42(1)) [Source].
   - CPSO requires at least three months' notice of a planned practice closure (Practice Management Obligations item 10).
   - Whether a sale or restructuring counts as a "successor" transfer, and whether patient consent is needed outside s.42, are questions for Legal Desk.

6. **Northstar's starting point [Northstar file].** The register (194 rows, read 22 Dec 2026) shows:
   - PR-01 (PHIPA roles): gap.
   - PR-12 (vendor agreements): gap.
   - PR-13 (HINP): gap, with a signed management memo concluding "not a HINP" on the single-custodian model, pending counsel.
   - PR-17 and PR-25 (PIA/TRA): partly met and gap. PIA v1.1 and TRA v2.0 are unsigned.
   - PR-05 (safeguards): partly met. The PIA claims encryption at rest and TLS 1.2+, which has not been independently verified.
   - PR-06 and PR-07 (breach): partly met.
   - PR-15 (retention and disposal): partly met.
   - CL-06 (records and audit trail): partly met.
   - SH-05: no SOC 2 or ISO 27001.
   - No B2B multi-tenant architecture or tenant-isolation evidence was found in the compliance files. Kevin's 22 Dec 2:23 AM Perth email, as summarised in the email roundup, proposes that clinics share the existing Azure stack. That makes tenant isolation a design decision Steven has not yet made.

---

## 1. Northstar baseline (from Northstar's compliance files)

| Item | What the files show | Source |
|---|---|---|
| Entity | 1001107436 Ontario Inc. o/a Northstar Medical | register, HINP memo excerpts |
| Current PHIPA role | Single HIC "as the operator of a group practice of health care practitioners (PHIPA s. 3(1))". NPs, staff and service providers are treated as its s.17 agents. | 15-B Custodian Structure Attestation and 15 HINP Determination Memo v1.3, signed by the CRO 25 Nov 2026 (excerpts in compliance/_evidence/phipa-custodian-2026-11-28/) |
| HINP | "Northstar is not a HINP", as management's assessment pending counsel's opinion, on the single-custodian model | HINP Determination Memo v1.3 |
| Hosting | Azure Canada (Canada Central). MedGemma inference runs on Hyperstack CANADA-1, and the Hyperstack agreement is not on file (PR-26). | register PR-05, PR-26 |
| PIA / TRA | PIA v1.1 (6 Jul 2026) and TRA v2.0 unsigned. Neither covers a B2B multi-tenant model. | PR-17, PR-25 |
| Vendor agreements | Azure and Stripe "VERIFY". Zoom BAA re-executed 19 Oct 2026. Hyperstack not on file. | PR-12, PR-26 |
| Privacy officer | Kevin Bernardo is the designated privacy officer (reported 7 Oct 2026). No written designation seen. | PR-02 |
| Breach | Breach plan is a draft. No breach log or tabletop found. | PR-06, PR-07, PR-08 |
| Retention / disposal | Retention policy is a draft. No retention or disposal job found. | PR-15 |
| Certifications | No SOC 2, ISO 27001 or Ontario Health verification found. | register.md SH-05; gap-plan |
| OntarioMD | Northstar is not OntarioMD-certified. Kevin (22 Dec) says not to claim certification, OHIP billing or OLIS/HRM access before they are live. | intel/ontariomd-integration-options-2026-12-16.md; inbox/read/2026-12-22-email.md |
| Audit logging | services/audit_logger.py exists. Whether it logs views, changes, exports and imports per record, and whether logs are tamper-resistant, is not confirmed. | CL-06 |

Nothing in these files shows Northstar is compliant or certified with any requirement in this memo.

---

## 2. PHIPA and O. Reg. 329/04

**Texts checked (22 Dec 2026):**
- *Personal Health Information Protection Act, 2004*, S.O. 2004, c. 3, Sched. A, consolidation from 1 Jan 2026 to the e-Laws currency date of 9 Dec 2026: https://www.ontario.ca/laws/statute/04p03
- O. Reg. 329/04 (General), consolidation from 31 Oct 2026 to 9 Dec 2026: https://www.ontario.ca/laws/regulation/040329
- Bill 148, *Protect Ontario Families and Communities Act, 2026*, S.O. 2026, c. 15, assented to 10 Dec 2026: https://www.ontario.ca/laws/statute/s26015

### 2.1 Roles: HIC, agent, ESP, HINP

**[Source]**
- **HIC:** PHIPA s.3(1) para 1 includes "a health care practitioner or a person who operates a group practice of health care practitioners" who has custody or control of PHI.
- **Agent:** PHIPA s.2 defines an agent as "a person that, with the authorization of the custodian, acts for or on behalf of the custodian in respect of personal health information for the purposes of the custodian, and not the agent's own purposes".
- **Agent duties (s.17):**
  - s.17(1): the HIC may permit agents to handle PHI only for permitted purposes, where necessary in the agent's duties.
  - s.17(2): the agent may act only within the custodian's permission and its own duties.
  - s.17(3): the HIC must take reasonable steps to ensure agents comply and "remain[s] responsible" for PHI handled by its agents.
  - s.17(4)(b): the agent must notify the custodian "at the first reasonable opportunity" if PHI it handled is stolen or lost, or used or disclosed without authority.
- **Providers of electronic services:** PHIPA s.10(4) says a person who provides goods or services enabling a HIC to use electronic means "shall comply with the prescribed requirements".
- **ESP duties:** O. Reg. 329/04 s.6(1) applies to a person who supplies such services "and who is not an agent of the custodian". It sets three duties:
  1. not to use PHI "except as necessary in the course of providing the services";
  2. not to disclose PHI;
  3. not to permit employees or persons acting on its behalf to access PHI "unless the employee or person ... agrees to comply with the restrictions".
- **Not a disclosure:** s.6(4) says a HIC that uses services from a non-agent provider under s.10(4) "shall not be considered ... to make the information available or to release it to that person" as a disclosure, if the provider complies with s.6(1) and s.6(3) where applicable.
- **HINP definition:** s.6(2) defines a HINP as "a person who provides services to two or more health information custodians where the services are provided primarily to custodians to enable the custodians to use electronic means to disclose personal health information to one another, whether or not the person is an agent of any of the custodians".
- **HINP duties:** s.6(3) sets seven:
  1. notify every applicable HIC at the first reasonable opportunity of improper access, use, disclosure or disposal, or access by an unauthorized person;
  2. give each HIC a plain-language description of the services and safeguards;
  3. make that description, its applicable policies and a safeguards description public;
  4. keep, and make available to each HIC on request, an electronic record of accesses (who, date and time) and transfers (who transferred, recipient, date and time);
  5. perform, and give each HIC in writing, an assessment of threats, vulnerabilities and risks and of privacy effects (in practice a TRA/PIA);
  6. bind third parties it retains;
  7. have a written agreement with each HIC describing the services and safeguards and requiring compliance with PHIPA.

**[Interpretation]**
- **Per client clinic,** Northstar would be either the clinic's agent or its non-agent ESP. The difference matters:
  - An agent acts for the custodian's purposes and the HIC is expressly responsible for it (s.17(3)).
  - A non-agent ESP is bound directly by s.6(1).
  - Either way, the clinic stays the HIC, and Northstar must not use clinic PHI for its own purposes, for example product analytics, AI training or marketing. Route the choice, and the contract wording, to NS Legal Desk.
- **Separation of environments.** Northstar's own NP virtual-care records, where Northstar is the HIC, must be kept logically separate from each client clinic's tenant. If client-clinic PHI became accessible to Northstar's own clinic for Northstar's purposes, that would be a use or disclosure outside the ESP or agent role. Northstar could also be receiving PHI as a different HIC without authority.
- **HINP.** Hosting several clinics' records in isolated tenants does not by itself make Northstar a provider whose services are "primarily" to let custodians disclose PHI to one another. Features that move PHI between HICs would change that analysis, for example:
  - referrals or shared charts between client clinics;
  - a shared patient record across clinics;
  - flows between client clinics and Northstar's own HIC clinic.
  
  If Northstar is a HINP, all seven s.6(3) duties apply, including the written assessment in para 5 and the access and transfer logs in para 4. This is an interpretation question for NS Legal Desk, and the 25 Nov 2026 memo covers only the single-custodian model.

### 2.2 Safeguards, accuracy, retention, transfer and disposal

**[Source]**
- **s.12(1):** a HIC "shall take steps that are reasonable in the circumstances" to protect PHI against theft, loss and unauthorized use or disclosure, and to protect records against unauthorized copying, modification or disposal.
- **s.11(1):** a HIC must take reasonable steps to keep PHI "as accurate, complete and up-to-date as is necessary". This matters for conversion integrity.
- **s.13(1):** records must be "retained, transferred and disposed of in a secure manner and in accordance with the prescribed requirements, if any".
- **s.13(2):** records under an access request must be kept until recourse is exhausted.
- **s.16(1):** a HIC must make available a written public statement describing its information practices, its contact person, how to request access or correction, and how to complain.

**[Interpretation]** For migration, s.12(1) and s.13(1) support:
- encryption of export files in transit and at rest;
- access limited to named migration staff;
- logging of every export, transfer and import;
- verified deletion of staging copies;
- reconciliation to show the migrated record is complete and accurate (s.11(1)).

The duties sit with the clinic as HIC. Northstar, as its agent or ESP, must be able to meet them on the clinic's behalf and show that it can.

### 2.3 Audit logging

**[Source]**
- **PHIPA s.10.1** would require HICs using electronic means to keep an electronic audit log recording, for every viewing, handling or modification, the type of information, the date and time, who acted, and the individual concerned (s.10.1(4)). It would also require the log to be given to the IPC on request. e-Laws marks s.10.1 **"not in force"**.
- **O. Reg. 329/04:** s.6.1, s.6.2 and s.6.2.1 are revoked. s.6(1) (ESP) contains no audit-log duty. The HINP duty in s.6(3) para 4 is the only provider audit-log duty.
- **O. Reg. 114/94 s.20 para 5** (physicians' electronic records) requires an audit trail that:
  - records the date and time of each entry;
  - indicates changes;
  - preserves the original content when changed;
  - can be printed separately for each patient.
- **IPC, "Unauthorized access" page:** custodians should "[e]nsure that all accesses to personal health information in electronic information systems are logged, audited, and monitored on an ongoing, targeted (reactive), and random (proactive) basis". https://www.ipc.on.ca/en/health-organizations/unauthorized-access
- **IPC, *Detecting and Deterring Unauthorized Access to Personal Health Information*:** recommends a logging, auditing and monitoring policy covering frequency, responsibility, criteria and follow-up. https://www.ipc.on.ca/sites/default/files/legacy/Resources/Detect_Deter.pdf
- **IPC, PHIPA Decision 353 (2 Nov 2026; case of note published 16 Dec 2026):** a physician was ordered to pay $56,644.36 for accessing 31 charts of 28 patients outside his circle of care to bill OHIP improperly. The IPC found the hospital (UHN) had complied with PHIPA, noting the breach "was detected" through UHN's monitoring of billing volumes. https://www.ipc.on.ca/en/cases-of-note/doctor-hit-over-56000-penalty-unauthorized-access-and-inappropriate-billing
- **OntarioMD Privacy and Security 2.1 (4 Oct 2024),** for certified EMRs:
  - PS02.01: a complete audit trail of views, updates and deletions, per patient record, preserving original content.
  - PS02.03: the audit trail cannot be disabled.
  - PS02.05: login logs including IP address, covering successful and failed attempts.
  - PS02.08: synchronised system time.

**[Interpretation]**
- Even though s.10.1 is not in force, physician clients must meet O. Reg. 114/94 s.20. Buyers and OntarioMD use the IPC's proactive-monitoring expectation as the practical benchmark.
- For the migration pipeline, Northstar should log:
  - who exported, uploaded, decrypted, imported, viewed or deleted each file, and when;
  - which clinic tenant and which job;
  - record counts per patient, compared with the export and import event logs.
- Logs should be append-only or otherwise tamper-resistant, kept apart from the data they describe, retained under the clinic's retention rules, and reviewable by the clinic HIC.
- Migrated legacy audit logs from PS Suite must be preserved or archived (see 4.3).
- Decision 353 shows the IPC values detection through monitoring. It does not create a new rule.

### 2.4 PIA and TRA

**[Source]**
- PHIPA does not itself require a PIA. A HINP must give each HIC a written assessment of security risks and privacy effects (O. Reg. 329/04 s.6(3) para 5).
- The IPC publishes PIA guidance and expects PIAs as good practice.
- **OntarioMD Privacy and Security 2.1:**
  - PS03.02: a PIA on the full scope of the EMR by a credentialed privacy professional (for example CIPP/C or CIPM), at least every two years.
  - PS03.04: a new PIA before certain agreement or PHIPA changes.
  - PS04.01 and PS04.03: a TRA by an independent third-party professional (CISSP, CISM or CISA) using HTRA or NIST SP 800-30, refreshed every two years.
  - PS04.04: a TRA before significant changes, including "a change of electronic service provider".
  - PS05.01: a security controls audit (ISO/IEC 27001, HITRUST r2 or SOC 2 Type II) for hosted offerings. A report from the hosting provider, such as Azure, does not satisfy it.
- **Health Watch (6 Dec 2026), as logged in pending-proposals.md:** OntarioMD (30 Nov 2026) expects non-VOR vendors to provide independent PIA/TRA reports and indemnification. This was reported, not independently re-checked for this memo.

**[Interpretation]**
- Before onboarding a clinic, Northstar should have:
  - a signed PIA and TRA for the B2B platform, covering multi-tenancy, tenant isolation, and shared infrastructure;
  - a separate PIA/TRA addendum for the migration pipeline: export receipt, staging storage, transformation, import, reconciliation, and disposal.
- The assessments should be written so they can be given to clinic HICs, which need them for their own s.12(1) due diligence. If HINP status applies, s.6(3) para 5 makes this mandatory.
- Using OntarioMD's PIA and TRA checklists as the template would position Northstar for later certification.

### 2.5 Encryption in transit and at rest

**[Source]**
- IPC Fact Sheet #16, *Health-Care Requirement for Strong Encryption* (July 2010, revised Nov 2010), builds on Orders HO-004 and HO-007. "Strong encryption" depends on:
  - a peer-reviewed algorithm;
  - proper implementation, with FIPS 140-2 as the widely used benchmark for mobile devices and media;
  - secure, managed keys of sufficient length;
  - secure authentication before decryption;
  - no unintended unencrypted copies.
  
  It notes AES-128 "may not be sufficiently secure for the long-term storage of sensitive information". https://www.ipc.on.ca/en/resources-and-decisions/fact-sheet-16-health-care-requirement-strong-encryption
- OntarioMD Privacy and Security 2.1, PS01.12, requires encryption of data "transported across private or public networks" and data "stored offline (e.g., backups, archives)".
- OntarioMD Data Migration Requirements, DP01.08: PI and PHI in the XML files, ReadMe, event logs, audit logs and any database copy must be "secured in transit and at rest according to industry best practices". The vendor must give the physician the means to decrypt.

**[Interpretation]**
- TLS 1.2 or higher (preferably 1.3) for every transfer, and AES-256 at rest for databases, blob staging and backups, are reasonable ways to meet "industry best practices". Neither is a figure written into PHIPA.
- Keys should sit in a managed key store such as Azure Key Vault, separate from the data, with access logged.
- If export files arrive on physical media, the media should be encrypted and tracked.
- Staging files should be encrypted with keys specific to each clinic.
- The PIA's claim of encryption at rest and TLS 1.2+ has not been independently verified [Northstar file, PR-05].

### 2.6 Breach notification

**[Source]**
- **s.12(2):** if PHI is stolen or lost, or used or disclosed without authority, the HIC must notify the individual "at the first reasonable opportunity" and include a statement of the right to complain to the IPC.
- **s.12(3):** the HIC must notify the IPC where the prescribed circumstances are met.
- **O. Reg. 329/04 s.6.3(1)** lists those circumstances:
  1. use or disclosure without authority by someone who knew or ought to have known;
  2. theft;
  3. further unauthorized use or disclosure after an initial loss or unauthorized use;
  4. a pattern of similar incidents;
  5. and 6. incidents requiring notice to a College under s.17.1;
  7. a loss or unauthorized use or disclosure the HIC determines is significant, considering sensitivity, volume, number of individuals, and whether more than one HIC or agent was responsible.
- **s.6.3(3):** IPC notice is due "at the first reasonable opportunity".
- **s.6.4(1):** by **1 March** each year, a HIC reports to the IPC the previous year's counts of PHI stolen, lost, used without authority, disclosed without authority, and collected without authority through the EHR.
- **Agents:** s.17(4)(b) requires an agent to notify the HIC at the first reasonable opportunity.
- **HINPs:** s.6(3) para 1 requires notice to HICs.
- **Non-agent ESPs:** s.6(1) sets no express breach-notice duty, so notice has to come from the contract.

**[Interpretation]**
- During a migration, likely incidents include:
  - an export sent to the wrong clinic or tenant;
  - unencrypted staging files;
  - a lost transfer;
  - staff viewing records beyond the migration need;
  - a staging copy left in backups.
- The clinic HIC decides on and gives notices to patients and the IPC. Northstar must tell the clinic promptly.
- The B2B agreement should set short notice times, cooperation, preservation of logs, and support for patient notices and the annual statistics (due 1 March).
- Northstar's own breach plan is a draft with no breach log [Northstar file, PR-06]. It needs a B2B and migration annex.

### 2.7 Secure disposal of staging exports

**[Source]**
- PHIPA s.13(1): records must be "disposed of in a secure manner".
- CPSO Obligations in Practice (Custody, Transfer, and Storage): physicians "are expected to destroy medical records in a secure and confidential manner that prevents reconstruction or retrieval".
- IPC, *Disposing of Your Electronic Media* (6 Mar 2018): personal information on digital media "must be securely destroyed to ensure it cannot be retrieved, reconstructed, or made accessible to others". The fact sheet covers methods by media type, the elements of a destruction program, and third-party destruction. https://www.ipc.on.ca/en/resources-and-decisions/disposing-your-electronic-media
- NIST SP 800-88 Rev. 1, *Guidelines for Media Sanitization* (2014), defines clear, purge and destroy methods, including cryptographic erase. https://csrc.nist.gov/pubs/sp/800/88/r1/final
- OntarioMD Data Migration Business View s.5: the exporting vendor, "[u]pon request from the physicians, provides in writing, a statement that any PHI remaining with the exporting EMR vendor has been securely deleted".

**[Interpretation]** A disposal procedure for each migration should cover:
- a written inventory of every staging copy: uploads, unpacked files, transformation outputs, error logs, temporary database tables, and snapshots;
- deletion only after the clinic HIC signs off the reconciliation;
- deletion from primary storage, and expiry from backups and soft-delete or point-in-time restore windows within a stated period;
- cryptographic erase where clinic-specific keys are destroyed;
- a certificate or record of destruction given to the clinic, listing what was deleted, when, by whom and by what method;
- keeping migration logs without PHI content where possible.

Northstar has no documented disposal process [Northstar file, PR-15].

### 2.8 Watch item: Bill 148

**[Source]** Bill 148 Sched. 16 amends PHIPA, including the definition of "agent" (Sched. 16 s.2(1)). Sched. 16 s.39 says it "comes into force on a day to be named by order of the Lieutenant Governor in Council". The e-Laws PHIPA consolidation current to 9 Dec 2026 does not include it.

**[Interpretation]** Recheck the agent definition and any new provider duties once Sched. 16 is proclaimed. No change to this memo's analysis is needed today.

---

## 3. CPSO (and CNO for NP-led clinics)

**Texts checked (22 Dec 2026):**
- CPSO *Practice Management Obligations*, first effective 4 Nov 2026: https://www.cpso.on.ca/physicians-physician-assistants/professional-resources/professional-obligations/practice-management
- CPSO *Obligations in Practice: Custody, Transfer, and Storage of Medical Records*: https://www.cpso.on.ca/physicians-physician-assistants/professional-resources/professional-obligations/practice-management/Obligations-custody,-transfer,-and-storage-of-medical-records
- CPSO Dialogue, "Ensuring Records Accessible for Regulatory Processes" (June 2022): https://dialogue.cpso.on.ca/articles/ensuring-records-accessible-for-regulatory-processes
- O. Reg. 114/94, consolidation from 1 Apr 2025 to 9 Dec 2026: https://www.ontario.ca/laws/regulation/940114
- CNO *Documentation*, revised Sept 2025, in effect 1 Feb 2026.
- CNO *Independent Practice* guideline, updated July 2025.

### 3.1 Records management obligations

**[Source]** CPSO's earlier standalone "Medical Records Management" policy is no longer the current document. The Dialogue article from June 2022 refers to it. The current obligations are in Practice Management Obligations, "Managing Medical Records":
- **Item 14:** "Physicians must have a written agreement that establishes custodianship and clear accountabilities regarding medical records, where applicable."
- **Item 15:** access or copies for patients and authorized parties on request, unless a PHIPA s.52 exception applies.
- **Item 16:** transfer copies "no later than 30 days after a request".
- **Item 17:** retention (see 3.3).
- **Item 18:** "Physicians must use EMR systems that comply with the standards set out in PHIPA and the Regulation."
- **Item 19:** EMR providers and regulatory access (see 3.2).
- **Item 20:** documentation must be accurate, complete, legible, understandable, identifiable ("clear who provided the treatment and who made the entry"), timely (encounter date and documentation date), and "organized in a chronological and systematic manner".
- **Item 22:** the record must capture prescriptions, written consents, tests and referrals with reports, declined treatments, operative records, discharge summaries, and clinical communications.
- **Items 23 to 25:** comply with privacy law, and take reasonable steps to protect PHI.

Obligations in Practice, "Storage and information management":
- store records "in a manner that preserves their integrity, confidentiality, and availability";
- where information is archived separately, the record must show what was removed and where it is stored;
- limit access to authorized individuals, with "confidentiality agreements, unique user credentials, audit trails, and formal data-sharing arrangements".

**[Source]** O. Reg. 114/94:
- **s.19(3):** records must be legible and "kept in a systematic manner".
- **s.20:** an electronic system must:
  1. display records;
  2. allow access by patient name and health number;
  3. print promptly;
  4. display and print in chronological order;
  5. keep an audit trail;
  6. use passwords or equivalent protection;
  7. back up automatically and allow recovery.

**[Interpretation]** Northstar's B2B EMR must be able to show a physician client that it meets s.20 and items 18 and 20. That means chronological display and printing, search by name and health number, an audit trail that preserves original content, access control, and tested backup and restore. No evidence of backup-restore testing was found in Northstar's files [Northstar file, CL-06].

### 3.2 Written regulatory-inspection access

**[Source]**
- Practice Management Obligations item 19: "Physicians must only engage with EMR service providers who are willing and able to make medical records accessible, where required, for the purposes of regulatory processes (e.g., CPSO investigations and assessments) and must ensure that EMR service providers are aware of their obligations in this regard (e.g., through written agreements)."
- O. Reg. 114/94 s.21: "A member shall make his or her equipment, books, accounts, reports and records relating to his or her medical practice available at reasonable hours for inspection by a person appointed for the purpose under a statute or regulation."
- CPSO Dialogue (June 2022): the provision builds on existing expectations "to ensure access to their records, even when the records are stored with a third party". It calls written agreements that "reflect the same legal and regulatory requirements that apply to physicians" good practice.
- CNO *Independent Practice* notes that a College assessor may inspect practice premises and records.

**[Interpretation]**
- The B2B agreement should commit Northstar to make each clinic's records, including migrated legacy data, archived PS Suite audit logs and separately archived attachments, available to the physician and to CPSO or another appointed inspector within the time the clinic needs.
- It should also commit Northstar to return records in a usable, exportable format when the contract ends or on termination, including for non-payment. The current CPSO text I read does not itself use the phrase "held hostage". The duty is framed as keeping records accessible for regulatory processes and for patients (items 15, 16 and 19). Counsel should draft the exit and continuity clauses. These are contract terms for NS Legal Desk.
- For NP-led clinics, the same access commitments should be offered, because CNO assessors can inspect records.

### 3.3 Retention

**[Source]**
- O. Reg. 114/94 s.19(1): "A member shall retain the records required by regulation for at least ten years after the date of the last entry in the record, or until ten years after the day on which the patient reached or would have reached the age of eighteen years, or until the member ceases to practise medicine, whichever occurs first, subject to subsection (2)."
- s.19(2): a family or primary care physician who ceases to practise must either transfer records to a member with the same address and telephone number, or notify each patient that records will be destroyed two years after notification and that the patient may obtain them or have them transferred within the two years.
- CPSO item 17: "Adult patients: 10 years from the date of the last entry in the record." "Patients who are children: 10 years after the day on which the patient reached or would have reached 18 years of age."
- CNO *Independent Practice*: "prudent to retain" records for at least 10 years after the nurse-client relationship ends, or 10 years after the client's 18th birthday if a minor.

**[Interpretation]**
- The CPSO item 17 wording leaves out the regulation's "ceases to practise" limb, which is subject to s.19(2). The regulatory text governs.
- For migration, last-entry dates, patient dates of birth and authorship dates must be preserved so each clinic can calculate retention. Migrated records of inactive or deceased patients still count.
- Legacy PS Suite audit logs should be kept for the same period as the records they describe.
- Disposal of staging copies (2.7) is different from disposal of records at the end of retention.

### 3.4 Record integrity during conversion

**[Source]**
- PHIPA s.11(1): reasonable steps to keep PHI accurate, complete and up-to-date.
- CPSO item 20: records must be accurate, complete, legible, identifiable and chronological.
- O. Reg. 114/94 s.20 para 5: the audit trail preserves original content.
- OntarioMD Data Migration Requirements:
  - DP02.01: data goes into discrete fields. Unmapped data "MUST be grouped together and accessible within the EMR module/screen that corresponds to the data category", and "[i]mporting unmapped data into the Notes field is not an acceptable solution".
  - DP02.04 and DP02.05: an Import Event Log, and an Import Error Log listing each record that failed.
- OntarioMD Business View s.8: the audit log "needs to be included in the EMR migration".
- OntarioMD *EMR and Data Migration* guide (2015): keep "a readable (or read-only) copy of your old EMR data, until you are satisfied that the new EMR is operating properly and that all patient data has been migrated". Validation includes practice staff reviewing the data and signing off.

**[Interpretation]** A conversion standard for Northstar should require:
- preserving original clinical content, encounter and documentation dates, authorship, amendments and the original-content history;
- carrying over attachments (PDFs, scans, images), lab results, and consult and referral reports, with DICOM or large imaging handled explicitly;
- preserving consent records, alerts and special needs;
- keeping unmappable fields accessible in the matching category, not dumped into notes;
- reconciliation of patient counts and per-category counts against the PS Suite export event log, with sampling by clinic staff;
- an import error log and a written record of unmappable fields, agreed with the clinic;
- migrated legacy data shown as read-only historical entries, with original authorship;
- PS Suite kept available read-only, or a verified archive kept, until the clinic signs off in writing;
- migration testing on synthetic or de-identified data only, unless the clinic authorises use of its PHI for migration. Using production PHI in development or testing is an open register gap (PR-24).

---

## 4. OntarioMD and the CDS / Data Migration 5.2 exports

**Texts checked (22 Dec 2026):**
- OntarioMD EMR Specifications Library: https://www.ontariomd.ca/emr-certification/library/specifications
- EMR Certification Overview: https://www.ontariomd.ca/emr-certification/emr-certification
- EMR Validation Overview: https://www.ontariomd.ca/emr-certification/emr-validation/overview
- EMR Core Data Set Standard (CDS-S) 5.2 Final package (Requirements v1.1, 5 Nov 2021; Business View v2.3)
- EMR Data Migration 5.2 Final package (Requirements v1.1 and Business View v1.1, 25 Jan 2021; Implementation Guide v1.1; schema)
- Privacy and Security 2.1 Final (4 Oct 2024)

### 4.1 What the specifications are

**[Source]**
- The library lists CDS-S **5.2 Final** and EMR Data Migration **5.2 Final**. It also lists Privacy and Security 2.2 as "DFU". The zip for 2.2 on the library page is labelled "DFC", dated 17 Sep 2026.
- The certification overview's current Ontario release, **PCON-2024-02**, lists CDS-S 5.1, Data Migration 5.1 and Privacy and Security 2.1.
- The CDS-S Requirements define logical data elements an EMR must store and display (CDS01.01 to CDS01.05).
- The Data Migration Requirements define export XML (DP01.01: UTF-8 XML validating against the schema), folder and file naming by physician and patient (DP01.11), a ReadMe, an Export Event Log, audit-log access after migration (DP01.12), import rules (DP02.x), and security of exports (DP01.08).
- Business View s.3 to s.4: the specification covers "some of the necessary and sufficient patient information" and not every data category. Billing, audit logs, forms, templates, tasks and similar items are listed as categories outside the core set.

**[Interpretation]**
- The brief refers to "CDS 5.2 XML exports". In OntarioMD's current library, the XML export and import format is the **EMR Data Migration 5.2** schema, which builds on the CDS-S data elements. Northstar's importer should be built and tested against the 5.2 schema, and it should also accept 5.1 exports, since certified EMRs were validated against 5.1 under PCON-2024-02.
- Whether PS Suite exports in 5.1 or 5.2 format is not confirmed.

### 4.2 Can a non-certified EMR legally receive these exports?

**(a) Statutory and regulatory legality [Interpretation].**
- No provision of PHIPA, O. Reg. 329/04, O. Reg. 114/94 or the CPSO obligations I read requires the receiving system to be OntarioMD-certified.
- CPSO item 18 requires an EMR that "compl[ies] with the standards set out in PHIPA and the Regulation". Item 19 requires a provider willing and able to give regulatory access.
- A clinic may move its records to Northstar if Northstar, acting as the clinic's agent or ESP, meets those safeguards and the agreement covers them.
- The physician remains responsible as HIC.

**(b) OntarioMD program and ecosystem implications [Source].**
- "EMR Offerings must be certified in order to subscribe to provincial EHR products and services, for example, in Ontario OLIS, HRM, and future EHR solutions and services as they become available."
- Validation overview: "EMR offerings must be Certified by OntarioMD to be eligible for access to provincial EHR Products and Services."
- Certification is a 5-stage process ending in a signed EMR Vendor Certification Agreement.
- Published Ontario fee: **$27,500 plus tax**, paid as Stage 1 $2,500, Stage 3 $15,000 and Stage 4 $10,000.
- Competitor Watch (16 Dec 2026) recorded that PS Suite's integrated products include OLIS, HRM, DHDR, ClinicalConnect and OTN eConsult.

**[Interpretation]**
- A clinic moving from PS Suite to a non-certified Northstar EMR would lose EMR-integrated feeds, mainly HRM delivery of hospital reports into the EMR, and OLIS and DHDR queries inside the EMR.
- Clinicians may still be able to use web viewers such as ConnectingOntario ClinicalViewer or ClinicalConnect, or other Ontario Health channels, subject to Ontario Health's own registration rules. Whether a non-EMR can register for OLIS or DHDR FHIR APIs is not published (Competitor Watch, 16 Dec 2026).
- OHIP billing integration is a separate commercial point. If Northstar's billing is not live, migrated billing history needs a plan.
- These losses must be disclosed to clinics in writing before they sign. Kevin's 22 Dec note already says not to claim certification or OLIS/HRM access before they are live.

**(c) Contractual and technical aspects.**
- **[Source]** The Data Migration specification is published by OntarioMD, and certified exporting vendors must support user-generated exports (DP01.02 to DP01.05: "EMR users MUST be able to generate the XML files without an EMR vendor attending the process").
- **[Source]** Business View s.11 tells physicians to "Review EMR vendor agreements to understand costs and responsibilities".
- **[Interpretation]**
  - Some PS Suite content may not be fully captured in the standard XML: proprietary fields, attachments stored outside the chart, audit logs, billing, scheduling and templates. Plan for a supplementary export or database copy, as OntarioMD expects from the exporting vendor.
  - TELUS Health's contract terms, export fees, format support, timelines and any IP or use restrictions on exported data were **not reviewed**. Route them to NS Legal Desk. The clinic, not Northstar, is TELUS's customer, so the clinic should make the export request.

### 4.3 Legacy audit logs

**[Source]** DP01.12: "EMR vendors MUST provide a product or service that physicians can use to access audit information following a migration." Options include keeping the legacy EMR available, a hosted legacy service, or human-readable audit log files with a key to interpret codes.

**[Interpretation]** Northstar should agree with each clinic how PS Suite audit history will stay accessible, either imported as read-only history or archived in readable form, and record where it is stored, as CPSO's separate-archive note expects.

### 4.4 Certification path if Northstar pursues it later

**[Source]**
- Five stages: application, application assessment, validation of foundation and functional categories, validation of EHR connectivity and tools, and reference site assessment. Then a signed certification agreement.
- Certified vendors must keep meeting the mandatory specifications and the certification agreement.
- Privacy and Security 2.1 requires a credentialed PIA, an independent TRA, and a security controls audit (ISO 27001, HITRUST r2 or SOC 2 Type II).

**[Interpretation]**
- Certification is realistic only after the B2B EMR is a working product with reference clinics.
- It would need a signed PIA and TRA, an independent TRA, and probably a SOC 2 or ISO 27001 audit, none of which Northstar has today.
- OntarioMD publishes fees but not timelines.
- The provincewide Primary Care Medical Record procurement (launched 15 Jul 2026) may change which integrations matter. Award status was not checked for this memo.

---

## 5. Patient consent and notice

### 5.1 Scenario A: switching EMR vendors, same custodian

**[Source]**
- PHIPA s.29: a HIC may collect, use or disclose PHI with consent, or where PHIPA permits or requires it.
- s.37(1)(a): a HIC may use PHI "for the purpose for which the information was collected or created and for all the functions reasonably necessary for carrying out that purpose".
- s.37(2): the HIC may provide that information to an agent to use for that purpose.
- s.17: the HIC is responsible for its agents.
- O. Reg. 329/04 s.6(4): use of a compliant non-agent electronic service provider is not a disclosure.
- s.16(1): the HIC's written public statement describes its information practices.
- CPSO Obligations in Practice, "Transferring copies of medical records": "Patient consent is required whenever a physician transfers a copy of the patient's medical record." This sits in the section on transferring copies, for example to another provider at the patient's request.

**[Interpretation]**
- Where the same clinic or physician remains the HIC and only changes the system or vendor that stores and processes its records, placing the records with Northstar as agent or ESP is part of the HIC's own handling of records. It is not a transfer to a new custodian.
- Fresh patient consent is therefore not required by PHIPA, provided Northstar acts only for the clinic's purposes and within the agreement.
- The clinic should:
  - check that its public statement of information practices (s.16(1)) remains accurate, and update it if it names service providers;
  - have the ESP/agent agreement and safeguards in place before any export;
  - record the vendor change.
- How the CPSO consent sentence on transferring copies applies to a vendor change is an interpretation question. Route it to NS Legal Desk if a clinic asks.
- Whether Northstar's own privacy statement needs a B2B section is a Northstar documentation point.

### 5.2 Scenario B: custody changes

**[Source]**
- **PHIPA s.42(1):** a HIC may disclose PHI to a *potential* successor to assess its operations, if the potential successor first agrees to keep it confidential and secure and not keep it longer than needed.
- **PHIPA s.42(2):** a HIC "may transfer records of personal health information about an individual to the custodian's successor if the custodian makes reasonable efforts to give notice to the individual before transferring the records or, if that is not reasonably possible, as soon as possible after transferring the records."
- **CPSO Practice Management Obligations:**
  - item 10: notice of planned practice closures "as early as possible but at least three months before the planned closure";
  - item 11.3: ensure patients have continued access to their records;
  - item 14: written custodianship agreement.
- **O. Reg. 114/94 s.19(2):** transfer or notice rules when a family or primary care physician ceases to practise.
- **CNO *Independent Practice*:** a HIC needs "a process for managing client health records if you stop practicing".
- **IPC:** *Avoiding Abandoned Health Records: Guidance for Health Information Custodians Changing Practice* (26 Feb 2019). The PDF could not be retrieved on 22 Dec 2026, so its detailed recommendations are not quoted here.
- **OntarioMD Business View s.9:** where records contain entries by several physicians, or custody was never formally transferred, physicians should review CPSO policy and PHIPA and their data-sharing agreements.

**[Interpretation]**
- Examples of Scenario B:
  - a clinic is sold;
  - a physician retires and passes records to a successor;
  - patients move to a new custodian, including Northstar's own HIC clinic.
- In these cases, the records move to a **new HIC**. s.42(2) allows transfer to a successor with reasonable efforts to notify patients, before the transfer or as soon as possible after.
- Due diligence access before a sale needs the s.42(1) confidentiality agreement.
- CPSO's three-month notice applies to planned closures.
- Transfers outside s.42, or where it is unclear whether the recipient is a "successor", may need another authority or consent. That is a legal interpretation question for NS Legal Desk.
- Northstar should not take custody of clinic records itself unless that is an intended and documented change. In the B2B model, Northstar should stay agent or ESP, and a clinic-to-clinic or clinic-to-successor transfer should be documented between the HICs.

---

## 6. Pre-launch compliance checklist (before the first migrating clinic)

Status reflects Northstar's compliance files as read on 22 Dec 2026. "Unknown" means no evidence either way was found. Items are in suggested order within each workstream.

### 6.1 Legal and contractual

| # | Deliverable | Regulatory basis | Owner | Northstar status |
|---|---|---|---|---|
| L1 | Written PHIPA role decision for the B2B model: Northstar as agent or non-agent ESP of each clinic HIC; HINP assessment for the multi-clinic design | PHIPA s.2, s.10(4), s.17; O. Reg. 329/04 s.6(1) to (3) | Legal Desk, counsel, Northstar | Gap. PR-01 is open, and the 25 Nov 2026 memo covers only the single-custodian model. |
| L2 | B2B services agreement and PHIPA schedule with each clinic: permitted purposes; no secondary use; safeguards; staff confidentiality; breach notice to the clinic; audit-log access; regulatory-inspection access; return and export on exit; sub-processors; Canadian residency; disposal | PHIPA s.12(1), s.13(1), s.17; O. Reg. 329/04 s.6(1); CPSO items 18 and 19 | Legal Desk, counsel | Gap. No B2B agreement found. |
| L3 | Sub-processor list and agreements for the B2B stack (Azure, and any AI, email, SMS or support tools touching clinic PHI), with PHIPA terms | O. Reg. 329/04 s.6(1) para 3, s.6(3) para 6 | Northstar, Legal Desk | Gap. PR-12 and PR-26. |
| L4 | TELUS PS Suite contract review for each clinic: export rights, format, fees, timelines, legacy read-only access and cost, deletion statement | Contract terms | Clinic HIC, Legal Desk | Unknown. Not reviewed. |
| L5 | Custodianship agreement within group clinics, and successor-transfer documentation where custody changes | CPSO item 14; PHIPA s.42 | Clinic HIC, Legal Desk | Unknown. Clinic-side. |
| L6 | Exit and continuity terms so records stay accessible to the clinic and CPSO, including during fee disputes | CPSO item 19; O. Reg. 114/94 s.21 | Legal Desk, counsel | Gap |

### 6.2 Privacy and PHIPA governance

| # | Deliverable | Regulatory basis | Owner | Northstar status |
|---|---|---|---|---|
| P1 | Signed PIA for the B2B platform, including multi-tenancy | PHIPA s.12(1); OntarioMD PS03.02 (benchmark) | Northstar privacy officer | Gap. PIA v1.1 unsigned and scoped to Northstar's own clinic (PR-17, PR-25). |
| P2 | PIA/TRA addendum for the migration pipeline (receipt, staging, transform, import, reconciliation, disposal) | PHIPA s.12(1), s.13(1) | Northstar privacy officer | Gap |
| P3 | Signed TRA for the B2B platform and migration pipeline, preferably independent | PHIPA s.12(1); OntarioMD PS04.01 (benchmark) | Northstar | Gap. TRA v2.0 unsigned. |
| P4 | Written privacy officer designation, and a contact route for clinic HICs | PHIPA s.15 | Northstar | Partly met. PR-02. |
| P5 | Breach response annex for B2B and migration incidents: notice to clinic HIC, log preservation, support for patient and IPC notices and annual statistics | PHIPA s.12(2) to (3), s.17(4)(b); O. Reg. 329/04 s.6.3, s.6.4 | Northstar | Partly met. Draft plan, no breach log (PR-06, PR-07). |
| P6 | Written rule that clinic PHI is not used for development, testing, demos, analytics or AI training; migration tests use synthetic data | PHIPA s.17(2); O. Reg. 329/04 s.6(1) paras 1 and 2 | Northstar | Gap. PR-24. |
| P7 | Staff confidentiality undertakings and privacy training for anyone handling migration files, including access from outside Canada | O. Reg. 329/04 s.6(1) para 3; IPC unauthorized-access guidance | Northstar | Unknown. GV-03 (offshore owner access) is open. |
| P8 | Template for the clinic's s.16(1) statement update, and patient notice templates for Scenario B | PHIPA s.16(1), s.42(2) | Clinic HIC, Northstar | Unknown |

### 6.3 Security, technical and migration pipeline

| # | Deliverable | Regulatory basis | Owner | Northstar status |
|---|---|---|---|---|
| S1 | Tenant-isolation design: separate each client clinic from other clinics and from Northstar's own HIC data, with tenant-scoped access control and tests | PHIPA s.12(1); role separation (2.1) | Northstar (Steven to decide hosting architecture) | Unknown. Kevin proposed a shared Azure stack on 22 Dec. |
| S2 | Encryption evidence: TLS 1.2+ in transit, AES-256 at rest for databases, staging and backups, managed keys, per-clinic staging keys | PHIPA s.12(1); IPC Fact Sheet #16; OntarioMD PS01.12, DP01.08 | Northstar | Partly met. Claimed in the PIA, not verified (PR-05). |
| S3 | Secure transfer channel for export receipt (no unencrypted email or removable media without encryption), with chain-of-custody record | PHIPA s.13(1); DP01.08 | Northstar, clinic | Unknown |
| S4 | Audit logging across the platform and pipeline: views, changes, exports, imports, downloads and deletions, with user, time, tenant and job; tamper-resistant; time-synchronised; reviewable by the clinic | O. Reg. 114/94 s.20 para 5; IPC logging guidance; OntarioMD PS02.01 to PS02.08 | Northstar | Partly met. audit_logger.py exists, scope unconfirmed (CL-06). |
| S5 | Log monitoring procedure: ongoing, targeted and random proactive reviews, with a named reviewer | IPC unauthorized-access guidance | Northstar, clinic | Unknown |
| S6 | Access control: named accounts, least privilege for migration staff, time-limited migration access removed after sign-off | PHIPA s.12(1); O. Reg. 114/94 s.20 para 6 | Northstar | Unknown. MFA is optional by accepted decision, so it is not flagged here. |
| S7 | Backup and restore test, including migrated data and archived legacy logs | O. Reg. 114/94 s.20 para 7 | Northstar | Unknown. CL-06 fix lists a restore test. |
| S8 | Data residency confirmation: all B2B and staging data, backups and support access in Canada, or disclosed and agreed | PHIPA s.12(1); contract | Northstar | Partly met. Azure Canada for core hosting. Hyperstack agreement missing (PR-26). |

### 6.4 Clinical record integrity and validation

| # | Deliverable | Regulatory basis | Owner | Northstar status |
|---|---|---|---|---|
| C1 | Importer for EMR Data Migration 5.2 XML (and 5.1), validated against the schema, including binary attachments and separately referenced files | OntarioMD Data Migration 5.2 | Northstar | Unknown |
| C2 | Mapping specification: every PS Suite category to a Northstar field, with unmappable fields kept in the matching category, not dumped in notes | DP02.01; CPSO item 20 | Northstar | Unknown |
| C3 | Preservation of dates, authorship, amendments, original content, consent records and alerts; legacy entries marked as migrated and read-only | CPSO item 20; O. Reg. 114/94 s.20 para 5; PHIPA s.11(1) | Northstar | Unknown |
| C4 | Reconciliation: patient counts and per-category counts against the export event log; import event and error logs; sampling by clinic staff; written list of issues | DP01.07, DP02.04, DP02.05; PHIPA s.11(1) | Northstar, clinic | Unknown |
| C5 | Legacy PS Suite audit log access plan agreed with the clinic | DP01.12; CPSO archive note | Clinic, Northstar, TELUS | Unknown |
| C6 | Read-only PS Suite access or verified archive kept until written clinic sign-off | OntarioMD migration guide; PHIPA s.11(1) | Clinic HIC | Unknown |
| C7 | Retention metadata preserved (last-entry dates, dates of birth) and retention schedule per clinic | O. Reg. 114/94 s.19; CPSO item 17 | Northstar, clinic | Partly met. Draft retention policy (PR-15). |
| C8 | Records display and print features required of physicians' electronic systems | O. Reg. 114/94 s.20 paras 1 to 4 | Northstar | Unknown |

### 6.5 OntarioMD and integration disclosure to clinics

| # | Deliverable | Regulatory basis | Owner | Northstar status |
|---|---|---|---|---|
| O1 | Written disclosure that Northstar is not OntarioMD-certified, and what the clinic loses from PS Suite (HRM, OLIS, DHDR integration), with alternatives | OntarioMD certification overview; accuracy to clinics | Northstar | Gap. No disclosure document found. |
| O2 | Plan for lab and hospital report intake without EMR integration (viewers, fax or other channels) | CPSO item 22 (reports in the record) | Northstar, clinic | Unknown |
| O3 | OHIP billing continuity plan, including migrated billing history | Commercial; CPSO records | Northstar | Unknown. Billing not live per Kevin's 22 Dec JD note. |
| O4 | Decision on pursuing OntarioMD certification, with cost ($27,500 plus tax published) and prerequisites (PIA, independent TRA, security audit) | OntarioMD certification overview; PS 2.1 | Steven via NS CEO | Not started |

### 6.6 Go-live and post-migration disposal

| # | Deliverable | Regulatory basis | Owner | Northstar status |
|---|---|---|---|---|
| G1 | Pilot or dry-run migration using synthetic or de-identified data, then a limited clinic pilot with reconciliation | PHIPA s.11(1), s.12(1) | Northstar, clinic | Unknown |
| G2 | Written clinic sign-off on reconciliation before cut-over and before any disposal | PHIPA s.11(1); OntarioMD guide | Clinic HIC | Unknown |
| G3 | Staging disposal procedure: inventory, deletion after sign-off, backup and soft-delete expiry, cryptographic erase where used, destruction record to the clinic | PHIPA s.13(1); IPC disposal guidance; NIST SP 800-88 Rev. 1 | Northstar | Gap. PR-15. |
| G4 | Request TELUS's written statement that remaining PHI was deleted, if the clinic wants it | OntarioMD Business View s.5 | Clinic HIC | Unknown |
| G5 | Post-migration audit-log review of migration accounts and access | IPC logging guidance | Northstar, clinic | Unknown |
| G6 | Breach tabletop covering a migration incident | PHIPA s.12(2) to (3) | Northstar | Gap. PR-06. |

---

## 7. Questions and handoffs for NS Legal Desk

1. **Role:** For the B2B model, should Northstar contract as each clinic's **agent** (PHIPA s.17) or as a **non-agent ESP** (O. Reg. 329/04 s.6(1))? What follows for liability, breach notice and permitted use?
2. **HINP:** Would any planned B2B feature, such as referrals between client clinics, shared records, or flows between client clinics and Northstar's own HIC clinic, make Northstar a HINP under O. Reg. 329/04 s.6(2)?
3. **B2B agreement:** Draft the services agreement and PHIPA schedule (L2, L6), including regulatory-inspection access, exit and return of records, breach notice times, sub-processors, audit rights and disposal.
4. **TELUS PS Suite terms:** Review the clinic-side contract for export rights, fees, format, timelines, legacy access and deletion. Northstar should not contact TELUS.
5. **Consent on vendor change:** Confirm that no patient consent is needed when the HIC stays the same, and how the CPSO sentence "Patient consent is required whenever a physician transfers a copy of the patient's medical record" applies, if at all.
6. **Successor transfers:** When does a clinic sale, physician retirement or move of patients to Northstar's own clinic count as a transfer to a "successor" under s.42(2)? What notice is enough, and is consent needed outside s.42?
7. **Group practices:** Who is the HIC in a multi-physician clinic, and whose authorisation is needed to export the whole clinic's records (OntarioMD Business View s.9)?
8. **Bill 148:** Once Sched. 16 is proclaimed, does the amended "agent" definition or any new duty change items 1 to 3?

---

## 8. Proposed register additions (UNAPPLIED; for a future authorised edit pass)

Register edits are on hold until NS CEO or Steven authorises an edit pass. These rows are proposals only.

| Proposed ID | Obligation | Source | Applies | Status | Priority |
|---|---|---|---|---|---|
| PR-54 | B2B model: document Northstar's role (agent or ESP) for each clinic HIC, and keep client-clinic PHI separate from Northstar's own HIC records | PHIPA s.2, s.10(4), s.17; O. Reg. 329/04 s.6(1) | Yes, if B2B launches | Gap | P1 |
| PR-55 | Reassess HINP status for the multi-clinic B2B design before launch | O. Reg. 329/04 s.6(2) to (3) | Conditional | Gap | P1 |
| PR-56 | Signed B2B PIA and TRA plus a migration-pipeline addendum, shareable with clinic HICs | PHIPA s.12(1); OntarioMD PS 2.1 PS03, PS04 | Yes, if B2B launches | Gap | P1 |
| PR-57 | Tenant isolation between client clinics and Northstar's own clinic, with tests | PHIPA s.12(1) | Yes, if shared stack | Unknown | P1 |
| PR-58 | Migration pipeline controls: encrypted transfer and staging, chain of custody, pipeline audit logs | PHIPA s.12(1), s.13(1); DP01.08 | Yes, for migrations | Unknown | P1 |
| PR-59 | Staging disposal procedure with clinic sign-off and destruction record | PHIPA s.13(1); IPC disposal guidance | Yes, for migrations | Gap | P2 |
| PR-60 | B2B breach annex: prompt notice to the clinic HIC, support for patient and IPC notices | PHIPA s.17(4)(b); O. Reg. 329/04 s.6.3 to 6.4 | Yes, if B2B launches | Gap | P1 |
| CL-25 | B2B EMR meets physicians' electronic-record system requirements, including audit trail preserving original content, backup and recovery, and chronological display and print | O. Reg. 114/94 s.20; CPSO Practice Management Obligations items 18 and 20 | Yes, for physician clients | Unknown | P1 |
| CL-26 | Contract commitment to regulatory-inspection access and continued access on exit | CPSO item 19; O. Reg. 114/94 s.21 | Yes, for physician clients | Gap | P1 |
| CL-27 | Conversion integrity: reconciliation, unmapped-field handling, legacy audit logs, read-only legacy access until sign-off | CPSO item 20; PHIPA s.11(1); OntarioMD Data Migration 5.2 | Yes, for migrations | Unknown | P1 |
| CL-28 | Preserve retention metadata and apply retention periods to migrated and legacy records | O. Reg. 114/94 s.19; CPSO item 17 | Yes | Partly met | P2 |
| GV-19 | Written disclosure to clinics that Northstar is not OntarioMD-certified, and the integration impact | OntarioMD certification overview | Yes, for clinic sales | Gap | P2 |
| GV-20 | OntarioMD certification decision and prerequisites | OntarioMD certification overview; PS 2.1 | Optional | Not started | P3 |
| PR-61 | Watch: Bill 148 Sched. 16 (PHIPA amendments, including "agent"), in force on proclamation | S.O. 2026, c. 15, Sched. 16 s.39 | Watch | Watch | P3 |

Deadline note (not entered in deadlines.csv, which is on hold under NS CEO's 19 Nov rule): the annual IPC breach statistics report is due **1 March** each year (O. Reg. 329/04 s.6.4). Clinic HICs file it, and Northstar must give them incident counts.

---

## 9. Sources (checked 22 Dec 2026, Perth time)

1. PHIPA, S.O. 2004, c. 3, Sched. A (consolidation 1 Jan 2026 to 9 Dec 2026): https://www.ontario.ca/laws/statute/04p03. Sections 2, 3(1), 10(3) to (4), 10.1 (not in force), 11(1), 12, 13, 15, 16, 17, 18, 29, 37, 42.
2. O. Reg. 329/04 (consolidation 31 Oct 2026 to 9 Dec 2026): https://www.ontario.ca/laws/regulation/040329. Sections 6(1) to (4), 6.3, 6.4. Sections 6.1, 6.2 and 6.2.1 are revoked.
3. O. Reg. 114/94 under the Medicine Act, 1991 (consolidation 1 Apr 2025 to 9 Dec 2026): https://www.ontario.ca/laws/regulation/940114. Sections 19, 20 and 21.
4. Bill 148, S.O. 2026, c. 15 (Royal Assent 10 Dec 2026), Sched. 16: https://www.ontario.ca/laws/statute/s26015
5. CPSO Practice Management Obligations (first effective 4 Nov 2026): https://www.cpso.on.ca/physicians-physician-assistants/professional-resources/professional-obligations/practice-management
6. CPSO Obligations in Practice: Custody, Transfer, and Storage of Medical Records: https://www.cpso.on.ca/physicians-physician-assistants/professional-resources/professional-obligations/practice-management/Obligations-custody,-transfer,-and-storage-of-medical-records
7. CPSO Dialogue, Ensuring Records Accessible for Regulatory Processes (June 2022): https://dialogue.cpso.on.ca/articles/ensuring-records-accessible-for-regulatory-processes
8. CNO Documentation (revised Sept 2025, in effect 1 Feb 2026); CNO Independent Practice (updated July 2025): https://www.cno.org/Assets/CNO/Documents/Standard-and-Learning/Practice-Standards/41011_fsindepprac.pdf
9. OntarioMD EMR Specifications Library: https://www.ontariomd.ca/emr-certification/library/specifications
10. OntarioMD EMR Certification Overview: https://www.ontariomd.ca/emr-certification/emr-certification
11. OntarioMD EMR Validation Overview: https://www.ontariomd.ca/emr-certification/emr-validation/overview
12. OntarioMD EMR Data Migration 5.2 Final (Requirements v1.1; Business View v1.1; Implementation Guide v1.1); EMR CDS-S 5.2 Final; Privacy and Security 2.1 Final (4 Oct 2024). Downloaded from the library on 22 Dec 2026.
13. OntarioMD EMR and Data Migration guide (2015): https://www.ontariomd.ca/emrcertification/emr%20data%20migration%20guide.pdf
14. IPC Fact Sheet #16, Health-Care Requirement for Strong Encryption (July 2010, rev. Nov 2010): https://www.ipc.on.ca/en/resources-and-decisions/fact-sheet-16-health-care-requirement-strong-encryption
15. IPC, Disposing of Your Electronic Media (6 Mar 2018): https://www.ipc.on.ca/en/resources-and-decisions/disposing-your-electronic-media
16. IPC, Unauthorized access: https://www.ipc.on.ca/en/health-organizations/unauthorized-access
17. IPC, Detecting and Deterring Unauthorized Access to Personal Health Information: https://www.ipc.on.ca/sites/default/files/legacy/Resources/Detect_Deter.pdf
18. IPC case of note, PHIPA Decision 353 (published 16 Dec 2026): https://www.ipc.on.ca/en/cases-of-note/doctor-hit-over-56000-penalty-unauthorized-access-and-inappropriate-billing
19. IPC, Avoiding Abandoned Health Records (26 Feb 2019), landing page only: https://www.ipc.on.ca/en/resources-and-decisions/avoiding-abandoned-health-records-guidance-health-information-custodians-changing-practice
20. NIST SP 800-88 Rev. 1: https://csrc.nist.gov/pubs/sp/800/88/r1/final
21. Northstar files: compliance/register.csv and register.md; compliance/gap-plan.md; compliance/pending-proposals.md; compliance/_evidence/phipa-custodian-2026-11-28/; intel/ontariomd-integration-options-2026-12-16.md; inbox/read/2026-12-22-email.md.

**Limits:**
- TELUS Health PS Suite contract terms and export process were not reviewed.
- The IPC abandoned-records PDF could not be retrieved.
- CanLII and case law were not reviewed.
- No technical review of Northstar's B2B architecture was done, because none is documented in the compliance files.

*General regulatory guidance, not legal advice. Ontario health privacy counsel should review sections 2, 5 and 7. A privacy officer should review sections 2.3 to 2.7 and 6.2. Counsel or a regulatory consultant should review the OntarioMD points in section 4 before commercial reliance.*
