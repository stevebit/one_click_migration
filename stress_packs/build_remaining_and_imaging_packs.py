#!/usr/bin/env python3
"""Generate synthetic stress packs for Avaros, TELUS CHR, Bulk PDF, and Imaging Attachments.

Strictly synthetic data (zero real PHI). All outputs live inside untracked stress_packs/.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import random
import shutil
import zipfile
from pathlib import Path

from lxml import etree
from PIL import Image, ImageDraw
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

HERE = Path(__file__).resolve().parent
CDS = "cds"
DT = "cds_dt"
ZIP_DATE = (2026, 12, 22, 10, 0, 0)

FIRST_NAMES = [
    "Amina", "Liam", "Priya", "Noah", "Chloe", "Mateo", "Hana", "Ethan",
    "Zara", "Owen", "Nadia", "Lucas", "Maya", "Caleb", "Sora", "Daniel",
    "Tessa", "Samir", "Claire", "Isaac", "Leila", "Henry", "Elena", "Julian",
    "Farah", "Gabriel", "Anika", "Miles", "Renee", "Victor", "Kira", "Devon",
]
LAST_NAMES = [
    "Patel", "Tremblay", "Okafor", "Chen", "MacLeod", "Grewal", "Bouchard", "Singh",
    "Morales", "Kowalski", "Haddad", "Nguyen", "Campbell", "Rossi", "Park", "Alvarez",
    "Benoit", "Sato", "Mercer", "Khoury", "Desai", "Lavoie", "Bauer", "Osei",
    "Vargas", "Sullivan", "Choudhury", "Keller", "Nadeau", "Farooq", "Boyle", "Tavares",
]
CITIES = [
    ("Toronto", "M5V2T6"), ("Ottawa", "K1P5G4"), ("Mississauga", "L5B3C2"),
    ("Hamilton", "L8P1A1"), ("London", "N6A3K7"), ("Kingston", "K7L2X8"),
    ("Kitchener", "N2G1H6"), ("Barrie", "L4M3B1"),
]
PROVIDERS = [
    ("Amrita", "Grewal", "612345"),
    ("Luc", "Tremblay", "623456"),
    ("Hannah", "Okafor", "634567"),
]


def _luhn_ok(num: str) -> bool:
    tot = 0
    for i, ch in enumerate(reversed(num)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        tot += d
    return tot % 10 == 0


def make_hin(rng: random.Random) -> str:
    base = str(rng.randint(1, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(8))
    for d in range(10):
        if _luhn_ok(base + str(d)):
            return base + str(d)
    raise RuntimeError("luhn failed")


def zip_write(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    zi = zipfile.ZipInfo(arcname, date_time=ZIP_DATE)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    zf.writestr(zi, data)


def make_pdf(title: str, lines: list[str]) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter, invariant=1)
    c.setTitle(title)
    c.setFont("Helvetica-Bold", 13)
    c.drawString(50, 745, title)
    c.setFont("Helvetica", 10)
    y = 715
    for ln in lines:
        c.drawString(50, y, ln[:100])
        y -= 15
        if y < 60:
            c.showPage()
            c.setFont("Helvetica", 10)
            y = 745
    c.showPage()
    c.save()
    return buf.getvalue()


def make_radiology_jpeg(label: str) -> bytes:
    img = Image.new("RGB", (320, 240), color=(18, 22, 28))
    draw = ImageDraw.Draw(img)
    draw.rectangle([30, 30, 290, 210], outline=(180, 195, 210), width=2)
    draw.ellipse([95, 55, 225, 185], outline=(220, 220, 220), width=3)
    draw.text((40, 12), f"SYNTHETIC {label}", fill=(235, 235, 235))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85)
    return buf.getvalue()


def make_radiology_png(label: str) -> bytes:
    img = Image.new("RGB", (300, 220), color=(24, 30, 42))
    draw = ImageDraw.Draw(img)
    draw.polygon([(150, 30), (260, 190), (40, 190)], outline=(190, 215, 240))
    draw.text((35, 10), f"SYNTHETIC {label}", fill=(240, 240, 240))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def make_multipage_tiff(pages: int = 2, medical_16bit: bool = False) -> bytes:
    buf = io.BytesIO()
    if medical_16bit:
        im = Image.new("I;16", (256, 256), color=28000)
        im.save(buf, format="TIFF")
        return buf.getvalue()
    frames = []
    for i in range(pages):
        im = Image.new("RGB", (320, 240), color=(235 - i * 15, 240, 245))
        draw = ImageDraw.Draw(im)
        draw.rectangle([20, 20, 300, 220], outline=(40, 60, 90), width=2)
        draw.text((35, 40), f"SYNTHETIC SCANNED IMAGING PAGE {i + 1}", fill=(20, 20, 20))
        frames.append(im)
    frames[0].save(buf, format="TIFF", save_all=True, append_images=frames[1:])
    return buf.getvalue()


def make_synthetic_dicom(study_uid: str) -> bytes:
    """Synthetic DICOM Part 10 binary (128-byte preamble + 'DICM' magic + minimal meta tags)."""
    meta = f"SYNTHETIC_DICOM_STUDY:{study_uid}".encode("ascii")
    return (b"\x00" * 128) + b"DICM" + b"\x02\x00\x00\x00UL\x04\x00" + meta


def _sub(parent, tag: str, text: str | None = None, ns: str = CDS):
    el = etree.SubElement(parent, f"{{{ns}}}{tag}")
    if text is not None:
        el.text = text
    return el


def _base_patient_record(
    *,
    prefix: str,
    vid: str,
    first: str,
    last: str,
    dob: str,
    gender: str,
    hin: str | None,
    email: str | None,
    city: str,
    postal: str,
    phone: str,
):
    root = etree.Element(f"{{{CDS}}}OmdCds", nsmap={None: CDS, prefix: DT})
    root.set("version", "5.2")
    pr = _sub(root, "PatientRecord")
    demo = _sub(pr, "Demographics")
    _sub(demo, "UniqueVendorIdSequence", vid)
    names = _sub(demo, "Names")
    legal = _sub(names, "LegalName", ns=DT)
    legal.set("namePurpose", "L")
    fn = _sub(legal, "FirstName", ns=DT)
    _sub(fn, "Part", first, ns=DT)
    _sub(fn, "PartType", "GIV", ns=DT)
    ln = _sub(legal, "LastName", ns=DT)
    _sub(ln, "Part", last, ns=DT)
    _sub(ln, "PartType", "FAMC", ns=DT)
    _sub(demo, "DateOfBirth", dob)
    _sub(demo, "Gender", gender)
    if hin:
        hc = _sub(demo, "HealthCard")
        _sub(hc, "Number", hin, ns=DT)
        _sub(hc, "Version", "AB", ns=DT)
        _sub(hc, "ProvinceCode", "CA-ON", ns=DT)
    if email:
        _sub(demo, "Email", email)
    ph = _sub(demo, "PhoneNumber")
    ph.set("phoneNumberType", "C")
    _sub(ph, "phoneNumber", phone, ns=DT)
    addr = _sub(demo, "Address")
    addr.set("addressType", "R")
    st = _sub(addr, "Structured", ns=DT)
    _sub(st, "Line1", f"{100 + int(vid[-2:])} Synthetic Ave", ns=DT)
    _sub(st, "City", city, ns=DT)
    _sub(st, "CountrySubdivisionCode", "CA-ON", ns=DT)
    pz = _sub(st, "PostalZipCode", ns=DT)
    _sub(pz, "PostalCode", postal, ns=DT)
    enr = _sub(demo, "Enrolment")
    eh = _sub(enr, "EnrolmentHistory")
    _sub(eh, "EnrollmentStatus", "RO")
    _sub(eh, "EnrollmentDate", "2022-04-01")
    return root, pr


def _gen_roster(seed: str, n_unique: int) -> list[dict]:
    rng = random.Random(seed)
    patients = []
    for i in range(n_unique):
        first = FIRST_NAMES[i % len(FIRST_NAMES)]
        last = LAST_NAMES[(i * 3 + 1) % len(LAST_NAMES)]
        city, postal = CITIES[i % len(CITIES)]
        dob = f"{1955 + (i * 2) % 55:04d}-{(i % 12) + 1:02d}-{((i * 5) % 27) + 1:02d}"
        gender = "F" if i % 2 == 0 else "M"
        hin = "" if i in {5, 19} else make_hin(rng)
        email = "" if i % 5 == 0 else f"{first.lower()}.{last.lower()}.{seed}.{i}@example.test"
        patients.append(
            {
                "idx": i,
                "vid": f"{seed.upper()}-{1000 + i}",
                "first": first,
                "last": last,
                "dob": dob,
                "gender": gender,
                "hin": hin,
                "email": email,
                "city": city,
                "postal": postal,
                "phone": f"416-555-{1000 + i:04d}",
                "provider": PROVIDERS[i % len(PROVIDERS)],
            }
        )
    return patients


def _make_duplicates(roster: list[dict], prefix_vid: str) -> list[dict]:
    # 3 planted duplicates: (0) HIN conflict nickname, (1) Name+DOB missing HIN, (2) Exact HIN + same email
    dupes = []
    d0 = dict(roster[1])
    d0["vid"] = f"{prefix_vid}-DUP-1"
    d0["first"] = d0["first"][:3]
    d0["dup_of"] = roster[1]["vid"]
    dupes.append(d0)

    d1 = dict(roster[4])
    d1["vid"] = f"{prefix_vid}-DUP-2"
    d1["hin"] = ""
    d1["email"] = ""
    d1["dup_of"] = roster[4]["vid"]
    dupes.append(d1)

    d2 = dict(roster[8])
    d2["vid"] = f"{prefix_vid}-DUP-3"
    d2["dup_of"] = roster[8]["vid"]
    dupes.append(d2)
    return dupes


def _add_common_clinical(pr, p: dict, idx: int) -> None:
    # Allergy (mix of coded LT, uncoded, NKDA, blank)
    if idx % 4 == 0:
        alg = _sub(pr, "AllergiesAndAdverseReactions")
        _sub(alg, "AllergyID", f"ALG-{p['vid']}-1")
        _sub(alg, "OffendingAgentDescription", "Penicillin")
        _sub(alg, "PropertyOfOffendingAgent", "DR")
        _sub(alg, "Reaction", "Hives and wheezing")
        _sub(alg, "Severity", "LT")
    elif idx % 4 == 1:
        alg = _sub(pr, "AllergiesAndAdverseReactions")
        _sub(alg, "AllergyID", f"ALG-{p['vid']}-1")
        _sub(alg, "OffendingAgentDescription", "No Known Drug Allergies")
        _sub(alg, "Severity", "NO")
    elif idx % 4 == 2:
        alg = _sub(pr, "AllergiesAndAdverseReactions")
        _sub(alg, "AllergyID", f"ALG-{p['vid']}-1")
        _sub(alg, "OffendingAgentDescription", "Seasonal ragweed (patient-reported)")
        _sub(alg, "Reaction", "Rhinitis")
        _sub(alg, "Severity", "MI")

    # Medications
    med = _sub(pr, "MedicationsAndTreatments")
    _sub(med, "MedicationID", f"MED-{p['vid']}-1")
    _sub(med, "DrugName", "Metformin 500mg Tablet")
    _sub(med, "DrugIdentificationNumber", "02242589" if idx % 6 != 0 else "")
    st = _sub(med, "Strength")
    _sub(st, "Amount", "500", ns=DT)
    _sub(st, "UnitOfMeasure", "mg", ns=DT)
    _sub(med, "Dosage", "1 tab BID")
    lt = _sub(med, "LongTermMedication")
    _sub(lt, "ynIndicatorsimple", "Y", ns=DT)
    pm = _sub(med, "PastMedications")
    _sub(pm, "ynIndicatorsimple", "N", ns=DT)
    sd = _sub(med, "StartDate")
    _sub(sd, "FullDate", "2024-03-10", ns=DT)

    # Problem List
    prob = _sub(pr, "ProblemList")
    _sub(prob, "ProblemID", f"PRB-{p['vid']}-1")
    dc = _sub(prob, "DiagnosisCode")
    _sub(dc, "StandardCodingSystem", "ICD9", ns=DT)
    _sub(dc, "StandardCode", "401", ns=DT)
    _sub(dc, "StandardCodeDescription", "Essential Hypertension", ns=DT)
    _sub(prob, "ProblemDiagnosisDescription", "Essential Hypertension")
    _sub(prob, "ProblemStatus", "Active")
    od = _sub(prob, "OnsetDate")
    _sub(od, "YearMonth" if idx % 3 == 0 else "FullDate", "2021-05" if idx % 3 == 0 else "2021-05-14", ns=DT)

    # Lab with nested ReferenceRange
    lab = _sub(pr, "LaboratoryResults")
    _sub(lab, "LabID", f"LAB-{p['vid']}-1")
    _sub(lab, "AccessionNumber", f"ACC-{p['vid']}")
    _sub(lab, "LaboratoryName", "LifeLabs")
    _sub(lab, "TestName", "Hemoglobin A1c")
    _sub(lab, "LabTestCode", "4548-4")
    res = _sub(lab, "Result")
    _sub(res, "Value", f"{5.4 + (idx % 5) * 0.4:.1f}")
    _sub(res, "UnitOfMeasure", "%")
    rr = _sub(lab, "ReferenceRange")
    _sub(rr, "LowLimit", "4.0")
    _sub(rr, "HighLimit", "6.0")
    cd = _sub(lab, "CollectionDateTime")
    _sub(cd, "FullDateTime", "2026-09-12T08:30:00", ns=DT)
    fl = _sub(lab, "ResultNormalAbnormalFlag")
    _sub(fl, "resultNormalAbnormalFlagAsEnum", "H" if (idx % 5) >= 2 else "N", ns=DT)

    # Clinical Note
    cn = _sub(pr, "ClinicalNotes")
    _sub(cn, "NoteID", f"NOTE-{p['vid']}-1")
    ev = _sub(cn, "EventDateTime")
    _sub(ev, "FullDate", "2026-10-01", ns=DT)
    _sub(cn, "AuthorName", f"Dr. {p['provider'][0]} {p['provider'][1]}")
    _sub(cn, "MyClinicalNotesContent", f"Routine synthetic follow-up visit for {p['vid']}. BP controlled.")


def build_avaros_pack() -> dict:
    pdir = HERE / "avaros_35"
    if pdir.exists():
        shutil.rmtree(pdir)
    pdir.mkdir(parents=True)
    zpath = pdir / "avaros_cds_35.zip"

    roster = _gen_roster("av", 32)
    dupes = _make_duplicates(roster, "AV")
    all_pts = roster + dupes

    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
        for idx, p in enumerate(all_pts):
            root, pr = _base_patient_record(
                prefix="cdsd", vid=p["vid"], first=p["first"], last=p["last"],
                dob=p["dob"], gender=p["gender"], hin=p["hin"], email=p["email"],
                city=p["city"], postal=p["postal"], phone=p["phone"],
            )
            _add_common_clinical(pr, p, idx)

            # Avaros/OSCAR quirks: archived medication
            med2 = _sub(pr, "MedicationsAndTreatments")
            _sub(med2, "MedicationID", f"MED-{p['vid']}-ARC")
            _sub(med2, "DrugName", "Amoxicillin 500mg Capsule")
            _sub(med2, "Status", "archived")

            # Avaros/OSCAR ResidualInfo truncation in FamilyHistory
            if idx % 3 == 0:
                fh = _sub(pr, "FamilyHistory")
                _sub(fh, "FamilyHistoryID", f"FH-{p['vid']}-1")
                _sub(fh, "Relationship", "Mother")
                ri = _sub(fh, "ResidualInfo")
                de = _sub(ri, "DataElement", ns=DT)
                _sub(de, "Name", "ProblemDiagnosisProcedureDescription", ns=DT)
                _sub(de, "DataType", "string", ns=DT)
                _sub(de, "Content", "Maternal coronary artery disease at age 62 and hypothyroidism (full residual text).", ns=DT)
                _sub(fh, "ProblemDiagnosisProcedureDescription", "Maternal coronary artery... (see residual)")

            # Avaros measurement codes: NOSK, WAIS, O2, A1C, FBG
            for mtype, mval, munit in [("NOSK", "Non-smoker", ""), ("WAIS", "86", "cm"), ("O2", "98", "%"), ("A1C", "6.2", "%"), ("FBG", "5.6", "mmol/L")]:
                msr = _sub(pr, "Measurements")
                _sub(msr, "Type", mtype)
                _sub(msr, "Value", mval)
                if munit:
                    _sub(msr, "Unit", munit)
                dt = _sub(msr, "Date")
                _sub(dt, "FullDate", "2026-10-01", ns=DT)

            # Inline PDF + DI X-ray report
            folder = f"{p['provider'][0]}_{p['provider'][1]}_{p['provider'][2]}/"
            if idx % 4 == 0:
                pdf_b = make_pdf(f"Avaros Chest X-Ray - {p['vid']} (SYNTHETIC)", ["Clear lung fields.", "No acute cardiopulmonary process."])
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-DI")
                _sub(rpt, "Class", "DI")
                _sub(rpt, "SubClass", "Chest X-Ray")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "PDF 1.4")
                c = _sub(rpt, "Content")
                _sub(c, "Media", base64.b64encode(pdf_b).decode("ascii"), ns=DT)
                ev = _sub(rpt, "EventDateTime")
                _sub(ev, "FullDate", "2026-08-15", ns=DT)

            if idx % 6 == 1:
                cname = f"{p['vid']}_consult.pdf"
                zip_write(zf, folder + cname, make_pdf(f"Avaros Specialist Consult - {p['vid']}", ["Synthetic Avaros eDocument consult."]))
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-EDOC")
                _sub(rpt, "Class", "eDocument")
                _sub(rpt, "SubClass", "Cardiology Consult")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "pdf")
                _sub(rpt, "FilePath", cname)

            xml_bytes = etree.tostring(root, xml_declaration=True, encoding="UTF-8", pretty_print=True)
            zip_write(zf, f"{folder}{p['first']}_{p['last']}_{p['vid']}.xml", xml_bytes)

        readme = (
            "Clinic: Synthetic Avaros Family Clinic\n"
            "Vendor: Avaros EMR (OSCAR-derived, synthetic)\n"
            "Version: 5.2\n"
            f"Total patients files extracted: {len(all_pts)}\n"
        )
        zip_write(zf, "ReadMe.txt", readme.encode("utf-8"))

    return {"pack": "avaros", "zip": str(zpath), "patients": len(all_pts), "duplicates": len(dupes)}


def build_telus_chr_pack() -> dict:
    pdir = HERE / "telus_chr_35"
    if pdir.exists():
        shutil.rmtree(pdir)
    pdir.mkdir(parents=True)
    zpath = pdir / "telus_chr_35.zip"

    roster = _gen_roster("chr", 32)
    dupes = _make_duplicates(roster, "CHR")
    all_pts = roster + dupes

    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
        for idx, p in enumerate(all_pts):
            root, pr = _base_patient_record(
                prefix="cds_dt", vid=p["vid"], first=p["first"], last=p["last"],
                dob=p["dob"], gender=p["gender"], hin=p["hin"], email=p["email"],
                city=p["city"], postal=p["postal"], phone=p["phone"],
            )
            _add_common_clinical(pr, p, idx)

            # CHR medication statuses: Current & Ended
            med_cur = _sub(pr, "MedicationsAndTreatments")
            _sub(med_cur, "MedicationID", f"MED-{p['vid']}-CUR")
            _sub(med_cur, "DrugName", "Ramipril 5mg Capsule")
            _sub(med_cur, "DrugIdentificationNumber", "02221837")
            _sub(med_cur, "Status", "Current")

            med_end = _sub(pr, "MedicationsAndTreatments")
            _sub(med_end, "MedicationID", f"MED-{p['vid']}-END")
            _sub(med_end, "DrugName", "Azithromycin 250mg")
            _sub(med_end, "Status", "Ended")

            # CHR verbose vitals
            for mtype, mval, munit in [("Body Weight", "74.5", "kg"), ("Body Height", "171", "cm"), ("Heart Rate", "72", "bpm"), ("O2 Sat", "99", "%"), ("Blood Pressure", "124/78", "mmHg")]:
                msr = _sub(pr, "Measurements")
                _sub(msr, "Type", mtype)
                _sub(msr, "Value", mval)
                _sub(msr, "Unit", munit)
                dt = _sub(msr, "Date")
                _sub(dt, "FullDate", "2026-10-05", ns=DT)

            # CHR Qnaire PDF
            qname = f"attachments/{p['vid']}_qnaire.pdf"
            zip_write(zf, qname, make_pdf(f"TELUS CHR Qnaire - {p['vid']} (SYNTHETIC)", ["PHQ-9 Depression Screen: 3/27", "GAD-7 Anxiety Screen: 2/21"]))
            rpt_q = _sub(pr, "Reports")
            _sub(rpt_q, "ReportID", f"RPT-{p['vid']}-QN")
            _sub(rpt_q, "Class", "Qnaire" if idx % 2 == 0 else "Questionnaire")
            _sub(rpt_q, "Format", "Binary")
            _sub(rpt_q, "FileExtensionAndVersion", "PDF 1.4")
            _sub(rpt_q, "FilePath", qname)

            # CHR Radiology PDF + scanned image
            if idx % 3 == 0:
                mri_name = f"attachments/{p['vid']}_mri.pdf"
                zip_write(zf, mri_name, make_pdf(f"MRI Brain Report - {p['vid']} (SYNTHETIC)", ["Modality: MRI Brain w/o contrast", "Impression: Normal study."]))
                rpt_r = _sub(pr, "Reports")
                _sub(rpt_r, "ReportID", f"RPT-{p['vid']}-MRI")
                _sub(rpt_r, "Class", "Medical Imaging")
                _sub(rpt_r, "SubClass", "MRI Brain")
                _sub(rpt_r, "Format", "Binary")
                _sub(rpt_r, "FileExtensionAndVersion", "pdf")
                _sub(rpt_r, "FilePath", mri_name)
                _sub(rpt_r, "SourceFacility", "Synthetic Diagnostic Imaging Centre")

            if idx % 5 == 0:
                jpg_name = f"attachments/{p['vid']}_xray.jpg"
                zip_write(zf, jpg_name, make_radiology_jpeg(f"CHR X-RAY {p['vid']}"))
                rpt_j = _sub(pr, "Reports")
                _sub(rpt_j, "ReportID", f"RPT-{p['vid']}-JPG")
                _sub(rpt_j, "Class", "Radiology")
                _sub(rpt_j, "SubClass", "Knee X-Ray")
                _sub(rpt_j, "Format", "Binary")
                _sub(rpt_j, "FileExtensionAndVersion", "JPEG 1.02")
                _sub(rpt_j, "FilePath", jpg_name)

            xml_bytes = etree.tostring(root, xml_declaration=True, encoding="UTF-8", pretty_print=True)
            zip_write(zf, f"patients/{p['first']}_{p['last']}_{p['vid']}.xml", xml_bytes)

        readme = (
            "Clinic: Synthetic TELUS CHR Practice\n"
            "Vendor: TELUS Collaborative Health Record (synthetic)\n"
            "Version: 5.2\n"
            f"Total patients files extracted: {len(all_pts)}\n"
        )
        zip_write(zf, "ReadMe.txt", readme.encode("utf-8"))

    return {"pack": "telus_chr", "zip": str(zpath), "patients": len(all_pts), "duplicates": len(dupes)}


def build_bulk_pdf_pack() -> dict:
    pdir = HERE / "bulk_pdf_35"
    if pdir.exists():
        shutil.rmtree(pdir)
    pdir.mkdir(parents=True)
    zpath = pdir / "bulk_pdf_35.zip"
    csv_path = pdir / "PatientList.csv"

    roster = _gen_roster("bp", 32)
    dupes = _make_duplicates(roster, "BP")
    all_pts = roster + dupes

    # PatientList.csv includes all 35 patients + 1 extra patient with missing PDF
    pl_buf = io.StringIO()
    w = csv.writer(pl_buf)
    w.writerow(["PatientID", "LastName", "FirstName", "DOB", "Gender", "HealthCardNumber", "Email", "Phone"])
    for p in all_pts:
        w.writerow([p["vid"], p["last"], p["first"], p["dob"], p["gender"], p["hin"], p["email"], p["phone"]])
    w.writerow(["BP-MISSING-99", "NoChart", "Alex", "1984-06-11", "M", "9112233445", "nochart@example.test", "416-555-9999"])
    csv_path.write_text(pl_buf.getvalue(), encoding="utf-8")

    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
        for idx, p in enumerate(all_pts):
            lines = [
                f"Legacy Chart Archive (SYNTHETIC) - {p['first']} {p['last']} ({p['vid']})",
                f"DOB: {p['dob']} | Gender: {p['gender']}",
            ]
            if idx % 3 == 0:
                lines.append("PAP smear completed 2024-06-15 normal. Next recall 2027-06-15.")
            if idx % 4 == 1:
                lines.append("Mammogram bilateral screening completed 2025-03-20 BI-RADS 1.")
            if idx % 5 == 2:
                lines.append("FIT test negative 2025-11-04. Colonoscopy not required.")
            zip_write(zf, f"{p['first']}_{p['last']}_{p['vid']}.pdf", make_pdf(f"Chart {p['vid']}", lines))

            # Add extra imaging files for a few patients (multi-file patient test!)
            if idx == 0:
                zip_write(zf, f"{p['first']}_{p['last']}_{p['vid']}_xray.jpg", make_radiology_jpeg(f"BULK {p['vid']}"))
            if idx == 2:
                zip_write(zf, f"{p['first']}_{p['last']}_{p['vid']}_scan.tiff", make_multipage_tiff(pages=2))

        # 1 unmatched PDF not in PatientList.csv + 1 synthetic DICOM + 1 hostile .exe (must quarantine without crashing)
        zip_write(zf, "Unmatched_Walkin_BP-UNMATCHED.pdf", make_pdf("Unmatched Walkin Chart", ["Walk-in synthetic visit note."]))
        zip_write(zf, "pacs_study_bulk.dcm", make_synthetic_dicom("BULK-DCM-1"))
        zip_write(zf, "viewer_installer.exe", b"MZ\x90\x00synthetic_hostile_exe_test")

    return {"pack": "bulk_pdf", "zip": str(zpath), "csv": str(csv_path), "patients": len(all_pts) + 1, "duplicates": len(dupes)}


def build_imaging_stress_pack() -> dict:
    """Dedicated 30-patient imaging stress pack covering radiology PDFs, JPEG, PNG, TIFF, DICOM, and hostile files."""
    pdir = HERE / "imaging_stress_30"
    if pdir.exists():
        shutil.rmtree(pdir)
    pdir.mkdir(parents=True)
    zpath = pdir / "imaging_stress_30.zip"

    roster = _gen_roster("img", 28)
    # 2 planted duplicates
    d0 = dict(roster[2]); d0["vid"] = "IMG-DUP-1"; d0["first"] = d0["first"][:3]
    d1 = dict(roster[7]); d1["vid"] = "IMG-DUP-2"
    all_pts = roster + [d0, d1]

    counts = {
        "xray_pdfs": 0, "mri_pdfs": 0, "jpegs": 0, "pngs": 0,
        "tiffs": 0, "tiffs_16bit": 0, "dicoms": 0, "hostile_files": 0,
    }

    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
        for idx, p in enumerate(all_pts):
            root, pr = _base_patient_record(
                prefix="cds_dt", vid=p["vid"], first=p["first"], last=p["last"],
                dob=p["dob"], gender=p["gender"], hin=p["hin"], email=p["email"],
                city=p["city"], postal=p["postal"], phone=p["phone"],
            )
            _add_common_clinical(pr, p, idx)
            folder = f"{p['last']}_{p['first']}_{p['vid']}/"

            # 1. X-Ray Radiology PDF (every patient)
            xray_name = f"{p['vid']}_chest_xray.pdf"
            xray_pdf = make_pdf(
                f"Diagnostic Imaging: Chest X-Ray PA/Lat - {p['vid']} (SYNTHETIC)",
                [
                    "Modality: CR Chest 2 Views (PA & Lateral)",
                    "Clinical History: Cough x 2 weeks.",
                    "Findings: Lungs are clear without focal consolidation, pleural effusion, or pneumothorax.",
                    "Cardiomediastinal silhouette is normal.",
                    "Impression: Normal chest radiograph. (Synthetic report)",
                ],
            )
            if idx % 2 == 0:
                zip_write(zf, folder + xray_name, xray_pdf)
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-XRAY-PDF")
                _sub(rpt, "Class", "Diagnostic Imaging Report")
                _sub(rpt, "SubClass", "Chest X-Ray")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "PDF 1.4")
                _sub(rpt, "FilePath", xray_name)
                _sub(rpt, "SourceFacility", "Synthetic Ontario Radiology")
            else:
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-XRAY-PDF")
                _sub(rpt, "Class", "Diagnostic Imaging Report")
                _sub(rpt, "SubClass", "Chest X-Ray")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "PDF/A")
                c = _sub(rpt, "Content")
                _sub(c, "Media", base64.b64encode(xray_pdf).decode("ascii"), ns=DT)
                _sub(rpt, "SourceFacility", "Synthetic Ontario Radiology")
            counts["xray_pdfs"] += 1

            # 2. MRI Radiology PDF (half of patients)
            if idx % 2 == 0:
                mri_name = f"{p['vid']}_mri_lumbar.pdf"
                mri_pdf = make_pdf(
                    f"Diagnostic Imaging: MRI Lumbar Spine - {p['vid']} (SYNTHETIC)",
                    [
                        "Modality: 1.5T MRI Lumbar Spine without IV contrast",
                        "Findings: Normal vertebral alignment and marrow signal. Mild disc desiccation at L4-L5 without canal stenosis.",
                        "Impression: Mild degenerative disc disease L4-L5, no nerve root compression. (Synthetic)",
                    ],
                )
                zip_write(zf, folder + mri_name, mri_pdf)
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-MRI-PDF")
                _sub(rpt, "Class", "Radiology")
                _sub(rpt, "SubClass", "MRI Lumbar Spine")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "pdf")
                _sub(rpt, "FilePath", mri_name)
                _sub(rpt, "SourceFacility", "Synthetic MRI Centre")
                counts["mri_pdfs"] += 1

            # 3. Scanned JPEG imaging attachment
            if idx % 3 == 0:
                jname = f"{p['vid']}_xray_scan.jpg"
                zip_write(zf, folder + jname, make_radiology_jpeg(f"XRAY {p['vid']}"))
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-JPG")
                _sub(rpt, "Class", "Imaging")
                _sub(rpt, "SubClass", "Scanned Radiograph JPEG")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "JPEG 1.02")
                _sub(rpt, "FilePath", jname)
                counts["jpegs"] += 1

            # 4. Scanned PNG imaging attachment
            if idx % 3 == 1:
                pname = f"{p['vid']}_ultrasound.png"
                zip_write(zf, folder + pname, make_radiology_png(f"ULTRASOUND {p['vid']}"))
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-PNG")
                _sub(rpt, "Class", "Imaging")
                _sub(rpt, "SubClass", "Abdominal Ultrasound PNG")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "PNG")
                _sub(rpt, "FilePath", pname)
                counts["pngs"] += 1

            # 5. Multi-page TIFF (companion & inline) + 16-bit medical grayscale TIFF
            if idx % 4 == 0:
                tname = f"{p['vid']}_fax_imaging.tiff"
                is_16 = (idx == 4)
                tiff_bytes = make_multipage_tiff(pages=2, medical_16bit=is_16)
                if idx == 8:
                    # Inline TIFF test
                    rpt = _sub(pr, "Reports")
                    _sub(rpt, "ReportID", f"RPT-{p['vid']}-TIF")
                    _sub(rpt, "Class", "Diagnostic Imaging Report")
                    _sub(rpt, "SubClass", "Inline Scanned TIFF")
                    _sub(rpt, "Format", "Binary")
                    _sub(rpt, "FileExtensionAndVersion", "TIFF 6.0")
                    c = _sub(rpt, "Content")
                    _sub(c, "Media", base64.b64encode(tiff_bytes).decode("ascii"), ns=DT)
                else:
                    zip_write(zf, folder + tname, tiff_bytes)
                    rpt = _sub(pr, "Reports")
                    _sub(rpt, "ReportID", f"RPT-{p['vid']}-TIF")
                    _sub(rpt, "Class", "Diagnostic Imaging Report")
                    _sub(rpt, "SubClass", "16-bit CR TIFF" if is_16 else "Multi-Page Fax TIFF")
                    _sub(rpt, "Format", "Binary")
                    _sub(rpt, "FileExtensionAndVersion", "TIFF 6.0")
                    _sub(rpt, "FilePath", tname)
                counts["tiffs"] += 1
                if is_16:
                    counts["tiffs_16bit"] += 1

            # 6. Synthetic .dcm DICOM file (must be safely quarantined, zero-drop metadata preserved)
            if idx in {1, 10, 20}:
                dname = f"{p['vid']}_mri_slice.dcm"
                zip_write(zf, folder + dname, make_synthetic_dicom(f"IMG-{p['vid']}"))
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-DCM")
                _sub(rpt, "Class", "Diagnostic Imaging Report")
                _sub(rpt, "SubClass", "Raw PACS DICOM")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "DCM")
                _sub(rpt, "FilePath", dname)
                counts["dicoms"] += 1

            # 7. Unallowed / hostile / spoofed files (must be safely quarantined without crashing)
            if idx == 3:
                hname = f"{p['vid']}_viewer.exe"
                zip_write(zf, folder + hname, b"MZ\x90\x00synthetic_pe_executable_stub")
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-EXE")
                _sub(rpt, "Class", "Other")
                _sub(rpt, "SubClass", "Hostile Executable")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "exe")
                _sub(rpt, "FilePath", hname)
                counts["hostile_files"] += 1
            elif idx == 6:
                hname = f"{p['vid']}_spoofed_xray.jpg"
                zip_write(zf, folder + hname, b"MZ\x90\x00spoofed_exe_pretending_to_be_jpeg")
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-SPOOF-JPG")
                _sub(rpt, "Class", "Imaging")
                _sub(rpt, "SubClass", "Spoofed JPEG")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "jpg")
                _sub(rpt, "FilePath", hname)
                counts["hostile_files"] += 1
            elif idx == 9:
                hname = f"{p['vid']}_xss_report.html"
                zip_write(zf, folder + hname, b"<!DOCTYPE html><html><body><script>alert('xss')</script></body></html>")
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-HTML")
                _sub(rpt, "Class", "Other")
                _sub(rpt, "SubClass", "HTML Script Report")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "html")
                _sub(rpt, "FilePath", hname)
                counts["hostile_files"] += 1
            elif idx == 12:
                hname = f"{p['vid']}_corrupt.png"
                zip_write(zf, folder + hname, b"not-a-valid-png-binary-stream")
                rpt = _sub(pr, "Reports")
                _sub(rpt, "ReportID", f"RPT-{p['vid']}-BAD-PNG")
                _sub(rpt, "Class", "Imaging")
                _sub(rpt, "SubClass", "Corrupt PNG")
                _sub(rpt, "Format", "Binary")
                _sub(rpt, "FileExtensionAndVersion", "png")
                _sub(rpt, "FilePath", hname)
                counts["hostile_files"] += 1

            xml_bytes = etree.tostring(root, xml_declaration=True, encoding="UTF-8", pretty_print=True)
            zip_write(zf, f"{folder}{p['first']}_{p['last']}_{p['vid']}.xml", xml_bytes)

        # Also drop an orphaned .dcm and orphaned .sh script at archive root
        zip_write(zf, "orphaned_pacs_study.dcm", make_synthetic_dicom("ORPHAN-DCM"))
        zip_write(zf, "orphaned_script.sh", b"#!/bin/sh\necho synthetic\n")
        counts["dicoms"] += 1
        counts["hostile_files"] += 1

        readme = (
            "Clinic: Synthetic Ontario Imaging Stress Clinic\n"
            "Vendor: Synthetic Multi-Modality Imaging CDS\n"
            "Version: 5.2\n"
            f"Total patients files extracted: {len(all_pts)}\n"
        )
        zip_write(zf, "ReadMe.txt", readme.encode("utf-8"))

    return {"pack": "imaging_stress", "zip": str(zpath), "patients": len(all_pts), "duplicates": 2, "attachments": counts}


def main() -> None:
    summary = {
        "avaros": build_avaros_pack(),
        "telus_chr": build_telus_chr_pack(),
        "bulk_pdf": build_bulk_pdf_pack(),
        "imaging_stress": build_imaging_stress_pack(),
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
