#!/usr/bin/env python3
"""
Build realistic 100-patient competitor EMR (OntarioMD CDS) stress-test packs for
Northstar's one_click_migration platform.

Deterministic: same Synthea input -> byte-identical outputs (fixed seeds, fixed ZIP timestamps).

Input : raw/synthea_latest/*.json  (Synthea FHIR R4 sample; US Massachusetts patients,
        normalized here to Ontario addresses + synthetic Ontario HINs)
        Fallback source used because the Canadian "Oh Canada!" ZIP URL returned 404.
Output: output/ps_suite_100/, output/accuro_100/, output/oscar_100/ (+ verification_report.json)

All patients, HINs, providers and clinics are synthetic.
"""
from __future__ import annotations

import base64
import csv
import glob
import hashlib
import io
import json
import os
import random
import re
import shutil
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta

from lxml import etree

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "raw", "synthea_latest")
OUT = os.path.join(HERE, "output")
XSD_DIR = "/workspace/ps-suite-migration-research/mig"

CDS = "cds"
DT = "cds_dt"
ZIP_DATE = (2026, 12, 18, 9, 0, 0)
N_UNIQUE = 96
N_DUPES = 4  # -> 100 chart files per pack

# ---------------------------------------------------------------- helpers

def clean_name(s: str) -> str:
    return re.sub(r"\d+", "", s or "").strip()

def luhn_ok(num: str) -> bool:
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
    base = "".join(str(rng.randint(0, 9)) for _ in range(9))
    if base[0] == "0":
        base = str(rng.randint(1, 9)) + base[1:]
    for d in range(10):
        if luhn_ok(base + str(d)):
            return base + str(d)
    raise RuntimeError("luhn")

ON_PLACES = [
    ("Toronto", "M"), ("Ottawa", "K"), ("Mississauga", "L"), ("Brampton", "L"), ("Hamilton", "L"),
    ("London", "N"), ("Kitchener", "N"), ("Windsor", "N"), ("Kingston", "K"), ("Oshawa", "L"),
    ("Barrie", "L"), ("Guelph", "N"), ("Sudbury", "P"), ("Thunder Bay", "P"), ("Sault Ste. Marie", "P"),
    ("St. Catharines", "L"), ("Peterborough", "K"), ("North Bay", "P"), ("Belleville", "K"), ("Sarnia", "N"),
]
STREETS = ["King St W", "Queen St E", "Maple Ave", "Dundas St", "Bayview Ave", "Elm St", "Victoria St",
           "Concession Rd", "Yonge St", "Lakeshore Rd", "Pinecrest Rd", "Church St", "Front St", "Cedar Cres"]
VERSIONS = ["AB", "XY", "KT", "JM", "WE", "RP", "VN", "HC", "LM", "QD", "GF", "YT"]
AREA_CODES = ["416", "647", "905", "613", "519", "705", "289", "437"]

PROVIDERS = [  # synthetic Ontario family physicians
    {"first": "Amrita", "last": "Grewal", "ohip": "612345", "cpso": "71234"},
    {"first": "Luc", "last": "Tremblay", "ohip": "623456", "cpso": "72345"},
    {"first": "Hannah", "last": "Okafor", "ohip": "634567", "cpso": "73456"},
]

def partial_date(rng: random.Random, iso: str | None) -> tuple[str, str] | None:
    """Return (tag, value) for a CDS dateFullOrPartial; inject YYYY / YYYY-MM partials."""
    if not iso:
        return None
    d = iso[:10]
    r = rng.random()
    if r < 0.08:
        return ("YearOnly", d[:4])
    if r < 0.18:
        return ("YearMonth", d[:7])
    return ("FullDate", d)

def txt(parent, tag, value, ns=CDS):
    if value is None or value == "":
        return None
    e = etree.SubElement(parent, f"{{{ns}}}{tag}")
    e.text = str(value)
    return e

def add_date(parent, tag, pd):
    if not pd:
        return
    e = etree.SubElement(parent, f"{{{CDS}}}{tag}")
    txt(e, pd[0], pd[1], DT)

def add_name_simple(parent, tag, first, last):
    e = etree.SubElement(parent, f"{{{CDS}}}{tag}")
    txt(e, "FirstName", first or "Unknown", DT)
    txt(e, "LastName", last or "Unknown", DT)
    return e

def add_phone(parent, number, ptype):
    digits = re.sub(r"\D", "", number)
    e = etree.SubElement(parent, f"{{{CDS}}}PhoneNumber")
    e.set("phoneNumberType", ptype)
    txt(e, "areaCode", digits[:3], DT)
    txt(e, "number", f"{digits[3:6]}-{digits[6:]}", DT)

def residual(parent, name, value, dtype="string"):
    ri = etree.SubElement(parent, f"{{{CDS}}}ResidualInfo")
    de = etree.SubElement(ri, f"{{{DT}}}DataElement")
    txt(de, "Name", name, DT)
    txt(de, "DataType", dtype, DT)
    txt(de, "Content", value, DT)

# ---------------------------------------------------------------- PDF generation

def make_pdf(title: str, lines: list[str]) -> bytes:
    from reportlab.pdfgen import canvas
    from reportlab.lib.pagesizes import letter
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter, invariant=1)
    c.setTitle(title)
    y = 740
    c.setFont("Helvetica-Bold", 13)
    c.drawString(60, y, title)
    y -= 24
    c.setFont("Helvetica", 9)
    for ln in lines:
        for chunk in [ln[i:i + 105] for i in range(0, max(len(ln), 1), 105)]:
            c.drawString(60, y, chunk)
            y -= 12
            if y < 60:
                c.showPage(); y = 740; c.setFont("Helvetica", 9)
    c.showPage()
    c.save()
    return buf.getvalue()

def make_large_pdf(min_bytes: int, seed: int) -> bytes:
    """A valid single-page PDF padded past min_bytes with one incompressible binary stream.

    Built by hand (no page rendering): header, catalog/pages/page/font objects, a content stream,
    a padding stream of seeded pseudo-random bytes (incompressible, so the ZIP stays large),
    a correct xref table, trailer and %%EOF. Finishes in well under 0.1 s."""
    rng = random.Random(seed)
    content = b"BT /F1 12 Tf 50 740 Td (SYNTHETIC scanned historical chart - large attachment) Tj ET\n"
    pad = rng.randbytes(min_bytes + 1024)
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length %d /Type /EmbeddedFile /Subtype /application#2Foctet-stream >>\nstream\n" % len(pad)
        + pad + b"\nendstream",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % i + body + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1))
    for off in offsets:
        out.write(b"%010d 00000 n \n" % off)
    out.write(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref))
    data = out.getvalue()
    assert len(data) > min_bytes
    return data


# ---------------------------------------------------------------- Synthea loading

CATS = {
    "Demographics": "Demographics", "PersonalHistory": "PersonalHistory", "FamilyHistory": "FamilyHistory",
    "PastHealth": "PastHealth", "ProblemList": "ProblemList", "RiskFactors": "RiskFactors",
    "AllergiesAndAdverseReactions": "AllergiesAndAdverseReactions", "MedicationsAndTreatments": "MedicationsAndTreatments",
    "Immunizations": "Immunizations", "LaboratoryResults": "LaboratoryResults", "Appointments": "Appointments",
    "ClinicalNotes": "ClinicalNotes", "Reports": "Reports", "CareElements": "CareElements",
    "AlertsAndSpecialNeeds": "AlertsAndSpecialNeeds", "NewCategory": "NewCategory",
}

def obs_cat(o):
    for c in o.get("category", []):
        for cc in c.get("coding", []):
            return cc.get("code")
    return None

def cc_text(cc):
    if not cc:
        return ""
    return cc.get("text") or (cc.get("coding") or [{}])[0].get("display", "")

def cc_code(cc, system=None):
    for c in (cc or {}).get("coding", []):
        if system is None or c.get("system") == system:
            return c.get("code")
    return None

def load_patients():
    files = sorted(f for f in glob.glob(os.path.join(RAW, "*.json"))
                   if "hospitalInformation" not in f and "practitionerInformation" not in f)
    # Pass 1: read only the Patient resource of each bundle (cheap) to pick the living roster.
    roster = []
    for f in files:
        with open(f) as fh:
            b = json.load(fh)
        p = next(e["resource"] for e in b.get("entry", []) if e["resource"]["resourceType"] == "Patient")
        del b
        if "deceasedDateTime" in p:
            continue  # keep living patients only (clinic roster of active patients)
        roster.append((p["id"], f))
    roster.sort()
    return roster

def load_one(f: str) -> dict:
    """Fully load a single Synthea bundle (caller normalizes it and drops it straight away)."""
    with open(f) as fh:
        b = json.load(fh)
    res = defaultdict(list)
    for e in b.get("entry", []):
        r = e["resource"]
        res[r["resourceType"]].append(r)
    return {"file": os.path.basename(f), "p": res["Patient"][0], "res": res}

# Per-patient caps: keep the most recent N records so charts stay realistic and fast to build.
CAPS = {"labs": 40, "encounters": 20, "meds": 20, "conditions": 15, "immun": 15,
        "procedures": 15, "vitals": 40, "risks": 10}

def _recent(items, n, key):
    return sorted(items, key=lambda x: x.get(key) or "")[-n:] if len(items) > n else items

def normalize(idx: int, sp: dict) -> dict:
    """Turn a Synthea patient bundle into a vendor-neutral Ontario chart dict."""
    rng = random.Random(f"norm-{idx}-{sp['p']['id']}")
    p = sp["p"]
    res = sp["res"]
    nm = next((n for n in p.get("name", []) if n.get("use") == "official"), p["name"][0])
    given = [clean_name(g) for g in nm.get("given", [])]
    first = given[0] if given else "Unknown"
    middle = given[1] if len(given) > 1 else ""
    last = clean_name(nm.get("family", "")) or "Unknown"
    city, pfx = ON_PLACES[idx % len(ON_PLACES)]
    postal = f"{pfx}{rng.randint(1,9)}{rng.choice('ABCEGHJKLMNPRSTVWXYZ')} {rng.randint(0,9)}{rng.choice('ABCEGHJKLMNPRSTVWXYZ')}{rng.randint(0,9)}"
    addr = f"{rng.randint(1, 1999)} {rng.choice(STREETS)}"
    if rng.random() < 0.25:
        addr += f" Unit {rng.randint(1, 40)}"
    phone = lambda: f"{rng.choice(AREA_CODES)}-555-{rng.randint(100, 199):03d}{rng.randint(0,9)}"
    ch = {
        "idx": idx,
        "synthea_id": p["id"],
        "vendor_id": str(1000 + idx),
        "first": first, "middle": middle, "last": last,
        "prefix": (nm.get("prefix") or [""])[0].replace(".", "").upper(),
        "dob": p["birthDate"],
        "gender": {"male": "M", "female": "F"}.get(p.get("gender"), "U"),
        "hin": make_hin(rng),
        "hin_version": rng.choice(VERSIONS),
        "hin_expiry": f"{rng.randint(2027, 2031)}-{rng.randint(1,12):02d}-{rng.randint(1,28):02d}",
        "address": addr, "city": city, "postal": postal,
        "phone_home": phone(), "phone_cell": phone() if rng.random() < 0.7 else "",
        "email": f"{first.lower()}.{last.lower()}{idx}@example.test" if rng.random() < 0.8 else "",
        "language": "FRE" if rng.random() < 0.05 else "ENG",
        "provider": PROVIDERS[idx % len(PROVIDERS)],
        "ec_name": (clean_name(rng.choice(["Marie", "Jean", "Paul", "Susan", "David", "Linda"])), last),
        "ec_phone": phone(),
        "chart_no": f"C{1000 + idx}",
        "problems": [], "past": [], "meds": [], "allergies": [], "immun": [], "labs": [],
        "encounters": [], "appts": [], "vitals": [], "risks": [], "family": [], "procedures": [],
    }
    # cap the raw Synthea resources up front (most recent kept)
    conds = _recent(res.get("Condition", []), CAPS["conditions"], "onsetDateTime")
    obs_sorted = sorted(res.get("Observation", []), key=lambda o: o.get("effectiveDateTime") or "")
    obs_keep = [o for o in obs_sorted if obs_cat(o) == "laboratory"][-CAPS["labs"]:] + \
               [o for o in obs_sorted if obs_cat(o) != "laboratory"]
    meds_raw = _recent(res.get("MedicationRequest", []), CAPS["meds"], "authoredOn")
    immun_raw = _recent(res.get("Immunization", []), CAPS["immun"], "occurrenceDateTime")
    procs_raw = _recent(res.get("Procedure", []), CAPS["procedures"], "performedDateTime")
    dr_raw = _recent(res.get("DiagnosticReport", []), CAPS["encounters"] * 3, "effectiveDateTime")
    # conditions
    for c in conds:
        onset = c.get("onsetDateTime")
        item = {"desc": cc_text(c.get("code")), "snomed": cc_code(c.get("code"), "http://snomed.info/sct"),
                "onset": onset, "resolved": c.get("abatementDateTime"),
                "status": ((c.get("clinicalStatus") or {}).get("coding") or [{}])[0].get("code", "")}
        if item["resolved"] or item["status"] in ("resolved", "inactive", "remission"):
            ch["past"].append(item)
        else:
            ch["problems"].append(item)
    for pr in procs_raw:
        d = cc_text(pr.get("code"))
        if any(k in d.lower() for k in ("medication reconciliation", "assessment", "education", "screening", "review")):
            continue
        ch["procedures"].append({"desc": d, "snomed": cc_code(pr.get("code")),
                                 "date": (pr.get("performedPeriod") or {}).get("start") or pr.get("performedDateTime")})
    # medications
    for m in meds_raw:
        name = cc_text(m.get("medicationCodeableConcept"))
        di = (m.get("dosageInstruction") or [{}])[0]
        rep = (di.get("timing") or {}).get("repeat", {})
        freq = ""
        if rep:
            f_, per, unit = rep.get("frequency", 1), rep.get("period", 1), rep.get("periodUnit", "d")
            freq = {(1, "d"): "daily", (2, "d"): "BID", (3, "d"): "TID", (4, "d"): "QID"}.get((f_, unit), f"{f_} per {per} {unit}")
        dose = ((di.get("doseAndRate") or [{}])[0].get("doseQuantity") or {}).get("value")
        strength = ""
        ms = re.search(r"(\d+(?:\.\d+)?)\s*(MG|MCG|UNT|MG/ML|MG/ACTUAT)\b", name, re.I)
        if ms:
            strength = ms.group(0)
        form = ""
        mf = re.search(r"(Oral Tablet|Tablet|Capsule|Injection|Inhaler|Solution|Cream|Gel|Patch)", name, re.I)
        if mf:
            form = mf.group(0)
        ch["meds"].append({
            "name": name, "rxnorm": cc_code(m.get("medicationCodeableConcept")), "start": m.get("authoredOn"),
            "status": m.get("status"), "past": m.get("status") in ("completed", "stopped", "cancelled"),
            "dose": dose, "freq": freq, "strength": strength, "form": form,
            "prescriber": clean_name((m.get("requester") or {}).get("display", "")).replace("Dr. ", ""),
            "reason": (m.get("reasonReference") or [{}])[0].get("display", ""),
        })
    for a in res.get("AllergyIntolerance", []):
        reacts = []
        for r in a.get("reaction", []):
            for m in r.get("manifestation", []):
                reacts.append(cc_text(m))
        crit = a.get("criticality", "")
        ch["allergies"].append({"agent": cc_text(a.get("code")), "reaction": ", ".join(reacts),
                                "criticality": crit, "onset": a.get("recordedDate"),
                                "type": a.get("type", "allergy"),
                                "category": (a.get("category") or [""])[0]})
    for im in immun_raw:
        ch["immun"].append({"name": cc_text(im.get("vaccineCode")), "cvx": cc_code(im.get("vaccineCode")),
                            "date": im.get("occurrenceDateTime")})
    for o in obs_keep:
        cat = obs_cat(o)
        if cat == "laboratory":
            val, unit = None, ""
            if "valueQuantity" in o:
                val, unit = o["valueQuantity"].get("value"), o["valueQuantity"].get("unit", "")
            elif "valueString" in o:
                val = o["valueString"]
            elif "valueCodeableConcept" in o:
                val = cc_text(o["valueCodeableConcept"])
            if val is None:
                continue
            rr = (o.get("referenceRange") or [{}])[0]
            flag = ((o.get("interpretation") or [{}])[0].get("coding") or [{}])[0].get("code", "")
            ch["labs"].append({"name": cc_text(o.get("code")), "loinc": cc_code(o.get("code"), "http://loinc.org"),
                               "value": val, "unit": unit, "date": o.get("effectiveDateTime"),
                               "low": (rr.get("low") or {}).get("value"), "high": (rr.get("high") or {}).get("value"),
                               "rrtext": rr.get("text"), "flag": flag})
        elif cat == "vital-signs":
            d = o.get("effectiveDateTime")
            if o.get("component"):
                sys_ = dia = None
                for comp in o["component"]:
                    code = cc_code(comp.get("code"))
                    if code == "8480-6":
                        sys_ = comp.get("valueQuantity", {}).get("value")
                    elif code == "8462-4":
                        dia = comp.get("valueQuantity", {}).get("value")
                if sys_ and dia:
                    ch["vitals"].append({"kind": "BP", "sys": sys_, "dia": dia, "date": d})
            else:
                code = cc_code(o.get("code"))
                kind = {"29463-7": "Weight", "8302-2": "Height", "39156-5": "BMI", "8867-4": "HR"}.get(code)
                if kind and "valueQuantity" in o:
                    ch["vitals"].append({"kind": kind, "value": o["valueQuantity"].get("value"),
                                         "unit": o["valueQuantity"].get("unit", ""), "date": d})
        elif cat == "social-history":
            v = cc_text(o.get("valueCodeableConcept")) if "valueCodeableConcept" in o else o.get("valueString", "")
            if v:
                ch["risks"].append({"factor": cc_text(o.get("code")), "detail": v, "date": o.get("effectiveDateTime")})
    # encounter notes: Synthea clinical-note DiagnosticReports carry base64 text notes
    for d in dr_raw:
        cats = [cc.get("code") for c in d.get("category", []) for cc in c.get("coding", [])]
        if "34117-2" in (cats + [cc_code(d.get("code"))]):
            for pf in d.get("presentedForm", []):
                try:
                    note = base64.b64decode(pf.get("data", "")).decode("utf-8", "replace")
                except Exception:
                    continue
                ch["encounters"].append({"date": d.get("effectiveDateTime"), "note": note.strip(),
                                         "provider": clean_name((d.get("performer") or [{}])[0].get("display", "")).replace("Dr. ", "")})
    ch["encounters"].sort(key=lambda x: x["date"] or "")
    ch["encounters"] = ch["encounters"][-CAPS["encounters"]:]
    ch["vitals"] = _recent(ch["vitals"], CAPS["vitals"], "date")
    ch["risks"] = _recent(ch["risks"], CAPS["risks"], "date")
    # appointments from encounters (past) + a couple of future ones
    for e in sorted(res.get("Encounter", []), key=lambda x: (x.get("period") or {}).get("start", "")):
        st = (e.get("period") or {}).get("start")
        if not st:
            continue
        ch["appts"].append({"start": st, "purpose": cc_text((e.get("type") or [{}])[0]), "status": "Completed"})
    ch["appts"] = ch["appts"][-12:]  # keep last 12 past visits as appointment history
    base = datetime(2027, 1, 11, 9, 0)
    for k in range(rng.randint(0, 2)):
        fut = base + timedelta(days=rng.randint(0, 80), minutes=15 * rng.randint(0, 30))
        ch["appts"].append({"start": fut.strftime("%Y-%m-%dT%H:%M:%S"), "purpose": rng.choice(["Follow-up", "Annual physical", "Medication review"]), "status": "Booked"})
    # family history (Synthea has none discrete) - deterministic synthetic free text
    if rng.random() < 0.6:
        ch["family"].append({"rel": rng.choice(["Mother", "Father", "Sibling"]),
                             "desc": rng.choice(["Type 2 diabetes mellitus", "Hypertension", "Breast cancer", "Coronary artery disease", "Stroke"])})
    return ch

# ---------------------------------------------------------------- edge cases

def apply_edge_cases(charts: list[dict], vendor: str) -> dict:
    """Mutate the 96 unique charts + return list of duplicate charts; record what was injected."""
    rng = random.Random(f"edges-{vendor}")
    log = defaultdict(list)
    # missing HINs
    for i in (7, 23, 41, 58, 77, 90):
        charts[i]["hin"] = ""
        charts[i]["hin_version"] = ""
        log["missing_hin"].append(charts[i]["vendor_id"])
    # missing emails
    for i in range(0, N_UNIQUE, 6):
        charts[i]["email"] = ""
        log["missing_email"].append(charts[i]["vendor_id"])
    # NKDA recorded as an allergy row
    for i in (3, 30, 66):
        charts[i]["allergies"] = [{"agent": "No Known Drug Allergies", "reaction": "", "criticality": "", "onset": None,
                                   "type": "nkda", "category": "", "severity": "NO"}]
        log["nkda_row"].append(charts[i]["vendor_id"])
    # assign severities incl LT / NO
    sev_cycle = ["MI", "MO", "LT", "NO", "MO", "MI", "LT"]
    k = 0
    for ch in charts:
        for a in ch["allergies"]:
            if "severity" in a:
                continue
            if a["criticality"] == "high":
                a["severity"] = "LT"
            else:
                a["severity"] = sev_cycle[k % len(sev_cycle)]
                k += 1
            log[f"allergy_severity_{a['severity']}"].append(ch["vendor_id"])
    # force at least some LT / NO even if no Synthea allergies exist
    for i, sev in ((11, "LT"), (12, "NO"), (45, "LT"), (46, "NO")):
        if not any(a.get("severity") == sev for a in charts[i]["allergies"]):
            charts[i]["allergies"].append({"agent": "Penicillin" if sev == "LT" else "Sulfa drugs",
                                           "reaction": "Anaphylaxis" if sev == "LT" else "Unknown",
                                           "criticality": "", "onset": "2011-06" if sev == "LT" else "2004",
                                           "type": "allergy", "category": "medication", "severity": sev,
                                           "onset_partial": True})
            log[f"allergy_severity_{sev}"].append(charts[i]["vendor_id"])
    # uncoded free-text allergy
    charts[19]["allergies"].append({"agent": "Seasonal - reacts to cats and dust (per pt)", "reaction": "sneezing, itchy eyes",
                                    "criticality": "", "onset": None, "type": "allergy", "category": "", "severity": "MI"})
    log["uncoded_free_text_allergy"].append(charts[19]["vendor_id"])
    # unmapped clinical free text blocks
    for i in (5, 27, 52, 83):
        charts[i]["cpp_freetext"] = ("CPP: pt prefers phone follow-up after 4pm. Lives alone, daughter checks in weekly. "
                                     "Reviewed advanced care wishes 2019 - wants comfort measures. Stamp: RECALL Q6M.")
        log["unmapped_cpp_freetext"].append(charts[i]["vendor_id"])
    # missing-DIN / free-text OTC meds
    for i in (9, 38, 71):
        charts[i]["meds"].append({"name": "Vitamin D 1000 IU (OTC)", "rxnorm": None, "start": "2018", "status": "active",
                                  "past": False, "dose": 1, "freq": "daily", "strength": "1000 IU", "form": "Tablet",
                                  "prescriber": "", "reason": "", "no_din": True, "start_partial": True})
        log["missing_din_otc_med"].append(charts[i]["vendor_id"])
    # partial dates on problem onsets are injected during XML writing (seeded per chart)
    # duplicates
    dupes = []
    specs = [
        (2, "hin", "same HIN, nickname first name"),
        (15, "namedob", "same name + DOB, HIN missing on duplicate"),
        (34, "hin", "same HIN + name, duplicate chart created after marriage (maiden-name note)"),
        (60, "namedob", "same name + DOB, HIN present but version code differs"),
    ]
    for n, (src, kind, why) in enumerate(specs):
        d = json.loads(json.dumps(charts[src]))
        d["vendor_id"] = str(5000 + n)
        d["chart_no"] = f"D{5000 + n}"
        d["duplicate_of"] = charts[src]["vendor_id"]
        d["dup_kind"] = kind
        if kind == "hin":
            if n == 0:
                d["first"] = d["first"][:3] if len(d["first"]) > 3 else d["first"]
        else:
            if n == 1:
                d["hin"] = ""
                d["hin_version"] = ""
            else:
                d["hin_version"] = "ZZ" if d["hin_version"] != "ZZ" else "YY"
        d["encounters"] = d["encounters"][-3:]
        d["labs"] = d["labs"][-10:]
        dupes.append(d)
        log["duplicates"].append({"duplicate_vendor_id": d["vendor_id"], "of_vendor_id": charts[src]["vendor_id"], "kind": kind, "why": why})
    return {"log": dict(log), "dupes": dupes}

# ---------------------------------------------------------------- CDS XML writing (shared core)

def new_doc(prefix_dt: str):
    nsmap = {None: CDS, prefix_dt: DT}
    root = etree.Element(f"{{{CDS}}}OmdCds", nsmap=nsmap)
    pr = etree.SubElement(root, f"{{{CDS}}}PatientRecord")
    return root, pr

def write_demographics(pr, ch, vendor):
    demo = etree.SubElement(pr, f"{{{CDS}}}Demographics")
    names = etree.SubElement(demo, f"{{{CDS}}}Names")
    if ch.get("prefix") in ("MR", "MRS", "MS", "DR", "MISS"):
        txt(names, "NamePrefix", {"MR": "Mr", "MRS": "Mrs", "MS": "Ms", "DR": "Dr", "MISS": "Miss"}[ch["prefix"]], DT)
    legal = etree.SubElement(names, f"{{{DT}}}LegalName")
    legal.set("namePurpose", "L")
    fn = etree.SubElement(legal, f"{{{DT}}}FirstName")
    txt(fn, "Part", ch["first"], DT)
    txt(fn, "PartType", "GIV", DT)
    ln = etree.SubElement(legal, f"{{{DT}}}LastName")
    txt(ln, "Part", ch["last"], DT)
    txt(ln, "PartType", "FAMC", DT)
    if ch.get("middle"):
        other = etree.SubElement(names, f"{{{DT}}}OtherNames")
        other.set("namePurpose", "AL")
        on = etree.SubElement(other, f"{{{DT}}}OtherName")
        txt(on, "Part", ch["middle"], DT)
        txt(on, "PartType", "GIV", DT)
    txt(demo, "DateOfBirth", ch["dob"])
    if ch.get("hin"):
        hc = etree.SubElement(demo, f"{{{CDS}}}HealthCard")
        txt(hc, "Number", ch["hin"], DT)
        if ch.get("hin_version"):
            txt(hc, "Version", ch["hin_version"], DT)
        if vendor != "oscar":
            txt(hc, "Expirydate", ch["hin_expiry"], DT)
        else:
            txt(hc, "Expirydate", ch["hin_expiry"], DT)
        txt(hc, "ProvinceCode", "CA-ON", DT)
    txt(demo, "ChartNumber", ch["chart_no"])
    txt(demo, "Gender", ch["gender"])
    txt(demo, "UniqueVendorIdSequence", ch["vendor_id"])
    addr = etree.SubElement(demo, f"{{{CDS}}}Address")
    addr.set("addressType", "R")
    st = etree.SubElement(addr, f"{{{DT}}}Structured")
    txt(st, "Line1", ch["address"], DT)
    txt(st, "City", ch["city"], DT)
    txt(st, "CountrySubdivisionCode", "CA-ON", DT)
    pz = etree.SubElement(st, f"{{{DT}}}PostalZipCode")
    txt(pz, "PostalCode", ch["postal"].replace(" ", ""), DT)
    add_phone(demo, ch["phone_home"], "R")
    if ch.get("phone_cell"):
        add_phone(demo, ch["phone_cell"], "C")
    txt(demo, "PreferredOfficialLanguage", ch["language"])
    ct = etree.SubElement(demo, f"{{{CDS}}}Contact")
    cp = etree.SubElement(ct, f"{{{CDS}}}ContactPurpose")
    txt(cp, "PurposeAsEnum", "EC", DT)
    nmx = etree.SubElement(ct, f"{{{CDS}}}Name")
    txt(nmx, "FirstName", ch["ec_name"][0], DT)
    txt(nmx, "LastName", ch["ec_name"][1], DT)
    add_phone(ct, ch["ec_phone"], "R")
    enr = etree.SubElement(demo, f"{{{CDS}}}Enrolment")
    eh = etree.SubElement(enr, f"{{{CDS}}}EnrolmentHistory")
    txt(eh, "EnrollmentStatus", "1")
    txt(eh, "EnrollmentDate", "2019-04-01")
    prov = ch["provider"]
    pp = etree.SubElement(demo, f"{{{CDS}}}PrimaryPhysician")
    add_name_simple(pp, "Name", prov["first"], prov["last"])
    txt(pp, "OHIPPhysicianId", prov["ohip"])
    txt(pp, "PrimaryPhysicianCPSO", prov["cpso"])
    if ch.get("email"):
        txt(demo, "Email", ch["email"])
    ps = etree.SubElement(demo, f"{{{CDS}}}PersonStatusCode")
    txt(ps, "PersonStatusAsEnum", "A")
    return demo

def chart_sections(pr, ch, vendor, rng, counts):
    def bump(k, n=1):
        counts[k] += n

    # Family history
    for f in ch["family"]:
        e = etree.SubElement(pr, f"{{{CDS}}}FamilyHistory")
        txt(e, "ProblemDiagnosisProcedureDescription", f["desc"])
        txt(e, "Relationship", f["rel"])
        bump("FamilyHistory")
    # Past health (resolved conditions + procedures)
    for p in ch["past"]:
        e = etree.SubElement(pr, f"{{{CDS}}}PastHealth")
        txt(e, "PastHealthProblemDescriptionOrProcedures", p["desc"])
        if p.get("snomed"):
            sc = etree.SubElement(e, f"{{{CDS}}}DiagnosisProcedureCode")
            txt(sc, "StandardCodingSystem", "SNOMED CT", DT)
            txt(sc, "StandardCode", p["snomed"], DT)
            txt(sc, "StandardCodeDescription", p["desc"], DT)
        add_date(e, "OnsetOrEventDate", partial_date(rng, p.get("onset")))
        add_date(e, "ResolvedDate", partial_date(rng, p.get("resolved")))
        bump("PastHealth")
    for p in ch["procedures"]:
        e = etree.SubElement(pr, f"{{{CDS}}}PastHealth")
        txt(e, "PastHealthProblemDescriptionOrProcedures", p["desc"])
        add_date(e, "ProcedureDate", partial_date(rng, p.get("date")))
        bump("PastHealth")
    # Problem list
    for p in ch["problems"]:
        e = etree.SubElement(pr, f"{{{CDS}}}ProblemList")
        txt(e, "ProblemDiagnosisDescription", p["desc"])
        if p.get("snomed"):
            sc = etree.SubElement(e, f"{{{CDS}}}DiagnosisCode")
            txt(sc, "StandardCodingSystem", "SNOMED CT", DT)
            txt(sc, "StandardCode", p["snomed"], DT)
            txt(sc, "StandardCodeDescription", p["desc"], DT)
        txt(e, "ProblemStatus", "Active")
        add_date(e, "OnsetDate", partial_date(rng, p.get("onset")))
        bump("ProblemList")
    if ch.get("cpp_freetext"):
        e = etree.SubElement(pr, f"{{{CDS}}}ProblemList")
        txt(e, "ProblemDiagnosisDescription", "Cumulative patient profile note")
        txt(e, "Notes", ch["cpp_freetext"])
        bump("ProblemList")
    # Risk factors
    seen = set()
    for r in ch["risks"]:
        key = (r["factor"], r["detail"])
        if key in seen:
            continue
        seen.add(key)
        e = etree.SubElement(pr, f"{{{CDS}}}RiskFactors")
        txt(e, "RiskFactor", r["factor"])
        txt(e, "ExposureDetails", r["detail"])
        add_date(e, "StartDate", partial_date(rng, r.get("date")))
        bump("RiskFactors")
        if len(seen) >= 4:
            break
    # Allergies
    for a in ch["allergies"]:
        e = etree.SubElement(pr, f"{{{CDS}}}AllergiesAndAdverseReactions")
        txt(e, "OffendingAgentDescription", a["agent"])
        txt(e, "PropertyOfOffendingAgent", "ND" if a.get("category") == "medication" else "UK")
        txt(e, "ReactionType", "AR" if a.get("type") == "allergy" else "AL")
        if a.get("onset"):
            if a.get("onset_partial"):
                o = a["onset"]
                add_date(e, "StartDate", ("YearMonth", o) if len(o) == 7 else ("YearOnly", o))
            else:
                add_date(e, "StartDate", partial_date(rng, a["onset"]))
        txt(e, "Severity", a.get("severity") or "NO")
        txt(e, "Reaction", a.get("reaction"))
        bump("AllergiesAndAdverseReactions")
    # Medications
    for m in ch["meds"]:
        e = etree.SubElement(pr, f"{{{CDS}}}MedicationsAndTreatments")
        if m.get("start"):
            if m.get("start_partial"):
                add_date(e, "StartDate", ("YearOnly", m["start"]))
            else:
                pd = partial_date(rng, m["start"])
                s = etree.SubElement(e, f"{{{CDS}}}PrescriptionWrittenDate")
                txt(s, "FullDateTime", m["start"][:19] if "T" in m["start"] else m["start"][:10] + "T00:00:00", DT)
                add_date(e, "StartDate", pd)
        txt(e, "DrugName", m["name"])
        if m.get("strength"):
            amt, _, unit = m["strength"].partition(" ")
            sm = etree.SubElement(e, f"{{{CDS}}}Strength")
            txt(sm, "Amount", amt, DT)
            txt(sm, "UnitOfMeasure", unit or "unit", DT)
        if m.get("dose"):
            txt(e, "Dosage", str(int(m["dose"])) if float(m["dose"]).is_integer() else str(m["dose"]))
        txt(e, "Form", m.get("form"))
        txt(e, "Frequency", m.get("freq"))
        lt = etree.SubElement(e, f"{{{CDS}}}LongTermMedication")
        txt(lt, "ynIndicatorsimple", "Y" if not m["past"] else "N", DT)
        pm = etree.SubElement(e, f"{{{CDS}}}PastMedications")
        txt(pm, "ynIndicatorsimple", "Y" if m["past"] else "N", DT)
        if m.get("prescriber"):
            parts = m["prescriber"].split()
            if len(parts) >= 2:
                pb = etree.SubElement(e, f"{{{CDS}}}PrescribedBy")
                add_name_simple(pb, "Name", parts[0], parts[-1])
        sig = " ".join(x for x in [f"{int(m['dose'])} {m['form'] or 'dose'}" if m.get("dose") else "", "PO" if "Oral" in (m.get("form") or "") else "", m.get("freq") or ""] if x)
        txt(e, "PrescriptionInstructions", sig or None)
        txt(e, "DrugDescription", f"RxNorm {m['rxnorm']}" if m.get("rxnorm") else None)
        bump("MedicationsAndTreatments")
    # Immunizations
    for im in ch["immun"]:
        e = etree.SubElement(pr, f"{{{CDS}}}Immunizations")
        txt(e, "ImmunizationName", im["name"])
        if im.get("cvx"):
            c = etree.SubElement(e, f"{{{CDS}}}ImmunizationCode")
            txt(c, "CodingSystem", "CVX", DT)
            txt(c, "value", im["cvx"], DT)
        if im.get("date"):
            d = etree.SubElement(e, f"{{{CDS}}}Date")
            txt(d, "FullDate", im["date"][:10], DT)
        rf = etree.SubElement(e, f"{{{CDS}}}RefusedFlag")
        txt(rf, "ynIndicatorsimple", "N", DT)
        bump("Immunizations")
    # Labs
    for l in ch["labs"]:
        e = etree.SubElement(pr, f"{{{CDS}}}LaboratoryResults")
        txt(e, "LaboratoryName", "LifeLabs" if int(hashlib.md5((l["name"] or "").encode()).hexdigest(), 16) % 2 else "Dynacare")
        txt(e, "TestNameReportedByLab", l["name"])
        txt(e, "LabTestCode", l.get("loinc"))
        txt(e, "TestName", l["name"])
        r = etree.SubElement(e, f"{{{CDS}}}Result")
        v = l["value"]
        txt(r, "Value", f"{v:.2f}".rstrip("0").rstrip(".") if isinstance(v, float) else str(v))
        txt(r, "UnitOfMeasure", l.get("unit") or None)
        if l.get("low") is not None:
            rr = etree.SubElement(e, f"{{{CDS}}}ReferenceRange")
            txt(rr, "LowLimit", str(l["low"]))
            if l.get("high") is not None:
                txt(rr, "HighLimit", str(l["high"]))
        elif l.get("rrtext"):
            rr = etree.SubElement(e, f"{{{CDS}}}ReferenceRange")
            txt(rr, "ReferenceRangeText", l["rrtext"])
        cd = etree.SubElement(e, f"{{{CDS}}}CollectionDateTime")
        txt(cd, "FullDateTime", (l["date"] or "2020-01-01")[:19], DT)
        fl = {"H": "H", "L": "L", "HH": "HH", "LL": "LL", "A": "A", "N": "N"}.get(l.get("flag"), "N")
        rf = etree.SubElement(e, f"{{{CDS}}}ResultNormalAbnormalFlag")
        txt(rf, "resultNormalAbnormalFlagAsEnum", fl, DT)
        bump("LaboratoryResults")
    # Appointments
    for a in ch["appts"]:
        e = etree.SubElement(pr, f"{{{CDS}}}Appointments")
        txt(e, "AppointmentTime", a["start"][11:19] or "09:00:00")
        txt(e, "Duration", "15")
        txt(e, "AppointmentStatus", a["status"])
        d = etree.SubElement(e, f"{{{CDS}}}AppointmentDate")
        txt(d, "FullDate", a["start"][:10], DT)
        pv = etree.SubElement(e, f"{{{CDS}}}Provider")
        add_name_simple(pv, "Name", ch["provider"]["first"], ch["provider"]["last"])
        txt(pv, "OHIPPhysicianId", ch["provider"]["ohip"])
        txt(e, "AppointmentPurpose", a["purpose"])
        bump("Appointments")
    # Care elements (vitals) grouped by date
    by_date = defaultdict(list)
    for v in ch["vitals"]:
        if v.get("date"):
            by_date[v["date"][:10]].append(v)
    for d in sorted(by_date)[-15:]:
        e = etree.SubElement(pr, f"{{{CDS}}}CareElements")
        for v in sorted(by_date[d], key=lambda v: {"Weight": 0, "Height": 1, "BP": 2}.get(v["kind"], 3)):  # CDS order
            if v["kind"] == "BP":
                bp = etree.SubElement(e, f"{{{CDS}}}BloodPressure")
                txt(bp, "SystolicBP", str(int(v["sys"])), DT)
                txt(bp, "DiastolicBP", str(int(v["dia"])), DT)
                txt(bp, "BPUnit", "mmHg", DT)
                dd = etree.SubElement(bp, f"{{{DT}}}Date")
                dd.text = d
            elif v["kind"] in ("Weight", "Height"):
                x = etree.SubElement(e, f"{{{CDS}}}{v['kind']}")
                val = v["value"]
                unit = v["unit"]
                if vendor == "ps_suite" and v["kind"] == "Weight" and rng.random() < 0.3:
                    val, unit = round(val * 2.20462, 1), "lbs"  # imperial quirk
                txt(x, v["kind"], f"{val:.1f}" if isinstance(val, float) else str(val), DT)
                txt(x, f"{v['kind']}Unit", "kg" if unit == "kg" else ("cm" if unit == "cm" else unit), DT)
                dd = etree.SubElement(x, f"{{{DT}}}Date")
                dd.text = d
        bump("CareElements")

def write_notes(pr, ch, vendor, rng, counts):
    for n in ch["encounters"]:
        e = etree.SubElement(pr, f"{{{CDS}}}ClinicalNotes")
        txt(e, "NoteType", "Physician Progress Note" if vendor == "oscar" else "Progress Note")
        note = n["note"]
        txt(e, "MyClinicalNotesContent", note)
        if n.get("date"):
            d = etree.SubElement(e, f"{{{CDS}}}EventDateTime")
            txt(d, "FullDateTime", n["date"][:19], DT)
        if n.get("provider"):
            parts = n["provider"].split()
            if len(parts) >= 2:
                pp = etree.SubElement(e, f"{{{CDS}}}ParticipatingProviders")
                add_name_simple(pp, "Name", parts[0], parts[-1])
                dd = etree.SubElement(pp, f"{{{CDS}}}DateTimeNoteCreated")
                txt(dd, "FullDateTime", (n.get("date") or "2020-01-01T00:00:00")[:19], DT)
        counts["ClinicalNotes"] += 1

def add_report(pr, counts, *, cls, subclass=None, fmt="Binary", ext="pdf", media: bytes | None = None,
               text_content: str | None = None, filepath: str | None = None, date: str | None = None,
               facility: str | None = None, notes: str | None = None, media_sink: list | None = None):
    e = etree.SubElement(pr, f"{{{CDS}}}Reports")
    txt(e, "Format", fmt)
    txt(e, "FileExtensionAndVersion", ext)
    if filepath:
        txt(e, "FilePath", filepath)
    if media is not None or text_content is not None:
        c = etree.SubElement(e, f"{{{CDS}}}Content")
        if text_content is not None:
            txt(c, "TextContent", text_content, DT)
        else:
            m = etree.SubElement(c, f"{{{DT}}}Media")
            if media_sink is not None:
                media_sink.append((m, media))  # filled later (large payload streamed)
            else:
                m.text = base64.encodebytes(media).decode("ascii")
    txt(e, "Class", cls)
    txt(e, "SubClass", subclass)
    if date:
        d = etree.SubElement(e, f"{{{CDS}}}EventDateTime")
        txt(d, "FullDate", date[:10], DT)
    txt(e, "SourceFacility", facility)
    txt(e, "Notes", notes)
    counts["Reports"] += 1
    return e

SECTION_ORDER = ["Demographics", "PersonalHistory", "FamilyHistory", "PastHealth", "ProblemList", "RiskFactors",
                 "AllergiesAndAdverseReactions", "MedicationsAndTreatments", "Immunizations", "LaboratoryResults",
                 "Appointments", "ClinicalNotes", "Reports", "CareElements", "AlertsAndSpecialNeeds", "NewCategory"]

def reorder_sections(pr):
    """Put PatientRecord children in the CDS schema sequence (stable within each section)."""
    kids = list(pr)
    def key(el):
        name = etree.QName(el).localname if isinstance(el.tag, str) else ""
        return SECTION_ORDER.index(name) if name in SECTION_ORDER else len(SECTION_ORDER)
    for el in sorted(kids, key=key):  # stable sort keeps relative order inside a section
        pr.append(el)

MEDIA_OPEN = re.compile(rb"<(?:[A-Za-z0-9_]+:)?Media(?:\s[^>]*)?>")
MEDIA_CLOSE = re.compile(rb"</(?:[A-Za-z0-9_]+:)?Media\s*>")

def extract_inline_media(data: bytes):
    """Pull inline base64 <Media> payloads out before DOM parsing (mirrors one_click_migration
    attachments.py, which stream-extracts inline media before the XML parse so libxml2's
    10 MB text-node limit is never hit). Returns (xml_without_payloads, [decoded_payloads])."""
    out, payloads, pos = [], [], 0
    while True:
        m = MEDIA_OPEN.search(data, pos)
        if not m:
            break
        c = MEDIA_CLOSE.search(data, m.end())
        if not c:
            raise ValueError("unterminated <Media>")
        payloads.append(base64.b64decode(b"".join(data[m.end():c.start()].split())))
        out.append(data[pos:m.end()])
        pos = c.start()
    out.append(data[pos:])
    return b"".join(out), payloads

def serialize(root, indent="  ") -> bytes:
    etree.indent(root, space=indent)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8", pretty_print=False)

def zip_write(zf: zipfile.ZipFile, arcname: str, data: bytes):
    zi = zipfile.ZipInfo(arcname, date_time=ZIP_DATE)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    zf.writestr(zi, data)

def dob_ddmmyyyy(dob):
    return dob[8:10] + dob[5:7] + dob[0:4]

def safe(s):
    return re.sub(r"[^A-Za-z0-9\-]", "", s)

# ---------------------------------------------------------------- vendor packs

def build_packs(charts_in):
    os.makedirs(OUT, exist_ok=True)
    manifest = {}
    large_pdf = None

    for vendor in ("ps_suite", "accuro", "oscar"):
        charts = json.loads(json.dumps(charts_in))
        edge = apply_edge_cases(charts, vendor)
        allcharts = charts + edge["dupes"]
        pdir = os.path.join(OUT, f"{vendor}_100")
        if os.path.exists(pdir):
            shutil.rmtree(pdir)
        os.makedirs(pdir)
        counts = Counter()
        xml_names = []
        extra_files = []
        zpath = os.path.join(pdir, f"{vendor}_cds_100.zip")
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for ch in allcharts:
                rng = random.Random(f"{vendor}-{ch['vendor_id']}-{ch['synthea_id']}")
                prefix = "cdsd" if vendor == "oscar" else "cds_dt"
                root, pr = new_doc(prefix)
                demo = write_demographics(pr, ch, vendor)
                chart_sections(pr, ch, vendor, rng, counts)
                write_notes(pr, ch, vendor, rng, counts)
                fname = f"{safe(ch['first'])}_{safe(ch['last'])}_{ch['vendor_id']}_{dob_ddmmyyyy(ch['dob'])}.xml"
                media_sink = []
                folder = ""

                if vendor == "ps_suite":
                    # inline base64 attachments; PS Suite custom unmapped tags; Windows-1252-style punctuation in notes
                    if ch["idx"] % 3 == 0 or ch.get("duplicate_of"):
                        pdf = make_pdf(f"Consultation report - {ch['last']}, {ch['first']} (SYNTHETIC)",
                                       ["Referring physician: Dr. " + ch["provider"]["first"] + " " + ch["provider"]["last"],
                                        "Reason: specialist consultation.", "Findings: see attached narrative.",
                                        "Synthetic test document - no real patient data."])
                        add_report(pr, counts, cls="Consultant Report", subclass="Consultation", media=pdf,
                                   date=(ch["encounters"][-1]["date"] if ch["encounters"] else "2021-05-01"),
                                   facility="Synthetic Specialist Clinic")
                    if ch["idx"] % 5 == 1:
                        add_report(pr, counts, cls="Lab Report", subclass="Biochemistry", fmt="Text", ext="txt",
                                   text_content="SYNTHETIC LAB REPORT\nHbA1c 6.1 %\nFasting glucose 5.4 mmol/L",
                                   date="2022-03-14", facility="LifeLabs")
                    if ch["idx"] == 8:
                        if large_pdf is None:
                            large_pdf = make_large_pdf(10_500_000, seed=42)
                        add_report(pr, counts, cls="Medical Records Report", subclass="Scanned historical chart",
                                   media=large_pdf, date="2015-09-02", notes="Scanned paper chart imported 2015",
                                   media_sink=media_sink)
                    # custom unmapped PS Suite tags (outside CDS namespace)
                    cf = etree.SubElement(pr, "{urn:pssuite:custom}PSSuiteCustomFields")
                    etree.SubElement(cf, "{urn:pssuite:custom}RecallStamp").text = "Pap due 2027-03; FIT due 2026-11"
                    etree.SubElement(cf, "{urn:pssuite:custom}PatientFlag").text = "VIP" if ch["idx"] % 17 == 0 else ""
                    counts["PSSuiteCustomFields(unmapped)"] += 1
                    if ch.get("cpp_freetext"):
                        demo_note = etree.SubElement(demo, "{urn:pssuite:custom}StickyNote")
                        demo_note.text = "Front desk: update pharmacy"
                    arc = fname
                elif vendor == "accuro":
                    folder = f"{safe(ch['last'])}_{safe(ch['first'])}_{ch['vendor_id']}/"
                    # PDF chart attachments as companion files in the per-patient folder (FilePath reference)
                    pdfname = f"{safe(ch['last'])}_{safe(ch['first'])}_{ch['vendor_id']}_chart_summary.pdf"
                    pdf = make_pdf(f"Accuro chart summary - {ch['last']}, {ch['first']} (SYNTHETIC)",
                                   [f"DOB: {ch['dob']}", f"HIN: {ch['hin'] or 'n/a'}",
                                    f"Active problems: {len(ch['problems'])}", f"Medications: {len(ch['meds'])}",
                                    "Synthetic test document - no real patient data."])
                    zip_write(zf, folder + pdfname, pdf)
                    extra_files.append(folder + pdfname)
                    add_report(pr, counts, cls="Medical Records Report", subclass="Chart Summary", filepath=pdfname,
                               date="2026-12-01")
                    if ch["idx"] % 4 == 2:
                        formpdf = f"{safe(ch['last'])}_{ch['vendor_id']}_custom_form.pdf"
                        zip_write(zf, folder + formpdf, make_pdf("Custom intake form (SYNTHETIC)", ["Accuro custom form export"]))
                        extra_files.append(folder + formpdf)
                        add_report(pr, counts, cls="Other Letter", subclass="Custom Form", filepath=formpdf, date="2023-08-10")
                    # unmapped custom form text
                    nc = etree.SubElement(pr, f"{{{CDS}}}NewCategory")
                    txt(nc, "CategoryName", "Accuro Custom Forms")
                    txt(nc, "CategoryDescription", "Custom form responses exported as free text")
                    residual(nc, "FormName", "Annual Health Review Form")
                    residual(nc, "FormText", "Smoking: never. Alcohol: 2 drinks/week. Exercise: walks 30 min 3x/week. PHQ-9 score 3.")
                    counts["NewCategory"] += 1
                    if ch["idx"] % 6 == 0:
                        cn = etree.SubElement(pr, f"{{{CDS}}}ClinicalNotes")
                        txt(cn, "NoteType", "Progress Note")
                        txt(cn, "MyClinicalNotesContent", "[Custom Form: Diabetes Flowsheet]\nA1c target <7. Foot exam done. Eye exam due next year.\n(free-text form export)")
                        counts["ClinicalNotes"] += 1
                    arc = folder + fname
                else:  # oscar
                    prov = ch["provider"]
                    folder = f"{prov['first']}_{prov['last']}_{prov['ohip']}/"
                    # OSCAR residual info: long text truncated with '... (see residual)'
                    if ch.get("cpp_freetext") or ch["idx"] % 7 == 3:
                        full = (ch.get("cpp_freetext") or "") + " Family history narrative: " + \
                               "Mother diagnosed with hypertension in her 50s and type 2 diabetes later; father had coronary artery disease; " \
                               "maternal grandmother had breast cancer. Patient reports no known hereditary kidney disease."
                        fh = etree.SubElement(pr, f"{{{CDS}}}FamilyHistory")
                        residual(fh, "ProblemDiagnosisProcedureDescription", full)
                        txt(fh, "ProblemDiagnosisProcedureDescription", full[:227] + "... (see residual)")
                        counts["FamilyHistory"] += 1
                    # OSCAR puts non-injection preventions (Pap, mammogram) into PastHealth with ProcedureDate
                    if ch["gender"] == "F" and ch["idx"] % 2 == 0:
                        ph = etree.SubElement(pr, f"{{{CDS}}}PastHealth")
                        txt(ph, "PastHealthProblemDescriptionOrProcedures", "Pap")
                        add_date(ph, "ProcedureDate", ("FullDate", f"202{ch['idx'] % 5}-0{(ch['idx'] % 9) + 1}-15"))
                        counts["PastHealth"] += 1
                    # inline binary documents (OSCAR embeds eDocs as base64 Media)
                    if ch["idx"] % 4 == 1:
                        pdf = make_pdf(f"HRM report - {ch['last']} (SYNTHETIC)", ["Hospital report manager document.", "Synthetic."])
                        add_report(pr, counts, cls="Diagnostic Imaging Report", subclass="X-Ray", media=pdf, date="2020-10-05",
                                   facility="Synthetic Hospital")
                    if ch["idx"] % 9 == 4:
                        add_report(pr, counts, cls="Other Letter", fmt="Text", ext="txt",
                                   text_content="Synthetic text document from OSCAR eDocs.", date="2019-02-02")
                    arc = folder + fname

                reorder_sections(pr)  # after all vendor-specific sections are added
                data = serialize(root, indent="   " if vendor == "oscar" else "  ")
                if media_sink:
                    # stream the large base64 payload into the serialized XML without holding a DOM copy
                    marker_tag = b"<cdsd:Media/>" if prefix == "cdsd" else b"<cds_dt:Media/>"
                    assert data.count(marker_tag) == 1, data.count(marker_tag)
                    open_tag = marker_tag.replace(b"/>", b">")
                    close_tag = b"</" + marker_tag[1:-2] + b">"
                    b64 = base64.encodebytes(media_sink[0][1])
                    data = data.replace(marker_tag, open_tag + b"\n" + b64 + close_tag)
                    counts["LargeAttachmentBytes"] = len(media_sink[0][1])
                if vendor == "ps_suite" and ch["idx"] in (14, 49):
                    # legacy smart quotes (valid UTF-8 here) - encoding quirk stand-in
                    data = data.replace(b"Reviewed", "Reviewed \u201cpaper chart\u201d".encode("utf-8"), 1)
                zip_write(zf, arc, data)
                xml_names.append(arc)

            # manifests / logs
            if vendor == "oscar":
                readme = "\n".join([
                    "Physician Group\t\t\t\t\t: Synthetic OSCAR Family Health Team",
                    "CMS Vendor, Product & Version\t  : OSCAR McMaster (synthetic export)",
                    "Application Support Contact\t\t: support@example.test",
                    "Date and Time stamp\t\t\t\t: 2026-12-18 09:00:00 AM",
                    f"Total patients files extracted\t : {len(xml_names)}",
                    "Number of errors\t\t\t\t   : 0",
                    "Patient ID range\t\t\t\t   : 1000-5003",
                    "",
                ])
                zip_write(zf, "ReadMe.txt", readme.encode())
                hdr = " ID | History | History | Health | List | Factor | Allergy | Medication | Immunization | Labs | Appointment | Clinical Note | Report | Report2 | Elements | Alert |"
                zip_write(zf, "ExportEvent.log", (hdr + "\n" + "-" * len(hdr) + "\n").encode())
            else:
                vendor_label = {"ps_suite": "TELUS Health PS Suite (synthetic)", "accuro": "QHR Technologies Accuro EMR (synthetic)"}[vendor]
                readme = "\n".join([
                    "Physician Group: Synthetic Ontario Family Practice",
                    f"CMS Vendor, Product & Version: {vendor_label}",
                    "Date and Time stamp: 2026-12-18 09:00:00",
                    f"Total patients files extracted: {len(xml_names)}",
                    "",
                ])
                zip_write(zf, "ReadMe.txt", readme.encode())
                zip_write(zf, "ExportEvent.log", b"Export completed (synthetic).\n")

        # PS Suite supplemental native-menu exports (outside the CDS zip, as clinics export them separately)
        if vendor == "ps_suite":
            with open(os.path.join(pdir, "PatientList.txt"), "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["Patient Name", "Health Card", "DOB", "Sex", "Address", "City", "Postal Code", "Home Phone", "Email", "Status"])
                for ch in allcharts:
                    w.writerow([f"{ch['last']}, {ch['first']}", (ch["hin"] + ch["hin_version"]) if ch["hin"] else "",
                                ch["dob"], ch["gender"], ch["address"], ch["city"], ch["postal"], ch["phone_home"],
                                ch["email"], "Active"])
            with open(os.path.join(pdir, "Appointments.csv"), "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["Date", "Time", "Duration", "Patient", "Health Card", "Provider", "Reason", "Status"])
                for ch in allcharts:
                    for a in ch["appts"]:
                        if a["status"] == "Booked":
                            w.writerow([a["start"][:10], a["start"][11:16], 15, f"{ch['last']}, {ch['first']}", ch["hin"],
                                        f"Dr. {ch['provider']['first']} {ch['provider']['last']}", a["purpose"], "Booked"])
            with open(os.path.join(pdir, "AddressBook.csv"), "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["Name", "Specialty", "Address", "City", "Phone", "Fax", "CPSO"])
                for row in [("Dr. Synthetic Cardiologist", "Cardiology", "100 King St W", "Toronto", "416-555-0101", "416-555-0102", "80001"),
                            ("Dr. Synthetic Dermatologist", "Dermatology", "22 Rideau St", "Ottawa", "613-555-0111", "613-555-0112", "80002"),
                            ("Synthetic Imaging Clinic", "Diagnostic Imaging", "5 Main St", "Hamilton", "905-555-0121", "905-555-0122", ""),
                            ("Dr. Synthetic Endocrinologist", "Endocrinology", "77 Dundas St", "London", "519-555-0131", "519-555-0132", "80004")]:
                    w.writerow(row)

        manifest[vendor] = {"zip": zpath, "dir": pdir, "xml_entries": xml_names, "extra_files": extra_files,
                            "counts": dict(counts), "edges": edge["log"], "charts": len(allcharts)}
    return manifest

# ---------------------------------------------------------------- verification

CLINICAL = ["PersonalHistory", "FamilyHistory", "PastHealth", "ProblemList", "RiskFactors", "AllergiesAndAdverseReactions",
            "MedicationsAndTreatments", "Immunizations", "LaboratoryResults", "Appointments", "ClinicalNotes", "Reports",
            "CareElements", "AlertsAndSpecialNeeds", "NewCategory"]

def verify(manifest):
    parser_factory = lambda: etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    schema = None
    try:
        xsd_doc = etree.parse(os.path.join(XSD_DIR, "EMR_Data_Migration_Schema.xsd"))
        schema = etree.XMLSchema(xsd_doc)
    except Exception as ex:  # pragma: no cover
        print("XSD load failed:", ex)
    report = {}
    for vendor, m in manifest.items():
        r = {"zip": m["zip"], "zip_bytes": os.path.getsize(m["zip"]), "files": {}, "xml_files": 0, "parse_ok": 0,
             "parse_fail": [], "xsd_valid": 0, "xsd_invalid": 0, "xsd_first_errors": [], "patients": 0,
             "unique_vendor_ids": 0, "records": Counter(), "hin_present": 0, "email_present": 0,
             "severity": Counter(), "partial_dates": Counter(), "media_inline": 0, "filepath_refs": 0,
             "largest_media_decoded_bytes": 0, "large_media_files": [], "namespaces": set(), "folders": set(), "unmapped_tags": Counter()}
        vids = []
        with zipfile.ZipFile(m["zip"]) as zf:
            bad = zf.testzip()
            r["zip_crc_ok"] = bad is None
            for info in zf.infolist():
                r["files"][info.filename] = info.file_size
                if "/" in info.filename.rstrip("/"):
                    r["folders"].add(info.filename.split("/")[0] + "/")
                if not info.filename.endswith(".xml"):
                    continue
                r["xml_files"] += 1
                data = zf.read(info)
                try:
                    data, payloads = extract_inline_media(data)
                    for pl in payloads:
                        r["media_inline"] += 1
                        if len(pl) > 10_000_000:
                            r["large_media_files"].append({"file": info.filename, "decoded_bytes": len(pl),
                                                           "pdf_header": pl.startswith(b"%PDF-"),
                                                           "pdf_eof": pl.rstrip().endswith(b"%%EOF")})
                        r["largest_media_decoded_bytes"] = max(r["largest_media_decoded_bytes"], len(pl))
                    root = etree.fromstring(data, parser_factory())
                    r["parse_ok"] += 1
                except Exception as ex:
                    r["parse_fail"].append((info.filename, str(ex)))
                    continue
                for pfx, uri in (root.nsmap or {}).items():
                    r["namespaces"].add(f"{pfx or '(default)'}={uri}")
                if schema is not None:
                    if schema.validate(root):
                        r["xsd_valid"] += 1
                    else:
                        r["xsd_invalid"] += 1
                        if len(r["xsd_first_errors"]) < 5:
                            r["xsd_first_errors"].append(f"{info.filename}: {schema.error_log.last_error.message if schema.error_log.last_error is not None else ''}")
                for el in root.iter():
                    if not isinstance(el.tag, str):
                        continue
                    q = etree.QName(el)
                    if q.namespace not in (CDS, DT):
                        r["unmapped_tags"][f"{{{q.namespace}}}{q.localname}"] += 1
                    if q.namespace == CDS and q.localname in CLINICAL:
                        r["records"][q.localname] += 1
                    if q.localname == "Media" and el.text and el.text.strip():
                        raise AssertionError("Media payload left after extraction")
                    if q.localname == "FilePath":
                        r["filepath_refs"] += 1
                    if q.localname in ("YearOnly", "YearMonth"):
                        r["partial_dates"][q.localname] += 1
                    if q.localname == "Severity":
                        r["severity"][el.text] += 1
                demos = root.findall(f".//{{{CDS}}}Demographics")
                r["patients"] += len(demos)
                for d in demos:
                    vids.append(d.findtext(f"{{{CDS}}}UniqueVendorIdSequence"))
                    if d.find(f"{{{CDS}}}HealthCard") is not None:
                        r["hin_present"] += 1
                    if d.findtext(f"{{{CDS}}}Email"):
                        r["email_present"] += 1
        r["unique_vendor_ids"] = len(set(vids))
        for k in ("records", "severity", "partial_dates", "unmapped_tags"):
            r[k] = dict(r[k])
        r["namespaces"] = sorted(r["namespaces"])
        r["folders"] = sorted(r["folders"])
        r["total_clinical_records"] = sum(r["records"].values())
        r["xml_uncompressed_bytes"] = sum(v for k, v in r["files"].items() if k.endswith(".xml"))
        r["zip_entries"] = len(r["files"])
        del r["files"]
        sup = {}
        for fn in sorted(os.listdir(m["dir"])):
            sup[fn] = os.path.getsize(os.path.join(m["dir"], fn))
        r["pack_dir_files"] = sup
        r["edges"] = m["edges"]
        report[vendor] = r
    with open(os.path.join(OUT, "verification_report.json"), "w") as fh:
        json.dump(report, fh, indent=2, default=str)
    return report

def main():
    roster = load_patients()
    print(f"living Synthea patients available: {len(roster)}")
    charts = []
    for i, (_pid, f) in enumerate(roster[:N_UNIQUE]):
        sp = load_one(f)          # one bundle in memory at a time
        charts.append(normalize(i, sp))
        del sp
    manifest = build_packs(charts)
    rep = verify(manifest)
    print(json.dumps(rep, indent=2, default=str))

if __name__ == "__main__":
    main()
