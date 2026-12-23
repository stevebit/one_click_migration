"""Automatic EMR adapter, migration mode, and file-role detection for Step 1 Drop Export.

Inspects filenames, bounded CSV/TXT header lines, ZIP member listings, ReadMe.txt, and
bounded XML header bytes without ever logging PHI or expanding XML entities/DTDs.
"""

from __future__ import annotations

import csv
import io
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.adapters import ADAPTERS

_IGNORABLE_BASENAMES = frozenset({".ds_store", "thumbs.db", "desktop.ini"})
_DTD_OR_ENTITY_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def is_ignorable_upload_filename(filename: str | None) -> bool:
    """Return True for OS metadata junk files produced by folder drops (e.g. .DS_Store)."""
    raw = (filename or "").replace("\\", "/").strip()
    if not raw:
        return True
    parts = [p for p in raw.split("/") if p]
    if any(p == "__MACOSX" for p in parts):
        return True
    base = parts[-1].lower()
    return base in _IGNORABLE_BASENAMES or base.startswith("._")


@dataclass
class DetectedFile:
    filename: str
    role: str
    ambiguous: bool = False
    reason: str = ""
    adapter_hint: str | None = None
    mode_hint: str | None = None
    is_loose_xml: bool = False


@dataclass
class DetectionResult:
    adapter_name: str
    adapter_display_name: str
    adapter_confidence: str  # "high" | "medium" | "low"
    adapter_ambiguous: bool
    adapter_reason: str
    mode: str  # "initial" | "delta" | "bulk_pdf"
    files: list[DetectedFile] = field(default_factory=list)

    @property
    def has_ambiguous_files(self) -> bool:
        return any(f.ambiguous for f in self.files)

    @property
    def requires_override_prompt(self) -> bool:
        return self.adapter_ambiguous or self.has_ambiguous_files

    def to_dict(self) -> dict[str, Any]:
        return {
            "adapter_name": self.adapter_name,
            "adapter_display_name": self.adapter_display_name,
            "adapter_confidence": self.adapter_confidence,
            "adapter_ambiguous": self.adapter_ambiguous,
            "adapter_reason": self.adapter_reason,
            "mode": self.mode,
            "requires_override_prompt": self.requires_override_prompt,
            "files": [
                {
                    "filename": f.filename,
                    "role": f.role,
                    "ambiguous": f.ambiguous,
                    "reason": f.reason,
                    "is_loose_xml": f.is_loose_xml,
                }
                for f in self.files
            ],
        }


def _match_adapter_from_text(text: str) -> tuple[str | None, str]:
    """Identify an Ontario EMR adapter from non-PHI text (filename, ReadMe, or XML header tags)."""
    low = text.lower()
    if any(k in low for k in ("ps_suite", "ps suite", "pssuite", "telus health ps", "ps-suite")):
        return "ps_suite", "PS Suite signature detected"
    if any(k in low for k in ("telus_chr", "telus chr", "collaborative health record", "chr_export", "chr qnaire", "<class>qnaire")):
        return "telus_chr", "TELUS CHR signature detected"
    if any(k in low for k in ("accuro", "qhr", "acc_lab")):
        return "accuro", "QHR Accuro signature detected"
    if any(k in low for k in ("avaros",)):
        return "avaros", "Avaros EMR signature detected"
    if any(k in low for k in ("oscar", "wellstar")):
        return "oscar", "OSCAR Pro signature detected"
    if any(k in low for k in ("bulk_pdf", "bulk_chart", "bulk pdf")):
        return "bulk_pdf", "Bulk PDF archive signature detected"
    return None, ""


def _match_adapter_from_xml_header(xml_bytes: bytes) -> tuple[str | None, str]:
    """Safely inspect bounded XML header bytes (never parses DTDs or logs PHI)."""
    if not xml_bytes or _DTD_OR_ENTITY_RE.search(xml_bytes):
        return None, ""
    snippet = xml_bytes[:16384].decode("utf-8", errors="ignore")
    hit, reason = _match_adapter_from_text(snippet)
    if hit:
        return hit, f"{reason} in XML header"
    # Vendor ID prefixes commonly used in PS Suite / Accuro / OSCAR / CHR / Avaros CDS exports
    m = re.search(r"<UniqueVendorIdSequence>\s*([A-Za-z0-9_-]{2,20})", snippet, re.IGNORECASE)
    if m:
        prefix = m.group(1).upper()
        if prefix.startswith("PS-") or prefix.startswith("PSS"):
            return "ps_suite", "PS Suite vendor ID prefix in CDS XML"
        if prefix.startswith("ACC-") or prefix.startswith("ACCURO"):
            return "accuro", "Accuro vendor ID prefix in CDS XML"
        if prefix.startswith("OSC-") or prefix.startswith("OSCAR"):
            return "oscar", "OSCAR vendor ID prefix in CDS XML"
        if prefix.startswith("CHR-"):
            return "telus_chr", "TELUS CHR vendor ID prefix in CDS XML"
        if prefix.startswith("AVR-") or prefix.startswith("AVAROS"):
            return "avaros", "Avaros vendor ID prefix in CDS XML"
    return None, ""


def _inspect_tabular_header(file_path: Path) -> set[str]:
    """Read only the first header line of a CSV/TXT file and return normalized column names."""
    try:
        with open(file_path, "rb") as fh:
            first_bytes = fh.read(4096)
        text = first_bytes.decode("utf-8-sig", errors="ignore")
        first_line = text.splitlines()[0] if text.splitlines() else ""
        if not first_line.strip():
            return set()
        delimiter = "\t" if "\t" in first_line and "," not in first_line else ","
        cols = next(csv.reader(io.StringIO(first_line), delimiter=delimiter), [])
        return {re.sub(r"[^a-z0-9]+", "", c.strip().lower()) for c in cols if c.strip()}
    except Exception:
        return set()


def _detect_single_file(filename: str, file_path: Path) -> DetectedFile:
    base = Path(filename.replace("\\", "/")).name
    low = base.lower()
    ext = Path(base).suffix.lower()

    adapter_hint, adapter_reason = _match_adapter_from_text(filename)
    mode_hint = "delta" if "delta" in low else None

    if ext == ".zip":
        xml_count = 0
        pdf_count = 0
        json_count = 0
        has_omd_cds = False
        zip_adapter_hint = adapter_hint
        zip_adapter_reason = adapter_reason
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                members = [m for m in zf.infolist() if not m.is_dir() and not is_ignorable_upload_filename(m.filename)]
                xml_members = []
                for m in members:
                    ml = m.filename.lower()
                    if ml.endswith(".xml"):
                        xml_count += 1
                        if len(xml_members) < 3:
                            xml_members.append(m)
                    elif ml.endswith(".pdf"):
                        pdf_count += 1
                    elif ml.endswith(".json"):
                        json_count += 1
                    elif Path(m.filename).name.lower() == "readme.txt" and not zip_adapter_hint:
                        readme_txt = zf.read(m)[:8192].decode("utf-8", errors="ignore")
                        h, r = _match_adapter_from_text(readme_txt)
                        if h:
                            zip_adapter_hint, zip_adapter_reason = h, f"{r} in ReadMe.txt"

                for xm in xml_members:
                    # Bounded read of XML member header
                    with zf.open(xm, "r") as xfh:
                        head = xfh.read(16384)
                    if b"OmdCds" in head or b"PatientRecord" in head:
                        has_omd_cds = True
                    if not zip_adapter_hint:
                        h, r = _match_adapter_from_xml_header(head)
                        if h:
                            zip_adapter_hint, zip_adapter_reason = h, r
        except (zipfile.BadZipFile, OSError):
            # Validation step will reject invalid ZIP archives with a clear message.
            return DetectedFile(
                filename=base,
                role="cds_zip",
                ambiguous=False,
                reason="ZIP archive",
                adapter_hint=zip_adapter_hint,
                mode_hint=mode_hint,
            )

        if xml_count > 0 or has_omd_cds:
            return DetectedFile(
                filename=base,
                role="cds_zip",
                ambiguous=False,
                reason=zip_adapter_reason or f"OntarioMD CDS XML archive ({xml_count} XML files)",
                adapter_hint=zip_adapter_hint,
                mode_hint=mode_hint,
            )
        if pdf_count > 0 and xml_count == 0:
            return DetectedFile(
                filename=base,
                role="bulk_pdf_zip",
                ambiguous=False,
                reason=f"Bulk PDF chart archive ({pdf_count} PDF files)",
                adapter_hint="bulk_pdf",
                mode_hint="bulk_pdf",
            )
        if json_count > 0 and xml_count == 0:
            return DetectedFile(
                filename=base,
                role="chr_json_zip",
                ambiguous=False,
                reason=f"JSON export archive ({json_count} JSON files)",
                adapter_hint=zip_adapter_hint or "telus_chr",
                mode_hint=mode_hint,
            )
        # Fallback for empty or unrecognized ZIP
        if "bulk" in low or "pdf" in low:
            return DetectedFile(
                filename=base,
                role="bulk_pdf_zip",
                ambiguous=False,
                reason="Filename matched Bulk PDF archive",
                adapter_hint="bulk_pdf",
                mode_hint="bulk_pdf",
            )
        return DetectedFile(
            filename=base,
            role="cds_zip",
            ambiguous=True,
            reason="ZIP archive with unrecognized contents",
            adapter_hint=zip_adapter_hint,
            mode_hint=mode_hint,
        )

    if ext in {".csv", ".txt"}:
        cols = _inspect_tabular_header(file_path)
        if "appointment" in low or "appt" in low or ({"appointmentid"} & cols) or ({"starttime", "duration"} <= cols):
            return DetectedFile(
                filename=base,
                role="appointments_csv",
                ambiguous=False,
                reason="Appointments schedule CSV",
                adapter_hint=adapter_hint,
                mode_hint=mode_hint,
            )
        if "address" in low or "directory" in low or ({"organizationtype"} & cols) or ({"cpso", "fax"} <= cols):
            return DetectedFile(
                filename=base,
                role="address_book_csv",
                ambiguous=False,
                reason="Address book / referral directory CSV",
                adapter_hint=adapter_hint,
                mode_hint=mode_hint,
            )
        if (
            "patient" in low
            or "roster" in low
            or ({"patientid"} & cols and ({"lastname", "dob", "healthcardnumber", "firstname"} & cols))
        ):
            return DetectedFile(
                filename=base,
                role="patient_list_csv",
                ambiguous=False,
                reason="Patient roster / demographics list",
                adapter_hint=adapter_hint,
                mode_hint=mode_hint,
            )
        return DetectedFile(
            filename=base,
            role="other",
            ambiguous=True,
            reason="Unrecognized CSV/TXT headers — select role if needed",
            adapter_hint=adapter_hint,
            mode_hint=mode_hint,
        )

    if ext == ".xml":
        try:
            with open(file_path, "rb") as fh:
                head = fh.read(16384)
            h, r = _match_adapter_from_xml_header(head)
            if h and not adapter_hint:
                adapter_hint, adapter_reason = h, r
        except OSError:
            pass
        return DetectedFile(
            filename=base,
            role="cds_zip",
            ambiguous=False,
            reason=adapter_reason or "OntarioMD CDS patient XML (will bundle into CDS archive)",
            adapter_hint=adapter_hint,
            mode_hint=mode_hint,
            is_loose_xml=True,
        )

    if ext == ".pdf":
        return DetectedFile(
            filename=base,
            role="chart_pdf",
            ambiguous=False,
            reason="Patient chart PDF",
            adapter_hint=adapter_hint,
            mode_hint=mode_hint,
        )

    return DetectedFile(
        filename=base,
        role="other",
        ambiguous=True,
        reason="Unrecognized file type",
        adapter_hint=adapter_hint,
        mode_hint=mode_hint,
    )


def detect_export_kit(
    files: list[tuple[str, Path]],
    *,
    adapter_override: str | None = None,
    mode_override: str | None = None,
    file_role_overrides: dict[str, str] | None = None,
) -> DetectionResult:
    """Auto-detect EMR adapter, migration mode, and per-file roles from dropped export files."""
    overrides = file_role_overrides or {}
    detected_files: list[DetectedFile] = []
    adapter_votes: list[tuple[str, str]] = []
    mode_hints: list[str] = []

    for orig_name, fpath in files:
        if is_ignorable_upload_filename(orig_name):
            continue
        df = _detect_single_file(orig_name, fpath)
        base = Path(orig_name.replace("\\", "/")).name
        if orig_name in overrides:
            df.role = overrides[orig_name]
            df.ambiguous = False
            df.reason = "Role selected manually"
        elif base in overrides:
            df.role = overrides[base]
            df.ambiguous = False
            df.reason = "Role selected manually"
        if df.adapter_hint:
            adapter_votes.append((df.adapter_hint, df.reason))
        if df.mode_hint:
            mode_hints.append(df.mode_hint)
        detected_files.append(df)

    has_cds = any(f.role == "cds_zip" for f in detected_files)
    has_bulk_pdf = any(f.role == "bulk_pdf_zip" for f in detected_files)
    has_chr_json = any(f.role == "chr_json_zip" for f in detected_files)
    has_ps_suite_txt_list = any(
        f.role == "patient_list_csv" and f.filename.lower().endswith(".txt")
        for f in detected_files
    )

    if adapter_override and adapter_override in ADAPTERS:
        adapter_name = adapter_override
        adapter_confidence = "high"
        adapter_ambiguous = False
        adapter_reason = "Adapter selected manually"
    elif adapter_votes:
        # Prioritize non-bulk_pdf CDS vendor match if a CDS archive is present
        chosen = adapter_votes[0]
        if has_cds:
            for v in adapter_votes:
                if v[0] != "bulk_pdf":
                    chosen = v
                    break
        adapter_name, adapter_reason = chosen
        adapter_confidence = "high"
        adapter_ambiguous = False
    elif has_bulk_pdf and not has_cds:
        adapter_name = "bulk_pdf"
        adapter_confidence = "high"
        adapter_ambiguous = False
        adapter_reason = "Bulk PDF chart archive detected"
    elif has_chr_json and not has_cds:
        adapter_name = "telus_chr"
        adapter_confidence = "high"
        adapter_ambiguous = False
        adapter_reason = "TELUS CHR JSON archive detected"
    elif has_ps_suite_txt_list and has_cds:
        adapter_name = "ps_suite"
        adapter_confidence = "medium"
        adapter_ambiguous = False
        adapter_reason = "OntarioMD CDS XML + PS Suite PatientList.txt detected"
    else:
        # Generic OntarioMD CDS XML without an explicit EMR vendor marker
        adapter_name = "ps_suite"
        adapter_confidence = "low"
        adapter_ambiguous = True
        adapter_reason = "Generic OntarioMD CDS export — confirm source EMR if not PS Suite"

    if mode_override in {"initial", "delta", "bulk_pdf"}:
        mode = mode_override
    elif adapter_name == "bulk_pdf" or (has_bulk_pdf and not has_cds):
        mode = "bulk_pdf"
    elif "delta" in mode_hints:
        mode = "delta"
    else:
        mode = "initial"

    display_name = ADAPTERS[adapter_name].display_name
    return DetectionResult(
        adapter_name=adapter_name,
        adapter_display_name=display_name,
        adapter_confidence=adapter_confidence,
        adapter_ambiguous=adapter_ambiguous,
        adapter_reason=adapter_reason,
        mode=mode,
        files=detected_files,
    )
