"""Inline base64 streaming pre-extractor, companion file resolver, MIME/magic validator, and TIFF->PDF converter."""

from __future__ import annotations

import base64
import hashlib
import io
import re
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, ImageSequence
from reportlab.lib.pagesizes import letter
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

from app.config import get_settings
from app.core.upload import (
    EICAR_SIGNATURE,
    SecurityScanError,
    StorageBackend,
    get_malware_scanner,
    sanitize_path_segment,
    validate_blob_path,
)

_MEDIA_START_RE = re.compile(rb"<(?:[A-Za-z0-9_]+:)?Media\b[^>]*>")
_MEDIA_END_RE = re.compile(rb"</(?:[A-Za-z0-9_]+:)?Media>")

ALLOWED_CLINICAL_ATTACHMENT_EXTS = frozenset(
    {"pdf", "jpg", "jpeg", "png", "tif", "tiff", "txt", "rtf", "doc", "docx"}
)

HOSTILE_ATTACHMENT_EXTS = frozenset(
    {
        "exe", "dll", "com", "bat", "cmd", "sh", "bash", "ps1", "vbs",
        "js", "mjs", "cjs", "jar", "msi", "scr", "pif", "hta",
        "html", "htm", "xhtml", "svg", "php", "py", "rb", "pl",
        "elf", "dmg", "pkg", "app", "lnk",
    }
)

_EXECUTABLE_MAGICS = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"#!",
)

_ACTIVE_WEB_MARKERS = (b"<script", b"<!doctype html", b"<html", b"<svg")


@dataclass
class ExtractedMedia:
    ref_id: str
    staging_path: str
    sha256: str
    size_bytes: int


@dataclass
class AttachmentValidationResult:
    accepted: bool
    quarantine: bool
    normalized_ext: str
    content_type: str
    reason_code: str | None = None
    message: str | None = None


def extract_inline_base64_media(
    xml_bytes: bytes,
    *,
    job_id: str,
    patient_stem: str,
    storage: StorageBackend,
) -> tuple[bytes, dict[str, ExtractedMedia]]:
    """Stream-extract inline base64 <Media> payloads BEFORE lxml parses the XML tree.

    BUILD_SPEC 4.2: Default lxml rejects text nodes > ~10 MB and holds them in RAM.
    This pass replaces inline base64 with a small <MediaExtracted ref="..."/> marker
    in a working copy while storing decoded bytes directly into staging Blob.
    """
    settings = get_settings()
    extracted: dict[str, ExtractedMedia] = {}
    out = bytearray()
    pos = 0
    counter = 0

    while True:
        start_match = _MEDIA_START_RE.search(xml_bytes, pos)
        if not start_match:
            out.extend(xml_bytes[pos:])
            break

        out.extend(xml_bytes[pos : start_match.start()])
        end_match = _MEDIA_END_RE.search(xml_bytes, start_match.end())
        if not end_match:
            out.extend(xml_bytes[start_match.start() :])
            break

        counter += 1
        ref_id = f"inline_{counter}"
        b64_payload = xml_bytes[start_match.end() : end_match.start()]
        # Decode in chunks to keep peak memory bounded
        cleaned_b64 = re.sub(rb"\s+", b"", b64_payload)
        decoded = bytearray()
        chunk_len = 4 * 65536  # multiple of 4 for base64
        hasher = hashlib.sha256()
        for idx in range(0, len(cleaned_b64), chunk_len):
            part = cleaned_b64[idx : idx + chunk_len]
            if part:
                raw_part = base64.b64decode(part)
                decoded.extend(raw_part)
                hasher.update(raw_part)
                if len(decoded) > settings.max_single_attachment_bytes:
                    raise ValueError("attachment_size_limit_exceeded")

        digest = hasher.hexdigest()
        safe_stem = sanitize_path_segment(patient_stem, fallback="patient")
        staging_path = validate_blob_path(
            f"jobs/{job_id}/extracted/{safe_stem}/{ref_id}_{digest[:12]}.bin",
            required_prefix=f"jobs/{job_id}/",
        )
        storage.put_bytes(settings.staging_container, staging_path, bytes(decoded))
        extracted[ref_id] = ExtractedMedia(
            ref_id=ref_id,
            staging_path=staging_path,
            sha256=digest,
            size_bytes=len(decoded),
        )
        marker = f'<MediaExtracted ref="{ref_id}" sha256="{digest}" size="{len(decoded)}"/>'.encode("ascii")
        out.extend(marker)
        pos = end_match.end()

    return bytes(out), extracted


def normalize_attachment_path(raw_path: str) -> str:
    return raw_path.replace("\\", "/").lstrip("./").strip()


def _parent_dir(path_key: str) -> str:
    if "/" not in path_key:
        return ""
    return path_key.rsplit("/", 1)[0]


def resolve_companion_file(
    raw_path: str,
    zip_member_index: dict[str, str],
    patient_id: str | None = None,
    source_dir: str | None = None,
) -> str | None:
    """Resolve companion file strictly within the patient's own folder or an unambiguous shared root.

    NEVER performs a global basename fallback across the whole ZIP — doing so risks silently
    attaching another patient's identically named file (e.g. ``lab.pdf``).
    """
    norm = normalize_attachment_path(raw_path)
    if not norm:
        return None
    if ".." in Path(norm).parts:
        return None

    low = norm.lower()
    dir_norm = normalize_attachment_path(source_dir).rstrip("/").lower() if source_dir else ""
    if dir_norm == ".":
        dir_norm = ""

    # Identify directories belonging to other patients: any non-root directory containing
    # an XML file that is neither this patient's folder nor an ancestor of it.
    other_patient_dirs: set[str] = set()
    for k in zip_member_index:
        if k.endswith(".xml"):
            pdir = _parent_dir(k)
            if pdir and pdir != dir_norm and not dir_norm.startswith(f"{pdir}/"):
                other_patient_dirs.add(pdir)

    def _in_other_patient_dir(member_key: str) -> bool:
        for od in other_patient_dirs:
            if member_key == od or member_key.startswith(f"{od}/"):
                return True
        return False

    base = Path(low).name

    # 1. Patient's own folder (exact relative path, patient-prefixed, or unambiguous nested file inside own folder)
    if dir_norm:
        rel_key = f"{dir_norm}/{low}"
        if rel_key in zip_member_index and not _in_other_patient_dir(rel_key):
            return zip_member_index[rel_key]
        if patient_id and "/" not in low:
            pref_key = f"{dir_norm}/{patient_id.lower()}_{base}"
            if pref_key in zip_member_index and not _in_other_patient_dir(pref_key):
                return zip_member_index[pref_key]
        own_prefix = f"{dir_norm}/"
        own_matches = [
            actual
            for k, actual in zip_member_index.items()
            if k.startswith(own_prefix)
            and not _in_other_patient_dir(k)
            and Path(k).name.lower() == base
        ]
        if len(own_matches) == 1:
            return own_matches[0]
        if patient_id and len(own_matches) == 0:
            pref = f"{patient_id.lower()}_{base}"
            own_pref_matches = [
                actual
                for k, actual in zip_member_index.items()
                if k.startswith(own_prefix)
                and not _in_other_patient_dir(k)
                and Path(k).name.lower() == pref
            ]
            if len(own_pref_matches) == 1:
                return own_pref_matches[0]

    # 2. Explicitly shared root (exact normalized path at ZIP root or under a shared wrapper root,
    #    ONLY if unambiguous and NOT inside another patient's folder).
    if low in zip_member_index and not _in_other_patient_dir(low):
        # If the patient lives in a dedicated folder and raw_path is a bare filename at ZIP root,
        # reject if any other patient folder also contains a file with the same basename (ambiguous).
        if dir_norm and "/" not in low:
            other_folder_same_base = any(
                _in_other_patient_dir(k) and Path(k).name.lower() == base
                for k in zip_member_index
            )
            if other_folder_same_base:
                return None
        return zip_member_index[low]

    if dir_norm:
        parent_root = _parent_dir(dir_norm)
        if parent_root and not _in_other_patient_dir(parent_root):
            shared_cand = f"{parent_root}/{low}"
            if shared_cand in zip_member_index and not _in_other_patient_dir(shared_cand):
                if "/" not in low:
                    other_folder_same_base = any(
                        _in_other_patient_dir(k) and Path(k).name.lower() == base
                        for k in zip_member_index
                    )
                    if other_folder_same_base:
                        return None
                return zip_member_index[shared_cand]

    # Exact patient-ID-prefixed file at ZIP root (never scanning into other folders)
    if patient_id and "/" not in low:
        root_pref = f"{patient_id.lower()}_{base}"
        if root_pref in zip_member_index and not _in_other_patient_dir(root_pref):
            return zip_member_index[root_pref]

    return None


def _frame_to_rgb(frame: Image.Image) -> Image.Image:
    """Convert standard and 16-bit medical grayscale TIFF frames to RGB cleanly."""
    if frame.mode in {"I;16", "I;16L", "I;16B", "I", "F"}:
        extrema = frame.getextrema()
        lo, hi = (float(extrema[0]), float(extrema[1])) if isinstance(extrema, tuple) else (0.0, 65535.0)
        if hi > lo:
            scale = 255.0 / (hi - lo)
            offset = -lo * scale
            scaled = frame.point(lambda p: p * scale + offset, mode="L")
        else:
            scale = 255.0 / 65535.0
            scaled = frame.point(lambda p: p * scale, mode="L")
        return scaled.convert("RGB")
    return frame.convert("RGB")


def convert_tiff_to_pdf(tiff_bytes: bytes) -> bytes:
    """Create a browser-viewable multi-page PDF derivative from a TIFF while keeping the original."""
    img = Image.open(io.BytesIO(tiff_bytes))
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    page_w, page_h = letter

    for frame in ImageSequence.Iterator(img):
        rgb = _frame_to_rgb(frame)
        w, h = rgb.size
        scale = min((page_w - 40) / max(w, 1), (page_h - 40) / max(h, 1))
        draw_w, draw_h = w * scale, h * scale
        img_buf = io.BytesIO()
        rgb.save(img_buf, format="PNG")
        img_buf.seek(0)
        c.drawImage(ImageReader(img_buf), (page_w - draw_w) / 2, (page_h - draw_h) / 2, draw_w, draw_h)
        c.showPage()

    c.save()
    return buf.getvalue()


def normalize_file_extension(file_ext: str | None, filename_or_path: str | None = None) -> str:
    """Normalize OntarioMD FileExtensionAndVersion (e.g. 'PDF 1.4', 'TIFF 6.0', '.jpg') or filename suffix."""
    raw = (file_ext or "").strip().lower()
    if raw:
        # Handle forms like "PDF 1.4", "PDF/A", "JPEG 1.02", ".tif", "application/pdf"
        if "/" in raw and raw.startswith(("application/", "image/", "text/")):
            mime_sub = raw.split("/", 1)[1].split(";", 1)[0].strip()
            raw = {
                "plain": "txt",
                "msword": "doc",
                "vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
                "dicom": "dcm",
            }.get(mime_sub, mime_sub)
        token = re.split(r"[\s/;:,]+", raw)[0].lstrip(".")
        if token:
            if token == "dicom":
                return "dcm"
            return token
    if filename_or_path:
        suffix = Path(normalize_attachment_path(filename_or_path)).suffix.lower().lstrip(".")
        if suffix:
            return "dcm" if suffix == "dicom" else suffix
    return "pdf"


def guess_content_type(ext_or_name: str) -> str:
    raw = (ext_or_name or "").strip()
    suffix = Path(normalize_attachment_path(raw)).suffix.lower().lstrip(".")
    if " " not in raw and suffix and suffix.isalpha():
        ext = normalize_file_extension(None, raw)
    else:
        ext = normalize_file_extension(raw)
    return {
        "pdf": "application/pdf",
        "tif": "image/tiff",
        "tiff": "image/tiff",
        "jpg": "image/jpeg",
        "jpeg": "image/jpeg",
        "png": "image/png",
        "dcm": "application/dicom",
        "dicom": "application/dicom",
        "rtf": "application/rtf",
        "txt": "text/plain",
        "doc": "application/msword",
        "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    }.get(ext, "application/octet-stream")


def _looks_like_dicom(data: bytes) -> bool:
    return len(data) >= 132 and data[128:132] == b"DICM"


def _has_executable_magic(data: bytes) -> bool:
    return any(data.startswith(sig) for sig in _EXECUTABLE_MAGICS)


def _has_active_web_payload(data: bytes) -> bool:
    head = data[:1024].lstrip().lower()
    return any(marker in head for marker in _ACTIVE_WEB_MARKERS)


def validate_attachment_bytes(
    data: bytes,
    *,
    declared_ext: str | None = None,
    filename: str | None = None,
) -> AttachmentValidationResult:
    """Validate attachment extension + magic bytes + image structure; quarantine hostile/unallowed files."""
    ext = normalize_file_extension(declared_ext, filename)
    content_type = guess_content_type(ext)

    if not data:
        return AttachmentValidationResult(
            accepted=False,
            quarantine=True,
            normalized_ext=ext,
            content_type=content_type,
            reason_code="empty_attachment",
            message=f"Attachment is empty ({filename or ext}); quarantined without enclave copy.",
        )

    # Scan decoded/raw attachment bytes through the configured malware scanner (ClamAV in staging/prod).
    # Fail closed if the scanner is unavailable, errors, or flags malware.
    try:
        scanner = get_malware_scanner()
        is_clean, scan_reason = scanner.scan_bytes(data)
    except SecurityScanError as exc:
        return AttachmentValidationResult(
            accepted=False,
            quarantine=True,
            normalized_ext=ext,
            content_type="application/octet-stream",
            reason_code=exc.reason_code or "malware_scanner_unavailable",
            message=(
                f"Malware scanner unavailable while scanning attachment ({filename or ext}); "
                "quarantined without enclave copy (fail-closed)."
            ),
        )
    except Exception:
        return AttachmentValidationResult(
            accepted=False,
            quarantine=True,
            normalized_ext=ext,
            content_type="application/octet-stream",
            reason_code="malware_scanner_unavailable",
            message=(
                f"Malware scanner error while scanning attachment ({filename or ext}); "
                "quarantined without enclave copy (fail-closed)."
            ),
        )

    if not is_clean:
        reason = (
            "hostile_malware_signature"
            if scan_reason == "malware_eicar_detected"
            else (scan_reason or "hostile_malware_signature")
        )
        return AttachmentValidationResult(
            accepted=False,
            quarantine=True,
            normalized_ext=ext,
            content_type="application/octet-stream",
            reason_code=reason,
            message=f"Malware detected inside attachment ({filename or ext}: {reason}); quarantined.",
        )

    if EICAR_SIGNATURE in data:
        return AttachmentValidationResult(
            accepted=False,
            quarantine=True,
            normalized_ext=ext,
            content_type="application/octet-stream",
            reason_code="hostile_malware_signature",
            message=f"Malware test signature detected inside attachment ({filename or ext}); quarantined.",
        )

    # Reject executable binaries regardless of claimed extension (catches spoofed .jpg/.pdf)
    if _has_executable_magic(data):
        return AttachmentValidationResult(
            accepted=False,
            quarantine=True,
            normalized_ext=ext,
            content_type="application/octet-stream",
            reason_code="hostile_executable_payload",
            message=f"Executable binary payload detected in attachment '{filename or ext}' (claimed .{ext}); quarantined.",
        )

    # DICOM (.dcm / DICM preamble) -> unsupported PACS format, safely quarantined with metadata preserved
    if ext == "dcm" or _looks_like_dicom(data):
        return AttachmentValidationResult(
            accepted=False,
            quarantine=True,
            normalized_ext="dcm",
            content_type="application/dicom",
            reason_code="unsupported_attachment_format_dicom",
            message=f"DICOM (.dcm) imaging binary '{filename or 'inline.dcm'}' quarantined (clinic retains PACS archive; not copied to web fhir_documents).",
        )

    if ext in HOSTILE_ATTACHMENT_EXTS:
        return AttachmentValidationResult(
            accepted=False,
            quarantine=True,
            normalized_ext=ext,
            content_type="application/octet-stream",
            reason_code="disallowed_attachment_extension",
            message=f"Disallowed/hostile attachment extension '.{ext}' ({filename or ''}); quarantined.",
        )

    if ext not in ALLOWED_CLINICAL_ATTACHMENT_EXTS:
        return AttachmentValidationResult(
            accepted=False,
            quarantine=True,
            normalized_ext=ext,
            content_type=content_type,
            reason_code="unsupported_attachment_extension",
            message=f"Unsupported attachment extension '.{ext}' ({filename or ''}); quarantined.",
        )

    # Format-specific magic + structural verification
    if ext == "pdf":
        if _has_active_web_payload(data):
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="pdf",
                content_type="application/octet-stream",
                reason_code="hostile_attachment_payload",
                message=f"Attachment '{filename or 'inline.pdf'}' contains active HTML/script/SVG payload; quarantined.",
            )
        if b"%PDF-" not in data[:1024]:
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="pdf",
                content_type="application/pdf",
                reason_code="invalid_pdf_header",
                message=f"Attachment '{filename or 'inline.pdf'}' missing %PDF- header; quarantined.",
            )
        return AttachmentValidationResult(
            accepted=True, quarantine=False, normalized_ext="pdf", content_type="application/pdf"
        )

    if ext in {"jpg", "jpeg"}:
        if not data.startswith(b"\xff\xd8\xff"):
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="jpg",
                content_type="image/jpeg",
                reason_code="invalid_or_spoofed_image",
                message=f"Attachment '{filename or 'inline.jpg'}' failed JPEG magic check; quarantined.",
            )
        try:
            with Image.open(io.BytesIO(data)) as im:
                im.verify()
                if (im.format or "").upper() != "JPEG":
                    raise ValueError("mime_mismatch")
        except Exception:
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="jpg",
                content_type="image/jpeg",
                reason_code="invalid_or_spoofed_image",
                message=f"Attachment '{filename or 'inline.jpg'}' failed JPEG image verification; quarantined.",
            )
        return AttachmentValidationResult(
            accepted=True, quarantine=False, normalized_ext="jpg", content_type="image/jpeg"
        )

    if ext == "png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="png",
                content_type="image/png",
                reason_code="invalid_or_spoofed_image",
                message=f"Attachment '{filename or 'inline.png'}' failed PNG magic check; quarantined.",
            )
        try:
            with Image.open(io.BytesIO(data)) as im:
                im.verify()
                if (im.format or "").upper() != "PNG":
                    raise ValueError("mime_mismatch")
        except Exception:
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="png",
                content_type="image/png",
                reason_code="invalid_or_spoofed_image",
                message=f"Attachment '{filename or 'inline.png'}' failed PNG image verification; quarantined.",
            )
        return AttachmentValidationResult(
            accepted=True, quarantine=False, normalized_ext="png", content_type="image/png"
        )

    if ext in {"tif", "tiff"}:
        if not (
            data.startswith(b"II*\x00")
            or data.startswith(b"MM\x00*")
            or data.startswith(b"II+\x00")
            or data.startswith(b"MM\x00+")
        ):
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="tiff",
                content_type="image/tiff",
                reason_code="invalid_or_spoofed_image",
                message=f"Attachment '{filename or 'inline.tiff'}' failed TIFF magic check; quarantined.",
            )
        try:
            with Image.open(io.BytesIO(data)) as im:
                im.verify()
                if (im.format or "").upper() != "TIFF":
                    raise ValueError("mime_mismatch")
        except Exception:
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="tiff",
                content_type="image/tiff",
                reason_code="invalid_or_spoofed_image",
                message=f"Attachment '{filename or 'inline.tiff'}' failed TIFF image verification; quarantined.",
            )
        return AttachmentValidationResult(
            accepted=True, quarantine=False, normalized_ext="tiff", content_type="image/tiff"
        )

    if ext == "txt":
        if b"\x00" in data[:4096] or _has_active_web_payload(data):
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="txt",
                content_type="text/plain",
                reason_code="hostile_attachment_payload",
                message=f"Text attachment '{filename or 'inline.txt'}' contains binary/active script content; quarantined.",
            )
        return AttachmentValidationResult(
            accepted=True, quarantine=False, normalized_ext="txt", content_type="text/plain"
        )

    if ext == "rtf":
        if not data.lstrip().startswith(b"{\\rtf"):
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="rtf",
                content_type="application/rtf",
                reason_code="invalid_attachment_mime_mismatch",
                message=f"RTF attachment '{filename or 'inline.rtf'}' missing RTF header; quarantined.",
            )
        return AttachmentValidationResult(
            accepted=True, quarantine=False, normalized_ext="rtf", content_type="application/rtf"
        )

    if ext == "docx":
        if not data.startswith(b"PK\x03\x04"):
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="docx",
                content_type=content_type,
                reason_code="invalid_attachment_mime_mismatch",
                message=f"DOCX attachment '{filename or 'inline.docx'}' missing OOXML ZIP header; quarantined.",
            )
        return AttachmentValidationResult(
            accepted=True, quarantine=False, normalized_ext="docx", content_type=content_type
        )

    if ext == "doc":
        if not (data.startswith(b"\xd0\xcf\x11\xe0") or data.lstrip().startswith(b"{\\rtf")):
            return AttachmentValidationResult(
                accepted=False,
                quarantine=True,
                normalized_ext="doc",
                content_type=content_type,
                reason_code="invalid_attachment_mime_mismatch",
                message=f"DOC attachment '{filename or 'inline.doc'}' missing OLE2/RTF header; quarantined.",
            )
        return AttachmentValidationResult(
            accepted=True, quarantine=False, normalized_ext="doc", content_type=content_type
        )

    return AttachmentValidationResult(
        accepted=True, quarantine=False, normalized_ext=ext, content_type=content_type
    )
