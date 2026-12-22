"""Inline base64 streaming pre-extractor, companion file resolver, and TIFF->PDF converter."""

from __future__ import annotations

import base64
import hashlib
import io
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PIL import Image, ImageSequence
from reportlab.lib.pagesizes import letter
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

from app.config import get_settings
from app.core.upload import StorageBackend

_MEDIA_START_RE = re.compile(rb"<(?:[A-Za-z0-9_]+:)?Media\b[^>]*>")
_MEDIA_END_RE = re.compile(rb"</(?:[A-Za-z0-9_]+:)?Media>")


@dataclass
class ExtractedMedia:
    ref_id: str
    staging_path: str
    sha256: str
    size_bytes: int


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
        staging_path = f"jobs/{job_id}/extracted/{patient_stem}/{ref_id}_{digest[:12]}.bin"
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


def resolve_companion_file(
    raw_path: str,
    zip_member_index: dict[str, str],
    patient_id: str | None = None,
    source_dir: str | None = None,
) -> str | None:
    """Resolve companion file relative to patient folder first, then normalized path or basename."""
    norm = normalize_attachment_path(raw_path)
    low = norm.lower()
    if source_dir:
        dir_norm = normalize_attachment_path(source_dir).rstrip("/")
        if dir_norm and dir_norm != ".":
            rel_key = f"{dir_norm}/{norm}".lower()
            if rel_key in zip_member_index:
                return zip_member_index[rel_key]
    if low in zip_member_index:
        return zip_member_index[low]
    base = Path(norm).name.lower()
    for k, actual in zip_member_index.items():
        if Path(k).name.lower() == base:
            return actual
    if patient_id:
        pref = f"{patient_id.lower()}_{base}"
        for k, actual in zip_member_index.items():
            if Path(k).name.lower() == pref:
                return actual
    return None


def convert_tiff_to_pdf(tiff_bytes: bytes) -> bytes:
    """Create a browser-viewable multi-page PDF derivative from a TIFF while keeping the original."""
    img = Image.open(io.BytesIO(tiff_bytes))
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    page_w, page_h = letter

    for frame in ImageSequence.Iterator(img):
        rgb = frame.convert("RGB")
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


def guess_content_type(ext_or_name: str) -> str:
    ext = Path(ext_or_name).suffix.lower() or f".{ext_or_name.lower().lstrip('.')}"
    return {
        ".pdf": "application/pdf",
        ".tif": "image/tiff",
        ".tiff": "image/tiff",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".png": "image/png",
        ".rtf": "application/rtf",
        ".txt": "text/plain",
        ".doc": "application/msword",
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    }.get(ext, "application/octet-stream")
