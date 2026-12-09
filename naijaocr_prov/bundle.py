"""One-page evidence bundle for a NaijaOCR result sheet.

The bundle is generated from the append-only log record and the original
bytes. It carries the hash, the first-seen position, the chain state, the
verbatim metadata summary, the extraction provenance, and the stated limit of
what this evidence supports.
"""

from __future__ import annotations

import io
import os
from typing import Any

from PIL import Image as PILImage
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas

from .provenance import (FIELD_REVIEW_RADIUS as REVIEW_RADIUS, FirstSeenLog, Record, classify,
                         guard_write_path, hamming, metadata_summary, resolve_metadata_file,
                         sha256_bytes, utc_now)

PAGE_W, PAGE_H = A4
MARGIN = 34
LINE = 10.2

LIMIT_TEXT = (
    "This bundle records what NaijaOCR saw, in the order it saw it. It detects inconsistency "
    "between a submitted image and the first-seen record. It does not prove that an image was "
    "edited, by whom, or when. A match shows the bytes differ and the picture is consistent with "
    "a recorded sheet. A miss shows only that no recorded sheet is consistent with this file. "
    "The tool makes no accusation and no finding of manipulation."
)


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    lines: list[str] = []
    current = ""
    for word in words:
        if len(current) + len(word) + 1 <= width:
            current = (current + " " + word).strip()
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines


def _hash_lines(value: str, width: int = 44) -> list[str]:
    return [value[i:i + width] for i in range(0, len(value), width)] or [""]


def build_bundle(
    pdf_path: str,
    image_path: str,
    record: Record,
    log: FirstSeenLog,
    pipeline_version: str = "naijaocr-pipeline 0.1.0",
    model_version: str = "pending bake-off",
    reviewer: str | None = None,
    corrections: list[dict[str, Any]] | None = None,
    sheet_id: str | None = None,
    prepared_by: str = "Rivest Anda, provenance and evidence",
) -> str:
    """Render one A4 page. Raises ValueError if the content would overflow."""
    with open(image_path, "rb") as fh:
        data = fh.read()
    digest = sha256_bytes(data)
    if digest != record.sha256:
        raise ValueError(f"image on disk does not match the log record: {digest} != {record.sha256}")

    near, near_distance = log.nearest(record.phash, exclude_sha256=record.sha256)
    chain = log.verify()
    generated = utc_now()
    sheet_id = sheet_id or record.sheet_id or "not supplied"

    c = canvas.Canvas(pdf_path, pagesize=A4)
    c.setTitle(f"NaijaOCR evidence bundle {digest[:16]}")
    c.setAuthor("NaijaOCR / AndaLabX")
    c.setSubject("Provenance record for a Form EC8A result sheet image")

    y = PAGE_H - MARGIN
    c.setFont("Helvetica-Bold", 15)
    c.drawString(MARGIN, y, "NaijaOCR evidence bundle")
    c.setFont("Helvetica", 8)
    c.drawRightString(PAGE_W - MARGIN, y, "Form EC8A provenance record")
    y -= 12
    c.setFont("Helvetica", 8.5)
    c.drawString(MARGIN, y, f"Generated {generated}. One page. This document accompanies the original file; it does not replace it.")
    y -= 8
    c.setStrokeColorRGB(0.15, 0.35, 0.6)
    c.setLineWidth(1.2)
    c.line(MARGIN, y, PAGE_W - MARGIN, y)
    y -= 14

    # -- identity block
    c.setFont("Helvetica-Bold", 10)
    c.drawString(MARGIN, y, "1. What was hashed")
    y -= 12
    c.setFont("Helvetica", 8.5)
    info = record.image
    rows_left = [
        ("Sheet id", sheet_id),
        ("File name", record.filename),
        ("Container", f"{info.get('format')} {info.get('width')}x{info.get('height')} {info.get('mode')}"),
        ("Size", f"{record.size_bytes} bytes"),
        ("First seen (UTC)", record.recorded_at),
        ("Log index", str(record.index)),
    ]
    for label, value in rows_left:
        c.setFont("Helvetica-Bold", 8.5)
        c.drawString(MARGIN, y, label)
        c.setFont("Helvetica", 8.5)
        c.drawString(MARGIN + 92, y, str(value)[:78])
        y -= 10.5

    y -= 4
    c.setFont("Helvetica-Bold", 8.5)
    c.drawString(MARGIN, y, "SHA-256 of the exact bytes")
    y -= 10
    c.setFont("Courier-Bold", 8)
    for line in _hash_lines(record.sha256):
        c.drawString(MARGIN, y, line)
        y -= 9.6

    # -- chain block to the right of identity
    y -= 4
    c.setFont("Helvetica-Bold", 10)
    c.drawString(MARGIN, y, "2. Position in the append-only log")
    y -= 12
    c.setFont("Helvetica", 8.5)
    state = "chain verifies" if chain["ok"] else "CHAIN DOES NOT VERIFY"
    c.drawString(MARGIN, y, f"Log entries at bundle time: {chain['entries']}. Result: {state}.")
    y -= 10
    if chain["errors"]:
        c.setFillColorRGB(0.6, 0.1, 0.1)
        for err in chain["errors"][:3]:
            c.drawString(MARGIN, y, err[:100])
            y -= 9.5
        c.setFillColorRGB(0, 0, 0)
    c.setFont("Courier", 7.2)
    c.drawString(MARGIN, y, "prev  " + record.prev_hash)
    y -= 9
    c.drawString(MARGIN, y, "entry " + record.entry_hash)
    y -= 9
    head_index, head_hash = chain["head"]
    c.drawString(MARGIN, y, f"head  {head_hash}  (index {head_index})")
    y -= 9
    c.setFont("Helvetica", 7.5)
    c.drawString(MARGIN, y, "Publish or pin the head hash outside this host so a full rewrite of the log cannot pass unnoticed.")
    y -= 14

    # -- perceptual block (review hint, not an accept rule)
    c.setFont("Helvetica-Bold", 10)
    c.drawString(MARGIN, y, "3. Perceptual hash and nearest recorded sheet")
    y -= 12
    c.setFont("Courier", 7.2)
    for line in _hash_lines(record.phash, 44):
        c.drawString(MARGIN, y, "pHash " + line)
        y -= 9
    c.drawString(MARGIN, y, "dHash " + record.dhash)
    y -= 11
    c.setFont("Helvetica", 8.5)
    if near is None:
        c.drawString(MARGIN, y, "No other sheet is recorded. This is the first sight of this sheet.")
        y -= 10
    else:
        verdict = classify(near_distance, REVIEW_RADIUS)
        c.drawString(MARGIN, y, f"Nearest recorded sheet: index {near.index}, {near_distance} bits of 255 "
                                f"(review window {REVIEW_RADIUS}). {verdict.capitalize()}.")
        y -= 10
        c.drawString(MARGIN, y, "A link needs a matching sheet id and a matching field-crop digest. "
                                "A distance is a review hint only.")
        y -= 10
        c.drawString(MARGIN, y, f"That sheet was first seen {near.recorded_at}. The log held {chain['entries']} entries when this page was made.")
        y -= 10
        c.drawString(MARGIN, y, "A second recorded image is a candidate only. The extraction stage or a reviewer confirms identity.")
        y -= 10
    y -= 2

    # -- metadata block
    c.setFont("Helvetica-Bold", 10)
    c.drawString(MARGIN, y, "4. Metadata, preserved verbatim")
    y -= 12
    c.setFont("Helvetica", 8)
    meta_rows: list[tuple[str, str]] = []
    if record.metadata_file:
        path = resolve_metadata_file(log.log_path, record.metadata_file)
        if os.path.exists(path):
            with open(path, "rb") as fh:
                raw = fh.read()
            meta_rows = metadata_summary({"exiftool_raw_text": raw.decode("utf-8", "surrogateescape")}, limit=7)
            c.drawString(MARGIN, y, f"Stored unedited at {record.metadata_file}, sha256 {record.metadata_sha256[:32]}.")
            y -= 9.5
    if not meta_rows:
        meta_rows = [("metadata", "no EXIF fields captured for this file")]
    for key, value in meta_rows:
        c.setFont("Helvetica-Bold", 7.6)
        c.drawString(MARGIN, y, key[:34])
        c.setFont("Helvetica", 7.6)
        c.drawString(MARGIN + 108, y, value[:88])
        y -= 9
    y -= 2
    c.setFont("Helvetica-Oblique", 7.4)
    c.drawString(MARGIN, y, "Camera time and device fields are recorded as found. They are not proof of when or where the photograph was taken.")
    y -= 12

    # -- extraction provenance (section 5)
    c.setFont("Helvetica-Bold", 10)
    c.drawString(MARGIN, y, "5. Extraction and review")
    y -= 12
    c.setFont("Helvetica", 8)
    lines = [
        f"Pipeline: {pipeline_version}",
        f"Model: {model_version}",
        f"Reviewer: {reviewer or 'none recorded'}",
        f"Corrections: {len(corrections or [])} recorded, versioned, never overwritten",
    ]
    for line in lines:
        c.drawString(MARGIN, y, line)
        y -= 9.5
    for entry in (corrections or [])[:3]:
        c.setFont("Helvetica", 7.2)
        c.drawString(MARGIN + 10, y, f"- {entry.get('at', '?')} {entry.get('field', '?')} "
                                      f"{entry.get('from', '?')} to {entry.get('to', '?')} by {entry.get('by', '?')}")
        c.setFont("Helvetica", 8)
        y -= 9

    # -- how to use this page (section 6), left column; thumbnail to its right
    y -= 6
    c.setFont("Helvetica-Bold", 10)
    c.drawString(MARGIN, y, "6. How to use this page")
    y -= 12
    usage = [
        "Attach the original file unchanged, together with this page.",
        "Do not re-save or re-encode the file; new bytes give a different SHA-256.",
        "Quote the SHA-256 and the log index whenever the sheet is discussed.",
        "Anyone can recompute the SHA-256 from the file and compare it with section 1.",
        "Keep the pinned head hash from section 2 outside this host.",
    ]
    c.setFont("Helvetica", 8)
    for line in usage:
        c.drawString(MARGIN, y, line)
        y -= 9.5

    thumb_w = 100
    thumb_top = y + 58
    thumb_bottom = thumb_top
    try:
        img = PILImage.open(io.BytesIO(data))
        img.thumbnail((thumb_w * 2, int(thumb_w * 2.7)), PILImage.LANCZOS)
        iw, ih = img.size
        scale = min(thumb_w / iw, (thumb_w * 1.38) / ih)
        c.drawImage(ImageReader(img), PAGE_W - MARGIN - iw * scale, thumb_top - ih * scale,
                    iw * scale, ih * scale)
        thumb_bottom = thumb_top - ih * scale - 12
        c.setFont("Helvetica", 6.2)
        c.drawRightString(PAGE_W - MARGIN, thumb_bottom + 3, "original, reduced")
    except Exception:
        c.setFont("Helvetica", 8)
        c.drawRightString(PAGE_W - MARGIN, thumb_top - 20, "thumbnail unavailable")
        thumb_bottom = thumb_top - 26

    # -- limit box (section 7)
    box_top = min(y, thumb_bottom) - 14
    box_h = 92
    c.setFillColorRGB(0.98, 0.96, 0.90)
    c.setStrokeColorRGB(0.55, 0.45, 0.15)
    c.rect(MARGIN, box_top - box_h, PAGE_W - 2 * MARGIN, box_h, fill=1, stroke=1)
    c.setFillColorRGB(0.1, 0.1, 0.1)
    ty = box_top - 14
    c.setFont("Helvetica-Bold", 9)
    c.drawString(MARGIN + 8, ty, "7. What this evidence does and does not support")
    ty -= 12
    c.setFont("Helvetica", 7.9)
    for line in _wrap(LIMIT_TEXT, 108):
        c.drawString(MARGIN + 8, ty, line)
        ty -= 9.4

    # -- sign-off
    sy = box_top - box_h - 18
    c.setStrokeColorRGB(0.6, 0.6, 0.6)
    c.line(MARGIN, sy, MARGIN + 200, sy)
    c.line(PAGE_W - MARGIN - 200, sy, PAGE_W - MARGIN, sy)
    c.setFont("Helvetica", 7.4)
    c.drawString(MARGIN, sy - 9, f"Prepared by {prepared_by}, {generated}")
    c.drawString(PAGE_W - MARGIN - 200, sy - 9, "Reviewed by the Chief of Staff, name and date")

    if sy - 30 < MARGIN:
        c.showPage()
        raise ValueError("bundle overflowed one page; shorten the metadata rows")
    guard_write_path(os.path.dirname(log.log_path), pdf_path, label="bundle out path")
    c.showPage()
    c.save()
    return pdf_path


def verify_bundle_pdf(pdf_path: str) -> dict[str, Any]:
    """Read the PDF back: page count and text, for the evidence record."""
    from pypdf import PdfReader
    reader = PdfReader(pdf_path)
    text = "\n".join((page.extract_text() or "") for page in reader.pages)
    with open(pdf_path, "rb") as fh:
        digest = sha256_bytes(fh.read())
    return {
        "pages": len(reader.pages),
        "bytes": os.path.getsize(pdf_path),
        "sha256": digest,
        "has_limit_statement": "does not prove that an image was" in text,
        "has_sha256": "SHA-256" in text,
        "text_sample": text[:400],
    }
