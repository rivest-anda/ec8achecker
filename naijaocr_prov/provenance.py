"""NaijaOCR provenance core.

Implements plan section 5: SHA-256 of the exact bytes at first sight, an
append-only hash-chained log, a field-crop identity gate for resubmission, a
perceptual hash kept as a review hint, and verbatim metadata capture. The
evidence bundle in ``bundle.py`` renders one page from a log record.

The module never claims that an image was or was not edited. It records what
it saw, in order, and reports whether a later submission is consistent with
that record. See THREAT_MODEL.md for the full statement of the limit.
"""

from __future__ import annotations

import base64
import fcntl
import hashlib
import io
import json
import math
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from PIL import Image, ImageOps

try:  # numpy makes the DCT fast; the pure-Python path is kept for portability
    import numpy as _np
except ImportError:  # pragma: no cover - exercised only on bare hosts
    _np = None

# Perceptual hash geometry. A 64x64 greyscale image, DCT-II, the low 16x16
# block with the DC term removed, one bit per coefficient above the median.
# That is 255 bits: enough spatial detail to separate two different polling
# units that share the same printed form.
PHASH_N = 64
PHASH_BLOCK = 16
PHASH_BITS = PHASH_BLOCK * PHASH_BLOCK - 1
PHASH_THRESHOLD = 32          # bits; review-window radius only, never an accept rule
DHASH_THRESHOLD = 14          # bits out of 64, secondary signal
NEAR_MISS_MARGIN = 12         # bits; how far above threshold still gets angle search

# Field-crop identity gate (T352). A link requires two things together: the
# extracted sheet id equals the recorded sheet id, and the SHA-256 of the field
# crop equals the recorded field-crop digest. The pHash takes no part in
# acceptance. It ranks the nearest recorded sheet and sizes the review window,
# so a recompressed copy or an edited value reaches a human instead of being
# linked to a sheet it might not be.
#
# The field crop is the page area that carries the written values: the four
# totals boxes and the party vote column. Fractions of page width and height are
# used, so one definition covers any page size. The band deliberately excludes
# the printed header, the signature and the stamp, whose content cannot be
# reproduced across a re-encode but carries no result values.
FIELD_BOX = (0.35, 0.14, 0.98, 0.75)
FIELD_CROP_TAG = b"EC8A-FIELD-V1\0"
FIELD_REVIEW_RADIUS = PHASH_THRESHOLD + NEAR_MISS_MARGIN

# Re-photographed sheets are rarely square to the frame. The matcher searches
# small rotations of the query image and reports the best alignment.
PHASH_ANGLES = (0.0, -0.5, 0.5, -1.0, 1.0, -1.5, 1.5, -2.0, 2.0, -2.5, 2.5, -3.0, 3.0)


# ---------------------------------------------------------------- primitives


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> bytes:
    """Deterministic encoding used inside the hash chain."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def hamming(hex_a: str, hex_b: str) -> int:
    if len(hex_a) != len(hex_b):
        raise ValueError("hashes of different widths cannot be compared")
    return bin(int(hex_a, 16) ^ int(hex_b, 16)).count("1")


def _load(data: bytes) -> Image.Image:
    return Image.open(io.BytesIO(data))


def _dct_matrix_np(n: int):
    import numpy as np
    k = np.arange(n)[:, None]
    x = np.arange(n)[None, :]
    alpha = np.where(k == 0, math.sqrt(1.0 / n), math.sqrt(2.0 / n))
    return alpha * np.cos((2 * x + 1) * k * math.pi / (2 * n))


def _dct_matrix_py(n: int) -> list[list[float]]:
    factor = math.pi / (2 * n)
    out = [[0.0] * n for _ in range(n)]
    for k in range(n):
        alpha = math.sqrt(1.0 / n) if k == 0 else math.sqrt(2.0 / n)
        for x in range(n):
            out[k][x] = alpha * math.cos((2 * x + 1) * k * factor)
    return out


_MATRIX_CACHE: dict[int, Any] = {}


def _dct_matrix(n: int):
    if n not in _MATRIX_CACHE:
        _MATRIX_CACHE[n] = _dct_matrix_np(n) if _np is not None else _dct_matrix_py(n)
    return _MATRIX_CACHE[n]


def _median(values):
    if _np is not None:
        import numpy as np
        return float(np.median(values))
    ordered = sorted(values)
    mid = len(ordered) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2.0


def _prepare(data: bytes, angle: float = 0.0):
    """Greyscale, square, deskewed by ``angle``, contrast-normalised block."""
    img = _load(data).convert("L")
    side = PHASH_N * 2
    img = img.resize((side, side), Image.LANCZOS)
    if angle:
        img = img.rotate(angle, resample=Image.BICUBIC, fillcolor=245)
    offset = (side - PHASH_N) // 2
    img = img.crop((offset, offset, offset + PHASH_N, offset + PHASH_N))
    img = ImageOps.autocontrast(img, cutoff=1).resize((PHASH_N, PHASH_N), Image.LANCZOS)
    if _np is not None:
        import numpy as np
        arr = np.asarray(img, dtype=np.float64)
        arr = arr - arr.mean()
        std = arr.std() or 1.0
        return arr / std
    px = list(img.getdata())
    mean = sum(px) / len(px)
    var = sum((v - mean) ** 2 for v in px) / len(px)
    std = math.sqrt(var) or 1.0
    return [[(px[y * PHASH_N + x] - mean) / std for x in range(PHASH_N)] for y in range(PHASH_N)]


def phash(data: bytes, angle: float = 0.0) -> str:
    """Perceptual hash as 64 hex characters (255 significant bits).

    It is stable under JPEG recompression, rescaling, mild rotation and
    contrast change. It is not a cryptographic hash and carries no claim about
    editing.
    """
    block = _prepare(data, angle)
    matrix = _dct_matrix(PHASH_N)
    if _np is not None:
        import numpy as np
        coeffs = matrix @ block @ matrix.T
        low = coeffs[:PHASH_BLOCK, :PHASH_BLOCK].flatten()[1:]
        med = float(np.median(low))
        packed = np.packbits(low > med).tobytes()
        return packed.hex()
    rows = [[sum(matrix[v][x] * block[y][x] for x in range(PHASH_N)) for v in range(PHASH_N)]
            for y in range(PHASH_N)]
    coeffs_py = [[sum(matrix[u][y] * rows[y][v] for y in range(PHASH_N)) for v in range(PHASH_N)]
                 for u in range(PHASH_N)]
    low = [coeffs_py[u][v] for u in range(PHASH_BLOCK) for v in range(PHASH_BLOCK)][1:]
    med = _median(low)
    bits = 0
    for i, value in enumerate(low):
        if value > med:
            # packbits places the first coefficient in the top bit, so the pure
            # path must use bit 255 and leave bit 0 as padding.
            bits |= 1 << (255 - i)
    return f"{bits:064x}"


def phash_search(data: bytes, target: str) -> tuple[int, float]:
    """Smallest Hamming distance to ``target`` over the deskew angles."""
    best = (PHASH_BITS + 1, 0.0)
    for angle in (PHASH_ANGLES if _np is not None else (0.0, -1.5, 1.5)):
        digest = phash(data, angle)
        distance = hamming(digest, target)
        if distance < best[0]:
            best = (distance, angle)
    return best


def dhash64(data: bytes) -> str:
    """64-bit difference hash as 16 hex characters (secondary signal)."""
    img = _load(data).convert("L").resize((9, 8), Image.LANCZOS)
    px = list(img.getdata())
    bits = 0
    pos = 0
    for y in range(8):
        for x in range(8):
            if px[y * 9 + x] < px[y * 9 + x + 1]:
                bits |= 1 << (63 - pos)
            pos += 1
    return f"{bits:016x}"


def field_crop(data: bytes, box: tuple[float, float, float, float] = FIELD_BOX) -> Image.Image:
    """Grayscale crop of the written-value band, addressed in page fractions."""
    img = _load(data).convert("L")
    width, height = img.size
    left, top, right, bottom = box
    return img.crop((int(left * width), int(top * height),
                     int(right * width), int(bottom * height)))


def field_crop_sha256(data: bytes, box: tuple[float, float, float, float] = FIELD_BOX) -> str:
    """SHA-256 over the exact field-crop pixels together with their geometry.

    The hashed payload is the schema tag, the crop width and height, and the raw
    greyscale bytes. No resampling, quantisation or smoothing happens first, so
    the digest is an identity test on the crop pixels: two images agree only
    when the written values reached the same pixels. That is what the accept
    rule needs, and it is why a recompressed or rescaled copy fails the test
    while a copy that kept the field pixels intact passes it.
    """
    crop = field_crop(data, box)
    payload = FIELD_CROP_TAG + b"%d:%d\0" % (crop.width, crop.height) + crop.tobytes()
    return sha256_bytes(payload)


def image_info(data: bytes) -> dict[str, Any]:
    img = _load(data)
    return {
        "format": img.format,
        "mode": img.mode,
        "width": img.width,
        "height": img.height,
        "frames": getattr(img, "n_frames", 1),
    }


# ------------------------------------------------------------ metadata capture

EXIFTOOL_MISSING = "exiftool not available on this host"


def capture_metadata(data: bytes, hint_name: str = "upload") -> dict[str, Any]:
    """Capture container and EXIF metadata verbatim.

    The ``exiftool_raw_text`` field holds the exact bytes exiftool produced and
    ``raw_text_sha256`` pins them. Nothing is normalised, corrected or
    interpreted. Times found here are recorded and never trusted as proof of
    when an image was taken.
    """
    result: dict[str, Any] = {
        "hint_name": hint_name,
        "captured_at": utc_now(),
        "exiftool_raw_text": None,
        "exiftool_available": False,
        "exiftool_error": None,
        "pillow_exif_hex": None,
        "pillow_info_keys": [],
        "size_bytes": len(data),
        "raw_text_sha256": None,
        "note": "metadata is preserved verbatim and is not proof of capture time or device",
    }
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tmp:
        tmp.write(data)
        tmp_path = tmp.name
    try:
        try:
            proc = subprocess.run(
                ["exiftool", "-j", "-G1", "-a", "-s", tmp_path],
                capture_output=True, timeout=30, check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                result["exiftool_raw_text"] = proc.stdout.decode("utf-8", "surrogateescape")
                result["exiftool_available"] = True
                result["raw_text_sha256"] = sha256_bytes(proc.stdout)
            else:
                result["exiftool_error"] = (proc.stderr.decode("utf-8", "replace")[:500]
                                            or "exiftool produced no output")
        except FileNotFoundError:
            result["exiftool_error"] = EXIFTOOL_MISSING
        except subprocess.TimeoutExpired:
            result["exiftool_error"] = "exiftool timed out"

        img = _load(data)
        try:
            exif = img.getexif()
            blob = exif.tobytes() if exif else b""
            result["pillow_exif_hex"] = blob.hex() if blob else None
        except Exception as exc:  # malformed EXIF must not break ingestion
            result["pillow_exif_hex"] = None
            result["pillow_exif_error"] = f"{type(exc).__name__}: {exc}"
        result["pillow_info_keys"] = sorted(str(k) for k in (img.info or {}).keys())
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    return result


def metadata_summary(meta: dict[str, Any], limit: int = 10) -> list[tuple[str, str]]:
    """Flatten the verbatim exiftool JSON into readable key/value lines.

    Group prefixes vary by exiftool version (EXIF:, IFD0:, GPS:), so fields are
    matched on the local tag name and shown with the key exactly as exiftool
    printed it. System:* fields are omitted: they describe the temporary copy
    used for reading, not the uploaded file.
    """
    rows: list[tuple[str, str]] = []
    text = meta.get("exiftool_raw_text")
    if text:
        try:
            payload = json.loads(text)
            first = payload[0] if isinstance(payload, list) and payload else {}
            preferred = ("Make", "Model", "DateTimeOriginal", "Software", "BodySerialNumber",
                         "SerialNumber", "ImageSize", "FileType", "GPSLatitude", "GPSLongitude",
                         "CreatorTool")
            by_local: dict[str, list[str]] = {}
            for key in first:
                if key.startswith(("System:", "ExifTool:")) or key == "SourceFile":
                    continue
                by_local.setdefault(key.split(":", 1)[-1], []).append(key)
            for name in preferred:
                keys = by_local.get(name)
                if keys:
                    keys.sort(key=lambda k: (0 if k.startswith(("EXIF:", "IFD0:")) else 1, len(k)))
                    rows.append((keys[0], str(first[keys[0]])))
            if not rows:
                for key in first:
                    if key.startswith(("System:", "ExifTool:")) or key == "SourceFile":
                        continue
                    rows.append((key, str(first[key])))
                    if len(rows) >= limit:
                        break
        except json.JSONDecodeError:
            rows.append(("exiftool", "output was not valid JSON; raw text preserved unparsed"))
    if not rows:
        rows.append(("metadata", "no EXIF fields present in this file"))
    return rows[:limit]


# --------------------------------------------------------------- the log


@dataclass(frozen=True)
class Record:
    index: int
    recorded_at: str
    sha256: str
    size_bytes: int
    phash: str
    dhash: str
    filename: str
    image: dict[str, Any]
    sheet_id: str | None
    metadata_sha256: str | None
    metadata_file: str | None
    prev_hash: str
    entry_hash: str
    field_crop_sha256: str | None = None

    def body(self) -> dict[str, Any]:
        body = {
            "index": self.index,
            "recorded_at": self.recorded_at,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "phash": self.phash,
            "dhash": self.dhash,
            "filename": self.filename,
            "image": self.image,
            "sheet_id": self.sheet_id,
            "metadata_sha256": self.metadata_sha256,
            "metadata_file": self.metadata_file,
            "prev_hash": self.prev_hash,
        }
        # Entries written before the field-crop gate existed carry no such key.
        # Omitting the key for them keeps every historical entry hash valid, so a
        # log written by the previous release still verifies after this change.
        if self.field_crop_sha256 is not None:
            body["field_crop_sha256"] = self.field_crop_sha256
        return body

    @classmethod
    def from_body(cls, body: dict[str, Any], entry_hash: str) -> "Record":
        return cls(entry_hash=entry_hash, **body)


class ChainError(RuntimeError):
    """Raised when the log on disk cannot be parsed."""


def resolve_metadata_file(log_path: str, metadata_file: str) -> str:
    """Resolve a recorded metadata sidecar, or raise if it leaves the bundle root.

    The name in the log is untrusted. It must be relative, must contain no
    parent component, and its real path must stay inside the log directory.
    ``realpath`` collapses symlinks so a link that points out of the bundle is
    rejected as well.
    """
    root = os.path.realpath(os.path.dirname(os.path.abspath(log_path)))
    if os.path.isabs(metadata_file):
        raise ValueError(f"metadata path is absolute: {metadata_file}")
    if ".." in metadata_file.replace("\\", "/").split("/"):
        raise ValueError(f"metadata path contains traversal: {metadata_file}")
    candidate = os.path.realpath(os.path.join(root, metadata_file))
    if os.path.commonpath([root, candidate]) != root:
        raise ValueError(f"metadata path escapes bundle root: {metadata_file} -> {candidate}")
    return candidate


def guard_write_path(root: str, path: str, label: str = "metadata path") -> str:
    """Return the absolute write target, or raise if it resolves outside ``root``.

    The write counterpart of ``resolve_metadata_file``. A write target can be
    aimed out of the bundle in two ways that a name check cannot see: the target
    file is itself a pre-placed symlink, or one of its parent directories is.
    ``realpath`` collapses both, so the decision is made on the path the kernel
    would actually write to, and no byte reaches the target when the guard
    raises.
    """
    root_real = os.path.realpath(os.path.abspath(root))
    target = os.path.abspath(path)
    real = os.path.realpath(target)
    try:
        inside = os.path.commonpath([root_real, real]) == root_real
    except ValueError:
        inside = False
    if not inside:
        raise ValueError(f"{label} escapes bundle root: {target} -> {real}")
    return target


class FirstSeenLog:
    """Append-only hash-chained log of first sight.

    Each entry commits to the previous entry hash, so a mutated, removed,
    reordered or inserted entry breaks verification at a known index. The
    writer opens the file with O_APPEND under an exclusive lock and never
    rewrites existing bytes.

    Rewriting the whole chain from genesis is possible for anyone with write
    access to the file. That is why the head hash is printed into every
    evidence bundle and can be anchored outside the log host. See
    THREAT_MODEL.md, section 6.
    """

    def __init__(self, log_path: str, meta_dir: str | None = None):
        self.log_path = os.path.abspath(log_path)
        self.meta_dir = os.path.abspath(meta_dir or os.path.join(os.path.dirname(self.log_path), "metadata"))
        os.makedirs(os.path.dirname(self.log_path) or ".", exist_ok=True)
        os.makedirs(self.meta_dir, exist_ok=True)
        self.lock_path = self.log_path + ".lock"

    # -- reading ---------------------------------------------------------
    def entries(self) -> list[Record]:
        if not os.path.exists(self.log_path):
            return []
        out: list[Record] = []
        with open(self.log_path, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ChainError(f"line {lineno} is not valid JSON: {exc}") from exc
                entry_hash = obj.pop("entry_hash", None)
                if not entry_hash:
                    raise ChainError(f"line {lineno} has no entry_hash")
                try:
                    out.append(Record.from_body(obj, entry_hash))
                except TypeError as exc:
                    raise ChainError(f"line {lineno} does not match the record schema: {exc}") from exc
        return out

    def head(self) -> tuple[int, str]:
        entries = self.entries()
        if not entries:
            return (-1, "0" * 64)
        return (entries[-1].index, entries[-1].entry_hash)

    # -- writing ---------------------------------------------------------
    @staticmethod
    def entry_hash(body: dict[str, Any]) -> str:
        return sha256_bytes(canonical_json(body))

    def append(self, data: bytes, filename: str = "upload", sheet_id: str | None = None,
               metadata: dict[str, Any] | None = None) -> tuple[Record, bool]:
        """Register bytes. Returns (record, first_seen).

        When the exact bytes are already recorded, the existing record is
        returned with first_seen False and the log is not touched.
        """
        digest = sha256_bytes(data)
        meta = metadata if metadata is not None else capture_metadata(data, filename)
        ph = phash(data)
        dh = dhash64(data)
        crop_sha = field_crop_sha256(data)
        info = image_info(data)

        with open(self.lock_path, "a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                existing = self.entries()
                by_sha = {r.sha256: r for r in existing}
                if digest in by_sha:
                    return by_sha[digest], False
                index = (max(r.index for r in existing) + 1) if existing else 0
                prev_hash = existing[-1].entry_hash if existing else "0" * 64

                raw_text = meta.get("exiftool_raw_text")
                meta_file = None
                meta_hash = None
                bundle_root = os.path.dirname(self.log_path)
                if raw_text is not None:
                    blob = raw_text.encode("utf-8", "surrogateescape")
                    meta_file = guard_write_path(
                        bundle_root, os.path.join(self.meta_dir, f"{digest}.exiftool.json"))
                    with open(meta_file, "wb") as fh:
                        fh.write(blob)
                    meta_hash = sha256_bytes(blob)
                capture_file = guard_write_path(
                    bundle_root, os.path.join(self.meta_dir, f"{digest}.capture.json"))
                with open(capture_file, "w", encoding="utf-8") as fh:
                    json.dump(meta, fh, indent=2, sort_keys=True)

                body = {
                    "index": index,
                    "recorded_at": utc_now(),
                    "sha256": digest,
                    "size_bytes": len(data),
                    "phash": ph,
                    "dhash": dh,
                    "filename": filename,
                    "image": info,
                    "sheet_id": sheet_id,
                    "field_crop_sha256": crop_sha,
                    "metadata_sha256": meta_hash,
                    "metadata_file": (os.path.relpath(meta_file, os.path.dirname(self.log_path))
                                      if meta_file else None),
                    "prev_hash": prev_hash,
                }
                entry_hash = self.entry_hash(body)
                line = dict(body, entry_hash=entry_hash)
                with open(self.log_path, "a", encoding="utf-8") as log:
                    log.write(json.dumps(line, sort_keys=True, ensure_ascii=False) + "\n")
                    log.flush()
                    os.fsync(log.fileno())
                return Record.from_body(body, entry_hash), True
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    # -- verification ----------------------------------------------------
    def verify(self, expected_head: tuple[int, str] | None = None) -> dict[str, Any]:
        """Recompute the chain and the metadata sidecars. Never raises for content faults."""
        report: dict[str, Any] = {"ok": True, "entries": 0, "head": None, "errors": []}
        try:
            records = self.entries()
        except ChainError as exc:
            report.update(ok=False, errors=[str(exc)])
            return report
        prev = "0" * 64
        for position, rec in enumerate(records):
            if rec.index != position:
                report["errors"].append(
                    f"index gap at line {position + 1}: found {rec.index}, expected {position}")
            if rec.prev_hash != prev:
                report["errors"].append(f"broken link at index {rec.index}: prev_hash does not match previous entry")
            if self.entry_hash(rec.body()) != rec.entry_hash:
                report["errors"].append(f"entry hash mismatch at index {rec.index}")
            if rec.metadata_file:
                try:
                    path = resolve_metadata_file(self.log_path, rec.metadata_file)
                except ValueError as exc:
                    report["errors"].append(f"{exc} at index {rec.index}")
                else:
                    if not os.path.exists(path):
                        report["errors"].append(f"metadata file missing for index {rec.index}: {rec.metadata_file}")
                    else:
                        with open(path, "rb") as fh:
                            if sha256_bytes(fh.read()) != rec.metadata_sha256:
                                report["errors"].append(f"metadata file hash mismatch for index {rec.index}")
            prev = rec.entry_hash
        report["entries"] = len(records)
        report["head"] = [records[-1].index, records[-1].entry_hash] if records else [-1, "0" * 64]
        if expected_head is not None and tuple(report["head"]) != tuple(expected_head):
            report["errors"].append(
                f"head mismatch: log head is {tuple(report['head'])}, pinned head is {tuple(expected_head)}")
        report["ok"] = not report["errors"]
        return report

    def find(self, digest: str) -> Record | None:
        for rec in self.entries():
            if rec.sha256 == digest:
                return rec
        return None

    def nearest(self, ph: str, exclude_sha256: str | None = None) -> tuple[Record | None, int]:
        best: Record | None = None
        best_distance = PHASH_BITS + 1
        for rec in self.entries():
            if exclude_sha256 and rec.sha256 == exclude_sha256:
                continue
            distance = hamming(ph, rec.phash)
            if distance < best_distance:
                best, best_distance = rec, distance
        return best, best_distance


def _identity(stated: str | None, recorded: str | None) -> str:
    """Compare a stated sheet id with a recorded one. Never guesses agreement."""
    if not stated or not recorded:
        return "unavailable"
    return "match" if stated == recorded else "conflict"


def _crop_state(record: "Record", crop_sha: str) -> str:
    """State of the field-crop clause against one record."""
    if record.field_crop_sha256 is None:
        return "unavailable"
    return "match" if record.field_crop_sha256 == crop_sha else "conflict"


def match(log: FirstSeenLog, data: bytes, sheet_id: str | None = None,
          threshold: int = PHASH_THRESHOLD, review_radius: int | None = None) -> dict[str, Any]:
    """Decide whether submitted bytes are new, a duplicate, a link or a review.

    The accept rule is the field-crop identity gate. Both clauses must hold
    before anything is linked:

      1. the extracted sheet id equals the recorded sheet id, and
      2. the SHA-256 of the field crop equals the recorded field-crop digest.

    The pHash no longer accepts anything. It ranks the nearest recorded sheet
    and sizes the review window (``review_radius`` bits, default
    ``PHASH_THRESHOLD + NEAR_MISS_MARGIN``), so a recompressed copy or an edited
    value reaches a human with the candidate attached instead of being linked to
    a sheet it might not be, or dropped silently. ``threshold`` is kept for
    callers that used to pass a distance bound; it enters only through the
    default review radius and is reported back so a caller can see what it got.

    Decisions:
      duplicate     the exact bytes are already recorded (SHA-256)
      resubmission  sheet id and field crop both match one record (the only link)
      review        the gate did not close but the pHash hint is inside the window
      new           nothing recorded is close enough to review
    """
    radius = (PHASH_THRESHOLD + NEAR_MISS_MARGIN) if review_radius is None else review_radius
    digest = sha256_bytes(data)
    crop_sha = field_crop_sha256(data)
    result: dict[str, Any] = {
        "sha256": digest,
        "first_seen": False,
        "kind": "new",
        "distance": None,
        "distance_bits": PHASH_BITS,
        "threshold": threshold,
        "review_radius": radius,
        "angle": None,
        "record": None,
        "sheet_id_check": "unavailable",
        "field_crop_sha256": crop_sha,
        "field_crop_check": "unavailable",
        "decision": "new",
        "reason": "no recorded image is consistent with this file",
    }

    exact = log.find(digest)
    if exact is not None:
        result.update(first_seen=False, kind="exact_bytes", distance=0, record=exact,
                      decision="duplicate",
                      field_crop_check=_crop_state(exact, crop_sha),
                      reason="the exact bytes are already recorded at index %d" % exact.index)
        if sheet_id and exact.sheet_id:
            result["sheet_id_check"] = _identity(sheet_id, exact.sheet_id)
        return result

    query0 = phash(data)
    scored = sorted(((hamming(query0, rec.phash), rec) for rec in log.entries()), key=lambda p: p[0])
    if not scored:
        return result

    # Link clause: the nearest record that satisfies both gate clauses.
    linked: Record | None = None
    for _, rec in scored:
        if _identity(sheet_id, rec.sheet_id) == "match" and _crop_state(rec, crop_sha) == "match":
            linked = rec
            break

    # pHash hint: best-angle distance to the nearest record inside the window.
    nearest_distance, nearest = scored[0]
    best_distance, best_record, best_angle = nearest_distance, nearest, None
    if linked is not None:
        best_distance, best_angle = phash_search(data, linked.phash)
        best_record = linked
    elif nearest_distance <= radius:
        best_distance, best_angle = phash_search(data, nearest.phash)
        for flat, rec in scored:
            if flat > radius:
                break
            if rec is nearest:
                continue
            d, a = phash_search(data, rec.phash)
            if d < best_distance:
                best_distance, best_record, best_angle = d, rec, a

    result.update(distance=best_distance, record=best_record, angle=best_angle,
                  sheet_id_check=_identity(sheet_id, best_record.sheet_id),
                  field_crop_check=_crop_state(best_record, crop_sha))

    if linked is not None:
        result.update(kind="field_crop", decision="resubmission",
                      sheet_id_check="match", field_crop_check="match",
                      reason="the sheet id matches and the field crop is byte-identical to "
                             "index %d; pHash distance %d bits" % (linked.index, best_distance))
        return result

    if best_distance > radius:
        result.update(reason="the nearest recorded image is %d bits away, outside the %d bit "
                             "review window, and no record matches both the sheet id and the "
                             "field crop" % (best_distance, radius))
        return result

    clauses = []
    if result["sheet_id_check"] != "match":
        clauses.append("the sheet id %s" % ("is not the recorded one" if sheet_id
                                            else "was not supplied"))
    if result["field_crop_check"] != "match":
        clauses.append("the field crop differs from index %d" % best_record.index)
    result.update(kind="phash_hint", decision="review",
                  reason="%s, but the picture sits %d bits from index %d, inside the %d bit "
                         "review window; routed to human review"
                         % (" and ".join(clauses) or "no gate clause failed",
                            best_distance, best_record.index, radius))
    return result


def classify(distance: int, threshold: int = PHASH_THRESHOLD) -> str:
    """Turn a Hamming distance into a stated fact, not a verdict about editing."""
    if distance <= 0:
        return "identical perceptual hash"
    if distance <= threshold:
        return "consistent with the same sheet after recompression, rescaling or re-framing"
    return "not consistent with any recorded sheet"
