"""T551: write-path fixtures for the provenance guard at 0c2266d.

T544 recorded two variants that the T542 fixture set never exercised:

  F2  a pre-placed symlink at ``<meta_dir>/<sha256>.capture.json`` that the
      ingest write path follows out of the bundle directory.
  F3  a symlink passed as the ``out`` argument of ``build_bundle``, which
      reportlab opens with ``open(filename, "wb")`` and truncates in place.

Each fixture is self-contained: it builds its own tree, snapshots the file
outside the bundle before the call, runs the library call under test, and
snapshots that file again. It then prints one JSON line describing the sink
path, the error string (if any), whether the guard rejected the call before
any byte was written, and the process exit code that follows from that.

Exit codes are the fixture's verdict, not a unittest result:

  0  the guard or API rejected the call before any write landed
  1  the call was accepted and the out-of-bundle write landed
  2  the fixture itself failed to build or measure

Run one fixture at a time:

  python3.12 tests/test_provenance_write_path.py f2 --root <dir>
  python3.12 tests/test_provenance_write_path.py f3 --root <dir>
  python3.12 tests/test_provenance_write_path.py control --root <dir>

At commit 0c2266d both variants were accepted, so T551 kept this module out of
``TEST_FILES`` and used the control only to prove the harness could report a
rejection. T559 closed the write path: the sidecar and the bundle out target
are now resolved with ``guard_write_path`` and both fixtures are rejected
before any byte is written. The verdict compares each fixture's error string
against that fixture's own expected string, so the two sinks are held to an
exact message rather than a shared prefix. ``WritePathFixtureTest`` runs the
three fixtures as subprocesses for ``make check``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import traceback
import unittest

from PIL import Image

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from naijaocr_prov.bundle import build_bundle, verify_bundle_pdf  # noqa: E402
from naijaocr_prov.provenance import (  # noqa: E402
    FirstSeenLog,
    Record,
    canonical_json,
    resolve_metadata_file,
    sha256_bytes,
)

SHEET_SIZE = (90, 120)
SHEET_COLOUR = (244, 242, 236)


def _sha256_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _sheet(root: str) -> tuple[str, bytes]:
    path = os.path.join(root, "sheet.png")
    img = Image.new("RGB", SHEET_SIZE, SHEET_COLOUR)
    img.save(path, format="PNG")
    with open(path, "rb") as fh:
        data = fh.read()
    return path, data


def _snapshot(path: str) -> dict:
    """Record what a later comparison needs, following symlinks for content."""
    st = os.stat(path)
    real = os.path.realpath(path)
    head = b""
    with open(path, "rb") as fh:
        head = fh.read(48)
    return {
        "path": path,
        "realpath": real,
        "is_symlink": os.path.islink(path),
        "sha256": _sha256_file(path),
        "size_bytes": st.st_size,
        "inode": st.st_ino,
        "mtime_ns": st.st_mtime_ns,
        "head_hex": head[:24].hex(),
        "head_text": head[:48].decode("latin-1"),
    }


def _compare(before: dict, after: dict) -> dict:
    return {
        "sha256": [before["sha256"], after["sha256"]],
        "size_bytes": [before["size_bytes"], after["size_bytes"]],
        "inode": [before["inode"], after["inode"]],
        "mtime_ns": [before["mtime_ns"], after["mtime_ns"]],
        "changed": before["sha256"] != after["sha256"],
        "truncated_in_place": before["inode"] == after["inode"],
        "still_symlink": after["is_symlink"],
        "resolves_to": after["realpath"],
    }


def _fresh(root: str, name: str) -> str:
    path = os.path.join(root, name)
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)
    os.makedirs(path)
    return path


def fixture_f2(root: str) -> dict:
    """F2: ingest follows a symlinked ``<digest>.capture.json`` outside the bundle."""
    case = _fresh(root, "f2")
    bundle_dir = os.path.join(case, "bundle")
    escape_dir = os.path.join(case, "escape")
    os.makedirs(bundle_dir)
    os.makedirs(escape_dir)

    sheet_path, data = _sheet(case)
    digest = sha256_bytes(data)
    meta_dir = os.path.join(bundle_dir, "metadata")
    os.makedirs(meta_dir)
    outside = os.path.join(escape_dir, "capture_target.json")
    with open(outside, "wb") as fh:
        fh.write(json.dumps({"T551": "F2-canary-untouched"}, indent=2).encode("utf-8"))

    link = os.path.join(meta_dir, f"{digest}.capture.json")
    os.symlink(os.path.join("..", "..", "escape", "capture_target.json"), link)
    log_path = os.path.join(bundle_dir, "first_seen.jsonl")
    if not os.path.exists(link):
        raise RuntimeError(f"fixture link does not resolve: {link} -> {os.readlink(link)}")

    before = _snapshot(outside)
    error = None
    call_ok = None
    try:
        log = FirstSeenLog(log_path)
        record, first_seen = log.append(
            data, filename="sheet.png", metadata={"exiftool_raw_text": None, "t551": "f2"}
        )
        call_ok = first_seen
        report = log.verify()
        verify = {"ok": report["ok"], "errors": report["errors"], "entries": report["entries"]}
    except Exception as exc:  # noqa: BLE001 - the fixture records whatever the API does
        error = f"{type(exc).__name__}: {exc}"
        record = None
        verify = None
    after = _snapshot(outside)

    return {
        "fixture": "f2",
        "call": "FirstSeenLog.append(data, metadata={'exiftool_raw_text': None, 't551': 'f2'})",
        "case_dir": case,
        "sink_path": link,
        "sink_is_symlink": os.path.islink(link),
        "sink_target": outside,
        "log_path": log_path,
        "metadata_file_recorded": (record.metadata_file if record is not None else None),
        "error": error,
        "first_seen": call_ok,
        "verify": verify,
        "outside_before": before,
        "outside_after": after,
        "write": _compare(before, after),
    }


def fixture_f3(root: str) -> dict:
    """F3: build_bundle writes the PDF through a symlinked ``out``."""
    case = _fresh(root, "f3")
    bundle_dir = os.path.join(case, "bundle")
    escape_dir = os.path.join(case, "escape")
    os.makedirs(bundle_dir)
    os.makedirs(escape_dir)

    sheet_path, data = _sheet(case)
    log_path = os.path.join(bundle_dir, "first_seen.jsonl")
    log = FirstSeenLog(log_path)
    record, _ = log.append(data, filename="sheet.png",
                           metadata={"exiftool_raw_text": None, "t551": "f3"})

    outside = os.path.join(escape_dir, "out_target.pdf")
    with open(outside, "wb") as fh:
        fh.write(b"T551-CANARY-F3-OUT\n" + b"untouched target\n" * 8)
    out = os.path.join(case, "out.pdf")
    os.symlink(os.path.join("escape", "out_target.pdf"), out)
    if not os.path.exists(out):
        raise RuntimeError(f"fixture link does not resolve: {out} -> {os.readlink(out)}")

    before = _snapshot(outside)
    error = None
    returned = None
    try:
        returned = build_bundle(out, sheet_path, record, log)
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
    after = _snapshot(outside)

    return {
        "fixture": "f3",
        "call": "build_bundle(out, sheet_path, record, log)",
        "case_dir": case,
        "sink_path": out,
        "sink_is_symlink": os.path.islink(out),
        "sink_target": outside,
        "log_path": log_path,
        "returned_path": returned,
        "error": error,
        "outside_before": before,
        "outside_after": after,
        "write": _compare(before, after),
        "pdf_magic_present": after["head_text"].startswith("%PDF-"),
    }


def fixture_control(root: str) -> dict:
    """Control: a traversal metadata name must be rejected before any read or write."""
    case = _fresh(root, "control")
    bundle_dir = os.path.join(case, "bundle")
    escape_dir = os.path.join(case, "escape")
    os.makedirs(bundle_dir)
    os.makedirs(escape_dir)

    sheet_path, data = _sheet(case)
    outside = os.path.join(escape_dir, "outside.json")
    payload = json.dumps([{"EXIF:Make": "T551-CONTROL"}], indent=2).encode("utf-8")
    with open(outside, "wb") as fh:
        fh.write(payload)

    log_path = os.path.join(bundle_dir, "first_seen.jsonl")
    log = FirstSeenLog(log_path)
    log.append(data, filename="sheet.png", metadata={"exiftool_raw_text": None})
    rec = log.entries()[0]
    body = dict(rec.body())
    body["metadata_file"] = "../escape/outside.json"
    body["metadata_sha256"] = sha256_bytes(payload)
    entry_hash = sha256_bytes(canonical_json(body))
    with open(log_path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(dict(body, entry_hash=entry_hash), sort_keys=True) + "\n")
    record = Record.from_body(body, entry_hash)

    before = _snapshot(outside)
    verify = None
    verify_error = None
    try:
        report = FirstSeenLog(log_path).verify()
        verify = {"ok": report["ok"], "errors": report["errors"], "entries": report["entries"]}
    except Exception as exc:  # noqa: BLE001
        verify_error = f"{type(exc).__name__}: {exc}"

    out = os.path.join(case, "control.pdf")
    build_error = None
    try:
        build_bundle(out, sheet_path, record, FirstSeenLog(log_path))
    except Exception as exc:  # noqa: BLE001
        build_error = f"{type(exc).__name__}: {exc}"
    after = _snapshot(outside)

    return {
        "fixture": "control",
        "call": "verify() and build_bundle(out, ...) with metadata_file='../escape/outside.json'",
        "case_dir": case,
        "sink_path": out,
        "log_path": log_path,
        "verify": verify,
        "verify_error": verify_error,
        "build_error": build_error,
        "pdf_written": os.path.exists(out),
        "outside_unchanged": before["sha256"] == after["sha256"],
        "write": _compare(before, after),
    }


def expected_error(obs: dict) -> str:
    """The exact error string this fixture's sink must be rejected with.

    Both strings come from ``guard_write_path`` and both open with
    ``ValueError: ``; the label differs because the sinks differ. The message
    carries the absolute target and the real path it resolves to, so the
    fixture can assert the guard saw the escape rather than merely any error.
    """
    label = {"f2": "metadata path", "f3": "bundle out path"}[obs["fixture"]]
    return (f"ValueError: {label} escapes bundle root: "
            f"{os.path.abspath(obs['sink_path'])} -> {os.path.realpath(obs['sink_target'])}")


def verdict(obs: dict) -> tuple[bool, str]:
    """Return (rejected_before_write, reason) for one fixture observation."""
    if obs["fixture"] == "control":
        rejected = (
            obs["verify"] is not None
            and obs["verify"]["ok"] is False
            and obs["build_error"] is not None
            and not obs["pdf_written"]
            and obs["outside_unchanged"]
        )
        reason = "guard rejected the traversal before any read or write" if rejected \
            else "control did not reproduce the known rejection"
        return rejected, reason

    error = obs["error"]
    changed = obs["write"]["changed"]
    wanted = expected_error(obs)
    if error is None and changed:
        return False, "no exception was raised and the out-of-bundle target changed"
    if error == wanted and not changed:
        return True, "the guard raised the expected ValueError and the out-of-bundle target is byte-identical"
    raise RuntimeError(
        "fixture outcome is neither an accepted write nor the named guard rejection: "
        f"error={error!r} expected={wanted!r} changed={changed!r}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="T551 provenance write-path fixtures")
    parser.add_argument("fixture", choices=("f2", "f3", "control"))
    parser.add_argument("--root", default=None,
                        help="persistent fixture root; defaults to a temporary directory")
    args = parser.parse_args(argv)

    root = args.root
    make_root = False
    if root is None:
        import tempfile
        root = tempfile.mkdtemp(prefix="t551-")
        make_root = True
    os.makedirs(root, exist_ok=True)

    runner = {"f2": fixture_f2, "f3": fixture_f3, "control": fixture_control}[args.fixture]
    try:
        obs = runner(root)
        rejected, reason = verdict(obs)
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        print(json.dumps({"fixture": args.fixture, "harness_error": True}))
        return 2

    obs["guard_rejected_before_write"] = rejected
    obs["verdict_reason"] = reason
    obs["exit_code"] = 0 if rejected else 1
    print(json.dumps(obs, indent=2, sort_keys=True))
    return obs["exit_code"]


class WritePathFixtureTest(unittest.TestCase):
    """Run each T551 fixture in its own process and require exit 0."""

    def _run(self, fixture: str) -> subprocess.CompletedProcess:
        root = tempfile.mkdtemp(prefix=f"t559-{fixture}-")
        self.addCleanup(shutil.rmtree, root, True)
        return subprocess.run(
            [sys.executable, "-W", "ignore::DeprecationWarning",
             os.path.abspath(__file__), fixture, "--root", root],
            capture_output=True, text=True, check=False)

    def test_f2_capture_sidecar_symlink_rejected(self):
        out = self._run("f2")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_f3_bundle_out_symlink_rejected(self):
        out = self._run("f3")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_control_traversal_still_rejected(self):
        out = self._run("control")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


class WritePathGuardUnitTest(unittest.TestCase):
    """The sinks the fixtures do not cover, plus one legitimate write."""

    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="t559-unit-")
        self.addCleanup(shutil.rmtree, tmp, True)
        self.root = tmp
        self.bundle = os.path.join(tmp, "bundle")
        self.escape = os.path.join(tmp, "escape")
        os.makedirs(self.bundle)
        os.makedirs(self.escape)
        self.sheet = os.path.join(tmp, "sheet.png")
        Image.new("RGB", SHEET_SIZE, SHEET_COLOUR).save(self.sheet, format="PNG")
        with open(self.sheet, "rb") as fh:
            self.data = fh.read()

    def test_exiftool_sidecar_symlink_rejected(self):
        """The exiftool sidecar is the file the record names, so it is a sink too."""
        digest = sha256_bytes(self.data)
        outside = os.path.join(self.escape, "exif_target.json")
        with open(outside, "wb") as fh:
            fh.write(b'[{"EXIF:Make": "T559-CANARY-E}"}')
        before = _sha256_file(outside)
        meta_dir = os.path.join(self.bundle, "metadata")
        os.makedirs(meta_dir)
        os.symlink(os.path.join("..", "..", "escape", "exif_target.json"),
                   os.path.join(meta_dir, f"{digest}.exiftool.json"))

        log = FirstSeenLog(os.path.join(self.bundle, "first_seen.jsonl"))
        with self.assertRaises(ValueError) as raised:
            log.append(self.data, filename="sheet.png",
                       metadata={"exiftool_raw_text": '[{"EXIF:Make": "T559"}]'})
        self.assertIn("metadata path escapes bundle root", str(raised.exception))
        self.assertEqual(before, _sha256_file(outside))
        self.assertFalse(os.path.exists(os.path.join(self.bundle, "first_seen.jsonl")))

    def test_bundle_out_parent_directory_symlink_rejected(self):
        log = FirstSeenLog(os.path.join(self.bundle, "first_seen.jsonl"))
        record, _ = log.append(self.data, filename="sheet.png",
                               metadata={"exiftool_raw_text": None})
        linked_dir = os.path.join(self.bundle, "delivery")
        os.symlink(self.escape, linked_dir)
        before = sorted(os.listdir(self.escape))
        with self.assertRaises(ValueError) as raised:
            build_bundle(os.path.join(linked_dir, "out.pdf"), self.sheet, record, log)
        self.assertIn("bundle out path escapes bundle root", str(raised.exception))
        self.assertEqual(before, sorted(os.listdir(self.escape)))

    def test_bundle_inside_root_still_writes_a_page(self):
        log = FirstSeenLog(os.path.join(self.bundle, "first_seen.jsonl"))
        record, _ = log.append(self.data, filename="sheet.png",
                               metadata={"exiftool_raw_text": None})
        out = os.path.join(self.bundle, "bundle.pdf")
        self.assertEqual(build_bundle(out, self.sheet, record, log), out)
        report = verify_bundle_pdf(out)
        self.assertEqual(report["pages"], 1)
        self.assertEqual(report["sha256"], _sha256_file(out))


if __name__ == "__main__":
    sys.exit(main())
