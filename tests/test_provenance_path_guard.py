"""T542: the recorded metadata path must stay inside the bundle root."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from PIL import Image

from naijaocr_prov.bundle import build_bundle
from naijaocr_prov.provenance import (FirstSeenLog, Record, canonical_json, sha256_bytes)


def _sheet(path: str) -> bytes:
    img = Image.new("RGB", (90, 120), (244, 242, 236))
    img.save(path, format="PNG")
    with open(path, "rb") as fh:
        return fh.read()


def _canary(path: str, marker: str) -> bytes:
    data = json.dumps([{"EXIF:Make": marker}], indent=2).encode("utf-8")
    with open(path, "wb") as fh:
        fh.write(data)
    return data


class MetadataPathGuardTest(unittest.TestCase):
    def _case(self, kind: str):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        bundle_dir = os.path.join(root, "bundle")
        escape_dir = os.path.join(root, "escape")
        os.makedirs(bundle_dir)
        os.makedirs(escape_dir)
        log_path = os.path.join(bundle_dir, "first_seen.jsonl")
        image_path = os.path.join(root, "sheet.png")
        data = _sheet(image_path)
        outside = os.path.join(escape_dir, "outside.json")
        target_bytes = _canary(outside, f"T542-{kind}")
        if kind == "symlink":
            os.symlink("../escape/outside.json", os.path.join(bundle_dir, "link.json"))

        log = FirstSeenLog(log_path)
        log.append(data, filename="sheet.png", metadata={"exiftool_raw_text": None})
        rec = log.entries()[0]
        body = dict(rec.body())
        payload = {
            "traversal": "../escape/outside.json",
            "absolute": os.path.abspath(outside),
            "symlink": "link.json",
        }[kind]
        body["metadata_file"] = payload
        body["metadata_sha256"] = sha256_bytes(target_bytes)
        entry_hash = sha256_bytes(canonical_json(body))
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(dict(body, entry_hash=entry_hash), sort_keys=True) + "\n")
        return root, log_path, image_path, Record.from_body(body, entry_hash), outside, payload

    def test_traversal_rejected(self):
        root, log_path, image_path, record, outside, payload = self._case("traversal")
        log = FirstSeenLog(log_path)
        report = log.verify()
        self.assertFalse(report["ok"])
        self.assertEqual(report["errors"],
                         [f"metadata path contains traversal: {payload} at index 0"])
        with self.assertRaises(ValueError) as raised:
            build_bundle(os.path.join(root, "out.pdf"), image_path, record, log)
        self.assertEqual(str(raised.exception), f"metadata path contains traversal: {payload}")

    def test_absolute_rejected(self):
        root, log_path, image_path, record, outside, payload = self._case("absolute")
        log = FirstSeenLog(log_path)
        report = log.verify()
        self.assertFalse(report["ok"])
        self.assertEqual(report["errors"], [f"metadata path is absolute: {payload} at index 0"])
        with self.assertRaises(ValueError) as raised:
            build_bundle(os.path.join(root, "out.pdf"), image_path, record, log)
        self.assertEqual(str(raised.exception), f"metadata path is absolute: {payload}")

    def test_symlink_escape_rejected(self):
        root, log_path, image_path, record, outside, payload = self._case("symlink")
        log = FirstSeenLog(log_path)
        report = log.verify()
        self.assertFalse(report["ok"])
        expected = f"metadata path escapes bundle root: {payload} -> {os.path.realpath(outside)} at index 0"
        self.assertEqual(report["errors"], [expected])
        with self.assertRaises(ValueError) as raised:
            build_bundle(os.path.join(root, "out.pdf"), image_path, record, log)
        self.assertEqual(str(raised.exception),
                         f"metadata path escapes bundle root: {payload} -> {os.path.realpath(outside)}")

    def test_normal_sidecar_still_verifies(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = tmp.name
        image_path = os.path.join(root, "sheet.png")
        data = _sheet(image_path)
        log = FirstSeenLog(os.path.join(root, "first_seen.jsonl"))
        log.append(data, filename="sheet.png",
                   metadata={"exiftool_raw_text": '[{"EXIF:Make": "fixture"}]'})
        report = log.verify()
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["entries"], 1)


if __name__ == "__main__":
    unittest.main()
