"""Tests for Capability 5 (Artifact Consistency) & Capability 6 (14 Negative Controls)."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
A05_DIR = REPO_ROOT / "experiments" / "P02-PREP-A05"
if str(A05_DIR) not in sys.path:
    sys.path.insert(0, str(A05_DIR))

from verifier.artifact_consistency import raw_sha256, verify_sha256_manifest
from verifier.negative_controls import run_negative_control_matrix

SUITE_PATH = REPO_ROOT / "benchmarks" / "task_suite_v0.json"


class TestNegativeControlsAndManifestConsistency(unittest.TestCase):
    def test_all_16_adversarial_negative_controls_caught(self) -> None:
        matrix = run_negative_control_matrix(SUITE_PATH)
        self.assertEqual(matrix["total_controls"], 16)
        self.assertEqual(matrix["caught_expected"], 16, json.dumps(matrix["cases"], indent=2))
        self.assertTrue(matrix["all_controls_passed"])

    def test_sha256_manifest_catches_missing_and_tampered_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="a05_man_") as td:
            root = pathlib.Path(td)
            f1 = root / "a.txt"
            f2 = root / "b.txt"
            f1.write_text("alpha\n", encoding="utf-8")
            f2.write_text("beta\n", encoding="utf-8")
            entries = [
                {"path": "a.txt", "sha256": raw_sha256(f1)},
                {"path": "b.txt", "sha256": raw_sha256(f2)},
            ]
            ok_res = verify_sha256_manifest(entries, root)
            self.assertTrue(ok_res["valid"])
            self.assertEqual(ok_res["verified_count"], 2)

            # Tamper f1 and delete f2
            f1.write_text("alpha-tampered\n", encoding="utf-8")
            f2.unlink()
            bad_res = verify_sha256_manifest(entries, root)
            self.assertFalse(bad_res["valid"])
            self.assertTrue(any("MANIFEST_SHA256_MISMATCH:a.txt" in e for e in bad_res["errors"]))
            self.assertTrue(any("MANIFEST_FILE_MISSING:b.txt" in e for e in bad_res["errors"]))


if __name__ == "__main__":
    unittest.main()
