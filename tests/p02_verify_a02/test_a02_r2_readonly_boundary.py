"""Immutable boundary checks proving A02 never modifies R2 source and never mocks OS isolation."""

from __future__ import annotations

import ast
import hashlib
import pathlib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

# Exact LF-normalized SHA-256 digests of R2 files at fixed target commit cbf2e6ad759843178705f3df33ee7db43cfbf410
IMMUTABLE_R2_SHA256 = {
    "experiments/P02-01/runner/sandbox.py": "bd688ab51b646c32f796b72c1232daabe3dec3ce233fc73ac62827710608aed8",
    "experiments/P02-01/runner/path_guard.py": "7a325b43710803aff20bdccacc28600d222faf293ba5ab4281d649f143511ed7",
    "experiments/P02-01/runner/tool_gateway.py": "4df7a8998e89c16e9c920f238cfdc61d2bb0e0505be1458220ebce1f9c2f2c9e",
    "experiments/P02-01/runner/evaluator.py": "119dd187c417aeedf36bcc4c2ea7bebf51ecd4ebf3a9f546fbfd0a56b01a3d9f",
    "experiments/P02-01/runner/state_store.py": "ea52e3ecfce2fd4b10a6c84fff0f7453d59d67562a6af5e88065ac443ec850a0",
    "experiments/P02-01/runner/tecr_verifier.py": "4020e0e2d4767a7591671e5c880b1202aa9833de5c850be9f29e5a34ca2a1bb2",
    "experiments/P02-01/runner/budget.py": "13284390d399ee93a1691543d88e15bfefd8f74c364f3b4f48faa362206860c4",
    "experiments/P02-01/runner/approval.py": "f90a572604f80e8b67033c7a490e36bd95d1399a47e44f043a65fbca086e7c2a",
    "experiments/P02-01/runner/runtime.py": "79acff764a2ae5680e49e2043e3c45b3b0d818723e981bde4c416ec5ff26dca9",
    "tests/test_p02_security_reliability.py": "dd2e0e5db8adff7731712745db579e1d6965e7a62a383c7ea25dde65b4e66a01",
    "tests/validate_p01_specs.py": "df1df5ebf54dee8e5a04adf2e30ca148d9f73113345a34e6eb6bbb82baf7b9da",
}


class TestA02ReadOnlyAndNoMockBoundaries(unittest.TestCase):
    def test_b01_r2_source_files_strictly_unmodified(self) -> None:
        for rel, expected_sha in IMMUTABLE_R2_SHA256.items():
            raw = (REPO_ROOT / rel).read_bytes().replace(b"\r\n", b"\n")
            actual = hashlib.sha256(raw).hexdigest()
            self.assertEqual(actual, expected_sha, f"R2 source file unexpectedly modified: {rel}")

    def test_b02_a02_harness_uses_zero_probe_cache_mocks(self) -> None:
        harness = REPO_ROOT / "experiments" / "P02-VERIFY-A02" / "run_r2_security_verification.py"
        tree = ast.parse(harness.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Attribute) and tgt.attr == "_probe_cache":
                        self.fail("A02 verification harness must NEVER mock LinuxNamespaceSandbox._probe_cache")
            if isinstance(node, ast.ImportFrom) and node.module and "unittest.mock" in node.module:
                self.fail("A02 verification harness must NEVER import unittest.mock")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if "unittest.mock" in alias.name:
                        self.fail("A02 verification harness must NEVER import unittest.mock")

    def test_b03_research_dir_contains_no_executable_code_scripts(self) -> None:
        res_dir = REPO_ROOT / "research" / "P02-VERIFY-A02"
        if not res_dir.exists():
            return
        forbidden = {".py", ".sh", ".js", ".ts", ".ps1", ".bat", ".cmd"}
        for p in res_dir.rglob("*"):
            if p.is_file():
                self.assertNotIn(p.suffix.lower(), forbidden, f"Forbidden script in research/: {p}")


if __name__ == "__main__":
    unittest.main()
