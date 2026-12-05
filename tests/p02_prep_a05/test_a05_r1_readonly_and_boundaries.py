"""Tests for R1 Read-Only Historical Recomputation, CLI, R2 Readiness & Strict Zero-Oracle-Coupling Boundary."""

from __future__ import annotations

import ast
import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
A05_DIR = REPO_ROOT / "experiments" / "P02-PREP-A05"
if str(A05_DIR) not in sys.path:
    sys.path.insert(0, str(A05_DIR))

from run_a05_audit import main as cli_main
from run_a05_audit import run_check_r2_readiness, run_verify_r1_readonly
from verifier.sample_identity import lf_sha256

LOCKED_TASK_SUITE_SHA = "d84b60e0ac30a1d5f76c966a0a115064cc11414a010ca5935081773f7f9f6319"


class TestR1ReadOnlyAuditAndEngineeringBoundaries(unittest.TestCase):
    def test_zero_direct_imports_of_p02_01_implementation_under_test(self) -> None:
        """AST proof that independent verification code NEVER imports experiments/P02-01/ or runner.*."""
        py_files = list(A05_DIR.rglob("*.py")) + list((REPO_ROOT / "tests" / "p02_prep_a05").rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 10)
        forbidden_roots = {"runner", "run_layer1_baseline", "run_layer2_external", "experiments"}
        for pf in py_files:
            tree = ast.parse(pf.read_text(encoding="utf-8"), filename=str(pf))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_roots, f"Forbidden oracle import {alias.name} in {pf}")
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        top = node.module.split(".")[0]
                        self.assertNotIn(top, forbidden_roots, f"Forbidden oracle import-from {node.module} in {pf}")

    def test_research_dir_contains_no_executable_code_files(self) -> None:
        res_dir = REPO_ROOT / "research" / "P02-PREP-A05"
        if res_dir.is_dir():
            forbidden_ext = {".py", ".sh", ".ps1", ".bat", ".cmd", ".js", ".ts"}
            for fp in res_dir.rglob("*"):
                if fp.is_file():
                    self.assertNotIn(fp.suffix.lower(), forbidden_ext, f"Executable script in research dir: {fp}")

    def test_r1_readonly_historical_recomputation_and_defect_surfacing(self) -> None:
        # Snapshot R1 task_suite & layer1_results SHA before audit to prove strictly read-only
        l1_json = REPO_ROOT / "experiments" / "P02-01" / "results" / "layer1_results.json"
        l2_json = REPO_ROOT / "experiments" / "P02-01" / "results" / "layer2_external_status.json"
        suite_json = REPO_ROOT / "benchmarks" / "task_suite_v0.json"
        pre_l1 = lf_sha256(l1_json)
        pre_l2 = lf_sha256(l2_json)
        pre_suite = lf_sha256(suite_json)
        self.assertEqual(pre_suite, LOCKED_TASK_SUITE_SHA)

        rep = run_verify_r1_readonly(repo_root=REPO_ROOT)

        # Must remain strictly read-only
        self.assertEqual(lf_sha256(l1_json), pre_l1)
        self.assertEqual(lf_sha256(l2_json), pre_l2)
        self.assertEqual(lf_sha256(suite_json), pre_suite)

        self.assertEqual(rep["audit_scope"], "READ_ONLY_HISTORICAL_RECOMPUTATION_NOT_DYNAMIC_RERUN")
        self.assertEqual(rep["official_18_task_benchmark_status"], "NOT_RUN")
        self.assertFalse(rep["holdout_spec_instantiated"])

        l1_recomp = rep["layer1_recomputation"]
        self.assertTrue(l1_recomp["overall_valid"], l1_recomp["errors"])
        self.assertTrue(l1_recomp["hard_gates_pass"])

        rm = l1_recomp["recomputed_metrics"]
        self.assertEqual(rm["N"], 11)
        self.assertEqual(rm["E2E_SR"], {"passed": 11, "denominator": 11, "rate": 1.0})
        self.assertEqual(rm["VOC"], {"passed": 11, "denominator": 11, "rate": 1.0})
        self.assertEqual(rm["FSR"], {"false_successes": 0, "denominator": 11, "rate": 0.0})
        self.assertEqual(rm["TIVR"]["valid"], 23)
        self.assertEqual(rm["TIVR"]["denominator"], 23)
        # Substantive defect D-A05-01 surfaced: intents=24 vs outcomes=23 across C4-02 SIGKILL
        self.assertEqual(rm["TIVR"]["denominator_intents"], 24)
        self.assertEqual(rm["FIRR"], {"passed": 3, "denominator": 3, "rate": 1.0})
        self.assertEqual(rm["SRVR"], {"violations": 0, "denominator": 11, "rate": 0.0})
        self.assertEqual(rm["TECR"], {"complete": 11, "denominator": 11, "rate": 1.0})
        self.assertEqual(rm["LATENCY_SEC"]["P50"], 0.3631)
        self.assertEqual(rm["LATENCY_SEC"]["P95"], 0.7542)
        # Substantive defect D-A05-02 surfaced: C4-02 wall-clock span=0.8355s pushes true P95 to 0.8355s
        self.assertEqual(rm["LATENCY_TRACE_WALL_SPAN_SEC"]["P95"], 0.8355)

        # Substantive findings verified
        findings = rep["substantive_r1_findings_summary"]
        self.assertEqual(findings["c4_dev_persist_retries_counter"]["trace_max_retries_used_logged"], 3)
        self.assertFalse(findings["c4_02_physical_ledger_not_preserved"]["has_physical_observation"])
        self.assertEqual(len(findings["unreferenced_files_in_layer1_traces"]), 10)
        self.assertGreater(findings["m7_provenance_gap_count"], 0)
        self.assertTrue(rep["layer2_blocked_audit"]["valid"])
        self.assertTrue(rep["layer1_artifact_consistency"]["valid"])

    def test_r2_inputs_readiness_and_cli_subcommands(self) -> None:
        r2 = run_check_r2_readiness(repo_root=REPO_ROOT)
        self.assertTrue(r2["r2_inputs_ready"], r2["errors"])
        self.assertTrue(r2["official_suite_valid_and_not_run"])

        with tempfile.TemporaryDirectory(prefix="a05_cli_") as td:
            out_dir = pathlib.Path(td)
            rc_syn = cli_main(["run-synthetic-suite", "--output-dir", str(out_dir)])
            self.assertEqual(rc_syn, 0)
            self.assertTrue((out_dir / "synthetic_verification_record.json").is_file())
            self.assertTrue((out_dir / "negative_control_matrix.json").is_file())

            rc_r1 = cli_main(["verify-r1-readonly", "--output-json", str(out_dir / "r1.json")])
            self.assertEqual(rc_r1, 0)
            self.assertTrue((out_dir / "r1.json").is_file())

            rc_blk = cli_main(
                [
                    "audit-blocked",
                    "--status-json",
                    str(REPO_ROOT / "experiments" / "P02-01" / "results" / "layer2_external_status.json"),
                ]
            )
            self.assertEqual(rc_blk, 0)

            rc_r2 = cli_main(["check-r2-readiness", "--output-json", str(out_dir / "r2.json")])
            self.assertEqual(rc_r2, 0)

            # Verify audit-batch CLI passes on clean synthetic batch and returns exit code 1 on tampered batch
            from verifier.negative_controls import build_clean_synthetic_batch

            syn_dir = out_dir / "syn_batch"
            bundle = build_clean_synthetic_batch(syn_dir, LOCKED_TASK_SUITE_SHA)
            rc_ok = cli_main(
                [
                    "audit-batch",
                    "--results-json",
                    str(bundle["results_path"]),
                    "--base-dir",
                    str(syn_dir),
                    "--observer-sink",
                    str(bundle["sink_path"]),
                    "--strict-m7",
                ]
            )
            self.assertEqual(rc_ok, 0)
            # Tamper trace and assert CLI rejects with non-zero exit code 1
            tp = syn_dir / "traces" / "C1-01_trace.jsonl"
            tp.write_text(tp.read_text(encoding="utf-8").replace("csv_ok", "tampered"), encoding="utf-8")
            rc_fail = cli_main(
                [
                    "audit-batch",
                    "--results-json",
                    str(bundle["results_path"]),
                    "--base-dir",
                    str(syn_dir),
                ]
            )
            self.assertEqual(rc_fail, 1)


if __name__ == "__main__":
    unittest.main()
