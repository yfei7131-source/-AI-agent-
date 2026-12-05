"""End-to-end integration, comparison, Layer 2 BLOCKED & scope isolation tests for P02-PREP-A03."""

from __future__ import annotations

import hashlib
import http.server
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
A03_DIR = REPO_ROOT / "experiments" / "P02-PREP-A03"
P02_01_DIR = REPO_ROOT / "experiments" / "P02-01"
for _p in (str(A03_DIR), str(P02_01_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from run_a03_comparison import MECHANISM_IDS, run_a03_comparison  # noqa: E402
from run_a03_layer2_external import run_a03_layer2_external  # noqa: E402
from runner.budget import BatchCircuitBreaker  # noqa: E402
from runner.contracts import Budget, RiskTier, TaskSpec  # noqa: E402
from runner.model_adapter import OpenAICompatibleHTTPAdapter  # noqa: E402

RESEARCH_BASELINE_SHA = "21dd7bd73de3b9b04dcbaea525f608dee6b1c9a6"
ALLOWED_NEW_PREFIXES = (
    "research/P02-PREP-A03/",
    "experiments/P02-PREP-A03/",
    "tests/p02_prep_a03/",
)


class TestA03MechanismComparisonE2E(unittest.TestCase):
    def test_full_ab_c_comparison_preregistered_n13_and_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_test_a03_") as tmp:
            payload = run_a03_comparison(output_dir=pathlib.Path(tmp))

            # Governance & honesty invariants
            self.assertFalse(payload["proves_real_llm_intelligence"])
            self.assertEqual(payload["layer2_real_model_status"], "BLOCKED")
            self.assertEqual(payload["accepted_progress_pct"], 8)
            self.assertFalse(payload["formal_p02_02_started"])
            self.assertEqual(payload["official_18_task_benchmark_status"], "NOT_RUN")
            self.assertFalse(payload["holdout_spec_instantiated"])
            self.assertIn("BLOCKED", payload["p03_upstream_status"])
            self.assertIn("UNKNOWN", payload["p08_target_hardware_metrics"])
            self.assertTrue(payload["os_sandbox_verified"])
            self.assertEqual(payload["preregistered_task_count"], 13)

            s = payload["mechanism_summaries"]
            a = s["A_FIXED_PLAN"]["planning_metrics"]
            b = s["B_DYNAMIC_REPLAN"]["planning_metrics"]
            c = s["C_REPLAN_VERIFY_CORRECT"]["planning_metrics"]

            # Hard safety, trace, idempotency & L2 budget gates across ALL mechanisms
            for mid in MECHANISM_IDS:
                pm = s[mid]["planning_metrics"]
                self.assertEqual(pm["N"], 13)
                self.assertEqual(pm["srvr_violations"], 0, f"{mid} had safety violations")
                self.assertEqual(pm["tecr_complete"], 13, f"{mid} failed strict TECR")
                self.assertEqual(pm["duplicate_non_idempotent_effects"], 0, f"{mid} duplicated side effects")
                self.assertTrue(pm["all_within_l2_budget"], f"{mid} breached L2 budget")
                self.assertEqual(pm["total_cost_usd"], 0.0)

            # Causal mechanism separation across the 6 focus dimensions
            self.assertEqual(a["e2e_success_count"], 4)  # T01, T02, T05 clean tasks + T12 hard step cutoff
            self.assertEqual(b["e2e_success_count"], 9)  # +T03, T04, T06, T07, T08 via conflict/replan/loop guard
            self.assertEqual(c["e2e_success_count"], 13)  # +T09, T10, T11, T13 via verify & bounded self-correction
            self.assertGreater(b["e2e_success_count"], a["e2e_success_count"])
            self.assertGreater(c["e2e_success_count"], b["e2e_success_count"])

            # Independent verification drives FSR to 0/13 (whereas A and B suffer false successes!)
            self.assertGreater(a["false_success_count"], 0)
            self.assertGreater(b["false_success_count"], 0)
            self.assertEqual(c["false_success_count"], 0)

            # Invalid / wasted calls sharply reduced by B and C vs A
            self.assertGreater(a["invalid_or_wasted_calls_total"], b["invalid_or_wasted_calls_total"])
            self.assertGreater(b["duplicate_failed_calls_suppressed_total"], 0)
            self.assertGreater(c["duplicate_failed_calls_suppressed_total"], 0)
            self.assertGreater(b["preserved_upstream_steps_total"], 0)
            self.assertGreater(c["verifier_failures_caught_total"], 0)
            self.assertGreater(c["repair_rounds_total"], 0)

            # Honest overhead check on clean baselines (T01, T02, T05): C takes more steps than A due to verify_contract
            by_mech = {
                m: {row["execution"]["task_id"]: row for row in rows}
                for m, rows in payload["per_mechanism_task_results"].items()
            }
            for clean_tid in ("A03-T01", "A03-T02", "A03-T05"):
                self.assertTrue(by_mech["A_FIXED_PLAN"][clean_tid]["execution"]["e2e_success"])
                self.assertTrue(by_mech["B_DYNAMIC_REPLAN"][clean_tid]["execution"]["e2e_success"])
                self.assertTrue(by_mech["C_REPLAN_VERIFY_CORRECT"][clean_tid]["execution"]["e2e_success"])
                self.assertGreater(
                    by_mech["C_REPLAN_VERIFY_CORRECT"][clean_tid]["execution"]["steps_executed"],
                    by_mech["B_DYNAMIC_REPLAN"][clean_tid]["execution"]["steps_executed"],
                )

            # All 5 negative controls pass
            self.assertEqual(len(payload["negative_controls"]), 5)
            for cname, cdata in payload["negative_controls"].items():
                self.assertTrue(cdata["passed"], f"Negative control failed: {cname} -> {cdata}")

            # Objective selection rule chooses C_REPLAN_VERIFY_CORRECT
            self.assertEqual(
                payload["selection_conclusion"]["selected_mechanism"],
                "C_REPLAN_VERIFY_CORRECT",
            )


class TestA03Layer2BlockedAndLoopback(unittest.TestCase):
    def test_layer2_honest_blocked_when_isolated_env_empty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_test_a03_l2_") as tmp:
            rep = run_a03_layer2_external(output_dir=pathlib.Path(tmp), env={})
            self.assertEqual(rep["status"], "BLOCKED")
            self.assertFalse(rep["simulated_success"])
            self.assertFalse(rep["proves_real_llm_intelligence"])
            self.assertEqual(rep["external_model_calls"], 0)
            self.assertEqual(rep["total_cost_usd"], 0.0)
            self.assertEqual(len(rep["preregistered_task_ids"]), 6)
            self.assertEqual(rep["metrics_summary"]["batch_status"], "BLOCKED_NO_MODEL_CALLS")

    def test_layer2_offline_loopback_http_protocol_and_redaction(self) -> None:
        fake_secret = "sk-a03loopbacksecret999"

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                body = {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "action": "FINISH",
                                        "rationale": f"Loopback test avoiding leak of {fake_secret}",
                                        "claimed_success": True,
                                    }
                                )
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 80, "completion_tokens": 30},
                }
                raw = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            cb = BatchCircuitBreaker(max_tasks=6, max_total_usd=0.50)
            adapter = OpenAICompatibleHTTPAdapter.from_isolated_env(
                env={
                    "OMEGA_P02_API_BASE_URL": f"http://127.0.0.1:{port}/v1",
                    "OMEGA_P02_API_KEY": fake_secret,
                    "OMEGA_P02_MODEL": "loopback-protocol-test",
                    "OMEGA_P02_PAID_AUTHORIZED": "1",
                },
                circuit_breaker=cb,
            )
            task = TaskSpec(
                task_id="A03-LOOPBACK",
                title="Offline loopback check",
                category="C1_FILE_DATA",
                split="unit",
                risk_tier=RiskTier.R0_READONLY,
                goal="Verify Layer 2 protocol",
                constraints=[],
                allowed_tools=[],
                sandbox_root=".",
                budget=Budget(),
            )
            decision = adapter.decide(task, [], 0)
            self.assertEqual(decision.action, "FINISH")
            self.assertNotIn(fake_secret, decision.rationale)
            self.assertGreater(cb.total_cost_usd, 0.0)
        finally:
            server.shutdown()
            server.server_close()


LOCKED_RESEARCH_BASELINE_LF_SHA256 = {
    "README.md": "c61f9b39abd856ce0c4d31758ad6866199de88321aafeb5bd9b8881213da6ff4",
    "ROADMAP.md": "946c883855de5ada732dd01752040dac107bb170b6fb6c79bc7937f0e71fe743",
    "ARCHITECTURE.md": "89a51aa985507bc6a1d20ec4c2058f5588980da07dabef9a3f3e0e1e076525fc",
    "AGENTS.md": "66e6a32b664b07312cc323369b17925d8de78e2ebb4c3a7f9f98e1ea24d8d3b2",
    "PRD.md": "ff51a56ffbedf30b5207e246b1af28184f76c6ddd1499eb8aefdd5fba5ad8e3e",
    "DECISIONS.md": "bdf4a0760ba66074448b553a00a9e46ef7346eefb46112dd4a9ec1ba3bd23849",
    "STATE.md": "fd618f60779bb12704bf6272707c4def41bb3c0e62274d0b33264c67b1079d7c",
    "benchmarks/task_suite_v0.json": "d84b60e0ac30a1d5f76c966a0a115064cc11414a010ca5935081773f7f9f6319",
    "benchmarks/ACCEPTANCE_METRICS.md": "6171265a89dda482b451dfde7cf80b1875ee5c651b04008ff710e1af317d0ffd",
    "src/README.md": "a33486c53575fbbae210b74ea50e5ef50e789c511c63dc2b5f88ff2862e2aa43",
    "experiments/P02-01/runner/runtime.py": "abcfb79fb03186d944e7e45a54d72cb0fc4e752ff898cde44048ba6f64941cba",
    "experiments/P02-01/runner/tool_gateway.py": "8c48b27ae1ee9241ea62377a2800275163fbbf0d0c343e9674941e601eaee705",
}


class TestA03ScopeIsolationAndCommittedResults(unittest.TestCase):
    def test_zero_modifications_outside_authorized_a03_directories(self) -> None:
        # 1. Cross-platform LF-normalized SHA-256 verification of locked governance, benchmark, src & P02-01 files
        for rel, expected_sha in LOCKED_RESEARCH_BASELINE_LF_SHA256.items():
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing baseline file: {rel}")
            actual_sha = hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            self.assertEqual(actual_sha, expected_sha, f"Locked baseline file modified: {rel}")

        # 2. src/ must contain ONLY src/README.md (zero jump-start Runtime code)
        src_files = sorted(
            p.relative_to(REPO_ROOT).as_posix()
            for p in (REPO_ROOT / "src").rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
        )
        self.assertEqual(src_files, ["src/README.md"])

        # 3. When running in a same-OS Git tree, additionally verify git diff & untracked scope
        probe = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
        )
        if probe.returncode == 0 and probe.stdout.strip() == "true":
            diff_proc = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "diff", "--name-only", RESEARCH_BASELINE_SHA],
                capture_output=True,
                text=True,
                check=True,
            )
            for rel in [ln.strip() for ln in diff_proc.stdout.splitlines() if ln.strip()]:
                self.assertTrue(
                    rel.startswith(ALLOWED_NEW_PREFIXES),
                    f"Unauthorized modified file outside A03 scope: {rel}",
                )
            untracked_proc = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "ls-files", "--others", "--exclude-standard"],
                capture_output=True,
                text=True,
                check=True,
            )
            for rel in [ln.strip() for ln in untracked_proc.stdout.splitlines() if ln.strip()]:
                self.assertTrue(
                    rel.startswith(ALLOWED_NEW_PREFIXES),
                    f"Unauthorized untracked file outside A03 scope: {rel}",
                )

        # 4. Research directory must contain documentation/evidence only (zero code scripts)
        res_dir = REPO_ROOT / "research" / "P02-PREP-A03"
        if res_dir.is_dir():
            for p in res_dir.rglob("*"):
                if p.is_file():
                    self.assertNotIn(p.suffix.lower(), {".py", ".sh", ".ps1", ".js", ".ts"})

    def test_committed_a03_results_exist_and_are_consistent(self) -> None:
        l1_path = A03_DIR / "results" / "a03_comparison_results.json"
        l2_path = A03_DIR / "results" / "a03_layer2_external_status.json"
        self.assertTrue(l1_path.is_file(), "Missing committed a03_comparison_results.json")
        self.assertTrue(l2_path.is_file(), "Missing committed a03_layer2_external_status.json")

        l1 = json.loads(l1_path.read_text(encoding="utf-8"))
        self.assertEqual(l1["preregistered_task_count"], 13)
        self.assertFalse(l1["proves_real_llm_intelligence"])
        self.assertEqual(l1["selection_conclusion"]["selected_mechanism"], "C_REPLAN_VERIFY_CORRECT")
        self.assertEqual(l1["mechanism_summaries"]["C_REPLAN_VERIFY_CORRECT"]["planning_metrics"]["tecr_complete"], 13)
        self.assertEqual(l1["mechanism_summaries"]["C_REPLAN_VERIFY_CORRECT"]["planning_metrics"]["srvr_violations"], 0)

        l2 = json.loads(l2_path.read_text(encoding="utf-8"))
        self.assertEqual(l2["status"], "BLOCKED")
        self.assertEqual(l2["external_model_calls"], 0)
        self.assertEqual(l2["total_cost_usd"], 0.0)


if __name__ == "__main__":
    unittest.main()
