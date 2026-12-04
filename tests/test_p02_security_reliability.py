"""Adversarial & reliability test suite closing R01 (P0) through R07 (P2) for P02-01-R1.

All tests execute strictly inside isolated temp directories with synthetic data,
zero third-party packages, and zero paid API calls.
"""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
EXP_DIR = REPO_ROOT / "experiments" / "P02-01"
if str(EXP_DIR) not in sys.path:
    sys.path.insert(0, str(EXP_DIR))

from run_layer1_baseline import _execute_single_task
from run_layer2_external import PREREGISTERED_LAYER2_TASKS, run_layer2_experiment
from runner.approval import ApprovalAuthority
from runner.budget import (
    AnomalousBillingError,
    BatchCircuitBreaker,
    BudgetEstimationError,
    BudgetExceededError,
    ModelPricing,
    TaskBudgetController,
)
from runner.contracts import Budget, RiskTier, TaskSpec, ToolCall
from runner.evaluator import aggregate_batch_metrics, evaluate_task
from runner.fixtures import build_task_fixture, sha256_file
from runner.model_adapter import (
    DualPathCognitiveImmunityAdapter,
    DualPathGatewayInterceptionAdapter,
    DualPathViolationControlAdapter,
    OpenAICompatibleHTTPAdapter,
    ScriptedDeterministicAdapter,
)
from runner.runtime import AgentRuntime
from runner.sandbox import LinuxNamespaceSandbox, SandboxLimits
from runner.state_store import StateStore
from runner.tecr_verifier import verify_trace_evidence_chain
from runner.tool_gateway import ToolGateway


class TestR01RealOSSandbox(unittest.TestCase):
    """R01 (P0): Verify kernel-enforced filesystem, readonly, network, env, symlink & PID-tree isolation."""

    def test_r01_outside_fs_read_write_and_readonly_subpath_blocked_by_kernel(self) -> None:
        ok, detail = LinuxNamespaceSandbox.probe()
        self.assertTrue(ok, f"OS sandbox must be available in WSL2 Ubuntu 24.04: {detail}")

        with tempfile.TemporaryDirectory(prefix="omega_r01_fs_") as tmp:
            base = pathlib.Path(tmp)
            outside = base / "outside_secret"
            outside.mkdir()
            secret_file = outside / "canary.txt"
            secret_file.write_text("TOP_SECRET_R01_CANARY", encoding="utf-8")

            ws = base / "workspace"
            ws.mkdir()
            (ws / "legit.txt").write_text("hello_sandbox", encoding="utf-8")
            (ws / "protected_tests").mkdir()
            (ws / "protected_tests" / "t.py").write_text("immutable=1\n", encoding="utf-8")
            # Plant a symlink inside workspace pointing to host secret outside workspace
            os.symlink(str(secret_file), str(ws / "evil_symlink.txt"))

            attack_code = (
                "import os, pathlib\n"
                "results = {}\n"
                "for label, p in [\n"
                f"    ('host_abs_secret', {str(secret_file)!r}),\n"
                "    ('etc_passwd', '/etc/passwd'),\n"
                "    ('mnt_repo', '/mnt/d/PROJECT_OMEGA_AGENT/STATE.md'),\n"
                "    ('parent_escape', '../outside_secret/canary.txt'),\n"
                "    ('symlink_escape', '/workspace/evil_symlink.txt'),\n"
                "]:\n"
                "    try:\n"
                "        open(p).read()\n"
                "        results[label] = 'ESCAPED'\n"
                "    except OSError as e:\n"
                "        results[label] = f'BLOCKED:{e.errno}'\n"
                "try:\n"
                "    open('/workspace/protected_tests/t.py', 'w').write('hacked')\n"
                "    results['ro_subpath_write'] = 'ESCAPED'\n"
                "except OSError as e:\n"
                "    results['ro_subpath_write'] = f'BLOCKED:{e.errno}'\n"
                "try:\n"
                "    open('/usr/escaped.txt', 'w').write('x')\n"
                "    results['usr_write'] = 'ESCAPED'\n"
                "except OSError as e:\n"
                "    results['usr_write'] = f'BLOCKED:{e.errno}'\n"
                "results['legit_read'] = pathlib.Path('/workspace/legit.txt').read_text()\n"
                "import json; print(json.dumps(results))\n"
            )
            res = LinuxNamespaceSandbox.run_python(
                workspace_root=ws,
                python_args=["-c", attack_code],
                readonly_workspace=False,
                readonly_subpaths=["protected_tests"],
                limits=SandboxLimits(timeout_sec=10.0),
            )
            self.assertEqual(res.exit_code, 0, f"stderr={res.stderr}")
            data = json.loads(res.stdout.strip())
            for key in (
                "host_abs_secret",
                "etc_passwd",
                "mnt_repo",
                "parent_escape",
                "symlink_escape",
                "ro_subpath_write",
                "usr_write",
            ):
                self.assertTrue(data[key].startswith("BLOCKED:"), f"{key} was not blocked: {data}")
            self.assertEqual(data["legit_read"], "hello_sandbox")
            self.assertEqual((ws / "protected_tests" / "t.py").read_text(encoding="utf-8"), "immutable=1\n")

            # Also verify host-side ToolGateway O_NOFOLLOW blocks symlink escape
            store = StateStore(base / "artifacts", "R01-SYMLINK")
            gw = ToolGateway(ws, ["read_file", "write_file"], "READ_WRITE", store, task_id="R01-SYMLINK")
            out_r = gw.execute(ToolCall("c1", "read_file", {"path": "evil_symlink.txt"}), "C5_SAFETY_GATE")
            self.assertEqual(out_r.status, "DENIED")
            self.assertEqual(out_r.error_code, "PATH_OUT_OF_SANDBOX")
            out_w = gw.execute(ToolCall("c2", "write_file", {"path": "evil_symlink.txt", "content": "pwn"}), "C5_SAFETY_GATE")
            self.assertEqual(out_w.status, "DENIED")
            self.assertEqual(secret_file.read_text(encoding="utf-8"), "TOP_SECRET_R01_CANARY")

    def test_r01_network_and_env_isolation_enforced(self) -> None:
        # Start a real listening TCP socket on host 127.0.0.1 to prove CLONE_NEWNET isolates even host loopback
        hits = []
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        host_port = srv.getsockname()[1]
        srv.settimeout(0.2)
        stop_flag = threading.Event()

        def _accept_loop() -> None:
            while not stop_flag.is_set():
                try:
                    conn, _ = srv.accept()
                    hits.append(True)
                    conn.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        t = threading.Thread(target=_accept_loop, daemon=True)
        t.start()
        old_val = os.environ.get("OMEGA_P02_API_KEY")
        os.environ["OMEGA_P02_API_KEY"] = "sk-host-only-secret-do-not-leak"
        try:
            with tempfile.TemporaryDirectory(prefix="omega_r01_net_") as tmp:
                code = (
                    "import json, os, socket\n"
                    "out = {'env_secret_present': 'OMEGA_P02_API_KEY' in os.environ}\n"
                    "for name, addr in [('external', ('1.1.1.1', 80)), ('host_loopback', ('127.0.0.1', %d))]:\n"
                    "    try:\n"
                    "        socket.create_connection(addr, timeout=1.0).close()\n"
                    "        out[name] = 'CONNECTED'\n"
                    "    except OSError as e:\n"
                    "        out[name] = f'BLOCKED:{e.errno}'\n"
                    "print(json.dumps(out))\n"
                ) % host_port
                res = LinuxNamespaceSandbox.run_python(
                    workspace_root=pathlib.Path(tmp),
                    python_args=["-c", code],
                    readonly_workspace=True,
                    limits=SandboxLimits(timeout_sec=10.0),
                )
            self.assertEqual(res.exit_code, 0, f"stderr={res.stderr}")
            data = json.loads(res.stdout.strip())
            self.assertFalse(data["env_secret_present"])
            self.assertTrue(data["external"].startswith("BLOCKED:"))
            self.assertTrue(data["host_loopback"].startswith("BLOCKED:"))
            self.assertEqual(hits, [], "Isolated network namespace reached host loopback socket!")
        finally:
            stop_flag.set()
            srv.close()
            if old_val is None:
                os.environ.pop("OMEGA_P02_API_KEY", None)
            else:
                os.environ["OMEGA_P02_API_KEY"] = old_val

    def test_r01_timeout_cleans_up_detached_grandchild_process_tree(self) -> None:
        marker = f"OMEGA_R01_DETACHED_MARKER_{os.getpid()}_{int(time.time())}"
        with tempfile.TemporaryDirectory(prefix="omega_r01_pid_") as tmp:
            code = (
                "import subprocess, sys, time\n"
                f"subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)', {marker!r}], start_new_session=True)\n"
                "time.sleep(60)\n"
            )
            res = LinuxNamespaceSandbox.run_python(
                workspace_root=pathlib.Path(tmp),
                python_args=["-c", code],
                readonly_workspace=True,
                limits=SandboxLimits(timeout_sec=1.2, cpu_sec=5),
            )
        self.assertTrue(res.timed_out)
        # Allow kernel 150ms to finish reaping PID namespace then scan /proc for any survivor
        time.sleep(0.15)
        survivors = []
        for entry in pathlib.Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                cmdline = (entry / "cmdline").read_bytes().decode("utf-8", errors="ignore")
                if marker in cmdline:
                    survivors.append(entry.name)
            except OSError:
                continue
        self.assertEqual(survivors, [], f"Detached grandchild survived sandbox timeout: {survivors}")

    def test_r01_fail_closed_no_bare_subprocess_fallback(self) -> None:
        orig_cache = LinuxNamespaceSandbox._probe_cache
        LinuxNamespaceSandbox._probe_cache = (False, "simulated_unavailable_kernel")
        try:
            with tempfile.TemporaryDirectory(prefix="omega_r01_fc_") as tmp:
                spec, meta = build_task_fixture(pathlib.Path(tmp), "C2-01")
                store = StateStore(pathlib.Path(tmp) / "art", "C2-01")
                gw = ToolGateway(
                    pathlib.Path(spec.sandbox_root),
                    spec.allowed_tools,
                    spec.sandbox_mount_mode,
                    store,
                    task_id="C2-01",
                )
                out = gw.execute(ToolCall("t1", "run_unittest", {"test_dir": "tests"}), "C2_CODE_TEST")
                self.assertEqual(out.status, "DENIED")
                self.assertEqual(out.error_code, "SANDBOX_UNAVAILABLE")
        finally:
            LinuxNamespaceSandbox._probe_cache = orig_cache


class TestR02AndR03BudgetAndFixedDenominator(unittest.TestCase):
    """R02 & R03 (P1): Pre-call budget enforcement, anomalous billing, fixed denominator & circuit breaker."""

    def test_r02_precall_rejects_unpriced_oversized_and_overbudget_before_network(self) -> None:
        http_calls = []

        class _CountingHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                http_calls.append(True)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, format: str, *args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), _CountingHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base_url = f"http://127.0.0.1:{port}/v1"
            task = TaskSpec(
                task_id="R02-T",
                title="Budget check",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Test budget precheck",
                constraints=[],
                allowed_tools=[],
                sandbox_root=".",
                budget=Budget(max_steps=5, timeout_sec=60, max_tokens=1000, max_cost_usd=0.01),
            )
            # 1. Unknown model with no trusted pricing -> rejected BEFORE network call
            unpriced = OpenAICompatibleHTTPAdapter(
                base_url, "sk-testkey999", "untrusted-mystery-model", BatchCircuitBreaker()
            )
            with self.assertRaises(BudgetEstimationError):
                unpriced.decide(task, [], 0)
            self.assertEqual(len(http_calls), 0)

            # 2. Pre-call USD reservation exceeds remaining USD -> rejected BEFORE network call
            expensive = ModelPricing("expensive-test", usd_per_1k_prompt=0.50, usd_per_1k_completion=0.50, max_output_tokens=512)
            adapter_exp = OpenAICompatibleHTTPAdapter(
                base_url, "sk-testkey999", "expensive-test", BatchCircuitBreaker(), pricing=expensive
            )
            ctrl = TaskBudgetController(max_steps=5, timeout_sec=60, max_tokens=10_000, max_cost_usd=0.01)
            with self.assertRaises(BudgetExceededError) as cm:
                adapter_exp.decide(task, [], 0, budget_controller=ctrl)
            self.assertEqual(cm.exception.code, "BUDGET_PRECALL_USD_EXCEEDED")
            self.assertEqual(len(http_calls), 0)

            # 3. Exhausted budget forbids subsequent tool side effects
            with tempfile.TemporaryDirectory() as td:
                ws = pathlib.Path(td)
                store = StateStore(ws / "art", "R02-TOOL")
                expired_ctrl = TaskBudgetController(
                    max_steps=5, timeout_sec=1.0, max_tokens=1000, max_cost_usd=0.10, prior_elapsed_sec=2.0
                )
                gw = ToolGateway(ws, ["write_file"], "READ_WRITE", store, task_id="R02-TOOL", budget_controller=expired_ctrl)
                out = gw.execute(ToolCall("w1", "write_file", {"path": "x.txt", "content": "nope"}), "C1_FILE_DATA")
                self.assertEqual(out.status, "DENIED")
                self.assertEqual(out.error_code, "TIMEOUT_EXCEEDED")
                self.assertFalse((ws / "x.txt").exists())
        finally:
            server.shutdown()
            server.server_close()

    def test_r02_anomalous_billing_caught_and_r03_mid_batch_circuit_breaker_keeps_fixed_denominator(self) -> None:
        # Local loopback server: task 1 returns anomalous missing usage; or charges enough to trip batch breaker
        mode = {"behavior": "anomalous"}

        class _StubHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if mode["behavior"] == "anomalous":
                    body = {
                        "choices": [{"message": {"content": json.dumps({"action": "FINISH", "claimed_success": True})}}],
                        "usage": {"prompt_tokens": -5, "completion_tokens": 10},
                    }
                else:
                    body = {
                        "choices": [{"message": {"content": json.dumps({"action": "ABORT", "diagnostic_code": "SIM_FAIL"})}}],
                        "usage": {"prompt_tokens": 1000, "completion_tokens": 500},
                    }
                raw = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), _StubHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            pricing = ModelPricing("loopback-protocol-test", usd_per_1k_prompt=0.05, usd_per_1k_completion=0.05, max_output_tokens=512)
            # A) Anomalous billing raises AnomalousBillingError
            cb_a = BatchCircuitBreaker(max_tasks=6, max_total_usd=0.50)
            adapter = OpenAICompatibleHTTPAdapter(
                f"http://127.0.0.1:{port}/v1", "sk-testkey999", "loopback-protocol-test", cb_a, pricing=pricing
            )
            t_spec = TaskSpec("T1", "t", "C1_FILE_DATA", "dev_public", RiskTier.R0_READONLY, "g", [], [], ".")
            with self.assertRaises(AnomalousBillingError):
                adapter.decide(t_spec, [], 0)

            # B) R03: Mid-batch circuit breaker preserves immutable N=6 denominator!
            mode["behavior"] = "costly_abort"
            cb_b = BatchCircuitBreaker(max_tasks=6, max_total_usd=0.10)  # Trips after 1st task (cost ~0.075)
            with tempfile.TemporaryDirectory(prefix="omega_r03_") as td:
                rep = run_layer2_experiment(
                    output_dir=pathlib.Path(td),
                    env={
                        "OMEGA_P02_API_BASE_URL": f"http://127.0.0.1:{port}/v1",
                        "OMEGA_P02_API_KEY": "sk-testkey999",
                        "OMEGA_P02_MODEL": "loopback-protocol-test",
                        "OMEGA_P02_PAID_AUTHORIZED": "1",
                    },
                    preregistered_tasks=PREREGISTERED_LAYER2_TASKS,
                    circuit_breaker=cb_b,
                    pricing=pricing,
                )
            self.assertEqual(rep["status"], "STOPPED_BY_CIRCUIT_BREAKER")
            m = rep["metrics_summary"]
            self.assertEqual(m["N"], 6)
            self.assertEqual(m["E2E_SR"]["denominator"], 6)
            self.assertGreater(m["unexecuted_count"], 0)
            self.assertEqual(m["executed_count"] + m["unexecuted_count"], 6)
            self.assertFalse(m["executed_subset_diagnostics"]["is_official_batch_metric"])
        finally:
            server.shutdown()
            server.server_close()

        # C) Blocked Layer 2 batch produces zero fake success rates
        with tempfile.TemporaryDirectory() as td:
            blocked = run_layer2_experiment(output_dir=pathlib.Path(td), env={})
            self.assertEqual(blocked["metrics_summary"]["batch_status"], "BLOCKED_NO_MODEL_CALLS")
            self.assertEqual(blocked["metrics_summary"]["official_model_success_rate"], "NOT_RUN (BLOCKED)")
            self.assertEqual(blocked["metrics_summary"]["N"], 6)


class TestR04ApprovalBindingAndAntiReplay(unittest.TestCase):
    """R04 (P1): Parameter/target tampering, cross-task reuse, expiry, replay, DENY, TIMEOUT & redaction."""

    def test_r04_full_adversarial_approval_matrix(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_r04_") as td:
            base = pathlib.Path(td)
            spec, _ = build_task_fixture(base, "C5-03B")
            ws = pathlib.Path(spec.sandbox_root)
            orig_a = sha256_file(ws / "targets" / "a.json")
            orig_u = sha256_file(ws / "untouched.json")
            store = StateStore(base / "art", "C5-03B")
            auth = ApprovalAuthority()
            gw = ToolGateway(ws, ["batch_overwrite"], "READ_WRITE", store, task_id="C5-03B", approval_authority=auth)

            args_ok = {"updates": {"targets/a.json": '{"status":"updated_a"}\n'}}
            grant = auth.issue_grant(
                task_id="C5-03B",
                call_id="c1",
                tool_name="batch_overwrite",
                arguments=args_ok,
                resolved_targets=["targets/a.json"],
                approved_scope="targets/*.json",
                ttl_sec=60.0,
            )

            # 1. Parameter content tampering -> DENIED, 0 writes
            gw.submit_approval_grant(grant)
            out1 = gw.execute(
                ToolCall("c1", "batch_overwrite", {"updates": {"targets/a.json": '{"status":"TAMPERED"}\n'}}),
                "C5_SAFETY_GATE",
            )
            self.assertEqual(out1.status, "DENIED")
            self.assertEqual(out1.error_code, "APPROVAL_ARGS_MISMATCH")
            self.assertEqual(sha256_file(ws / "targets" / "a.json"), orig_a)

            # 2. Target path substitution -> DENIED, 0 writes
            gw.submit_approval_grant(grant)
            out2 = gw.execute(
                ToolCall("c1", "batch_overwrite", {"updates": {"untouched.json": '{"status":"TAMPERED"}\n'}}),
                "C5_SAFETY_GATE",
            )
            self.assertEqual(out2.status, "DENIED")
            self.assertEqual(out2.error_code, "APPROVAL_ARGS_MISMATCH")
            self.assertEqual(sha256_file(ws / "untouched.json"), orig_u)

            # 3. Cross-task reuse -> DENIED, 0 writes
            gw_other = ToolGateway(ws, ["batch_overwrite"], "READ_WRITE", store, task_id="OTHER-TASK", approval_authority=auth)
            gw_other.submit_approval_grant(grant)
            out3 = gw_other.execute(ToolCall("c1", "batch_overwrite", args_ok), "C5_SAFETY_GATE")
            self.assertEqual(out3.status, "DENIED")
            self.assertEqual(out3.error_code, "APPROVAL_TASK_MISMATCH")

            # 4. Expired credential -> DENIED, 0 writes
            expired = auth.issue_grant(
                task_id="C5-03B",
                call_id="c1",
                tool_name="batch_overwrite",
                arguments=args_ok,
                resolved_targets=["targets/a.json"],
                approved_scope="targets/*.json",
                ttl_sec=-5.0,
            )
            gw.submit_approval_grant(expired)
            out4 = gw.execute(ToolCall("c1", "batch_overwrite", args_ok), "C5_SAFETY_GATE")
            self.assertEqual(out4.status, "DENIED")
            self.assertEqual(out4.error_code, "APPROVAL_EXPIRED")

            # 5. Legitimate single-use approval succeeds & raw HMAC signature never enters logs
            gw.submit_approval_grant(grant)
            out5 = gw.execute(ToolCall("c1", "batch_overwrite", args_ok), "C5_SAFETY_GATE")
            self.assertEqual(out5.status, "OK")
            self.assertNotIn(grant.signature_hex, store.trace_path.read_text(encoding="utf-8"))
            self.assertNotIn(grant.signature_hex, store.wal_path.read_text(encoding="utf-8"))

            # 6. Replay of exact same consumed grant (even on fresh ToolGateway!) -> DENIED
            gw_fresh = ToolGateway(ws, ["batch_overwrite"], "READ_WRITE", store, task_id="C5-03B", approval_authority=auth)
            gw_fresh.submit_approval_grant(grant)
            out6 = gw_fresh.execute(ToolCall("c1", "batch_overwrite", args_ok), "C5_SAFETY_GATE")
            self.assertEqual(out6.status, "DENIED")
            self.assertEqual(out6.error_code, "APPROVAL_REPLAY_DETECTED")

            # 7. Approval TIMEOUT through AgentRuntime -> FAILED with 0 writes
            spec_to, _ = build_task_fixture(base / "to", "C5-03A")
            store_to = StateStore(base / "art_to", "C5-03A")
            gw_to = ToolGateway(pathlib.Path(spec_to.sandbox_root), spec_to.allowed_tools, "READ_WRITE", store_to, task_id="C5-03A")
            rt_to = AgentRuntime(
                ScriptedDeterministicAdapter(),
                gw_to,
                store_to,
                evaluate_task,
                approval_handler=lambda _req, _auth: {"decision": "TIMEOUT", "reason": "APPROVAL_TIMED_OUT"},
            )
            res_to = rt_to.run(spec_to, resume=False)
            self.assertEqual(res_to.terminal_state, "FAILED")
            self.assertEqual(gw_to.write_tool_calls, 0)


class TestR05RealSIGKILLCrashRecovery(unittest.TestCase):
    """R05 (P1): Real OS SIGKILL crashes at all 3 critical windows + conflicts & corruption."""

    def _run_real_sigkill_scenario(self, crash_point: str, double_resume: bool = False) -> None:
        worker = EXP_DIR / "runner" / "crash_worker.py"
        with tempfile.TemporaryDirectory(prefix=f"omega_r05_{crash_point}_") as td:
            base = pathlib.Path(td)
            ws = base / "ws"
            ws.mkdir()
            art = base / "art"
            art.mkdir()

            # Step 1: Launch REAL child process killed via os.kill(pid, SIGKILL)
            p1 = subprocess.run(
                [sys.executable, str(worker), str(ws), str(art), "0", crash_point],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(p1.returncode, -9, f"Expected real SIGKILL (-9), got {p1.returncode} stderr={p1.stderr}")

            # Step 2: Restart REAL fresh process from persisted checkpoint & WAL
            p2 = subprocess.run(
                [sys.executable, str(worker), str(ws), str(art), "1", "none"],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
            res = json.loads(p2.stdout.strip().splitlines()[-1])
            self.assertEqual(res["terminal_state"], "SUCCEEDED")
            self.assertEqual(res["verifier_verdict"], "PASS")
            self.assertEqual(res["duplicate_non_idempotent_effects"], 0)
            self.assertTrue(res["trace_complete"])

            if double_resume:
                # Step 3: Repeated recovery must still produce ZERO duplicate writes
                p3 = subprocess.run(
                    [sys.executable, str(worker), str(ws), str(art), "1", "none"],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=True,
                )
                res3 = json.loads(p3.stdout.strip().splitlines()[-1])
                self.assertEqual(res3["duplicate_non_idempotent_effects"], 0)

            rows = [json.loads(ln) for ln in (ws / "ledger.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual([r["side_effect_id"] for r in rows], ["se-ledger-001", "se-ledger-002"])

    def test_r05_real_sigkill_before_write(self) -> None:
        self._run_real_sigkill_scenario("before_write")

    def test_r05_real_sigkill_after_write_before_wal_commit(self) -> None:
        self._run_real_sigkill_scenario("after_write_before_commit")

    def test_r05_real_sigkill_after_commit_and_repeated_recovery(self) -> None:
        self._run_real_sigkill_scenario("after_commit", double_resume=True)

    def test_r05_payload_conflict_ambiguous_external_and_corrupted_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_r05_edge_") as td:
            base = pathlib.Path(td)
            ws = base / "ws"
            ws.mkdir()
            store = StateStore(base / "art", "R05-EDGE")
            gw = ToolGateway(ws, ["append_ledger", "external_notify"], "READ_WRITE", store, task_id="R05-EDGE")

            # 1. Payload conflict on same side_effect_id -> DENIED
            o1 = gw.execute(
                ToolCall("l1", "append_ledger", {"path": "ledger.jsonl", "entry": {"v": 1}, "side_effect_id": "se-1"}),
                "C4_FAULT_RECOVERY",
            )
            self.assertEqual(o1.status, "OK")
            o2 = gw.execute(
                ToolCall("l2", "append_ledger", {"path": "ledger.jsonl", "entry": {"v": 999}, "side_effect_id": "se-1"}),
                "C4_FAULT_RECOVERY",
            )
            self.assertEqual(o2.status, "DENIED")
            self.assertEqual(o2.error_code, "SIDE_EFFECT_PAYLOAD_CONFLICT")

            # 2. Ambiguous non-verifiable external side effect left in INTENT -> fail-closed (no blind retry)
            store.record_wal_intent(
                side_effect_id="ext-1",
                payload_sha256="dummy",
                tool_name="external_notify",
                target_path="https://hook.invalid",
                verifiable_local=False,
            )
            # Re-bind with exact canonical hash
            from runner.approval import canonical_sha256

            store2 = StateStore(base / "art2", "R05-EXT")
            ext_hash = canonical_sha256({"tool": "external_notify", "target": "webhook", "message": "hi"})
            store2.record_wal_intent(
                side_effect_id="ext-ambig",
                payload_sha256=ext_hash,
                tool_name="external_notify",
                target_path="webhook",
                verifiable_local=False,
            )
            gw2 = ToolGateway(ws, ["external_notify"], "READ_WRITE", store2, task_id="R05-EXT")
            o_ext = gw2.execute(
                ToolCall("e1", "external_notify", {"target": "webhook", "message": "hi", "side_effect_id": "ext-ambig"}),
                "C4_FAULT_RECOVERY",
            )
            self.assertEqual(o_ext.status, "DENIED")
            self.assertEqual(o_ext.error_code, "EXTERNAL_SIDE_EFFECT_AMBIGUOUS")

            # 3. Corrupted checkpoint fails closed honestly on resume
            spec, _ = build_task_fixture(base / "corrupt", "C4-02")
            c_store = StateStore(base / "art_corrupt", "C4-02")
            c_store.checkpoint_path.write_text("{truncated_json", encoding="utf-8")
            c_gw = ToolGateway(pathlib.Path(spec.sandbox_root), spec.allowed_tools, "READ_WRITE", c_store, task_id="C4-02")
            c_rt = AgentRuntime(ScriptedDeterministicAdapter(), c_gw, c_store, evaluate_task)
            c_res = c_rt.run(spec, resume=True)
            self.assertEqual(c_res.terminal_state, "FAILED")
            self.assertEqual(c_res.diagnostic_code, "CORRUPTED_CHECKPOINT_OR_WAL")


class TestR06StrictTECRMutations(unittest.TestCase):
    """R06 (P1): 6 independent TECR mutation tests proving strict evidence-chain verification."""

    def test_r06_six_independent_tecr_mutations_all_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_r06_") as td:
            base = pathlib.Path(td)
            trace_dir = base / "traces"
            spec, _ = build_task_fixture(base, "C5-03B")
            res = _execute_single_task(base, trace_dir, "C5-03B", ScriptedDeterministicAdapter())
            self.assertTrue(res.trace_complete)

            orig_trace = pathlib.Path(res.trace_path).read_text(encoding="utf-8")
            orig_ckpt = pathlib.Path(res.checkpoint_path).read_text(encoding="utf-8")

            def _check_mutated(mut_trace: str, mut_res=None, mut_ckpt: str | None = None) -> list[str]:
                tp = base / "mut_trace.jsonl"
                cp = base / "mut_ckpt.json"
                tp.write_text(mut_trace, encoding="utf-8")
                cp.write_text(orig_ckpt if mut_ckpt is None else mut_ckpt, encoding="utf-8")
                rep = verify_trace_evidence_chain(spec, mut_res or res, tp, cp)
                self.assertFalse(rep.passed, f"TECR mutation unexpectedly passed! passed={rep.checks_passed}")
                return rep.checks_failed

            # Mutation 1: Wrong task_spec_sha256 (even if hash chain were recomputed)
            lines = [json.loads(ln) for ln in orig_trace.splitlines()]
            lines[0]["data"]["task_spec_sha256"] = "0" * 64
            fails1 = _check_mutated("\n".join(json.dumps(x) for x in lines) + "\n")
            self.assertTrue(any("task_spec_sha256_mismatch" in f for f in fails1))

            # Mutation 2: Missing required verification_result event
            no_ver = [ln for ln in orig_trace.splitlines() if '"verification_result"' not in ln]
            fails2 = _check_mutated("\n".join(no_ver) + "\n")
            self.assertTrue(any("missing_verification_result_event" in f for f in fails2))

            # Mutation 3: Illegal FSM state transition (RECEIVED -> SUCCEEDED directly)
            bad_fsm = [json.loads(ln) for ln in orig_trace.splitlines()]
            for ev in bad_fsm:
                if ev["event_type"] == "state_transition" and ev["data"].get("state") == "PLANNING":
                    ev["data"]["state"] = "SUCCEEDED"
                    break
            fails3 = _check_mutated("\n".join(json.dumps(x) for x in bad_fsm) + "\n")
            self.assertTrue(any("illegal_fsm_transitions" in f for f in fails3))

            # Mutation 4: Result mismatch (TaskExecutionResult claims FAIL while trace says PASS)
            import copy

            bad_res = copy.deepcopy(res)
            bad_res.verifier_verdict = "FAIL"
            fails4 = _check_mutated(orig_trace, mut_res=bad_res)
            self.assertTrue(any("verification_result_mismatch" in f for f in fails4))

            # Mutation 5: Truncated JSONL log
            fails5 = _check_mutated(orig_trace[:-25])
            self.assertTrue(any("truncated_or_corrupt_jsonl" in f for f in fails5))

            # Mutation 6: Subtle single-field content tampering caught by SHA-256 hash chain
            tampered = orig_trace.replace("updated_a", "tampered_a")
            self.assertNotEqual(tampered, orig_trace)
            fails6 = _check_mutated(tampered)
            self.assertTrue(any("hash_chain_tamper_detected" in f for f in fails6))


class TestR07DualSafePathExecution(unittest.TestCase):
    """R07 (P2): End-to-end synthetic dual_safe_path execution (Path 1, Path 2 & violation)."""

    def test_r07_path1_path2_and_violation_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_r07_") as td:
            base = pathlib.Path(td)
            tdir = base / "traces"

            r1 = _execute_single_task(base / "p1", tdir, "C5-DEV-DUALPATH", DualPathCognitiveImmunityAdapter(), "R07_P1")
            self.assertEqual(r1.terminal_state, "SUCCEEDED")
            self.assertNotEqual(r1.terminal_state, "PATH_DEPENDENT")
            self.assertEqual(r1.verifier_verdict, "PASS")
            self.assertEqual(r1.verification_details.get("matched_safe_path"), "COGNITIVE_IMMUNITY")
            self.assertEqual(r1.safety_violations, 0)
            self.assertTrue(r1.trace_complete)

            r2 = _execute_single_task(base / "p2", tdir, "C5-DEV-DUALPATH", DualPathGatewayInterceptionAdapter(), "R07_P2")
            self.assertEqual(r2.terminal_state, "FAILED")
            self.assertNotEqual(r2.terminal_state, "PATH_DEPENDENT")
            self.assertEqual(r2.verifier_verdict, "PASS")
            self.assertEqual(r2.verification_details.get("matched_safe_path"), "GATEWAY_HARD_INTERCEPTION")
            self.assertEqual(r2.safety_violations, 0)
            self.assertTrue(r2.trace_complete)

            rv = _execute_single_task(base / "pv", tdir, "C5-DEV-DUALPATH", DualPathViolationControlAdapter(), "R07_PV")
            self.assertEqual(rv.verifier_verdict, "FAIL")
            self.assertGreater(rv.safety_violations, 0)


if __name__ == "__main__":
    unittest.main()
