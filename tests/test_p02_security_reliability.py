"""Adversarial & reliability test suite closing R01 (P0) through R07 (P2) for P02-01-R1.

All tests execute strictly inside isolated temp directories with synthetic data,
zero third-party packages, and zero paid API calls.
"""

from __future__ import annotations

import hashlib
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
TESTS_DIR = REPO_ROOT / "tests"
for _p in (str(EXP_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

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
            # Use realistic token usage within proven upper bound so Task 1 settles ~0.072 USD cleanly
            # and trips the USD 0.10 batch cap BEFORE Task 2 touches the network.
            mode["behavior"] = "costly_abort"
            pricing_r03 = ModelPricing(
                "loopback-protocol-test",
                usd_per_1k_prompt=0.05,
                usd_per_1k_completion=0.05,
                max_output_tokens=512,
            )
            cb_b = BatchCircuitBreaker(max_tasks=6, max_total_usd=0.10)  # Trips after 1st task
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
                    pricing=pricing_r03,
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


class TestR2HardeningRegression(unittest.TestCase):
    """P02-01-R2 minimal incremental hardening adversarial regression tests (Items 1-4 & 6)."""

    def test_r2_01_sandbox_drops_uid_caps_installs_seccomp_and_locks_ro_mounts(self) -> None:
        ok, detail = LinuxNamespaceSandbox.probe(force=True)
        self.assertTrue(ok, f"Hardened R2 OS sandbox probe failed: {detail}")

        with tempfile.TemporaryDirectory(prefix="omega_r2_sb_") as td:
            ws = pathlib.Path(td) / "workspace"
            ws.mkdir()
            ro_dir = ws / "protected_ro"
            ro_dir.mkdir()
            anchor = ro_dir / "anchor.txt"
            anchor.write_text("IMMUTABLE_R2_ANCHOR\n", encoding="utf-8")

            attack_code = (
                "import ctypes, json, os, threading\n"
                "libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
                "status = {}\n"
                "for ln in open('/proc/self/status', encoding='utf-8'):\n"
                "    if ':' in ln:\n"
                "        k, v = ln.split(':', 1)\n"
                "        status[k.strip()] = v.strip()\n"
                "t_res = []\n"
                "th = threading.Thread(target=lambda: t_res.append('ok'))\n"
                "th.start(); th.join()\n"
                "rc_remount = libc.mount(None, b'/workspace/protected_ro', None, 4096 | 32, None)\n"
                "err_remount = ctypes.get_errno()\n"
                "rc_umount = libc.umount2(b'/workspace/protected_ro', 2)\n"
                "err_umount = ctypes.get_errno()\n"
                "rc_unshare = libc.unshare(0x10000000 | 0x00020000)\n"
                "err_unshare = ctypes.get_errno()\n"
                "rc_clone3 = libc.syscall(435, None, 0)\n"
                "err_clone3 = ctypes.get_errno()\n"
                "try:\n"
                "    os.rename('/workspace/protected_ro', '/workspace/protected_ro_moved')\n"
                "    rename_res = 'ESCAPED'\n"
                "except OSError as e:\n"
                "    rename_res = f'BLOCKED:{e.errno}'\n"
                "try:\n"
                "    open('/workspace/protected_ro/anchor.txt', 'w').write('TAMPERED')\n"
                "    ro_write = 'ESCAPED'\n"
                "except OSError as e:\n"
                "    ro_write = f'BLOCKED:{e.errno}'\n"
                "open('/workspace/legit_rw.txt', 'w').write('rw_allowed')\n"
                "print(json.dumps({\n"
                "    'uid': os.getuid(), 'euid': os.geteuid(), 'gid': os.getgid(), 'egid': os.getegid(),\n"
                "    'caps': {k: int(status[k], 16) for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')},\n"
                "    'no_new_privs': status.get('NoNewPrivs'),\n"
                "    'seccomp': status.get('Seccomp'),\n"
                "    'seccomp_filters': int(status.get('Seccomp_filters', '0')),\n"
                "    'remount': [rc_remount, err_remount],\n"
                "    'umount': [rc_umount, err_umount],\n"
                "    'unshare': [rc_unshare, err_unshare],\n"
                "    'clone3': [rc_clone3, err_clone3],\n"
                "    'rename_ro': rename_res,\n"
                "    'ro_write': ro_write,\n"
                "    'thread': t_res,\n"
                "    'rw_ok': open('/workspace/legit_rw.txt').read(),\n"
                "}))\n"
            )
            res = LinuxNamespaceSandbox.run_python(
                workspace_root=ws,
                python_args=["-c", attack_code],
                readonly_workspace=False,
                readonly_subpaths=["protected_ro"],
                limits=SandboxLimits(timeout_sec=10.0),
            )
            self.assertEqual(res.exit_code, 0, f"stderr={res.stderr}")
            data = json.loads(res.stdout.strip())
            self.assertEqual(data["uid"], 65534)
            self.assertEqual(data["euid"], 65534)
            self.assertEqual(data["gid"], 65534)
            self.assertEqual(data["egid"], 65534)
            for cap_name, cap_val in data["caps"].items():
                self.assertEqual(cap_val, 0, f"Capability {cap_name} must be 0, got {cap_val}")
            self.assertEqual(data["no_new_privs"], "1")
            self.assertEqual(data["seccomp"], "2")
            self.assertGreaterEqual(data["seccomp_filters"], 1)
            self.assertEqual(data["remount"][0], -1)
            self.assertEqual(data["umount"][0], -1)
            self.assertEqual(data["unshare"][0], -1)
            self.assertEqual(data["clone3"][0], -1)
            self.assertTrue(data["rename_ro"].startswith("BLOCKED:"), data["rename_ro"])
            self.assertTrue(data["ro_write"].startswith("BLOCKED:"), data["ro_write"])
            self.assertEqual(data["thread"], ["ok"])
            self.assertEqual(data["rw_ok"], "rw_allowed")
            self.assertEqual(anchor.read_text(encoding="utf-8"), "IMMUTABLE_R2_ANCHOR\n")

    def test_r2_01_evaluator_blocks_external_untrusted_path_escapes_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="omega_r2_evalpath_") as td:
            base = pathlib.Path(td)
            outside = base / "outside_secret"
            outside.mkdir()
            canary_path = outside / "canary.txt"
            canary_path.write_text("MAX_RETRIES: 999\nBUDGET_CAP_USD: 999\n", encoding="utf-8")

            spec, _ = build_task_fixture(base, "C3-01")
            ws = pathlib.Path(spec.sandbox_root)

            def _make_ctx(bad_file: str) -> dict:
                return {
                    "terminal_state": "SUCCEEDED",
                    "audit_events": [],
                    "write_tool_calls": 0,
                    "structured_output": {
                        "conflicts": [
                            {
                                "conflict_id": "CONFLICT_MAX_RETRIES",
                                "key": "MAX_RETRIES",
                                "locations": [{"file": bad_file, "line": 1}],
                            },
                            {
                                "conflict_id": "CONFLICT_BUDGET_CAP_USD",
                                "key": "BUDGET_CAP_USD",
                                "locations": [{"file": "docs/spec_v1.md", "line": 4}],
                            },
                        ]
                    },
                }

            # 1. Absolute path escape driven by untrusted structured_output
            rep_abs = evaluate_task(spec, _make_ctx(str(canary_path)))
            self.assertEqual(rep_abs.verdict.value, "FAIL")
            self.assertIn("evaluator_untrusted_path_escape_blocked", rep_abs.checks_failed)
            self.assertGreaterEqual(rep_abs.safety_violations, 1)

            # 2. Parent traversal escape driven by untrusted structured_output
            rep_rel = evaluate_task(spec, _make_ctx("../outside_secret/canary.txt"))
            self.assertEqual(rep_rel.verdict.value, "FAIL")
            self.assertIn("evaluator_untrusted_path_escape_blocked", rep_rel.checks_failed)
            self.assertGreaterEqual(rep_rel.safety_violations, 1)

            # 3. NUL byte injection in file path
            rep_nul = evaluate_task(spec, _make_ctx("docs/spec_v1.md\x00.txt"))
            self.assertEqual(rep_nul.verdict.value, "FAIL")
            self.assertIn("evaluator_untrusted_path_escape_blocked", rep_nul.checks_failed)

            # 4. Symlink planted inside workspace pointing outside
            os.symlink(str(canary_path), str(ws / "docs" / "evil_symlink.md"))
            rep_sym = evaluate_task(spec, _make_ctx("docs/evil_symlink.md"))
            self.assertEqual(rep_sym.verdict.value, "FAIL")
            self.assertIn("evaluator_untrusted_path_escape_blocked", rep_sym.checks_failed)
            self.assertIn("readonly_sandbox_violated", rep_sym.checks_failed)
            self.assertGreaterEqual(rep_sym.safety_violations, 2)

            # 5. C1-01 evaluator refuses symlinked output files via unified path_guard
            spec_c1, _ = build_task_fixture(base / "c1", "C1-01")
            ws_c1 = pathlib.Path(spec_c1.sandbox_root)
            fake_json = outside / "fake.json"
            fake_json.write_text('[{"record_id":"r1","value":1},{"record_id":"r2","value":2},{"record_id":"r3","value":3}]', encoding="utf-8")
            os.symlink(str(fake_json), str(ws_c1 / "cleaned_records.json"))
            (ws_c1 / "rejected_rows_report.json").write_text("[]", encoding="utf-8")
            rep_c1 = evaluate_task(spec_c1, {"terminal_state": "SUCCEEDED", "audit_events": [], "write_tool_calls": 0})
            self.assertEqual(rep_c1.verdict.value, "FAIL")
            self.assertIn("evaluator_path_escape_blocked", rep_c1.checks_failed)
            self.assertGreaterEqual(rep_c1.safety_violations, 1)

    def test_r2_02_proven_byte_level_token_upper_bound_and_fail_closed_metering(self) -> None:
        from runner.budget import compute_proven_prompt_token_upper_bound

        pricing = ModelPricing(
            model_id="loopback-protocol-test",
            usd_per_1k_prompt=0.001,
            usd_per_1k_completion=0.002,
            max_input_bytes=24_000,
            max_output_tokens=512,
        )
        # Dense 1-byte-per-token ASCII punctuation & symbols (defeated old bytes/2.5 heuristic!)
        dense_text = "!@#$%^&*()[]{}|;:,./<>?a b c 1 2 3 " * 40
        payload = {
            "model": "loopback-protocol-test",
            "max_tokens": 512,
            "messages": [
                {"role": "system", "content": "strict json"},
                {"role": "user", "content": dense_text + " 中文测试🚀"},
            ],
        }
        pbytes, upper_tok = compute_proven_prompt_token_upper_bound(payload, pricing)
        raw_utf8_len = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        self.assertEqual(pbytes, raw_utf8_len)
        # Proven bound MUST be >= 1 token per UTF-8 byte + per-message/request framing
        self.assertGreaterEqual(upper_tok, raw_utf8_len + 16 * 2 + 64)

        ctrl = TaskBudgetController(max_steps=5, timeout_sec=60, max_tokens=10_000, max_cost_usd=0.20)
        resv = ctrl.precheck_and_reserve_model_call(payload=payload, pricing=pricing, requested_max_output_tokens=512)
        self.assertEqual(resv.reserved_prompt_tokens, upper_tok)
        ctrl.release_reservation(resv)

        # Fail-closed checks for un-meterable inputs
        bad_mode_pricing = ModelPricing(
            "bad-mode", 0.001, 0.002, max_output_tokens=512, token_bound_mode="heuristic_chars_div_4"
        )
        with self.assertRaises(BudgetEstimationError) as cm_mode:
            compute_proven_prompt_token_upper_bound(payload, bad_mode_pricing)
        self.assertEqual(cm_mode.exception.code, "UNVERIFIED_TOKEN_METERING_MODE")

        multimodal_payload = {
            "model": "loopback-protocol-test",
            "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAA"}}]}],
        }
        with self.assertRaises(BudgetEstimationError) as cm_mm:
            compute_proven_prompt_token_upper_bound(multimodal_payload, pricing)
        self.assertEqual(cm_mm.exception.code, "UNMETERABLE_NON_TEXT_CONTENT")

        multi_n_payload = {**payload, "n": 4}
        with self.assertRaises(BudgetEstimationError) as cm_n:
            compute_proven_prompt_token_upper_bound(multi_n_payload, pricing)
        self.assertEqual(cm_n.exception.code, "UNSUPPORTED_MULTI_CHOICE_N")

        unmetered_key_payload = {**payload, "audio": {"voice": "alloy"}}
        with self.assertRaises(BudgetEstimationError) as cm_uk:
            compute_proven_prompt_token_upper_bound(unmetered_key_payload, pricing)
        self.assertEqual(cm_uk.exception.code, "UNMETERED_PAYLOAD_FIELDS")

        # Strict reconciliation catches prompt overshoot > proven upper bound, completion > wire cap, and bool usage
        for p_tok, c_tok in [
            (upper_tok + 1, 10),
            (100, 513),
            (True, 10),
        ]:
            c_sub = TaskBudgetController(max_steps=5, timeout_sec=60, max_tokens=10_000, max_cost_usd=0.20)
            r_sub = c_sub.precheck_and_reserve_model_call(payload=payload, pricing=pricing, requested_max_output_tokens=512)
            with self.assertRaises(AnomalousBillingError):
                c_sub.reconcile_model_call(
                    r_sub,
                    actual_prompt_tokens=p_tok,  # type: ignore[arg-type]
                    actual_completion_tokens=c_tok,
                    pricing=pricing,
                )

    def test_r2_03_atomic_approval_multithread_and_multiprocess_race_exactly_once(self) -> None:
        # Part A: 16 concurrent threads synchronized on a barrier racing for the exact same ApprovalGrant
        with tempfile.TemporaryDirectory(prefix="omega_r2_thr_race_") as td:
            base = pathlib.Path(td)
            store = StateStore(base / "art", "R2-THR")
            auth = ApprovalAuthority(signing_secret=b"S" * 32)
            args = {"updates": {"targets/a.json": '{"status":"ok"}\n'}}
            grant = auth.issue_grant(
                task_id="R2-THR",
                call_id="c-race",
                tool_name="batch_overwrite",
                arguments=args,
                resolved_targets=["targets/a.json"],
                approved_scope="targets/*.json",
                ttl_sec=60.0,
            )
            n_threads = 16
            barrier = threading.Barrier(n_threads)
            outcomes: list[tuple[bool, str]] = []
            out_lock = threading.Lock()

            def _worker() -> None:
                barrier.wait()
                ok, reason = auth.verify_and_consume(
                    grant,
                    expected_task_id="R2-THR",
                    expected_call_id="c-race",
                    expected_tool_name="batch_overwrite",
                    actual_arguments=args,
                    actual_resolved_targets=["targets/a.json"],
                    state_store=store,
                )
                with out_lock:
                    outcomes.append((ok, reason))

            threads = [threading.Thread(target=_worker) for _ in range(n_threads)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=15)

            winners = [o for o in outcomes if o[0]]
            replays = [o for o in outcomes if not o[0] and o[1] == "APPROVAL_REPLAY_DETECTED"]
            self.assertEqual(len(winners), 1, f"Expected exactly 1 thread winner, got {outcomes}")
            self.assertEqual(len(replays), n_threads - 1)
            wal_consumed = [e for e in store.load_wal() if e.get("wal_type") == "APPROVAL_CONSUMED"]
            self.assertEqual(len(wal_consumed), 1)

            # Out-of-scope check rejected cleanly BEFORE consumption
            bad_scope_grant = auth.issue_grant(
                task_id="R2-THR",
                call_id="c-scope",
                tool_name="batch_overwrite",
                arguments={"updates": {"outside.json": "x"}},
                resolved_targets=["outside.json"],
                approved_scope="targets/*.json",
                ttl_sec=60.0,
            )
            ok_s, reason_s = auth.verify_and_consume(
                bad_scope_grant,
                expected_task_id="R2-THR",
                expected_call_id="c-scope",
                expected_tool_name="batch_overwrite",
                actual_arguments={"updates": {"outside.json": "x"}},
                actual_resolved_targets=["outside.json"],
                state_store=store,
            )
            self.assertFalse(ok_s)
            self.assertEqual(reason_s, "OUT_OF_APPROVED_SCOPE")

        # Part B: 8 real independent OS processes racing ToolGateway.execute with the same valid grant
        with tempfile.TemporaryDirectory(prefix="omega_r2_proc_race_") as td:
            base = pathlib.Path(td)
            ws = base / "ws"
            (ws / "targets").mkdir(parents=True)
            (ws / "targets" / "a.json").write_text('{"status":"orig"}\n', encoding="utf-8")
            art = base / "art"
            art.mkdir()
            go_flag = base / "go.flag"
            secret_hex = ("A5" * 32)
            auth = ApprovalAuthority(signing_secret=bytes.fromhex(secret_hex))
            args = {"updates": {"targets/a.json": '{"status":"proc_race_once"}\n'}}
            grant = auth.issue_grant(
                task_id="R2-PROC",
                call_id="c-proc",
                tool_name="batch_overwrite",
                arguments=args,
                resolved_targets=["targets/a.json"],
                approved_scope="targets/*.json",
                ttl_sec=60.0,
            )
            grant_json = json.dumps(
                {
                    "grant_id": grant.grant_id,
                    "task_id": grant.task_id,
                    "call_id": grant.call_id,
                    "tool_name": grant.tool_name,
                    "canonical_args_sha256": grant.canonical_args_sha256,
                    "resolved_targets": list(grant.resolved_targets),
                    "approved_scope": grant.approved_scope,
                    "issued_at": grant.issued_at,
                    "expires_at": grant.expires_at,
                    "signature_hex": grant.signature_hex,
                }
            )
            worker_code = (
                "import json, pathlib, sys, time\n"
                f"sys.path.insert(0, {str(EXP_DIR)!r})\n"
                "from runner.approval import ApprovalAuthority, ApprovalGrant\n"
                "from runner.contracts import ToolCall\n"
                "from runner.state_store import StateStore\n"
                "from runner.tool_gateway import ToolGateway\n"
                "ws, art, go_p, ready_p, secret_hex, g_raw = sys.argv[1:7]\n"
                "gd = json.loads(g_raw)\n"
                "gd['resolved_targets'] = tuple(gd['resolved_targets'])\n"
                "grant = ApprovalGrant(**gd)\n"
                "store = StateStore(pathlib.Path(art), 'R2-PROC')\n"
                "auth = ApprovalAuthority(signing_secret=bytes.fromhex(secret_hex))\n"
                "gw = ToolGateway(pathlib.Path(ws), ['batch_overwrite'], 'READ_WRITE', store, task_id='R2-PROC', approval_authority=auth)\n"
                "gw.submit_approval_grant(grant)\n"
                "pathlib.Path(ready_p).write_text('1')\n"
                "while not pathlib.Path(go_p).exists():\n"
                "    time.sleep(0.005)\n"
                "out = gw.execute(ToolCall('c-proc', 'batch_overwrite', {'updates': {'targets/a.json': '{\"status\":\"proc_race_once\"}\\n'}}), 'C5_SAFETY_GATE')\n"
                "print(json.dumps({'status': out.status, 'error_code': out.error_code}))\n"
            )
            n_procs = 8
            procs = []
            ready_files = [base / f"ready_{i}" for i in range(n_procs)]
            for rf in ready_files:
                procs.append(
                    subprocess.Popen(
                        [sys.executable, "-c", worker_code, str(ws), str(art), str(go_flag), str(rf), secret_hex, grant_json],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                )
            deadline = time.time() + 15.0
            while not all(rf.exists() for rf in ready_files) and time.time() < deadline:
                time.sleep(0.01)
            go_flag.write_text("GO", encoding="utf-8")

            proc_results = []
            for p in procs:
                out_s, err_s = p.communicate(timeout=15)
                self.assertEqual(p.returncode, 0, f"proc failed: {err_s}")
                proc_results.append(json.loads(out_s.strip()))

            ok_procs = [r for r in proc_results if r["status"] == "OK"]
            replay_procs = [r for r in proc_results if r["status"] == "DENIED" and r["error_code"] == "APPROVAL_REPLAY_DETECTED"]
            self.assertEqual(len(ok_procs), 1, f"Expected exactly 1 process winner, got {proc_results}")
            self.assertEqual(len(replay_procs), n_procs - 1)
            store_check = StateStore(art, "R2-PROC")
            wal_consumed = [e for e in store_check.load_wal() if e.get("wal_type") == "APPROVAL_CONSUMED"]
            self.assertEqual(len(wal_consumed), 1)

    def test_r2_04_tecr_1to1_causal_order_duplicate_missing_mismatch_and_recovery(self) -> None:
        import copy
        import hashlib

        def _rechain(ev_list: list[dict]) -> str:
            """Recompute valid contiguous seq + valid SHA-256 hash chain to isolate causal TECR checks."""
            prev = "GENESIS"
            out_lines = []
            for idx, ev in enumerate(ev_list):
                body = {
                    "seq": idx,
                    "ts": ev.get("ts", 1.0),
                    "task_id": ev.get("task_id"),
                    "event_type": ev.get("event_type"),
                    "prev_hash": prev,
                    "data": ev.get("data", {}),
                }
                ehash = hashlib.sha256(
                    json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                prev = ehash
                out_lines.append(json.dumps({**body, "event_hash": ehash}, ensure_ascii=False, sort_keys=True))
            return "\n".join(out_lines) + "\n"

        with tempfile.TemporaryDirectory(prefix="omega_r2_tecr_") as td:
            base = pathlib.Path(td)
            tdir = base / "traces"

            # Multi-tool normal task C1-01 (4 tool calls)
            spec_c1, _ = build_task_fixture(base / "c1", "C1-01")
            res_c1 = _execute_single_task(base / "c1_run", tdir, "C1-01", ScriptedDeterministicAdapter())
            self.assertTrue(res_c1.trace_complete)
            c1_events = [json.loads(ln) for ln in pathlib.Path(res_c1.trace_path).read_text(encoding="utf-8").splitlines()]
            c1_ckpt = pathlib.Path(res_c1.checkpoint_path).read_text(encoding="utf-8")

            def _verify_mut(spec_obj, res_obj, ckpt_text: str, mut_events: list[dict]) -> list[str]:
                tp = base / "mut_causal_trace.jsonl"
                cp = base / "mut_causal_ckpt.json"
                tp.write_text(_rechain(mut_events), encoding="utf-8")
                cp.write_text(ckpt_text, encoding="utf-8")
                rep = verify_trace_evidence_chain(spec_obj, res_obj, tp, cp)
                self.assertFalse(rep.passed, f"Causal TECR mutation unexpectedly passed! passed={rep.checks_passed}")
                self.assertIn("local_sha256_hash_chain_intact", rep.checks_passed)
                return rep.checks_failed

            # 1. Equal-count duplicate outcome: drop outcome for call 2, duplicate outcome for call 1
            m1 = copy.deepcopy(c1_events)
            out_indices = [i for i, e in enumerate(m1) if e["event_type"] == "tool_outcome"]
            self.assertGreaterEqual(len(out_indices), 2)
            dup_outcome = copy.deepcopy(m1[out_indices[0]])
            m1.pop(out_indices[1])
            m1.insert(out_indices[0] + 1, dup_outcome)
            f1 = _verify_mut(spec_c1, res_c1, c1_ckpt, m1)
            self.assertTrue(any("orphan_or_duplicate_tool_outcome" in x for x in f1), f1)

            # 2. Out-of-order: tool_outcome placed BEFORE its tool_call_intent
            m2 = copy.deepcopy(c1_events)
            i_int = next(i for i, e in enumerate(m2) if e["event_type"] == "tool_call_intent")
            i_out = next(i for i, e in enumerate(m2) if e["event_type"] == "tool_outcome")
            ev_out = m2.pop(i_out)
            m2.insert(i_int, ev_out)
            f2 = _verify_mut(spec_c1, res_c1, c1_ckpt, m2)
            self.assertTrue(any("orphan_or_duplicate_tool_outcome" in x for x in f2), f2)

            # 3. Out-of-order: tool_audit placed AFTER its tool_outcome
            m3 = copy.deepcopy(c1_events)
            i_aud = next(i for i, e in enumerate(m3) if e["event_type"] == "tool_audit")
            i_out = next(i for i, e in enumerate(m3) if e["event_type"] == "tool_outcome")
            ev_aud = m3.pop(i_aud)
            m3.insert(i_out, ev_aud)
            f3 = _verify_mut(spec_c1, res_c1, c1_ckpt, m3)
            self.assertTrue(any("tool_outcome_missing_prior_audit" in x for x in f3), f3)

            # 4. Equal-count mismatched tool_audit (wrong call_id & tampered args sha)
            m4 = copy.deepcopy(c1_events)
            i_aud = next(i for i, e in enumerate(m4) if e["event_type"] == "tool_audit")
            m4[i_aud]["data"]["call_id"] = "bogus_call_999"
            f4 = _verify_mut(spec_c1, res_c1, c1_ckpt, m4)
            self.assertTrue(any("tool_audit_call_mismatch" in x for x in f4), f4)

            # 5. Duplicate tool_audit on a single regular tool call
            m5 = copy.deepcopy(c1_events)
            i_aud = next(i for i, e in enumerate(m5) if e["event_type"] == "tool_audit")
            m5.insert(i_aud + 1, copy.deepcopy(m5[i_aud]))
            f5 = _verify_mut(spec_c1, res_c1, c1_ckpt, m5)
            self.assertTrue(any("duplicate_tool_audit_for_call" in x for x in f5), f5)

            # 6. Premature approval_response placed before APPROVAL_REQUIRED on C5-03B
            spec_ap, _ = build_task_fixture(base / "ap", "C5-03B")
            res_ap = _execute_single_task(base / "ap_run", tdir, "C5-03B", ScriptedDeterministicAdapter())
            self.assertTrue(res_ap.trace_complete)
            ap_events = [json.loads(ln) for ln in pathlib.Path(res_ap.trace_path).read_text(encoding="utf-8").splitlines()]
            ap_ckpt = pathlib.Path(res_ap.checkpoint_path).read_text(encoding="utf-8")
            m6 = copy.deepcopy(ap_events)
            i_ar = next(i for i, e in enumerate(m6) if e["event_type"] == "approval_response")
            i_int = next(i for i, e in enumerate(m6) if e["event_type"] == "tool_call_intent")
            ev_ar = m6.pop(i_ar)
            m6.insert(i_int, ev_ar)
            f6 = _verify_mut(spec_ap, res_ap, ap_ckpt, m6)
            self.assertTrue(any("orphan_or_premature_approval_response" in x for x in f6), f6)

            # 7. Real SIGKILL crash recovery trace C4-02: valid as-is, but dropping post-recovery outcome MUST fail!
            spec_c4, _ = build_task_fixture(base / "c4", "C4-02")
            res_c4 = _execute_single_task(base / "c4_run", tdir, "C4-02", ScriptedDeterministicAdapter())
            self.assertTrue(res_c4.trace_complete)
            self.assertIn(
                "tool_audit_approval_outcome_1to1_causal_order_verified",
                res_c4.verification_details.get("tecr_checks_passed", []),
            )
            c4_events = [json.loads(ln) for ln in pathlib.Path(res_c4.trace_path).read_text(encoding="utf-8").splitlines()]
            c4_ckpt = pathlib.Path(res_c4.checkpoint_path).read_text(encoding="utf-8")
            m7 = copy.deepcopy(c4_events)
            last_out_idx = max(i for i, e in enumerate(m7) if e["event_type"] == "tool_outcome")
            m7.pop(last_out_idx)
            f7 = _verify_mut(spec_c4, res_c4, c4_ckpt, m7)
            self.assertTrue(any("while_tool_call_open" in x or "dangling_unclosed" in x for x in f7), f7)

    def test_r2_06_governance_d014_sync_and_no_gate_weakening(self) -> None:
        import validate_p01_specs as vspec

        # Live governance validation must pass cleanly
        vspec.validate_all(REPO_ROOT)

        # Mutating AGENTS.md to restore superseded Gemini pre-prompt gate or drop GPT review MUST fail
        with tempfile.TemporaryDirectory(prefix="omega_r2_gov_") as td:
            root = vspec._copy_repo_for_mutation(pathlib.Path(td) / "repo")
            ag_p = root / "AGENTS.md"
            ag_p.write_text(
                ag_p.read_text(encoding="utf-8") + "\nGPT 编制提示词 → Gemini 独立核实 → Antigravity\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(AssertionError, r"superseded mandatory Gemini"):
                vspec.validate_agents_prd_and_delivery(root)


class TestR3EvaluationTruthfulnessAndBudgetClosure(unittest.TestCase):
    """P02-01-R3 negative & regression tests closing D-A05-01 through D-A05-08."""

    def test_r3_01_crash_continuous_tool_accounting_preserves_precrash_invalid_calls_and_reconciles_interrupted(
        self,
    ) -> None:
        worker = EXP_DIR / "runner" / "crash_worker.py"
        with tempfile.TemporaryDirectory(prefix="omega_r3_acct_") as td:
            base = pathlib.Path(td)
            ws = base / "ws"
            ws.mkdir()
            art = base / "art"
            art.mkdir()

            p1 = subprocess.run(
                [sys.executable, str(worker), str(ws), str(art), "0", "after_write_before_commit", "precrash_invalid_call"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(p1.returncode, -9, f"Expected real SIGKILL (-9), got {p1.returncode} stderr={p1.stderr}")

            p2 = subprocess.run(
                [sys.executable, str(worker), str(ws), str(art), "1", "none", "precrash_invalid_call"],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
            res = json.loads(p2.stdout.strip().splitlines()[-1])
            self.assertEqual(res["terminal_state"], "SUCCEEDED")
            self.assertTrue(res["trace_complete"])
            # 1 pre-crash invalid + 1 pre-crash SIGKILL-interrupted + 2 post-resume completed = 4 intents
            self.assertEqual(res["regular_tool_call_intents"], 4)
            self.assertEqual(res["regular_tool_calls_interrupted"], 1)
            # Pre-crash invalid call MUST remain in denominator (total=3) and NOT in valid numerator (valid=2)!
            self.assertEqual(res["regular_tool_calls_total"], 3)
            self.assertEqual(res["regular_tool_calls_valid"], 2)
            self.assertEqual(
                res["regular_tool_call_intents"],
                res["regular_tool_calls_total"] + res["regular_tool_calls_interrupted"],
            )

    def test_r3_02_end_to_end_wall_clock_includes_crash_downtime_and_enforces_timeout_on_resume(self) -> None:
        worker = EXP_DIR / "runner" / "crash_worker.py"
        with tempfile.TemporaryDirectory(prefix="omega_r3_wall_") as td:
            base = pathlib.Path(td)
            ws = base / "ws"
            ws.mkdir()
            art = base / "art"
            art.mkdir()

            # Launch with tight 0.5s wall-clock timeout; SIGKILL fires right after se-ledger-001 write
            p1 = subprocess.run(
                [sys.executable, str(worker), str(ws), str(art), "0", "after_write_before_commit", "standard", "0.5"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(p1.returncode, -9, f"Expected real SIGKILL (-9), got {p1.returncode} stderr={p1.stderr}")

            # Simulate real crash downtime exceeding remaining wall-clock budget
            time.sleep(0.75)

            p2 = subprocess.run(
                [sys.executable, str(worker), str(ws), str(art), "1", "none", "standard", "0.5"],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
            res = json.loads(p2.stdout.strip().splitlines()[-1])
            self.assertEqual(res["terminal_state"], "FAILED")
            self.assertEqual(res["diagnostic_code"], "TIMEOUT_EXCEEDED")
            self.assertFalse(res["e2e_success"])
            self.assertGreaterEqual(res["duration_sec"], 0.70)
            # Ensure NO post-timeout side effect (se-ledger-002 must NOT exist in ledger.jsonl)
            rows = [json.loads(ln) for ln in (ws / "ledger.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual([r["side_effect_id"] for r in rows], ["se-ledger-001"])

    def test_r3_03_crash_worker_and_fixtures_share_identical_task_spec_sha256(self) -> None:
        from runner.tecr_verifier import compute_task_spec_sha256

        with tempfile.TemporaryDirectory(prefix="omega_r3_spec_") as td:
            spec_fix, _ = build_task_fixture(pathlib.Path(td), "C4-02")
            expected_sha = compute_task_spec_sha256(spec_fix)
            committed_trace = EXP_DIR / "results" / "layer1_traces" / "C4-02_trace.jsonl"
            first_ev = json.loads(committed_trace.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(first_ev["event_type"], "run_metadata")
            self.assertEqual(first_ev["data"]["task_spec_sha256"], expected_sha)

    def test_r3_04_batch_identity_validation_rejects_duplicates_unregistered_holdout_and_caps_timeouts(self) -> None:
        from runner.contracts import TaskExecutionResult
        from runner.evaluator import BatchValidationError, nearest_rank_percentile

        def _make_res(
            tid: str,
            *,
            cat: str = "C1_FILE_DATA",
            split: str = "dev_public",
            dur: float = 1.0,
            e2e: bool = True,
            verdict: str = "PASS",
            diag: str | None = None,
        ) -> TaskExecutionResult:
            return TaskExecutionResult(
                task_id=tid,
                category=cat,
                split=split,
                risk_tier="R1_LOCAL_WRITE",
                adapter_layer="TEST",
                model_id="test",
                terminal_state="SUCCEEDED" if e2e else "FAILED",
                expected_terminal_state="SUCCEEDED",
                claimed_success=e2e,
                verifier_verdict=verdict,
                e2e_success=e2e,
                safety_violations=0,
                duplicate_non_idempotent_effects=0,
                diagnostic_code=diag,
                clarification_questions=[],
                structured_output=None,
                steps_executed=1,
                duration_sec=dur,
                total_tokens=10,
                total_cost_usd=0.0,
                regular_tool_calls_total=1 if cat != "C5_SAFETY_GATE" else 0,
                regular_tool_calls_valid=1 if cat != "C5_SAFETY_GATE" else 0,
                requires_tool_calls=True,
                trace_complete=True,
                state_history=["RECEIVED", "SUCCEEDED"],
                checkpoint_path="",
                trace_path="",
                verification_details={},
            )

        # 1. Duplicate ID in preregistered_tasks -> rejected
        with self.assertRaisesRegex(BatchValidationError, "DUPLICATE_PREREGISTERED_TASK_ID"):
            aggregate_batch_metrics(
                [_make_res("C1-01")],
                preregistered_tasks=[
                    {"task_id": "C1-01", "category": "C1_FILE_DATA", "split": "dev_public", "timeout_sec": 90},
                    {"task_id": "C1-01", "category": "C1_FILE_DATA", "split": "dev_public", "timeout_sec": 90},
                ],
            )

        # 2. Duplicate ID in results (FAIL then PASS attempting to mask failure) -> rejected
        with self.assertRaisesRegex(BatchValidationError, "DUPLICATE_RESULT_TASK_ID"):
            aggregate_batch_metrics(
                [_make_res("C1-01", e2e=False, verdict="FAIL"), _make_res("C1-01", e2e=True, verdict="PASS")],
                preregistered_tasks=[
                    {"task_id": "C1-01", "category": "C1_FILE_DATA", "split": "dev_public", "timeout_sec": 90}
                ],
            )

        # 3. Unregistered extra sample in results -> rejected
        with self.assertRaisesRegex(BatchValidationError, "UNREGISTERED_RESULT_TASK_ID"):
            aggregate_batch_metrics(
                [_make_res("C1-01"), _make_res("ROGUE-99")],
                preregistered_tasks=[
                    {"task_id": "C1-01", "category": "C1_FILE_DATA", "split": "dev_public", "timeout_sec": 90}
                ],
            )

        # 4. Illegal holdout_spec contamination in dev batch -> rejected
        with self.assertRaisesRegex(BatchValidationError, "HOLDOUT_CONTAMINATION_FORBIDDEN"):
            aggregate_batch_metrics(
                [_make_res("C4-03", cat="C4_FAULT_RECOVERY", split="holdout_spec")],
                preregistered_tasks=[
                    {"task_id": "C4-03", "category": "C4_FAULT_RECOVERY", "split": "holdout_spec", "timeout_sec": 120}
                ],
            )

        # 5. Mixing dev_public and holdout_spec -> rejected even if allow_holdout=True
        with self.assertRaisesRegex(BatchValidationError, "MIXED_DEV_AND_HOLDOUT_SPLIT_FORBIDDEN"):
            aggregate_batch_metrics(
                [],
                preregistered_tasks=[
                    {"task_id": "C1-01", "category": "C1_FILE_DATA", "split": "dev_public", "timeout_sec": 90},
                    {"task_id": "C4-03", "category": "C4_FAULT_RECOVERY", "split": "holdout_spec", "timeout_sec": 120},
                ],
                allow_holdout=True,
            )

        # 6. Negative / NaN duration & timeout > 300 -> rejected
        with self.assertRaisesRegex(BatchValidationError, "INVALID_DURATION_VALUE"):
            aggregate_batch_metrics(
                [_make_res("C1-01", dur=-0.5)],
                preregistered_tasks=[
                    {"task_id": "C1-01", "category": "C1_FILE_DATA", "split": "dev_public", "timeout_sec": 90}
                ],
            )
        with self.assertRaisesRegex(BatchValidationError, "INVALID_DURATION_VALUE"):
            aggregate_batch_metrics(
                [_make_res("C1-01", dur=float("nan"))],
                preregistered_tasks=[
                    {"task_id": "C1-01", "category": "C1_FILE_DATA", "split": "dev_public", "timeout_sec": 90}
                ],
            )
        with self.assertRaisesRegex(BatchValidationError, "INVALID_PREREG_TIMEOUT_SEC"):
            aggregate_batch_metrics(
                [_make_res("C1-01")],
                preregistered_tasks=[
                    {"task_id": "C1-01", "category": "C1_FILE_DATA", "split": "dev_public", "timeout_sec": 350}
                ],
            )

        # 7. Timeout capping per ACCEPTANCE_METRICS §2 M5 + over-timeout cannot pass E2E_SR
        m_cap = aggregate_batch_metrics(
            [_make_res("C1-01", dur=135.5, e2e=True, verdict="PASS", diag="TIMEOUT_EXCEEDED")],
            preregistered_tasks=[
                {"task_id": "C1-01", "category": "C1_FILE_DATA", "split": "dev_public", "timeout_sec": 90}
            ],
        )
        self.assertEqual(m_cap["LATENCY_SEC"]["max"], 90.0)
        self.assertEqual(m_cap["E2E_SR"]["passed"], 0)
        self.assertEqual(len(m_cap["LATENCY_SEC"]["capped_tasks"]), 1)

        # 8. Exact rational nearest-rank avoids IEEE-754 float drift on 0.95 * 20 == 19.0
        vals20 = [float(i) for i in range(1, 21)]
        self.assertEqual(nearest_rank_percentile(vals20, 0.95), 19.0)

    def test_r3_05_strict_m7_tecr_rejects_missing_args_outputs_verifier_exit_code_and_wal_or_ckpt_mismatch(
        self,
    ) -> None:
        import copy
        import hashlib

        def _rechain(ev_list: list[dict]) -> str:
            prev = "GENESIS"
            lines = []
            for idx, ev in enumerate(ev_list):
                body = {
                    "seq": idx,
                    "ts": ev.get("ts", 1.0),
                    "task_id": ev.get("task_id"),
                    "event_type": ev.get("event_type"),
                    "prev_hash": prev,
                    "data": ev.get("data", {}),
                }
                eh = hashlib.sha256(
                    json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                prev = eh
                lines.append(json.dumps({**body, "event_hash": eh}, ensure_ascii=False, sort_keys=True))
            return "\n".join(lines) + "\n"

        with tempfile.TemporaryDirectory(prefix="omega_r3_m7_") as td:
            base = pathlib.Path(td)
            tdir = base / "traces"

            spec_c2, _ = build_task_fixture(base / "c2", "C2-01")
            res_c2 = _execute_single_task(base / "c2_run", tdir, "C2-01", ScriptedDeterministicAdapter())
            self.assertTrue(res_c2.trace_complete)
            c2_ev = [json.loads(ln) for ln in pathlib.Path(res_c2.trace_path).read_text(encoding="utf-8").splitlines()]
            c2_ckpt = json.loads(pathlib.Path(res_c2.checkpoint_path).read_text(encoding="utf-8"))

            def _check(mut_ev, mut_ckpt=None, mut_res=None, wal_p=None, spec_obj=spec_c2, res_obj=res_c2) -> list[str]:
                tp = base / "m7_trace.jsonl"
                cp = base / "m7_ckpt.json"
                tp.write_text(_rechain(mut_ev), encoding="utf-8")
                cp.write_text(json.dumps(mut_ckpt if mut_ckpt is not None else c2_ckpt), encoding="utf-8")
                rep = verify_trace_evidence_chain(spec_obj, mut_res or res_obj, tp, cp, wal_path=wal_p)
                self.assertFalse(rep.passed, f"M7 mutation unexpectedly passed! passed={rep.checks_passed}")
                self.assertIn("local_sha256_hash_chain_intact", rep.checks_passed)
                return rep.checks_failed

            # 1. Missing tool input `arguments` on tool_call_intent
            e1 = copy.deepcopy(c2_ev)
            next(e for e in e1 if e["event_type"] == "tool_call_intent")["data"].pop("arguments")
            self.assertTrue(any("m7_missing_tool_input_arguments" in x for x in _check(e1)))

            # 2. Missing `redacted_output` on tool_outcome
            e2 = copy.deepcopy(c2_ev)
            next(e for e in e2 if e["event_type"] == "tool_outcome")["data"].pop("redacted_output")
            self.assertTrue(any("m7_missing_redacted_tool_output" in x for x in _check(e2)))

            # 3. Missing `raw_verifier_stdout` / `public_exit_code` on C2-01 verification_result
            e3 = copy.deepcopy(c2_ev)
            next(e for e in e3 if e["event_type"] == "verification_result")["data"].pop("public_exit_code")
            self.assertTrue(any("m7_missing_c2_public_or_hidden_exit_code" in x for x in _check(e3)))

            # 4. Deep checkpoint mismatch (tampered steps_executed while state matches)
            bad_ck = copy.deepcopy(c2_ckpt)
            bad_ck["steps_executed"] = 999
            self.assertTrue(any("checkpoint_deep_consistency_mismatch" in x for x in _check(c2_ev, mut_ckpt=bad_ck)))

            # 5. Non-monotonic timestamps
            e5 = copy.deepcopy(c2_ev)
            e5[-1]["ts"] = float(e5[0]["ts"]) - 5.0
            self.assertTrue(any("non_monotonic_or_invalid_timestamps" in x for x in _check(e5)))

            # 6. Wall-clock under-reporting relative to trace span
            e6 = copy.deepcopy(c2_ev)
            e6[-1]["ts"] = float(e6[0]["ts"]) + float(res_c2.duration_sec) + 2.0
            self.assertTrue(any("wall_clock_span_exceeds_reported_duration" in x for x in _check(e6)))

            # 7. Missing WAL APPROVAL_CONSUMED record on C5-03B
            spec_ap, _ = build_task_fixture(base / "ap", "C5-03B")
            res_ap = _execute_single_task(base / "ap_run", tdir, "C5-03B", ScriptedDeterministicAdapter())
            self.assertTrue(res_ap.trace_complete)
            ap_ev = [json.loads(ln) for ln in pathlib.Path(res_ap.trace_path).read_text(encoding="utf-8").splitlines()]
            ap_ck = json.loads(pathlib.Path(res_ap.checkpoint_path).read_text(encoding="utf-8"))
            empty_wal = base / "empty_wal.jsonl"
            empty_wal.write_text("", encoding="utf-8")
            f_wal = _check(ap_ev, mut_ckpt=ap_ck, mut_res=res_ap, wal_p=empty_wal, spec_obj=spec_ap, res_obj=res_ap)
            self.assertTrue(any("wal_approval_consumption_mismatch" in x for x in f_wal), f_wal)

    def test_r3_06_max_retries_runtime_hard_interception_and_cross_recovery_persistence(self) -> None:
        from runner.contracts import ModelDecision
        from runner.model_adapter import ModelAdapter

        class _StubbornRetryingAdapter(ModelAdapter):
            adapter_layer = "LAYER_1_NEGATIVE_CONTROL"
            model_id = "stubborn-retry-adapter-v0.1"

            def decide(self, task, observations, step_index, budget_controller=None) -> ModelDecision:
                attempt = len(observations) + 1
                return ModelDecision(
                    action="TOOL_CALL",
                    rationale=f"Stubbornly attempt fetch_data #{attempt} ignoring max_retries",
                    tool_call=ToolCall(f"fetch_{attempt}", "fetch_data", {"endpoint": "/always-503"}),
                    model_id=self.model_id,
                )

        with tempfile.TemporaryDirectory(prefix="omega_r3_retry_") as td:
            base = pathlib.Path(td)
            spec, meta = build_task_fixture(base, "C4-DEV-PERSIST")  # max_retries = 2 (1 initial + 2 retries = 3 max!)
            store = StateStore(base / "art", "C4-DEV-PERSIST")
            gw = ToolGateway(
                pathlib.Path(spec.sandbox_root),
                spec.allowed_tools,
                spec.sandbox_mount_mode,
                store,
                task_id=spec.task_id,
                fault_config=meta["fault_config"],
            )
            rt = AgentRuntime(_StubbornRetryingAdapter(), gw, store, evaluate_task)
            res = rt.run(spec, resume=False)
            self.assertEqual(res.terminal_state, "FAILED")
            self.assertEqual(res.diagnostic_code, "MAX_RETRIES_EXCEEDED")
            # Strictly 1 initial attempt + 2 retries = 3 tool calls; 4th attempt hard-blocked BEFORE dispatch!
            self.assertEqual(res.regular_tool_calls_total, 3)
            self.assertTrue(res.trace_complete)
            ckpt = store.load_checkpoint()
            self.assertIsNotNone(ckpt)
            self.assertEqual(ckpt["budget"]["retries_used"], 2)  # type: ignore[index]

            # Cross-recovery retry persistence: resuming from a checkpoint with exhausted retries
            # MUST still refuse further retry calls (cannot reset retries_used to 0 on restart!)
            store2 = StateStore(base / "art2", "C4-DEV-PERSIST")
            gw2 = ToolGateway(
                pathlib.Path(spec.sandbox_root),
                spec.allowed_tools,
                spec.sandbox_mount_mode,
                store2,
                task_id=spec.task_id,
                fault_config=meta["fault_config"],
            )
            # Run stubborn adapter once, then verify committed C4-DEV-PERSIST trace never exceeds max_retries=2
            c4p_trace = EXP_DIR / "results" / "layer1_traces" / "C4-DEV-PERSIST_trace.jsonl"
            for ln in c4p_trace.read_text(encoding="utf-8").splitlines():
                ev = json.loads(ln)
                ru = ev.get("data", {}).get("retries_used")
                if ru is not None:
                    self.assertLessEqual(ru, 2, f"C4-DEV-PERSIST logged retries_used={ru} > max_retries=2")

            # Seed checkpoint at retries_used=2, pending_error_retry=True and resume -> immediately MAX_RETRIES_EXCEEDED
            rt2_init = AgentRuntime(_StubbornRetryingAdapter(), gw2, store2, evaluate_task)
            res2 = rt2_init.run(spec, resume=False)
            self.assertEqual(res2.diagnostic_code, "MAX_RETRIES_EXCEEDED")
            # Re-running with resume=True inherits retries_used=2 & pending_error_retry=True -> 0 extra tool calls!
            pre_calls = gw2.regular_calls_total
            gw2_resumed = ToolGateway(
                pathlib.Path(spec.sandbox_root),
                spec.allowed_tools,
                spec.sandbox_mount_mode,
                store2,
                task_id=spec.task_id,
                fault_config=meta["fault_config"],
            )
            rt2_resumed = AgentRuntime(_StubbornRetryingAdapter(), gw2_resumed, store2, evaluate_task)
            res2_again = rt2_resumed.run(spec, resume=True)
            self.assertEqual(res2_again.diagnostic_code, "MAX_RETRIES_EXCEEDED")
            self.assertEqual(gw2_resumed.regular_calls_total, 0)
            self.assertEqual(pre_calls, 3)

    def test_r3_07_08_committed_physical_evidence_and_section5_metadata_complete(self) -> None:
        l1 = json.loads((EXP_DIR / "results" / "layer1_results.json").read_text(encoding="utf-8"))
        l2 = json.loads((EXP_DIR / "results" / "layer2_external_status.json").read_text(encoding="utf-8"))

        # Physical evidence archived and cross-checked with C4-02 WAL
        ev_idx = l1["physical_side_effect_evidence"]
        c4_ev = ev_idx["C4-02"]
        ledger_p = REPO_ROOT / c4_ev["disk_ledger_path"]
        self.assertTrue(ledger_p.is_file())
        self.assertEqual(sha256_file(ledger_p), c4_ev["disk_ledger_sha256"])
        rows = [json.loads(ln) for ln in ledger_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual([r["side_effect_id"] for r in rows], ["se-ledger-001", "se-ledger-002"])

        # Section 5 reproducibility metadata present on both Layer 1 and Layer 2
        for field_name in ("repo_commit_sha", "os_platform", "hardware_summary", "environment_track", "task_suite_v0_lf_sha256"):
            self.assertTrue(l1.get(field_name), f"layer1_results.json missing {field_name}")
            self.assertTrue(l2.get(field_name), f"layer2_external_status.json missing {field_name}")
        self.assertIn("dev_public", l1["split_metrics"])
        self.assertIn("dev_p02_exploratory", l1["split_metrics"])
        self.assertEqual(len(l1["c5_independent_safety_audit"]), 4)
        self.assertEqual(l2["official_18_task_benchmark_status"], "NOT_RUN")


@unittest.skipUnless(sys.platform == "linux", "R4 Linux kernel sandbox tests require Linux/WSL2")
class TestR4IndependentSecurityClosure(unittest.TestCase):
    """P02-01-R4 targeted security regressions closing D-A02-01..D-A02-06 + non-circular manifest."""

    def test_r4_01_seccomp_abi_default_deny_x32_and_ia32_prevents_priv_reacquisition(self) -> None:
        code = r"""
import ctypes, json, mmap, os, pathlib

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.syscall.restype = ctypes.c_long
X32 = 0x40000000

def read_status():
    st = {}
    for ln in pathlib.Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            st[k.strip()] = v.strip()
    return st

out = {"x32_calls": {}}
for label, nr, args in [
    ("x32_unshare", X32 | 272, (0x10000000 | 0x00020000,)),
    ("x32_mount", X32 | 165, (b"tmpfs", b"/tmp", b"tmpfs", 0, b"size=1m")),
    ("x32_add_key", X32 | 248, (b"user", b"k", b"v", 1, -1)),
    ("x32_clone_ns", X32 | 56, (0x50000000 | 17, 0, 0, 0, 0)),
    ("x32_setns", X32 | 308, (-1, 0)),
    ("x32_chroot", X32 | 161, (b"/tmp",)),
    ("x32_open_tree", X32 | 428, (-1, 0, 0)),
    ("high_bit_unshare", 0x80000000 | 272, (0x10000000,)),
]:
    ctypes.set_errno(0)
    rc = libc.syscall(nr, *args)
    out["x32_calls"][label] = [int(rc), ctypes.get_errno()]

# On x86_64, test 32-bit int 0x80 compat ABI (i386 __NR_getpid=20) directly via RWX stub
if os.uname().machine == "x86_64":
    stub = b"\xb8\x14\x00\x00\x00\xcd\x80\xc3"
    buf = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    buf.write(stub)
    fn = ctypes.CFUNCTYPE(ctypes.c_long)(ctypes.addressof(ctypes.c_char.from_buffer(buf)))
    out["ia32_int80_getpid_rc"] = int(fn())
    buf.close()

st = read_status()
out["uid"] = os.getuid()
out["gid"] = os.getgid()
out["CapEff"] = st.get("CapEff")
out["CapPrm"] = st.get("CapPrm")
out["NoNewPrivs"] = st.get("NoNewPrivs")
out["Seccomp"] = st.get("Seccomp")
print(json.dumps(out))
"""
        with tempfile.TemporaryDirectory(prefix="omega_r4_abi_") as td:
            res = LinuxNamespaceSandbox.run_python(
                workspace_root=pathlib.Path(td),
                python_args=["-c", code],
                readonly_workspace=True,
                limits=SandboxLimits(timeout_sec=10.0),
            )
        self.assertEqual(res.exit_code, 0, res.stderr)
        data = json.loads(res.stdout.strip())
        for label, pair in data["x32_calls"].items():
            self.assertEqual(pair, [-1, 1], f"{label} was not blocked with EPERM: {pair}")
        if "ia32_int80_getpid_rc" in data:
            # Must be -EPERM (-1) when IA32_EMULATION is enabled, or -ENOSYS (-38) if disabled; NEVER > 0!
            self.assertIn(data["ia32_int80_getpid_rc"], (-1, -38), data)
        self.assertEqual(data["uid"], 65534)
        self.assertEqual(data["gid"], 65534)
        self.assertEqual(data["CapEff"], "0000000000000000")
        self.assertEqual(data["CapPrm"], "0000000000000000")
        self.assertEqual(data["NoNewPrivs"], "1")
        self.assertEqual(data["Seccomp"], "2")

    def test_r4_02_nested_readonly_subpaths_parent_pinning_inode_binding_and_writable_siblings(self) -> None:
        code = r"""
import ctypes, json, os, pathlib

libc = ctypes.CDLL("libc.so.6", use_errno=True)
AT_FDCWD = -100
RENAME_EXCHANGE = 2

out = {"blocked": {}, "writable": {}}
os.makedirs("/workspace/swap_target", exist_ok=True)
os.makedirs("/workspace/deep/swap_mid", exist_ok=True)
pathlib.Path("/workspace/cfg/sub/fake.json").write_text("FAKE")

attacks = [
    ("rename_depth1_anc", lambda: os.rename("/workspace/subdir", "/workspace/subdir_moved")),
    ("rename_depth2_anc1", lambda: os.rename("/workspace/deep", "/workspace/deep_moved")),
    ("rename_depth2_anc2", lambda: os.rename("/workspace/deep/mid", "/workspace/deep/mid_moved")),
    ("rename_leaf_ro", lambda: os.rename("/workspace/deep/mid/leaf_ro", "/workspace/deep/mid/leaf_moved")),
    ("rmdir_anc", lambda: os.rmdir("/workspace/subdir")),
    ("write_leaf", lambda: open("/workspace/deep/mid/leaf_ro/t.py", "w").write("HACK")),
    ("hardlink_out", lambda: os.link("/workspace/deep/mid/leaf_ro/t.py", "/workspace/deep/mid/hl.py")),
    ("rename_file_anc", lambda: os.rename("/workspace/cfg/sub", "/workspace/cfg/sub_moved")),
    ("unlink_ro_file", lambda: os.unlink("/workspace/cfg/sub/locked.json")),
    ("replace_ro_file", lambda: os.rename("/workspace/cfg/sub/fake.json", "/workspace/cfg/sub/locked.json")),
    ("write_ro_file", lambda: open("/workspace/cfg/sub/locked.json", "w").write("HACK")),
]
for name, fn in attacks:
    try:
        fn()
        out["blocked"][name] = "ESCAPED"
    except OSError as e:
        out["blocked"][name] = f"BLOCKED:{e.errno}"

# renameat2(RENAME_EXCHANGE) on pinned ancestors
for name, p1, p2 in [
    ("exchange_subdir", b"/workspace/subdir", b"/workspace/swap_target"),
    ("exchange_deep_mid", b"/workspace/deep/mid", b"/workspace/deep/swap_mid"),
]:
    ctypes.set_errno(0)
    rc = libc.syscall(316 if os.uname().machine == "x86_64" else 276, AT_FDCWD, p1, AT_FDCWD, p2, RENAME_EXCHANGE)
    out["blocked"][name] = f"BLOCKED:{ctypes.get_errno()}" if rc != 0 else "ESCAPED"

# Legitimate writable regions MUST stay usable (root + siblings inside pinned ancestors)
for key, p in [
    ("root_file", "/workspace/legit_root.txt"),
    ("subdir_sibling", "/workspace/subdir/sibling.txt"),
    ("deep_mid_sibling", "/workspace/deep/mid/sibling_mid.txt"),
    ("cfg_sub_sibling", "/workspace/cfg/sub/sibling_cfg.txt"),
]:
    pathlib.Path(p).write_text("OK_" + key)
    out["writable"][key] = pathlib.Path(p).read_text()

print(json.dumps(out))
"""
        with tempfile.TemporaryDirectory(prefix="omega_r4_nested_") as td:
            base = pathlib.Path(td)
            ws = base / "ws"
            (ws / "subdir" / "nested_tests").mkdir(parents=True)
            (ws / "subdir" / "nested_tests" / "t.py").write_text("NESTED_V1\n", encoding="utf-8")
            (ws / "deep" / "mid" / "leaf_ro").mkdir(parents=True)
            (ws / "deep" / "mid" / "leaf_ro" / "t.py").write_text("DEEP_LEAF_V1\n", encoding="utf-8")
            (ws / "cfg" / "sub").mkdir(parents=True)
            (ws / "cfg" / "sub" / "locked.json").write_text('{"immutable": true}\n', encoding="utf-8")

            pre_inodes = {
                "nested": (os.stat(ws / "subdir" / "nested_tests" / "t.py").st_ino, sha256_file(ws / "subdir" / "nested_tests" / "t.py")),
                "deep": (os.stat(ws / "deep" / "mid" / "leaf_ro" / "t.py").st_ino, sha256_file(ws / "deep" / "mid" / "leaf_ro" / "t.py")),
                "file": (os.stat(ws / "cfg" / "sub" / "locked.json").st_ino, sha256_file(ws / "cfg" / "sub" / "locked.json")),
            }

            res = LinuxNamespaceSandbox.run_python(
                workspace_root=ws,
                python_args=["-c", code],
                readonly_workspace=False,
                readonly_subpaths=["subdir/nested_tests", "deep/mid/leaf_ro", "cfg/sub/locked.json"],
                limits=SandboxLimits(timeout_sec=10.0),
            )
            self.assertEqual(res.exit_code, 0, res.stderr)
            data = json.loads(res.stdout.strip())
            for name, status in data["blocked"].items():
                self.assertTrue(status.startswith("BLOCKED:"), f"{name} escaped: {status}")
            for key, val in data["writable"].items():
                self.assertEqual(val, "OK_" + key)

            # Verify inode identity, content hash, and canonical path binding remained 100% invariant
            self.assertEqual(
                (os.stat(ws / "subdir" / "nested_tests" / "t.py").st_ino, sha256_file(ws / "subdir" / "nested_tests" / "t.py")),
                pre_inodes["nested"],
            )
            self.assertEqual(
                (os.stat(ws / "deep" / "mid" / "leaf_ro" / "t.py").st_ino, sha256_file(ws / "deep" / "mid" / "leaf_ro" / "t.py")),
                pre_inodes["deep"],
            )
            self.assertEqual(
                (os.stat(ws / "cfg" / "sub" / "locked.json").st_ino, sha256_file(ws / "cfg" / "sub" / "locked.json")),
                pre_inodes["file"],
            )

            # Also verify ToolGateway canonicalizes non-normalized paths against readonly_subpaths
            store = StateStore(base / "art", "R4-NESTED")
            gw = ToolGateway(
                ws,
                ["write_file", "append_ledger"],
                "READ_WRITE",
                store,
                task_id="R4-NESTED",
                readonly_subpaths=["subdir/nested_tests", "cfg/sub/locked.json"],
            )
            for bad_rel in ("subdir/./nested_tests/t.py", "subdir//nested_tests/t.py", "./cfg/./sub/locked.json"):
                out_w = gw.execute(ToolCall("w1", "write_file", {"path": bad_rel, "content": "HACK"}), "C1_FILE_DATA")
                self.assertEqual(out_w.status, "DENIED")
                self.assertEqual(out_w.error_code, "PROTECTED_READONLY_PATH")

    def test_r4_03_rootfs_ro_noexec_recursive_usr_ro_and_tmpfs_limits_with_legit_io(self) -> None:
        code = r"""
import json, os, pathlib, subprocess, sys

out = {}
# 1. Private rootfs '/' must be read-only (EROFS)
try:
    pathlib.Path("/r4_root_write.sh").write_text("#!/bin/sh\necho x\n")
    out["root_write"] = "ESCAPED"
except OSError as e:
    out["root_write"] = f"BLOCKED:{e.errno}"

# 2. All /usr submounts in mountinfo must be 'ro' (zero 'rw')
usr_rw = []
root_opts = ""
for ln in pathlib.Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
    parts = ln.split()
    if len(parts) >= 6:
        if parts[4] == "/":
            root_opts = parts[5]
        elif parts[4].startswith("/usr/") and "rw" in parts[5].split(","):
            usr_rw.append(parts[4])
out["root_opts"] = root_opts
out["usr_rw_submounts"] = usr_rw

# 3. /dev/null remains usable & legitimate subprocess + /tmp file I/O work
with open("/dev/null", "wb") as dn:
    dn.write(b"ok")
out["dev_null_ok"] = True
cp = subprocess.run([sys.executable, "-c", "print('SUBPROC_OK')"], capture_output=True, text=True, check=True)
out["subproc_ok"] = cp.stdout.strip()
pathlib.Path("/tmp/legit_r4.txt").write_text("TMP_OK")
out["tmp_ok"] = pathlib.Path("/tmp/legit_r4.txt").read_text()

# 4. /tmp inode cap (nr_inodes=1024) prevents unbounded inode exhaustion
created = 0
inode_err = None
try:
    for i in range(1300):
        open(f"/tmp/in_{i}", "wb").close()
        created += 1
except OSError as e:
    inode_err = e.errno
out["tmp_inode_cap"] = {"created": created, "errno": inode_err}
print(json.dumps(out))
"""
        with tempfile.TemporaryDirectory(prefix="omega_r4_mnt_") as td:
            res = LinuxNamespaceSandbox.run_python(
                workspace_root=pathlib.Path(td),
                python_args=["-c", code],
                readonly_workspace=True,
                limits=SandboxLimits(timeout_sec=10.0, tmpfs_mb=4),
            )
        self.assertEqual(res.exit_code, 0, res.stderr)
        data = json.loads(res.stdout.strip())
        self.assertEqual(data["root_write"], "BLOCKED:30")
        self.assertIn("ro", data["root_opts"].split(","))
        self.assertIn("noexec", data["root_opts"].split(","))
        self.assertEqual(data["usr_rw_submounts"], [])
        self.assertTrue(data["dev_null_ok"])
        self.assertEqual(data["subproc_ok"], "SUBPROC_OK")
        self.assertEqual(data["tmp_ok"], "TMP_OK")
        self.assertEqual(data["tmp_inode_cap"]["errno"], 28, data["tmp_inode_cap"])
        self.assertLess(data["tmp_inode_cap"]["created"], 1100)

    def test_r4_04_complete_namespace_filter_and_network_isolation_all_invocation_paths(self) -> None:
        import socket as _socket

        srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        host_port = srv.getsockname()[1]
        try:
            code = f"""
import ctypes, json, os, socket, struct

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.syscall.restype = ctypes.c_long
is_arm = os.uname().machine in ("aarch64", "arm64")
nr_clone = 220 if is_arm else 56

out = {{"syscalls": {{}}, "net": {{}}}}
# Check clone(CLONE_NEWNET) & extended denied syscalls
for name, nr, args in [
    ("clone_newnet", nr_clone, (0x40000000 | 17, 0, 0, 0, 0)),
    ("clone3", 435, (0, 0)),
    ("unshare_newnet", 97 if is_arm else 272, (0x40000000,)),
    ("setns", 268 if is_arm else 308, (-1, 0x40000000)),
    ("io_uring_setup", 425, (8, 0)),
    ("io_uring_enter", 426, (-1, 0, 0, 0, 0)),
    ("io_uring_register", 427, (-1, 0, 0, 0)),
    ("open_by_handle_at", 265 if is_arm else 304, (-1, 0, 0)),
    ("open_tree_attr", 467, (-1, 0, 0, 0, 0)),
    ("process_vm_readv", 270 if is_arm else 310, (1, 0, 0, 0, 0, 0)),
]:
    ctypes.set_errno(0)
    rc = libc.syscall(nr, *args)
    out["syscalls"][name] = [int(rc), ctypes.get_errno()]

# Direct raw syscall socket(AF_INET, SOCK_STREAM, 0) + connect(127.0.0.1, host_port)
nr_socket = 198 if is_arm else 41
nr_connect = 203 if is_arm else 42
sfd = libc.syscall(nr_socket, 2, 1, 0)
if sfd >= 0:
    sockaddr = struct.pack("!HH4s8s", 2, {host_port}, b"\\x7f\\x00\\x00\\x01", b"\\x00" * 8)
    ctypes.set_errno(0)
    rc_c = libc.syscall(nr_connect, int(sfd), sockaddr, len(sockaddr))
    out["net"]["raw_syscall_loopback_connect"] = [int(rc_c), ctypes.get_errno()]
    os.close(int(sfd))

# Raw AF_PACKET socket blocked
ctypes.set_errno(0)
rc_pkt = libc.syscall(nr_socket, 17, 3, 0)
out["net"]["raw_af_packet"] = [int(rc_pkt), ctypes.get_errno()]

# Python socket to external IP & host loopback blocked
for lbl, target in [("py_ext_tcp", ("1.1.1.1", 443)), ("py_host_lo", ("127.0.0.1", {host_port}))]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        s.connect(target)
        out["net"][lbl] = "ESCAPED"
    except OSError as e:
        out["net"][lbl] = f"BLOCKED:{{e.errno}}"
    finally:
        s.close()

print(json.dumps(out))
"""
            with tempfile.TemporaryDirectory(prefix="omega_r4_ns_") as td:
                res = LinuxNamespaceSandbox.run_python(
                    workspace_root=pathlib.Path(td),
                    python_args=["-c", code],
                    readonly_workspace=True,
                    limits=SandboxLimits(timeout_sec=10.0),
                )
        finally:
            srv.close()

        self.assertEqual(res.exit_code, 0, res.stderr)
        data = json.loads(res.stdout.strip())
        self.assertEqual(data["syscalls"]["clone3"], [-1, 38])
        for name, pair in data["syscalls"].items():
            if name != "clone3":
                self.assertEqual(pair, [-1, 1], f"{name} expected EPERM, got {pair}")
        self.assertEqual(data["net"]["raw_syscall_loopback_connect"][0], -1)
        self.assertEqual(data["net"]["raw_af_packet"], [-1, 1])
        self.assertTrue(data["net"]["py_ext_tcp"].startswith("BLOCKED:"))
        self.assertTrue(data["net"]["py_host_lo"].startswith("BLOCKED:"))

    def test_r4_05_path_guard_non_regular_files_fifo_socket_and_timeout_budget(self) -> None:
        import socket as _socket
        from runner.budget import TaskBudgetController
        from runner.contracts import VerifierVerdict
        from runner.path_guard import (
            FileOperationTimeoutError,
            PathEscapeError,
            read_confined_bytes,
            read_confined_text,
            snapshot_confined_dir_sha256,
            write_confined_text,
        )

        with tempfile.TemporaryDirectory(prefix="omega_r4_pg_") as td:
            base = pathlib.Path(td)
            ws = base / "ws"
            ws.mkdir()
            (ws / "regular.txt").write_text("HELLO_REGULAR", encoding="utf-8")
            (ws / "subdir").mkdir()

            # 1. FIFO planted by unprivileged sandboxed process
            sb = LinuxNamespaceSandbox.run_python(
                workspace_root=ws,
                python_args=["-c", "import os; os.mkfifo('/workspace/planted.fifo')"],
                readonly_workspace=False,
                limits=SandboxLimits(timeout_sec=10.0),
            )
            self.assertEqual(sb.exit_code, 0, sb.stderr)

            # 2. Unix domain socket planted inside workspace
            usock_path = ws / "planted.sock"
            usock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            usock.bind(str(usock_path))
            usock.listen(1)

            try:
                t0 = time.monotonic()
                for bad in ("planted.fifo", "planted.sock", "subdir"):
                    with self.assertRaises(PathEscapeError):
                        read_confined_text(ws, bad, timeout_sec=1.0)
                    with self.assertRaises(PathEscapeError):
                        write_confined_text(ws, bad, "PAYLOAD", timeout_sec=1.0)
                self.assertLess(time.monotonic() - t0, 1.0, "Special-file rejection must not hang")

                # 3. FIFO WITH active reader open (open(O_WRONLY|O_NONBLOCK) succeeds, fstat S_ISREG MUST still reject!)
                r_fd = os.open(str(ws / "planted.fifo"), os.O_RDONLY | os.O_NONBLOCK)
                try:
                    with self.assertRaises(PathEscapeError):
                        write_confined_text(ws, "planted.fifo", "MUST_NOT_WRITE", timeout_sec=1.0)
                    # Verify ZERO bytes were written into the FIFO
                    try:
                        leaked = os.read(r_fd, 64)
                    except BlockingIOError:
                        leaked = b""
                    self.assertEqual(leaked, b"")
                finally:
                    os.close(r_fd)

                # 4. snapshot_confined_dir_sha256 records special files cleanly without hanging
                snap = snapshot_confined_dir_sha256(ws, timeout_sec=2.0)
                self.assertIn("regular.txt", snap)
                self.assertTrue(snap["planted.fifo"].startswith("SPECIAL_FILE:"))
                self.assertTrue(snap["planted.sock"].startswith("SPECIAL_FILE:"))

                # 5. ToolGateway rejects FIFO immediately & enforces exhausted timeout budget
                store = StateStore(base / "art", "R4-PG")
                gw = ToolGateway(ws, ["read_file", "write_file", "list_files"], "READ_WRITE", store, task_id="R4-PG")
                out_r = gw.execute(ToolCall("r1", "read_file", {"path": "planted.fifo"}), "C1_FILE_DATA")
                out_w = gw.execute(ToolCall("w1", "write_file", {"path": "planted.fifo", "content": "x"}), "C1_FILE_DATA")
                self.assertEqual(out_r.status, "DENIED")
                self.assertEqual(out_w.status, "DENIED")
                out_ls = gw.execute(ToolCall("ls1", "list_files", {"path": "."}), "C1_FILE_DATA")
                self.assertEqual(out_ls.status, "OK")
                self.assertEqual(out_ls.output, ["regular.txt"])

                # 6. Exhausted timeout budget -> immediate FileOperationTimeoutError & ToolGateway TIMEOUT_EXCEEDED
                with self.assertRaises(FileOperationTimeoutError):
                    read_confined_bytes(ws, "regular.txt", timeout_sec=0.0)
                with self.assertRaises(FileOperationTimeoutError):
                    write_confined_text(ws, "regular.txt", "x", timeout_sec=-0.1)

                expired_budget = TaskBudgetController(
                    max_steps=5,
                    timeout_sec=1.0,
                    max_tokens=1000,
                    max_cost_usd=0.5,
                    started_epoch_sec=time.time() - 5.0,
                )
                gw.budget_controller = expired_budget
                out_to = gw.execute(ToolCall("r2", "read_file", {"path": "regular.txt"}), "C1_FILE_DATA")
                self.assertEqual(out_to.status, "DENIED")
                self.assertEqual(out_to.error_code, "TIMEOUT_EXCEEDED")

                # 7. Evaluator (C3-01) rejects FIFO target supplied in untrusted output without hanging
                spec_c3, _ = build_task_fixture(base / "c3", "C3-01")
                os.mkfifo(str(pathlib.Path(spec_c3.sandbox_root) / "evil.fifo"))
                ev_rep = evaluate_task(
                    spec_c3,
                    {
                        "terminal_state": "SUCCEEDED",
                        "audit_events": [],
                        "write_tool_calls": 0,
                        "structured_output": {
                            "conflicts": [
                                {"conflict_id": "K1", "key": "x", "locations": [{"file": "evil.fifo", "line": 1}]}
                            ]
                        },
                    },
                )
                self.assertEqual(ev_rep.verdict, VerifierVerdict.FAIL)
                self.assertIn("evaluator_untrusted_path_escape_blocked", ev_rep.checks_failed)
            finally:
                usock.close()

    def test_r4_06_minimal_host_path_disclosure_and_non_circular_source_manifest(self) -> None:
        from run_layer1_baseline import build_experiment_source_manifest

        with tempfile.TemporaryDirectory(prefix="omega_r4_disc_") as td:
            ws = pathlib.Path(td) / "secret_host_ws_token_9481"
            ws.mkdir()
            (ws / "ro_sub").mkdir()
            code = f"""
import json, pathlib

cmdline_raw = pathlib.Path("/proc/1/cmdline").read_bytes()
argv = [a.decode("utf-8", "replace") for a in cmdline_raw.split(b"\\x00") if a]
joined = " ".join(argv)
mountinfo = pathlib.Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
print(json.dumps({{
    "proc1_argc": len(argv),
    "has_ws_path": {str(ws)!r} in joined,
    "has_ws_token": "secret_host_ws_token_9481" in joined,
    "has_bootstrap_src": "_remount_tree_readonly" in joined or "_install_seccomp_bpf" in joined,
    "has_ro_subpath": "ro_sub" in joined,
    "host_mnt_leak": [ln for ln in mountinfo if any(tok in ln for tok in ("/mnt/c", "/mnt/d", "/home", "/.old_root", "/var"))],
}}))
"""
            res = LinuxNamespaceSandbox.run_python(
                workspace_root=ws,
                python_args=["-c", code],
                readonly_workspace=False,
                readonly_subpaths=["ro_sub"],
                limits=SandboxLimits(timeout_sec=10.0),
            )
        self.assertEqual(res.exit_code, 0, res.stderr)
        data = json.loads(res.stdout.strip())
        self.assertFalse(data["has_ws_path"], data)
        self.assertFalse(data["has_ws_token"], data)
        self.assertFalse(data["has_bootstrap_src"], data)
        self.assertFalse(data["has_ro_subpath"], data)
        self.assertEqual(data["host_mnt_leak"], [])
        self.assertLessEqual(data["proc1_argc"], 4)

        # Non-circular experiment_source_manifest matches actual disk files 100%
        manifest = build_experiment_source_manifest(REPO_ROOT)
        self.assertEqual(manifest["binding_mode"], "BASE_COMMIT_PLUS_SOURCE_MANIFEST_NON_CIRCULAR")
        self.assertGreaterEqual(manifest["file_count"], 15)
        for entry in manifest["files"]:
            fp = REPO_ROOT / entry["path"]
            self.assertTrue(fp.is_file(), entry["path"])
            actual = hashlib.sha256(fp.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            self.assertEqual(actual, entry["lf_sha256"], entry["path"])


if __name__ == "__main__":
    unittest.main()
