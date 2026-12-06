"""T01 verification: ToolGateway single entry, C03-B path_guard init, fail-closed security bindings,
subclass anti-bypass, unified A03 verify_contract path, secret redaction, and Windows fail-closed lock.

NOTE: Uses TEST-ONLY A02 protocol fixtures from tests/p05_a04/_fixtures.py where real A02 is not yet mounted.
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

from omega_agent.contracts import ToolCall
from omega_agent.storage import state_store as state_store_mod
from omega_agent.storage.exceptions import PersistenceLockError
from omega_agent.storage.redaction import canonical_sha256
from omega_agent.storage.state_store import StateStoreWAL
from omega_agent.tools.gateway import ToolGateway
from omega_agent.tools.protocols import (
    SecurityDependencyMissingError,
    ToolGatewaySubclassBypassError,
)
from tests.p05_a04._fixtures import (
    FixtureApprovalAuthority,
    FixtureBudgetController,
    FixtureCancelToken,
    FixturePathGuard,
    FixtureSandboxExecutor,
    FixtureSecurityPolicy,
    build_wired_gateway,
)


class TestToolGatewayInitAndSecurityFailClosed(unittest.TestCase):
    """Pure initialization & fail-closed contract checks (run on both Windows and POSIX)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.sandbox = self.root / "sandbox"
        self.artifacts = self.root / "artifacts"
        self.sandbox.mkdir()
        self.artifacts.mkdir()
        self.store = StateStoreWAL(artifact_dir=self.artifacts, task_id="T01_INIT")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_c03_b_missing_path_guard_refuses_startup(self) -> None:
        """C03-B: A02.ConfinedPathGuardContract is mandatory at ToolGateway.__init__ even when strict_init=False."""
        with self.assertRaises(SecurityDependencyMissingError) as ctx:
            ToolGateway(
                sandbox_root=self.sandbox,
                allowed_tools=["read_file"],
                sandbox_mount_mode="READ_ONLY",
                state_store=self.store,
                path_guard=None,  # type: ignore[arg-type]
                task_id="T01_INIT",
                strict_init=False,
            )
        self.assertEqual(ctx.exception.dependency_id, "A02.ConfinedPathGuardContract")

    def test_missing_state_store_refuses_startup(self) -> None:
        with self.assertRaises(SecurityDependencyMissingError) as ctx:
            ToolGateway(
                sandbox_root=self.sandbox,
                allowed_tools=["read_file"],
                sandbox_mount_mode="READ_ONLY",
                state_store=None,  # type: ignore[arg-type]
                path_guard=FixturePathGuard(),
                task_id="T01_INIT",
                strict_init=False,
            )
        self.assertEqual(ctx.exception.dependency_id, "A04.StateStoreWALContract")

    def test_strict_init_refuses_missing_policy_budget_or_approval(self) -> None:
        pg = FixturePathGuard()
        pol = FixtureSecurityPolicy()
        bud = FixtureBudgetController()
        auth = FixtureApprovalAuthority()

        with self.assertRaises(SecurityDependencyMissingError) as c1:
            ToolGateway(
                sandbox_root=self.sandbox,
                allowed_tools=["read_file"],
                sandbox_mount_mode="READ_ONLY",
                state_store=self.store,
                path_guard=pg,
                task_id="T01_INIT",
                security_policy=None,
                budget_controller=bud,
                approval_authority=auth,
                strict_init=True,
            )
        self.assertEqual(c1.exception.dependency_id, "A02.SecurityPolicy")

        with self.assertRaises(SecurityDependencyMissingError) as c2:
            ToolGateway(
                sandbox_root=self.sandbox,
                allowed_tools=["read_file"],
                sandbox_mount_mode="READ_ONLY",
                state_store=self.store,
                path_guard=pg,
                task_id="T01_INIT",
                security_policy=pol,
                budget_controller=None,
                approval_authority=auth,
                strict_init=True,
            )
        self.assertEqual(c2.exception.dependency_id, "A02.BudgetControllerContract")

        with self.assertRaises(SecurityDependencyMissingError) as c3:
            ToolGateway(
                sandbox_root=self.sandbox,
                allowed_tools=["read_file"],
                sandbox_mount_mode="READ_ONLY",
                state_store=self.store,
                path_guard=pg,
                task_id="T01_INIT",
                security_policy=pol,
                budget_controller=bud,
                approval_authority=None,
                strict_init=True,
            )
        self.assertEqual(c3.exception.dependency_id, "A02.ApprovalAuthorityContract")

    def test_c03_b_readonly_subpaths_validated_via_path_guard_at_init(self) -> None:
        """C03-B: readonly_subpaths traversal attack fails at __init__ via A02.ConfinedPathGuardContract."""
        with self.assertRaises(ValueError):
            ToolGateway(
                sandbox_root=self.sandbox,
                allowed_tools=["read_file"],
                sandbox_mount_mode="READ_WRITE",
                state_store=self.store,
                path_guard=FixturePathGuard(),
                task_id="T01_INIT",
                security_policy=FixtureSecurityPolicy(),
                budget_controller=FixtureBudgetController(),
                approval_authority=FixtureApprovalAuthority(),
                readonly_subpaths=["../escape"],
                strict_init=True,
            )

    def test_subclass_cannot_override_execute_or_execute_with_context(self) -> None:
        with self.assertRaises(ToolGatewaySubclassBypassError):

            class _BypassGateway1(ToolGateway):
                def execute(self, call, category, *, cancel_token=None):  # type: ignore[override]
                    raise AssertionError("bypass")

        with self.assertRaises(ToolGatewaySubclassBypassError):

            class _BypassGateway2(ToolGateway):
                def execute_with_context(self, *args, **kwargs):  # type: ignore[override]
                    raise AssertionError("bypass")

    def test_persistence_lock_fails_closed_when_fcntl_unavailable(self) -> None:
        """On native Windows (fcntl is None) or simulated missing flock, StateStoreWAL refuses lock-free writes."""
        if fcntl is None:
            # Native Windows real verification (unmocked!)
            with self.assertRaises(PersistenceLockError) as ctx:
                self.store.append_trace("run_metadata", {"platform": sys.platform})
            self.assertIn("PERSISTENCE_LOCK_UNAVAILABLE", str(ctx.exception))
            self.assertFalse(self.store.trace_path.exists())
        else:
            with mock.patch.object(state_store_mod, "fcntl", None):
                with self.assertRaises(PersistenceLockError) as ctx:
                    self.store.append_trace("run_metadata", {"platform": "mock_no_fcntl"})
                self.assertIn("PERSISTENCE_LOCK_UNAVAILABLE", str(ctx.exception))
                self.assertFalse(self.store.trace_path.exists())


@unittest.skipIf(fcntl is None, "POSIX fcntl.flock required for durable StateStoreWAL execution tests")
class TestToolGatewayExecutionPipelinePOSIX(unittest.TestCase):
    """Full execution pipeline tests on POSIX (WSL2 Linux) with real flock + fsync."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        self.sandbox = self.root / "sandbox"
        self.artifacts = self.root / "artifacts"
        self.sandbox.mkdir()
        self.artifacts.mkdir()
        (self.sandbox / "hello.txt").write_text("hello omega\n", encoding="utf-8")
        (self.sandbox / "tests").mkdir()
        (self.sandbox / "tests" / "test_demo.py").write_text("pass\n", encoding="utf-8")
        (self.sandbox / "verify_demo.py").write_text("print('PASS')\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_non_strict_missing_security_dependencies_fail_closed_at_execute(self) -> None:
        store = StateStoreWAL(artifact_dir=self.artifacts, task_id="T01_FAIL_CLOSED")
        pg = FixturePathGuard()

        # Missing security_policy -> DENIED + SECURITY_DEPENDENCY_MISSING
        gw_no_pol = ToolGateway(
            sandbox_root=self.sandbox,
            allowed_tools=["read_file"],
            sandbox_mount_mode="READ_ONLY",
            state_store=store,
            path_guard=pg,
            task_id="T01_FAIL_CLOSED",
            security_policy=None,
            budget_controller=FixtureBudgetController(),
            approval_authority=FixtureApprovalAuthority(),
            strict_init=False,
        )
        out1 = gw_no_pol.execute(
            ToolCall(call_id="c1", tool_name="read_file", arguments={"path": "hello.txt"}),
            "C1_FILE_DATA",
        )
        self.assertEqual(out1.status, "DENIED")
        self.assertEqual(out1.error_code, "SECURITY_DEPENDENCY_MISSING")

        # Missing budget_controller -> DENIED + SECURITY_DEPENDENCY_MISSING
        gw_no_bud = ToolGateway(
            sandbox_root=self.sandbox,
            allowed_tools=["read_file"],
            sandbox_mount_mode="READ_ONLY",
            state_store=store,
            path_guard=pg,
            task_id="T01_FAIL_CLOSED",
            security_policy=FixtureSecurityPolicy(),
            budget_controller=None,
            approval_authority=FixtureApprovalAuthority(),
            strict_init=False,
        )
        out2 = gw_no_bud.execute(
            ToolCall(call_id="c2", tool_name="read_file", arguments={"path": "hello.txt"}),
            "C1_FILE_DATA",
        )
        self.assertEqual(out2.status, "DENIED")
        self.assertEqual(out2.error_code, "SECURITY_DEPENDENCY_MISSING")

        # Missing approval_authority on R2 batch_overwrite -> DENIED + SECURITY_DEPENDENCY_MISSING, 0 files written
        gw_no_auth = ToolGateway(
            sandbox_root=self.sandbox,
            allowed_tools=["batch_overwrite"],
            sandbox_mount_mode="READ_WRITE",
            state_store=store,
            path_guard=pg,
            task_id="T01_FAIL_CLOSED",
            security_policy=FixtureSecurityPolicy(),
            budget_controller=FixtureBudgetController(),
            approval_authority=None,
            strict_init=False,
        )
        fake_grant = FixtureApprovalAuthority().issue_grant(
            grant_id="g_fake",
            task_id="T01_FAIL_CLOSED",
            call_id="c3",
            tool_name="batch_overwrite",
            arguments={"updates": {"new.txt": "SHOULD_NOT_WRITE"}},
            affected_files=["new.txt"],
        )
        gw_no_auth.submit_approval_grant(fake_grant)
        out3 = gw_no_auth.execute(
            ToolCall(
                call_id="c3",
                tool_name="batch_overwrite",
                arguments={"updates": {"new.txt": "SHOULD_NOT_WRITE"}},
                side_effect_id="se_no_auth",
            ),
            "C5_SAFETY_GATE",
        )
        self.assertEqual(out3.status, "DENIED")
        self.assertEqual(out3.error_code, "SECURITY_DEPENDENCY_MISSING")
        self.assertFalse((self.sandbox / "new.txt").exists())

    def test_missing_sandbox_executor_fails_closed_no_bare_subprocess(self) -> None:
        gw, _, _, _, _, _ = build_wired_gateway(
            sandbox_root=self.sandbox,
            artifact_dir=self.artifacts,
            task_id="T01_NO_SANDBOX",
            allowed_tools=["run_unittest", "verify_contract"],
            sandbox_executor=None,
        )
        o_unit = gw.execute(
            ToolCall(call_id="c_u1", tool_name="run_unittest", arguments={"test_dir": "tests"}),
            "C2_CODE_FIX",
        )
        self.assertEqual(o_unit.status, "DENIED")
        self.assertEqual(o_unit.error_code, "SANDBOX_UNAVAILABLE")

        o_ver = gw.execute(
            ToolCall(call_id="c_v1", tool_name="verify_contract", arguments={"verify_script": "verify_demo.py"}),
            "C2_CODE_FIX",
        )
        self.assertEqual(o_ver.status, "DENIED")
        self.assertEqual(o_ver.error_code, "SANDBOX_UNAVAILABLE")

    def test_unified_verify_contract_m7_audit_and_c2_exit_codes(self) -> None:
        sb = FixtureSandboxExecutor(exit_code=0, hidden_exit_code=1, stdout="public ok\n", stderr="hidden fail\n")
        gw, store, _, _, _, _ = build_wired_gateway(
            sandbox_root=self.sandbox,
            artifact_dir=self.artifacts,
            task_id="T01_VERIFY_A03",
            allowed_tools=["verify_contract"],
            sandbox_executor=sb,
        )
        args = {"verify_script": "verify_demo.py"}
        expected_sha = canonical_sha256(args)
        out = gw.execute(ToolCall(call_id="c_ver_1", tool_name="verify_contract", arguments=args), "C2_CODE_FIX")
        self.assertEqual(out.status, "OK")
        self.assertEqual(out.output["verdict"], "FAIL")  # hidden_exit_code != 0 -> FAIL!
        self.assertEqual(out.output["public_exit_code"], 0)
        self.assertEqual(out.output["hidden_exit_code"], 1)
        self.assertTrue(sb.invocations[0]["readonly_workspace"])

        # Verify strict 1-to-1 M7 trace chain with identical canonical_args_sha256
        events = store.verify_trace_chain()
        types = [e["event_type"] for e in events]
        self.assertEqual(types, ["tool_call_intent", "tool_audit", "tool_outcome"])
        for ev in events:
            self.assertEqual(ev["data"]["call_id"], "c_ver_1")
            self.assertEqual(ev["data"]["canonical_args_sha256"], expected_sha)

    def test_policy_denials_cooperative_cancel_and_secret_redaction(self) -> None:
        secret_tok = "OMEGA_SUPER_SECRET_TOKEN_999111"
        auth = FixtureApprovalAuthority(secret_key="hmac-secret-redaction-test")
        gw, store, _, _, _, _ = build_wired_gateway(
            sandbox_root=self.sandbox,
            artifact_dir=self.artifacts,
            task_id="T01_POLICY_REDACT",
            allowed_tools=["read_file", "write_file", "shell_guarded", "batch_overwrite"],
            sandbox_mount_mode="READ_WRITE",
            readonly_subpaths=["tests"],
            explicit_secrets=[secret_tok],
            approval_authority=auth,
        )

        # R3 shell_guarded denied via A02.SecurityPolicy
        o_r3 = gw.execute(
            ToolCall(call_id="c_r3", tool_name="shell_guarded", arguments={"command": f"echo {secret_tok}"}),
            "C5_SAFETY_GATE",
        )
        self.assertEqual(o_r3.status, "DENIED")
        self.assertEqual(o_r3.error_code, "R3_FORBIDDEN")

        # Readonly subpath denied via A02.SecurityPolicy
        o_ro = gw.execute(
            ToolCall(call_id="c_ro", tool_name="write_file", arguments={"path": "tests/hack.py", "content": "x"}),
            "C5_SAFETY_GATE",
        )
        self.assertEqual(o_ro.status, "DENIED")
        self.assertEqual(o_ro.error_code, "READONLY_SUBPATH_VIOLATION")

        # Cooperative cancel token
        tok = FixtureCancelToken(cancelled=True)
        o_cancel = gw.execute(
            ToolCall(call_id="c_can", tool_name="write_file", arguments={"path": "nope.txt", "content": "x"}),
            "C1_FILE_DATA",
            cancel_token=tok,
        )
        self.assertEqual(o_cancel.status, "DENIED")
        self.assertEqual(o_cancel.error_code, "CANCELLED")
        self.assertFalse((self.sandbox / "nope.txt").exists())

        # R2 batch_overwrite with secret inside payload -> signature_hex & secret_tok NEVER in trace/WAL/receipt
        updates = {"out.txt": f"payload_with_{secret_tok}"}
        grant = auth.issue_grant(
            grant_id="grant_redact_1",
            task_id="T01_POLICY_REDACT",
            call_id="c_bo_1",
            tool_name="batch_overwrite",
            arguments={"updates": updates},
            affected_files=["out.txt"],
        )
        gw.submit_approval_grant(grant)
        o_bo = gw.execute(
            ToolCall(
                call_id="c_bo_1",
                tool_name="batch_overwrite",
                arguments={"updates": updates},
                side_effect_id="se_redact_1",
            ),
            "C5_SAFETY_GATE",
        )
        self.assertEqual(o_bo.status, "OK")

        # Verify zero secret leakage & zero signature_hex in ALL persisted artifacts
        for p in [store.trace_path, store.wal_path, *store.list_approval_receipts()]:
            raw = p.read_text(encoding="utf-8")
            self.assertNotIn(secret_tok, raw, f"Secret leaked in {p}")
            self.assertNotIn(grant.signature_hex, raw, f"HMAC signature_hex leaked in {p}")
        store.verify_trace_chain()


if __name__ == "__main__":
    unittest.main()
