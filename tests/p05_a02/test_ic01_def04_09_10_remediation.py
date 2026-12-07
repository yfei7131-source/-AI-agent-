"""T06: Targeted remediation verification for P05-IC01-A02 (INT01-DEF-04, INT01-DEF-09, INT01-DEF-10).

Covers:
  - T01 (INT01-DEF-09): Canonical A04 evidence_id `ev:<task_id>:<seq:04d+>` strict parsing,
    same-task acceptance, cross-task denial, path/malformed/oversized/non-canonical rejection,
    and explicit non-existence disclaimer (A04 TaskEvidenceStore remains existence/SHA-256 authority).
  - T02 (INT01-DEF-10): Required trusted `active_task_id`, task identity spoofing rejection,
    mandatory real `budget_controller` & `pricing` / `max_input_bytes` enforcement (no default ALLOW),
    all 7 admission gates, cancellation & terminal-state denial.
  - T03: Unified `TaskBudgetController.consume_retrieve_evidence_step()` + `remaining_steps()`,
    last legal step allowance, exhausted-step fail-closed (even with spoofed remaining_steps),
    timeout/cancel/L2 enforcement.
  - T04 (INT01-DEF-04): `ConfinedPathGuard` dual-surface alignment delegating directly to the
    sole verified POSIX path_guard implementation, bound-root escape refusal, symlink/FIFO/socket
    enforcement on Linux, and fail-closed refusal on Windows.
  - T05: Strict canonical JSON SHA-256 parameter hashing (`sort_keys=True`, `separators=(',', ':')`,
    `ensure_ascii=False`, `allow_nan=False`, UTF-8) & tamper rejection in `ApprovalAuthority`.
  - T06: Optional read-only cross-check against fixed A04@27e0be10 (`OMEGA_A04_SRC_DIR`) and
    Git incremental ownership verification.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any

from omega_agent.security import (
    TRUSTED_MODEL_PRICING,
    ApprovalAuthority,
    BudgetExceededError,
    ConfinedPathGuard,
    FileOperationTimeoutError,
    ModelPricing,
    OperationCancelledError,
    PathEscapeError,
    SecurityPolicy,
    SimpleCancellationToken,
    TaskBudgetController,
    canonical_json_bytes,
    canonical_sha256,
    parse_evidence_id,
    read_confined_bytes,
    snapshot_confined_dir_sha256,
    validate_task_id,
    write_confined_text,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


class _FakeContextManagerValid:
    def __init__(self) -> None:
        self.evidence_store = object()

    def retrieve_evidence(self, *_args: Any, **_kwargs: Any) -> Any:
        return None


class _InMemoryReceiptStore:
    def __init__(self) -> None:
        self._used: set[str] = set()

    def claim_approval_atomic(self, grant_id: str, public_audit_view: dict[str, Any]) -> bool:
        del public_audit_view
        if grant_id in self._used:
            return False
        self._used.add(grant_id)
        return True


class TestT01EvidenceIdAdmissionDef09(unittest.TestCase):
    def test_valid_canonical_same_task_evidence_ids_accepted_without_claiming_existence(self) -> None:
        policy = SecurityPolicy()
        budget = TaskBudgetController(max_steps=5, timeout_sec=60.0)
        for task_id, ev_id, expected_seq in (
            ("T-CTX-01", "ev:T-CTX-01:0001", 1),
            ("T-CTX-01", "ev:T-CTX-01:0042", 42),
            ("T-CTX-01", "ev:T-CTX-01:9999", 9999),
            ("T-CTX-01", "ev:T-CTX-01:10000", 10000),
            ("task_1.sub-A", "ev:task_1.sub-A:0007", 7),
        ):
            parsed = parse_evidence_id(ev_id)
            self.assertEqual(parsed.task_id, task_id)
            self.assertEqual(parsed.seq, expected_seq)
            dec = policy.evaluate_retrieve_evidence_admission(
                supports_context_packet=True,
                context_manager_attached=True,
                active_task_id=task_id,
                request_task_id=task_id,
                evidence_id=ev_id,
                requested_slice_bytes=1024,
                remaining_steps=budget.remaining_steps(),
                budget_controller=budget,
                context_manager=_FakeContextManagerValid(),
            )
            self.assertEqual(dec.decision, "ALLOW", f"Expected ALLOW for {ev_id}, got {dec}")
            self.assertEqual(dec.reason_code, "ALLOWED_RETRIEVE_EVIDENCE")
            self.assertEqual(dec.audit_fields["parsed_evidence_task_id"], task_id)
            self.assertEqual(dec.audit_fields["parsed_evidence_seq"], expected_seq)
            self.assertTrue(dec.audit_fields["evidence_id_format_valid"])
            # Format validity NEVER claims evidence existence or blob integrity
            self.assertFalse(dec.audit_fields["evidence_existence_verified"])
            self.assertTrue(dec.audit_fields["evidence_store_verification_required"])

    def test_cross_task_and_malformed_path_oversized_evidence_ids_rejected(self) -> None:
        policy = SecurityPolicy()
        budget = TaskBudgetController(max_steps=5, timeout_sec=60.0)

        # Cross-task evidence_id namespace MUST return RETRIEVE_EVIDENCE_CROSS_TASK_DENIED
        dec_cross = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-CTX-01",
            request_task_id="T-CTX-01",
            evidence_id="ev:T-CTX-02:0001",
            requested_slice_bytes=512,
            budget_controller=budget,
        )
        self.assertEqual(dec_cross.decision, "DENY")
        self.assertEqual(dec_cross.reason_code, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED")

        # Exhaustive malformed / non-canonical / traversal / control / multi-colon / oversized vectors
        malformed_ids = [
            "",
            "   ",
            "ev_001.slice-2",  # legacy non-namespaced ID
            "EV:T-CTX-01:0001",  # wrong prefix case
            "ev:T-CTX-01:0000",  # seq must be >= 1
            "ev:T-CTX-01:1",  # missing 4-digit zero padding
            "ev:T-CTX-01:01",
            "ev:T-CTX-01:001",
            "ev:T-CTX-01:00001",  # redundant leading zero (non-canonical)
            "ev:T-CTX-01:010000",  # redundant leading zero for 5-digit seq
            "ev:T-CTX-01:+001",
            "ev:T-CTX-01:-001",
            "ev:T-CTX-01:0001:extra",  # extra colon forbidden
            "ev::0001",  # empty task_id
            "ev:T-CTX-01:",  # empty seq
            "ev:T-CTX-01:0001 ",  # trailing space
            " ev:T-CTX-01:0001",  # leading space
            "ev:T-CTX-01:0001\n",  # control newline
            "ev:T-CTX-01:0001\x00",  # NUL byte
            "ev:T-CTX-01:000\t1",  # tab
            "ev:../T-CTX-01:0001",  # traversal
            "ev:T..01:0001",  # double dot in task_id
            "ev:.:0001",
            "ev:..:0001",
            "ev:T/CTX:0001",  # slash
            "ev:T\\CTX:0001",  # backslash
            "../etc/passwd",
            "/etc/passwd",
            "C:\\Windows\\win.ini",
            "ev:T-CTX-01:\u0660\u0660\u0660\u0661",  # non-ASCII Arabic-Indic digits
            f"ev:{'A' * 65}:0001",  # task_id > 64 chars
            f"ev:T-CTX-01:{'9' * 11}",  # oversized seq (>10 digits)
            f"ev:T-CTX-01:{'1' + '0' * 100}",  # oversized total length
        ]
        for bad in malformed_ids:
            with self.assertRaises(ValueError, msg=f"parse_evidence_id should reject {bad!r}"):
                parse_evidence_id(bad)
            dec = policy.evaluate_retrieve_evidence_admission(
                supports_context_packet=True,
                context_manager_attached=True,
                active_task_id="T-CTX-01",
                request_task_id="T-CTX-01",
                evidence_id=bad,
                requested_slice_bytes=512,
                budget_controller=budget,
            )
            self.assertEqual(dec.decision, "DENY", f"Expected DENY for {bad!r}")
            self.assertEqual(dec.reason_code, "RETRIEVE_EVIDENCE_INVALID_ID", f"Wrong code for {bad!r}: {dec}")


class TestT02TrustedIdentityAndBudgetAdmissionDef10(unittest.TestCase):
    def test_active_task_id_remains_mandatory_keyword_only_and_rejects_spoofing(self) -> None:
        policy = SecurityPolicy()
        budget = TaskBudgetController(max_steps=4, timeout_sec=30.0)

        # Omitting active_task_id MUST fail with TypeError (never promote untrusted request_task_id!)
        with self.assertRaises(TypeError) as ctx:
            policy.evaluate_retrieve_evidence_admission(  # type: ignore[call-arg]
                supports_context_packet=True,
                context_manager_attached=True,
                request_task_id="T-VICTIM",
                evidence_id="ev:T-VICTIM:0001",
                requested_slice_bytes=512,
                budget_controller=budget,
            )
        self.assertIn("active_task_id", str(ctx.exception))

        # Spoofed request_task_id != active_task_id -> DENY
        dec_spoof = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-REAL",
            request_task_id="T-VICTIM",
            evidence_id="ev:T-VICTIM:0001",
            requested_slice_bytes=512,
            budget_controller=budget,
        )
        self.assertEqual(dec_spoof.decision, "DENY")
        self.assertEqual(dec_spoof.reason_code, "RETRIEVE_EVIDENCE_CROSS_TASK_DENIED")

        # Invalid active_task_id -> DENY fail-closed
        for bad_tid in ("", "../escape", "a:b", "A" * 65, "task with space"):
            with self.assertRaises(ValueError):
                validate_task_id(bad_tid)
            dec_bad = policy.evaluate_retrieve_evidence_admission(
                supports_context_packet=True,
                context_manager_attached=True,
                active_task_id=bad_tid,
                request_task_id=bad_tid,
                evidence_id="ev:T-REAL:0001",
                requested_slice_bytes=512,
                budget_controller=budget,
            )
            self.assertEqual(dec_bad.decision, "DENY")
            self.assertEqual(dec_bad.reason_code, "RETRIEVE_EVIDENCE_INVALID_ACTIVE_TASK_ID")

    def test_missing_real_dependencies_and_pricing_caps_fail_closed(self) -> None:
        policy = SecurityPolicy()
        budget = TaskBudgetController(max_steps=4, timeout_sec=30.0)

        # Missing budget_controller MUST NOT default to ALLOW
        dec_no_bc = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-01",
            request_task_id="T-01",
            evidence_id="ev:T-01:0001",
            requested_slice_bytes=512,
            remaining_steps=3,
            budget_controller=None,
        )
        self.assertEqual(dec_no_bc.decision, "DENY")
        self.assertEqual(dec_no_bc.reason_code, "SECURITY_DEPENDENCY_MISSING")

        # Fake budget stub missing real A02 metering methods -> DENY
        class _FakeBudgetStub:
            max_steps = 5
            steps_used = 0
            remaining_steps = 5

        dec_fake_bc = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-01",
            request_task_id="T-01",
            evidence_id="ev:T-01:0001",
            requested_slice_bytes=512,
            budget_controller=_FakeBudgetStub(),
        )
        self.assertEqual(dec_fake_bc.decision, "DENY")
        self.assertEqual(dec_fake_bc.reason_code, "SECURITY_DEPENDENCY_MISSING")

        # Explicitly passing invalid context_manager -> DENY
        dec_bad_cm = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-01",
            request_task_id="T-01",
            evidence_id="ev:T-01:0001",
            requested_slice_bytes=512,
            budget_controller=budget,
            context_manager=object(),
        )
        self.assertEqual(dec_bad_cm.decision, "DENY")
        self.assertEqual(dec_bad_cm.reason_code, "RETRIEVE_EVIDENCE_UNGATED")

        # Pricing with tighter max_input_bytes (24,000) enforces min(32768, 24000) == 24000
        tight_pricing = TRUSTED_MODEL_PRICING["loopback-protocol-test"]
        dec_ok = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-01",
            request_task_id="T-01",
            evidence_id="ev:T-01:0001",
            requested_slice_bytes=24_000,
            pricing=tight_pricing,
            budget_controller=budget,
        )
        self.assertEqual(dec_ok.decision, "ALLOW")
        self.assertEqual(dec_ok.audit_fields["effective_hard_cap_bytes"], 24_000)

        dec_over = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-01",
            request_task_id="T-01",
            evidence_id="ev:T-01:0001",
            requested_slice_bytes=24_001,
            pricing=tight_pricing,
            budget_controller=budget,
        )
        self.assertEqual(dec_over.decision, "DENY")
        self.assertEqual(dec_over.reason_code, "RETRIEVE_EVIDENCE_CAP_EXCEEDED")

        # Invalid pricing / max_input_bytes -> DENY fail-closed
        dec_bad_price = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-01",
            request_task_id="T-01",
            evidence_id="ev:T-01:0001",
            requested_slice_bytes=512,
            pricing="not-a-pricing",  # type: ignore[arg-type]
            budget_controller=budget,
        )
        self.assertEqual(dec_bad_price.decision, "DENY")
        self.assertEqual(dec_bad_price.reason_code, "RETRIEVE_EVIDENCE_INVALID_BUDGET_CONFIG")


class TestT03UnifiedRetrieveEvidenceStepAccounting(unittest.TestCase):
    def test_last_legal_step_allowed_and_exhausted_budget_cannot_be_bypassed_with_fake_remaining_steps(self) -> None:
        policy = SecurityPolicy()
        budget = TaskBudgetController(max_steps=3, timeout_sec=60.0, steps_used=2)
        self.assertEqual(budget.remaining_steps(), 1)

        # Last legal step (2 -> 3) admitted & metered exactly once
        dec_last = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-STEP",
            request_task_id="T-STEP",
            evidence_id="ev:T-STEP:0001",
            requested_slice_bytes=32_000,
            remaining_steps=budget.remaining_steps(),
            budget_controller=budget,
        )
        self.assertEqual(dec_last.decision, "ALLOW")

        cap = budget.consume_retrieve_evidence_step(requested_slice_bytes=32_000)
        self.assertEqual(cap, 32_000)
        self.assertEqual(budget.steps_used, 3)
        self.assertEqual(budget.retrieve_evidence_steps_used, 1)
        self.assertEqual(budget.remaining_steps(), 0)

        # Exhausted budget: even passing fake inflated remaining_steps=99 MUST FAIL CLOSED!
        dec_over = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-STEP",
            request_task_id="T-STEP",
            evidence_id="ev:T-STEP:0001",
            requested_slice_bytes=512,
            remaining_steps=99,
            budget_controller=budget,
        )
        self.assertEqual(dec_over.decision, "DENY")
        self.assertEqual(dec_over.reason_code, "MAX_STEPS_EXCEEDED")

        with self.assertRaises(BudgetExceededError) as ctx:
            budget.consume_retrieve_evidence_step(requested_slice_bytes=512)
        self.assertEqual(ctx.exception.code, "MAX_STEPS_EXCEEDED")
        self.assertEqual(budget.steps_used, 3)
        self.assertEqual(budget.retrieve_evidence_steps_used, 1)

    def test_retrieve_evidence_cancel_timeout_l2_and_slice_cap_do_not_mutate_steps(self) -> None:
        # Over-cap slice does not consume step
        b1 = TaskBudgetController(max_steps=5, timeout_sec=60.0)
        with self.assertRaises(BudgetExceededError) as ctx:
            b1.consume_retrieve_evidence_step(requested_slice_bytes=32_001)
        self.assertEqual(ctx.exception.code, "RETRIEVE_EVIDENCE_CAP_EXCEEDED")
        self.assertEqual(b1.steps_used, 0)
        self.assertEqual(b1.retrieve_evidence_steps_used, 0)

        # Cancelled token blocks without consuming step
        tok = SimpleCancellationToken()
        tok.cancel("STOP")
        with self.assertRaises(BudgetExceededError) as ctx:
            b1.consume_retrieve_evidence_step(requested_slice_bytes=512, cancel_token=tok)
        self.assertEqual(ctx.exception.code, "TASK_CANCELLED")
        self.assertEqual(b1.steps_used, 0)

        # Timed-out wall clock blocks without consuming step
        b_to = TaskBudgetController(max_steps=5, timeout_sec=5.0, started_epoch_sec=time.time() - 10.0)
        with self.assertRaises(BudgetExceededError) as ctx:
            b_to.consume_retrieve_evidence_step(requested_slice_bytes=512)
        self.assertEqual(ctx.exception.code, "TIMEOUT_EXCEEDED")
        self.assertEqual(b_to.steps_used, 0)

        # L2 token/cost exceeded blocks both policy admission & budget step consumption
        b_l2 = TaskBudgetController(max_steps=5, timeout_sec=60.0, tokens_used=100_001)
        policy = SecurityPolicy()
        dec_l2 = policy.evaluate_retrieve_evidence_admission(
            supports_context_packet=True,
            context_manager_attached=True,
            active_task_id="T-L2",
            request_task_id="T-L2",
            evidence_id="ev:T-L2:0001",
            requested_slice_bytes=512,
            budget_controller=b_l2,
        )
        self.assertEqual(dec_l2.decision, "DENY")
        self.assertEqual(dec_l2.reason_code, "L2_BUDGET_EXCEEDED")
        with self.assertRaises(BudgetExceededError) as ctx:
            b_l2.consume_retrieve_evidence_step(requested_slice_bytes=512)
        self.assertEqual(ctx.exception.code, "L2_BUDGET_EXCEEDED")


class TestT04PathGuardAlignmentDef04(unittest.TestCase):
    def test_confined_path_guard_exposes_both_surfaces_and_forbids_root_override(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ic01_pg_root_") as td:
            root_a = pathlib.Path(td) / "ws_a"
            root_b = pathlib.Path(td) / "ws_b"
            root_a.mkdir()
            root_b.mkdir()
            (root_b / "secret.txt").write_text("SECRET_B", encoding="utf-8")

            guard = ConfinedPathGuard(root_a)
            # Both surfaces exist on ConfinedPathGuard
            for name in (
                "validate_relative_parts",
                "open_confined_dir_fd",
                "read_confined_bytes",
                "read_confined_text",
                "write_confined_text",
                "sha256_confined_file",
                "confined_path_exists",
                "snapshot_confined_dir_sha256",
                "open_dir_fd",
                "read_bytes",
                "read_text",
                "write_text",
                "sha256_file",
                "path_exists",
                "snapshot_dir_sha256",
            ):
                self.assertTrue(callable(getattr(guard, name, None)), f"Missing callable {name}")

            # Passing a DIFFERENT sandbox_root MUST fail closed with PathEscapeError (no root hijack!)
            with self.assertRaises(PathEscapeError):
                guard.open_confined_dir_fd(root_b, [], create=False)
            with self.assertRaises(PathEscapeError):
                guard.read_confined_bytes(root_b, "secret.txt")
            with self.assertRaises(PathEscapeError):
                guard.read_confined_text(root_b, "secret.txt")
            with self.assertRaises(PathEscapeError):
                guard.write_confined_text(root_b, "pwn.txt", "bad")
            with self.assertRaises(PathEscapeError):
                guard.sha256_confined_file(root_b, "secret.txt")
            with self.assertRaises(PathEscapeError):
                guard.confined_path_exists(root_b, "secret.txt")
            with self.assertRaises(PathEscapeError):
                guard.snapshot_confined_dir_sha256(root_b)

    @unittest.skipUnless(sys.platform == "linux", "Real POSIX dir_fd/O_NOFOLLOW/O_NONBLOCK/FIFO test runs on Linux")
    def test_linux_dual_surface_delegates_to_same_posix_confinement_primitives(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ic01_pg_posix_") as td:
            ws = pathlib.Path(td) / "ws"
            outside = pathlib.Path(td) / "outside.txt"
            ws.mkdir()
            outside.write_text("OUTSIDE_SECRET", encoding="utf-8")
            guard = ConfinedPathGuard(ws)

            # Write via *_confined_* and read via both module function & root-bound instance method
            written = guard.write_confined_text(ws, "dir/item.txt", "alpha")
            self.assertEqual(written, 5)
            self.assertEqual(guard.read_bytes("dir/item.txt"), b"alpha")
            self.assertEqual(read_confined_bytes(ws, "dir/item.txt"), b"alpha")
            self.assertEqual(guard.read_confined_text(ws, "dir/item.txt"), "alpha")
            self.assertEqual(guard.sha256_confined_file(ws, "dir/item.txt"), guard.sha256_file("dir/item.txt"))

            # Append via module function, verify via instance *_confined_* & snapshot parity
            write_confined_text(ws, "dir/item.txt", "-beta", append=True)
            self.assertEqual(guard.read_confined_bytes(ws, "dir/item.txt"), b"alpha-beta")
            self.assertEqual(guard.snapshot_confined_dir_sha256(ws), snapshot_confined_dir_sha256(ws))
            self.assertEqual(guard.snapshot_dir_sha256(), snapshot_confined_dir_sha256(ws))

            # Symlink, FIFO, UNIX socket, timeout & cancel enforced identically through *_confined_* methods
            os.symlink(str(outside), str(ws / "link.txt"))
            with self.assertRaises(PathEscapeError):
                guard.read_confined_text(ws, "link.txt")
            with self.assertRaises(PathEscapeError):
                guard.write_confined_text(ws, "link.txt", "overwrite")
            self.assertEqual(outside.read_text(encoding="utf-8"), "OUTSIDE_SECRET")

            fifo = ws / "pipe.fifo"
            os.mkfifo(fifo)
            t0 = time.monotonic()
            with self.assertRaises(PathEscapeError):
                guard.read_confined_bytes(ws, "pipe.fifo", timeout_sec=2.0)
            with self.assertRaises(PathEscapeError):
                guard.write_confined_text(ws, "pipe.fifo", "x", timeout_sec=2.0)
            self.assertLess(time.monotonic() - t0, 1.0)

            sock_path = ws / "s.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv.bind(str(sock_path))
                with self.assertRaises(PathEscapeError):
                    guard.read_confined_bytes(ws, "s.sock", timeout_sec=2.0)
                snap = guard.snapshot_confined_dir_sha256(ws, timeout_sec=5.0)
                self.assertTrue(snap["link.txt"].startswith("SYMLINK_FILE:"))
                self.assertTrue(snap["pipe.fifo"].startswith("SPECIAL_FILE:"))
                self.assertTrue(snap["s.sock"].startswith("SPECIAL_FILE:"))
            finally:
                srv.close()

            with self.assertRaises(FileOperationTimeoutError):
                guard.read_confined_bytes(ws, "dir/item.txt", timeout_sec=0.0)
            tok = SimpleCancellationToken()
            tok.cancel("CANCEL_PG")
            with self.assertRaises(OperationCancelledError):
                guard.read_confined_bytes(ws, "dir/item.txt", cancel_token=tok)

    @unittest.skipUnless(sys.platform == "win32", "Windows fail-closed check for ConfinedPathGuard *_confined_* methods")
    def test_windows_confined_compat_methods_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ic01_pg_win_") as td:
            ws = pathlib.Path(td)
            (ws / "a.txt").write_text("hi", encoding="utf-8")
            guard = ConfinedPathGuard(ws)
            with self.assertRaises(PathEscapeError):
                guard.read_confined_bytes(ws, "a.txt")
            with self.assertRaises(PathEscapeError):
                guard.write_confined_text(ws, "b.txt", "nope")
            with self.assertRaises(PathEscapeError):
                guard.snapshot_confined_dir_sha256(ws)


class TestT05CanonicalParameterHashProtection(unittest.TestCase):
    def test_strict_compact_utf8_canonical_sha256_and_approval_tamper_rejection(self) -> None:
        a = {"z": "中文值", "a": 1, "nested": {"k2": True, "k1": [1, 2]}}
        b = {"nested": {"k1": [1, 2], "k2": True}, "a": 1, "z": "中文值"}

        raw_a = canonical_json_bytes(a)
        raw_b = canonical_json_bytes(b)
        self.assertEqual(raw_a, raw_b)
        # Verify exact compact UTF-8 formatting (sort_keys=True, separators=(',', ':'), ensure_ascii=False)
        self.assertEqual(raw_a.decode("utf-8"), '{"a":1,"nested":{"k1":[1,2],"k2":true},"z":"中文值"}')
        self.assertEqual(canonical_sha256(a), hashlib.sha256(raw_a).hexdigest())

        # Must NEVER equal sloppy spaced JSON hash (regression guard against INT01-DEF-06)
        spaced_sha = hashlib.sha256(json.dumps(a, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        self.assertNotEqual(canonical_sha256(a), spaced_sha)

        # allow_nan=False rejects NaN / Infinity
        for bad_num in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                canonical_json_bytes({"x": bad_num})

        # ApprovalAuthority rejects tampered arguments deterministically
        auth = ApprovalAuthority(signing_secret=b"t05-canonical-hash-secret-32byte")
        store = _InMemoryReceiptStore()
        grant = auth.issue_grant(
            task_id="T-HASH",
            call_id="c1",
            tool_name="batch_overwrite",
            arguments={"updates": {"src/x.py": "safe_v1"}, "meta": {"b": 2, "a": 1}},
            resolved_targets=["src/x.py"],
            approved_scope="src/*.py",
        )
        # Reordered equivalent dict succeeds; mutated value is rejected before consumption
        ok_tamper, code_tamper = auth.verify_and_consume(
            grant,
            expected_task_id="T-HASH",
            expected_call_id="c1",
            expected_tool_name="batch_overwrite",
            actual_arguments={"updates": {"src/x.py": "TAMPERED"}, "meta": {"a": 1, "b": 2}},
            actual_resolved_targets=["src/x.py"],
            state_store=store,
        )
        self.assertFalse(ok_tamper)
        self.assertEqual(code_tamper, "APPROVAL_ARGS_MISMATCH")

        ok_equiv, code_equiv = auth.verify_and_consume(
            grant,
            expected_task_id="T-HASH",
            expected_call_id="c1",
            expected_tool_name="batch_overwrite",
            actual_arguments={"meta": {"a": 1, "b": 2}, "updates": {"src/x.py": "safe_v1"}},
            actual_resolved_targets=["src/x.py"],
            state_store=store,
        )
        self.assertTrue(ok_equiv)
        self.assertEqual(code_equiv, "APPROVED_AND_CONSUMED")


class TestT06OptionalReadOnlyA04CrossCheckAndGitDeltaOwnership(unittest.TestCase):
    def test_optional_a04_readonly_source_compat_for_def04_and_def09(self) -> None:
        a04_src = os.environ.get("OMEGA_A04_SRC_DIR", "").strip()
        if not a04_src:
            self.skipTest("OMEGA_A04_SRC_DIR not set (optional read-only A04@27e0be10 cross-check)")
        a04_src_path = pathlib.Path(a04_src)
        self.assertTrue((a04_src_path / "omega_agent" / "context" / "evidence_store.py").is_file())
        import omega_agent

        a04_pkg = str(a04_src_path / "omega_agent")
        orig_paths = list(omega_agent.__path__)
        added_pkg = False
        if a04_pkg not in orig_paths:
            omega_agent.__path__.append(a04_pkg)
            added_pkg = True
        try:
            from omega_agent.context.evidence_store import TaskEvidenceStore
            from omega_agent.tools.protocols import ConfinedPathGuardProtocol

            with tempfile.TemporaryDirectory(prefix="ic01_a04_xchk_") as td:
                root = pathlib.Path(td)
                # DEF-04 closure: raw ConfinedPathGuard(root) natively satisfies A04 ConfinedPathGuardProtocol!
                guard = ConfinedPathGuard(root)
                self.assertIsInstance(guard, ConfinedPathGuardProtocol)

                # DEF-09 closure: real A04 TaskEvidenceStore ID passes A02 SecurityPolicy & TaskBudgetController!
                store = TaskEvidenceStore(root / "ev", "T-CTX-01")
                rec, _ = store.put_raw(
                    step=1,
                    call_id="c1",
                    tool_name="read_file",
                    source_ref="notes.txt",
                    payload="line-1\nline-2\nline-3\n",
                )
                self.assertEqual(rec.evidence_id, "ev:T-CTX-01:0001")
                policy = SecurityPolicy()
                budget = TaskBudgetController(max_steps=2, timeout_sec=30.0)
                dec = policy.evaluate_retrieve_evidence_admission(
                    supports_context_packet=True,
                    context_manager_attached=True,
                    active_task_id="T-CTX-01",
                    request_task_id="T-CTX-01",
                    evidence_id=rec.evidence_id,
                    requested_slice_bytes=1024,
                    remaining_steps=budget.remaining_steps(),
                    budget_controller=budget,
                )
                self.assertEqual(dec.decision, "ALLOW")
                budget.consume_retrieve_evidence_step(requested_slice_bytes=1024)
                self.assertEqual(budget.steps_used, 1)
                self.assertEqual(budget.retrieve_evidence_steps_used, 1)
                sl = store.fetch_lines(rec.evidence_id, 1, 2, max_bytes=1024)
                self.assertEqual(sl.content, "line-1\nline-2")
        finally:
            if added_pkg:
                if isinstance(omega_agent.__path__, list):
                    omega_agent.__path__[:] = orig_paths
                elif hasattr(omega_agent.__path__, "_path"):
                    omega_agent.__path__._path[:] = orig_paths

    def test_git_incremental_ownership_stays_within_a02_boundaries(self) -> None:
        if not (REPO_ROOT / ".git").exists():
            self.skipTest("Not running inside a Git checkout (standalone temp verification dir)")
        cp = subprocess.run(
            ["git", "diff", "--name-only", "9022974ca64fc44665825b83da9873fe45aa3fc3"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if cp.returncode != 0:
            self.skipTest("Fixed main commit 9022974 not available in local git object store")
        changed = [ln.strip() for ln in cp.stdout.splitlines() if ln.strip()]
        for rel in changed:
            self.assertTrue(
                rel.startswith(("src/omega_agent/security/", "tests/p05_a02/")),
                f"A02 delta escaped allowed write boundary: {rel}",
            )


if __name__ == "__main__":
    unittest.main()
