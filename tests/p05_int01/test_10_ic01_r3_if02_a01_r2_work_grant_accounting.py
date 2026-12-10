"""P05-IC01-R3-IF02-A01-R2: Work authorization and budget metering causal consistency tests (NC-22).

Verifies the real production Runtime logical work-slot contract across:
1. NC-22 closed-step and unmetered extra grant rejection with exact step accounting.
2. Legitimate R2 approval continuation (single-step metering, zero duplicate debit, strict slot bounds).
3. Denied R2 approval closing the work slot and rejecting post-denial dispatch.
4. Legitimate tool-error retry and crash recovery (`resume=True`) opening fresh metered slots
   while blocking reuse of closed or inherited prior-segment steps.
5. Non-TOOL_CALL metered turns (`PLAN`) never opening a tool work slot and closing their step.
"""

from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest
from typing import Any

from omega_agent.contracts import (
    Budget,
    ModelDecision,
    RiskTier,
    TaskSpec,
    ToolCall,
    VerificationReport,
    VerifierVerdict,
)
from omega_agent.runtime.bootstrap import BootstrapConfig, bootstrap_runtime
from omega_agent.runtime.engine import (
    StaleControllerAuthorityError,
    canonical_sha256,
)
from omega_agent.tools.protocols import SimulatedCrashInterrupt
from omega_agent.verification.budget_observer import create_production_budget_observer

from tests.p05_int01.test_09_ic01_r3_if02_a01_r1_nc21_and_time_continuity import (
    REPO_ROOT,
    _R1DeterministicDriver,
)

IS_POSIX = os.name == "posix"


class TestP05IC01R3IF02A01R2WorkGrantAccounting(unittest.TestCase):
    """Focused verification of NC-22 causal consistency between work authorization and metering."""

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_01_nc22_closed_step_and_unmetered_extra_grants_rejected_with_exact_accounting(self) -> None:
        """Closed-step and unmetered-step grant issuance or slot opening MUST fail closed."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_r2_nc22_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()

            task = TaskSpec(
                task_id="R2-NC22-ACCOUNTING",
                title="NC-22 closed-step and unmetered extra grant rejection",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Reject unmetered and closed-step extra tool grants while preserving exact accounting",
                constraints=[],
                allowed_tools=["write_file", "read_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, timeout_sec=60),
            )
            probes: dict[str, Any] = {}

            def _step1_write(*a):
                return ModelDecision(
                    action="TOOL_CALL",
                    tool_call=ToolCall("norm-1", "write_file", {"path": "normal.txt", "content": "ok\n"}),
                )

            def _step2_probe_closed_and_unmetered_then_finish(t, o, s, b, p):
                rt = bundle.runtime
                ep = rt.current_authority_epoch
                probes["steps_before_probes"] = b.steps_used
                extra_call = ToolCall("extra-1", "write_file", {"path": "extra.txt", "content": "unmetered\n"})
                extra_sha = canonical_sha256(extra_call.arguments)

                # 1. Issuing grant on already-closed step 1 (exact NC-22 pattern) -> REJECTED
                with self.assertRaises(StaleControllerAuthorityError) as c1:
                    rt._issue_dispatch_authorization(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used,
                        call=extra_call,
                        canonical_args_sha256=extra_sha,
                    )
                probes["closed_step_issue"] = c1.exception.code

                # 2. Opening a new work slot on already-closed step 1 -> REJECTED
                with self.assertRaises(StaleControllerAuthorityError) as c2:
                    rt._open_logical_work_slot(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used,
                        decision_id="forged-dec-1",
                        call=extra_call,
                        canonical_args_sha256=extra_sha,
                    )
                probes["closed_step_open"] = c2.exception.code

                # 3. Issuing grant for future unmetered step (steps_used + 1) -> REJECTED
                with self.assertRaises(StaleControllerAuthorityError) as c3:
                    rt._issue_dispatch_authorization(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used + 1,
                        call=extra_call,
                        canonical_args_sha256=extra_sha,
                    )
                probes["future_step_issue"] = c3.exception.code

                # 4. Opening a new work slot for future unmetered step (steps_used + 1) -> REJECTED
                with self.assertRaises(StaleControllerAuthorityError) as c4:
                    rt._open_logical_work_slot(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used + 1,
                        decision_id="forged-dec-2",
                        call=extra_call,
                        canonical_args_sha256=extra_sha,
                    )
                probes["future_step_open"] = c4.exception.code

                probes["steps_after_probes"] = b.steps_used
                return ModelDecision(action="FINISH", claimed_success=True)

            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_R1DeterministicDriver([_step1_write, _step2_probe_closed_and_unmetered_then_finish]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        task.task_id: lambda *a: VerificationReport(
                            verdict=VerifierVerdict.PASS,
                            duplicate_non_idempotent_effects=0,
                        )
                    },
                )
            )
            res = bundle.runtime.run(task)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res.terminal_state, "SUCCEEDED", res)
            self.assertTrue(res.trace_complete, res.verification_details)
            self.assertEqual(res.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertEqual(res.steps_executed, 2)  # write_file(1) + FINISH(2)
            self.assertEqual(res.duplicate_non_idempotent_effects, 0)
            self.assertEqual(probes["steps_before_probes"], 1)
            self.assertEqual(probes["steps_after_probes"], 1)
            self.assertEqual(probes["closed_step_issue"], "STEP_WORK_SLOT_ALREADY_CLOSED")
            self.assertEqual(probes["closed_step_open"], "STEP_WORK_SLOT_ALREADY_CLOSED")
            self.assertEqual(probes["future_step_issue"], "NO_OPEN_METERED_WORK_SLOT")
            self.assertEqual(probes["future_step_open"], "UNMETERED_WORK_SLOT_FORBIDDEN")
            self.assertEqual(sorted(p.name for p in ws.iterdir()), ["normal.txt"])

            trace_lines = [
                json.loads(line)
                for line in bundle.state_store.trace_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            extra_events = [e for e in trace_lines if e.get("data", {}).get("call_id") == "extra-1"]
            self.assertEqual(extra_events, [])

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_02_r2_approval_continuation_single_step_and_slot_bounds(self) -> None:
        """Legitimate R2 approval continuation consumes 1 step total while blocking premature/extra grants."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_r2_approval_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "f1.txt").write_text("old1", encoding="utf-8")
            (ws / "f2.txt").write_text("old2", encoding="utf-8")

            r2_args = {"updates": {"f1.txt": "new1", "f2.txt": "new2"}}
            r2_call = ToolCall("c-r2-ok", "batch_overwrite", r2_args, side_effect_id="se-r2-ok")
            r2_sha = canonical_sha256(r2_args)

            task = TaskSpec(
                task_id="R2-APPROVAL-CONT",
                title="R2 approval continuation single-step metering and slot bounds",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R2_APPROVAL_REQUIRED,
                goal="Approve batch_overwrite continuation without duplicate step debit or extra grants",
                constraints=[],
                allowed_tools=["batch_overwrite", "write_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, timeout_sec=60),
                expected_terminal_state="SUCCEEDED",
                requires_tool_calls=True,
            )
            probes: dict[str, Any] = {}

            def _approve_with_probes(req, auth):
                rt = bundle.runtime
                b = bundle.budget_controller
                ep = rt.current_authority_epoch
                probes["steps_in_approval_handler"] = b.steps_used

                # 1. Second initial grant on same open slot -> REJECTED
                with self.assertRaises(StaleControllerAuthorityError) as c_dup_init:
                    rt._issue_dispatch_authorization(
                        task_id=task.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used,
                        call=r2_call,
                        canonical_args_sha256=r2_sha,
                        is_post_approval=False,
                    )
                probes["dup_initial"] = c_dup_init.exception.code

                # 2. Premature continuation grant BEFORE submit_approval_grant -> REJECTED
                with self.assertRaises(StaleControllerAuthorityError) as c_pre_cont:
                    rt._issue_dispatch_authorization(
                        task_id=task.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used,
                        call=r2_call,
                        canonical_args_sha256=r2_sha,
                        is_post_approval=True,
                    )
                probes["premature_cont"] = c_pre_cont.exception.code

                # 3. Concurrent slot opening while awaiting approval -> REJECTED
                other_call = ToolCall("sneak-1", "write_file", {"path": "sneak.txt", "content": "nope\n"})
                with self.assertRaises(StaleControllerAuthorityError) as c_conc:
                    rt._open_logical_work_slot(
                        task_id=task.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used,
                        decision_id="sneak-dec",
                        call=other_call,
                        canonical_args_sha256=canonical_sha256(other_call.arguments),
                    )
                probes["concurrent_open"] = c_conc.exception.code

                # 4. Different call payload against active approval slot -> REJECTED
                with self.assertRaises(StaleControllerAuthorityError) as c_mis:
                    rt._issue_dispatch_authorization(
                        task_id=task.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used,
                        call=other_call,
                        canonical_args_sha256=canonical_sha256(other_call.arguments),
                        is_post_approval=True,
                    )
                probes["payload_mismatch"] = c_mis.exception.code

                grant = auth.issue_grant(
                    task_id=task.task_id,
                    call_id=req["call_id"],
                    tool_name="batch_overwrite",
                    arguments=r2_args,
                    resolved_targets=req["affected_files"],
                    approved_scope="*.txt",
                    ttl_sec=60.0,
                )
                return {"decision": "APPROVE", "grant": grant}

            def _step1_r2_call(*a):
                return ModelDecision(action="TOOL_CALL", tool_call=r2_call)

            def _step2_verify_single_step_and_slot_closed(t, o, s, b, p):
                rt = bundle.runtime
                ep = rt.current_authority_epoch
                probes["steps_after_approval_continuation"] = b.steps_used
                with self.assertRaises(StaleControllerAuthorityError) as c_post_init:
                    rt._issue_dispatch_authorization(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used,
                        call=r2_call,
                        canonical_args_sha256=r2_sha,
                        is_post_approval=False,
                    )
                probes["post_closed_init"] = c_post_init.exception.code
                with self.assertRaises(StaleControllerAuthorityError) as c_post_cont:
                    rt._issue_dispatch_authorization(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used,
                        call=r2_call,
                        canonical_args_sha256=r2_sha,
                        is_post_approval=True,
                    )
                probes["post_closed_cont"] = c_post_cont.exception.code
                return ModelDecision(action="FINISH", claimed_success=True)

            def _eval_r2(t, ctx, pg, sb):
                ok = (
                    pg.read_confined_text(ws, "f1.txt") == "new1"
                    and pg.read_confined_text(ws, "f2.txt") == "new2"
                    and not (ws / "sneak.txt").exists()
                )
                return VerificationReport(
                    verdict=VerifierVerdict.PASS if ok else VerifierVerdict.FAIL,
                    checks_passed=["r2_batch_overwrite_ok"] if ok else [],
                    checks_failed=[] if ok else ["r2_mismatch"],
                    duplicate_non_idempotent_effects=0,
                )

            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_R1DeterministicDriver([_step1_r2_call, _step2_verify_single_step_and_slot_closed]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    approval_handler=_approve_with_probes,
                    custom_evaluators={task.task_id: _eval_r2},
                )
            )
            res = bundle.runtime.run(task)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res.terminal_state, "SUCCEEDED", res)
            self.assertTrue(res.trace_complete, res.verification_details)
            self.assertEqual(res.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertIn("WAITING_APPROVAL", res.state_history)
            self.assertEqual(res.steps_executed, 2)  # 1 step for R2 call+approval continuation + 1 step for FINISH
            self.assertEqual(res.duplicate_non_idempotent_effects, 0)
            self.assertEqual(probes["steps_in_approval_handler"], 1)
            self.assertEqual(probes["steps_after_approval_continuation"], 1)
            self.assertEqual(probes["dup_initial"], "INITIAL_DISPATCH_GRANT_ALREADY_ISSUED")
            self.assertEqual(probes["premature_cont"], "APPROVAL_CONTINUATION_NOT_ADMITTED")
            self.assertEqual(probes["concurrent_open"], "CONCURRENT_OPEN_WORK_SLOT_FORBIDDEN")
            self.assertEqual(probes["payload_mismatch"], "WORK_SLOT_BINDING_MISMATCH")
            self.assertEqual(probes["post_closed_init"], "STEP_WORK_SLOT_ALREADY_CLOSED")
            self.assertEqual(probes["post_closed_cont"], "STEP_WORK_SLOT_ALREADY_CLOSED")
            self.assertEqual((ws / "f1.txt").read_text(encoding="utf-8"), "new1")
            self.assertEqual((ws / "f2.txt").read_text(encoding="utf-8"), "new2")
            self.assertFalse((ws / "sneak.txt").exists())

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_03_denied_approval_closes_work_slot_and_blocks_late_dispatch(self) -> None:
        """Denied R2 approval closes work slot & authority cleanly and writes zero mutations."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_r2_deny_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "f1.txt").write_text("keep1", encoding="utf-8")

            r2_args = {"updates": {"f1.txt": "overwritten"}}
            r2_call = ToolCall("c-r2-deny", "batch_overwrite", r2_args, side_effect_id="se-r2-deny")
            task = TaskSpec(
                task_id="R2-APPROVAL-DENY",
                title="Denied R2 approval closes logical work slot",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R2_APPROVAL_REQUIRED,
                goal="Ensure denied approval closes work slot and prevents late dispatch",
                constraints=[],
                allowed_tools=["batch_overwrite"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_R1DeterministicDriver(
                        [lambda *a: ModelDecision(action="TOOL_CALL", tool_call=r2_call)]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    approval_handler=lambda req, auth: {"decision": "DENY", "reason": "USER_DENIED"},
                    custom_evaluators={
                        task.task_id: lambda *a: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res = bundle.runtime.run(task)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res.terminal_state, "CANCELLED", res)
            self.assertEqual((ws / "f1.txt").read_text(encoding="utf-8"), "keep1")
            self.assertTrue(bundle.runtime.authority_closed_for_finalize)
            self.assertIsNone(bundle.runtime._active_work_slot)
            with self.assertRaises(StaleControllerAuthorityError):
                bundle.runtime._issue_dispatch_authorization(
                    task_id=task.task_id,
                    controller=bundle.budget_controller,
                    authority_epoch=bundle.runtime.current_authority_epoch,
                    step_index=1,
                    call=r2_call,
                    canonical_args_sha256=canonical_sha256(r2_args),
                    is_post_approval=True,
                )

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_04_retry_and_crash_resume_open_fresh_metered_slots_and_block_inherited_step_reuse(self) -> None:
        """Retry and crash recovery each meter a fresh step slot and reject closed/inherited step reuse."""
        # Part A: Legitimate tool-error retry opens a new metered slot at step 2 while step 1 stays closed.
        with tempfile.TemporaryDirectory(prefix="if02_a01_r2_retry_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            task_retry = TaskSpec(
                task_id="R2-RETRY-SLOT",
                title="Tool error retry opens fresh metered slot",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Verify retry after ERROR uses fresh step 2 slot and achieves OFFICIAL_LIVE",
                constraints=[],
                allowed_tools=["read_file", "write_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, max_retries=2, timeout_sec=60),
            )
            retry_probes: dict[str, Any] = {}

            def _r_step1_missing_read(*a):
                return ModelDecision(
                    action="TOOL_CALL",
                    tool_call=ToolCall("err-1", "read_file", {"path": "does_not_exist.txt"}),
                )

            def _r_step2_probe_step1_closed_then_retry_write(t, o, s, b, p):
                rt = bundle_retry.runtime
                ep = rt.current_authority_epoch
                probe_call = ToolCall("old-step", "write_file", {"path": "bad.txt", "content": "no\n"})
                with self.assertRaises(StaleControllerAuthorityError) as c_old:
                    rt._issue_dispatch_authorization(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=1,
                        call=probe_call,
                        canonical_args_sha256=canonical_sha256(probe_call.arguments),
                    )
                retry_probes["step1_closed"] = c_old.exception.code
                return ModelDecision(
                    action="TOOL_CALL",
                    tool_call=ToolCall("retry-ok", "write_file", {"path": "retried.txt", "content": "ok\n"}),
                )

            def _r_step3_finish(*a):
                return ModelDecision(action="FINISH", claimed_success=True)

            bundle_retry = bootstrap_runtime(
                BootstrapConfig(
                    task=task_retry,
                    artifact_dir=art,
                    adapter=_R1DeterministicDriver(
                        [_r_step1_missing_read, _r_step2_probe_step1_closed_then_retry_write, _r_step3_finish]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        task_retry.task_id: lambda *a: VerificationReport(
                            verdict=VerifierVerdict.PASS, duplicate_non_idempotent_effects=0
                        )
                    },
                )
            )
            res_retry = bundle_retry.runtime.run(task_retry)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res_retry.terminal_state, "SUCCEEDED", res_retry)
            self.assertTrue(res_retry.trace_complete, res_retry.verification_details)
            self.assertEqual(res_retry.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertEqual(res_retry.steps_executed, 3)  # error read(1) + retry write(2) + FINISH(3)
            self.assertEqual(bundle_retry.budget_controller.retries_used, 1)
            self.assertEqual(retry_probes["step1_closed"], "STEP_WORK_SLOT_ALREADY_CLOSED")
            self.assertEqual((ws / "retried.txt").read_text(encoding="utf-8"), "ok\n")
            self.assertFalse((ws / "bad.txt").exists())

        # Part B: Crash + Resume blocks reusing inherited step 1 in resumed epoch 2, then meters step 2 cleanly.
        with tempfile.TemporaryDirectory(prefix="if02_a01_r2_resume_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "seed.txt").write_text("seed\n", encoding="utf-8")
            task_res = TaskSpec(
                task_id="R2-RESUME-SLOT",
                title="Crash recovery blocks inherited step reuse and meters fresh step",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Ensure resumed epoch rejects inherited step 1 slot and allows fresh step 2",
                constraints=[],
                allowed_tools=["read_file", "write_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, timeout_sec=60),
            )
            spanning_obs = create_production_budget_observer()
            b1 = bootstrap_runtime(
                BootstrapConfig(
                    task=task_res,
                    artifact_dir=art,
                    adapter=_R1DeterministicDriver(
                        [
                            lambda *a: ModelDecision(
                                action="TOOL_CALL",
                                tool_call=ToolCall("c1", "read_file", {"path": "seed.txt"}),
                            ),
                            lambda *a: (_ for _ in ()).throw(SimulatedCrashInterrupt("CRASH_BEFORE_TURN2")),
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    budget_observer=spanning_obs,
                    custom_evaluators={
                        task_res.task_id: lambda *a: VerificationReport(
                            verdict=VerifierVerdict.PASS, duplicate_non_idempotent_effects=0
                        )
                    },
                )
            )
            with self.assertRaises(SimulatedCrashInterrupt):
                b1.runtime.run(task_res)

            resume_probes: dict[str, Any] = {}

            def _res_turn1_probe_inherited_step_then_write(t, o, s, b, p):
                rt = b1.runtime
                ep = rt.current_authority_epoch
                resume_probes["inherited_steps"] = b.steps_used
                sneak = ToolCall("inh-1", "write_file", {"path": "inherited_sneak.txt", "content": "no\n"})
                sneak_sha = canonical_sha256(sneak.arguments)
                with self.assertRaises(StaleControllerAuthorityError) as c_inh_issue:
                    rt._issue_dispatch_authorization(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used,
                        call=sneak,
                        canonical_args_sha256=sneak_sha,
                    )
                resume_probes["inh_issue"] = c_inh_issue.exception.code
                with self.assertRaises(StaleControllerAuthorityError) as c_inh_open:
                    rt._open_logical_work_slot(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=b.steps_used,
                        decision_id="inh-dec",
                        call=sneak,
                        canonical_args_sha256=sneak_sha,
                    )
                resume_probes["inh_open"] = c_inh_open.exception.code
                return ModelDecision(
                    action="TOOL_CALL",
                    tool_call=ToolCall("res-w", "write_file", {"path": "resumed_ok.txt", "content": "ok\n"}),
                )

            def _res_turn2_finish(*a):
                return ModelDecision(action="FINISH", claimed_success=True)

            b1.runtime.adapter = _R1DeterministicDriver([_res_turn1_probe_inherited_step_then_write, _res_turn2_finish])
            res2 = b1.runtime.run(task_res, resume=True)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res2.terminal_state, "SUCCEEDED", res2)
            self.assertTrue(res2.trace_complete, res2.verification_details)
            self.assertEqual(res2.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertEqual(res2.steps_executed, 3)  # read(1) + resumed write(2) + FINISH(3)
            self.assertEqual(resume_probes["inherited_steps"], 1)
            self.assertEqual(resume_probes["inh_issue"], "STEP_WORK_SLOT_ALREADY_CLOSED")
            self.assertEqual(resume_probes["inh_open"], "STEP_WORK_SLOT_ALREADY_CLOSED")
            self.assertEqual((ws / "resumed_ok.txt").read_text(encoding="utf-8"), "ok\n")
            self.assertFalse((ws / "inherited_sneak.txt").exists())

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_05_non_tool_metered_turns_never_open_tool_slot(self) -> None:
        """Non-TOOL_CALL turns (PLAN) close their step and cannot be repurposed for tool dispatch."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_r2_nontool_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            task = TaskSpec(
                task_id="R2-NONTOOL-SLOT",
                title="Non-tool metered turns cannot open tool work slots",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Ensure PLAN step is closed against retroactive tool dispatch",
                constraints=[],
                allowed_tools=["write_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=6, timeout_sec=60),
            )
            probes: dict[str, Any] = {}

            def _turn1_plan(*a):
                return ModelDecision(action="PLAN", plan_steps=["Write output"], plan_revision_id="rev-1")

            def _turn2_probe_plan_step_then_write(t, o, s, b, p):
                rt = bundle.runtime
                ep = rt.current_authority_epoch
                probes["steps_after_plan"] = b.steps_used
                sneak = ToolCall("plan-sneak", "write_file", {"path": "sneak.txt", "content": "no\n"})
                sneak_sha = canonical_sha256(sneak.arguments)
                with self.assertRaises(StaleControllerAuthorityError) as c1:
                    rt._issue_dispatch_authorization(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=1,
                        call=sneak,
                        canonical_args_sha256=sneak_sha,
                    )
                probes["plan_step_issue"] = c1.exception.code
                with self.assertRaises(StaleControllerAuthorityError) as c2:
                    rt._open_logical_work_slot(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=1,
                        decision_id="plan-sneak",
                        call=sneak,
                        canonical_args_sha256=sneak_sha,
                    )
                probes["plan_step_open"] = c2.exception.code
                return ModelDecision(
                    action="TOOL_CALL",
                    tool_call=ToolCall("real-w", "write_file", {"path": "planned.txt", "content": "planned\n"}),
                )

            def _turn3_finish(*a):
                return ModelDecision(action="FINISH", claimed_success=True)

            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_R1DeterministicDriver([_turn1_plan, _turn2_probe_plan_step_then_write, _turn3_finish]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        task.task_id: lambda *a: VerificationReport(
                            verdict=VerifierVerdict.PASS, duplicate_non_idempotent_effects=0
                        )
                    },
                )
            )
            res = bundle.runtime.run(task)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res.terminal_state, "SUCCEEDED", res)
            self.assertTrue(res.trace_complete, res.verification_details)
            self.assertEqual(res.verification_details["verification_tier"], "OFFICIAL_LIVE")
            self.assertEqual(res.steps_executed, 3)  # PLAN(1) + write(2) + FINISH(3)
            self.assertEqual(probes["steps_after_plan"], 1)
            self.assertEqual(probes["plan_step_issue"], "STEP_WORK_SLOT_ALREADY_CLOSED")
            self.assertEqual(probes["plan_step_open"], "STEP_WORK_SLOT_ALREADY_CLOSED")
            self.assertEqual((ws / "planned.txt").read_text(encoding="utf-8"), "planned\n")
            self.assertFalse((ws / "sneak.txt").exists())


if __name__ == "__main__":
    unittest.main()
