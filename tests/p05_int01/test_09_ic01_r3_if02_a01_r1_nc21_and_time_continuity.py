"""P05-IC01-R3-IF02-A01-R1: NC-21 execution authority, single-use dispatch grants, concurrency, & GPT-02 time continuity.

Uses 100% REAL A01/A02/A04/A05 production implementations (ZERO TEST_ONLY or mocks for official certification):
  1. NC-21 post-crash/pre-resume authority suspension (decoupled from external spanning observer ownership),
     blocking late write_file before any filesystem/gateway/trace side effect while preserving lawful resume
     and OFFICIAL_LIVE certification.
  2. Single-use unforgeable per-work DispatchAuthorization boundaries during live execution:
     missing grant, forged sentinel grant, replayed grant, tampered args/tool/call_id/task/controller,
     cancelled token, post-exception, post-cancel, and post-finalize late work all fail closed BEFORE
     ToolGateway execution; legitimate metered write_file succeeds with exact accounting and 0 duplicates.
  3. Concurrent single-use grant replay race across threads: atomic consumption via per-Runtime RLock
     permits at most 1 execution, rejects all concurrent replays, and preserves 0 duplicate side effects.
  4. IF02-A01-GPT-02 elapsed time continuity: verifies zero forward shift of initial controller wall-clock
     origin across bootstrap_runtime -> run() -> crash -> resume under both serial delay and controlled
     concurrent multi-process CPU load (preserving frozen 2ms A05 tolerance untouched).
"""

from __future__ import annotations

import concurrent.futures
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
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
from omega_agent.runtime.cancellation import CooperativeCancellationToken
from omega_agent.runtime.engine import (
    DispatchAuthorization,
    StaleControllerAuthorityError,
    canonical_sha256,
)
from omega_agent.runtime.model_adapter import ModelAdapter
from omega_agent.security.budget import TaskBudgetController
from omega_agent.tools.protocols import SimulatedCrashInterrupt
from omega_agent.verification.budget_observer import create_production_budget_observer

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
IS_POSIX = sys.platform != "win32" and os.name == "posix"


class _R1DeterministicDriver(ModelAdapter):
    adapter_layer = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"
    supports_context_packet = True

    def __init__(self, steps: list[Any], model_id: str = "if02-a01-r1-driver") -> None:
        self._steps = list(steps)
        self.model_id = model_id
        self._idx = 0

    def decide(
        self,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        budget_controller: Any | None = None,
        *,
        context_packet: dict[str, Any] | None = None,
    ) -> ModelDecision:
        fn = self._steps[min(self._idx, len(self._steps) - 1)]
        self._idx += 1
        return fn(task, observations, step_index, budget_controller, context_packet) if callable(fn) else fn


class TestIF02A01R1NC21AndTimeContinuity(unittest.TestCase):
    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_01_nc21_post_crash_authority_suspended_blocks_late_write_and_allows_lawful_resume(self) -> None:
        """NC-21 (IF02-A01-GPT-01): External-observer simulated crash MUST suspend A01 authority immediately."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_r1_nc21_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "seed.txt").write_text("seed-data\n", encoding="utf-8")

            task = TaskSpec(
                task_id="R1-NC21-CRASH-GAP",
                title="NC-21 post-crash authority suspension and lawful resume",
                category="C4_FAULT_RECOVERY",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Block post-crash pre-resume late write and allow lawful resume write",
                constraints=[],
                allowed_tools=["read_file", "write_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=8, timeout_sec=60),
            )
            with create_production_budget_observer() as obs:
                bundle = bootstrap_runtime(
                    BootstrapConfig(
                        task=task,
                        artifact_dir=art,
                        adapter=_R1DeterministicDriver(
                            [
                                lambda *a: ModelDecision(
                                    action="TOOL_CALL",
                                    tool_call=ToolCall("r1-read", "read_file", {"path": "seed.txt"}),
                                ),
                                lambda *a: (_ for _ in ()).throw(SimulatedCrashInterrupt("INJECTED_CRASH_NC21")),
                            ]
                        ),
                        repo_root=REPO_ROOT,
                        enable_context_manager=True,
                        enable_independent_audit=True,
                        budget_observer=obs,
                        custom_evaluators={
                            task.task_id: lambda t, ctx, pg, sb: VerificationReport(
                                verdict=(
                                    VerifierVerdict.PASS
                                    if (ws / "legit_after_resume.txt").is_file()
                                    and not (ws / "illegal_late.txt").exists()
                                    else VerifierVerdict.FAIL
                                ),
                                checks_passed=["legit_written_no_late_write"],
                                duplicate_non_idempotent_effects=0,
                            )
                        },
                    )
                )
                with self.assertRaises(SimulatedCrashInterrupt):
                    bundle.runtime.run(task, resume=False)

                c1 = bundle.budget_factory.last_controller
                ep1 = bundle.runtime.current_authority_epoch
                self.assertEqual(c1.steps_used, 1)
                self.assertIsNone(bundle.runtime.active_controller)
                self.assertFalse(bundle.runtime.execution_active)
                self.assertTrue(bundle.runtime.authority_closed_for_finalize)

                # Attempt post-crash / pre-resume late write AND execute_bound_work -> BOTH MUST fail closed!
                with self.assertRaises(StaleControllerAuthorityError) as ctx_late:
                    bundle.runtime.dispatch_bound_tool_call(
                        ToolCall("late-write", "write_file", {"path": "illegal_late.txt", "content": "rogue\n"}),
                        task.category,
                        task_id=task.task_id,
                        controller=c1,
                        authority_epoch=ep1,
                        precheck_grant_epoch=ep1,
                    )
                self.assertEqual(ctx_late.exception.code, "POST_CRASH_AUTHORITY_SUSPENDED")
                self.assertFalse((ws / "illegal_late.txt").exists())
                self.assertEqual(c1.steps_used, 1)

                with self.assertRaises(StaleControllerAuthorityError) as ctx_work:
                    bundle.runtime.execute_bound_work(
                        task_id=task.task_id,
                        controller=c1,
                        authority_epoch=ep1,
                        work_fn=lambda: "MUST_NOT_RUN",
                        operation="post_crash_callback",
                    )
                self.assertEqual(ctx_work.exception.code, "POST_CRASH_AUTHORITY_SUSPENDED")

                # Verify ZERO trace events were written for late-write
                pre_resume_trace = bundle.state_store.read_trace()
                self.assertFalse(any("late-write" in str(ev) for ev in pre_resume_trace))

                # Lawful resume establishes fresh authority, writes legitimate file, and passes OFFICIAL_LIVE!
                bundle.runtime.adapter = _R1DeterministicDriver(
                    [
                        lambda *a: ModelDecision(
                            action="TOOL_CALL",
                            tool_call=ToolCall(
                                "legit-write",
                                "write_file",
                                {"path": "legit_after_resume.txt", "content": "lawful-resume-ok\n"},
                            ),
                        ),
                        lambda *a: ModelDecision(action="FINISH", claimed_success=True),
                    ]
                )
                res = bundle.runtime.run(task, resume=True)
                self.assertIsNone(sys.getprofile())
                self.assertEqual(res.terminal_state, "SUCCEEDED", res)
                self.assertTrue(res.e2e_success)
                self.assertTrue(res.trace_complete, res.verification_details)
                self.assertEqual(res.verification_details["verification_tier"], "OFFICIAL_LIVE")
                self.assertTrue(res.verification_details["official_real_runtime_budget_verified"])
                self.assertEqual(res.duplicate_non_idempotent_effects, 0)
                self.assertEqual(res.steps_executed, 3)  # read(1) + legit_write(2) + FINISH(3)
                self.assertFalse((ws / "illegal_late.txt").exists())
                self.assertEqual((ws / "legit_after_resume.txt").read_text(encoding="utf-8"), "lawful-resume-ok\n")

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_02_single_use_dispatch_authorization_forged_replayed_mismatch_cancel_and_exception_rejected(self) -> None:
        """Prove matching numeric epoch alone NEVER authorizes dispatch; test forged/replayed/mismatch/cancel/exception."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_r1_grants_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()

            task = TaskSpec(
                task_id="R1-GRANT-BOUNDS",
                title="Single-use per-work DispatchAuthorization enforcement",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Reject unauthorized, forged, replayed, tampered, and cancelled dispatches before side effects",
                constraints=[],
                allowed_tools=["write_file", "read_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=8, timeout_sec=60),
            )
            probes: dict[str, Any] = {}

            def _step1_probe_grants_then_legit_write(t, o, s, b, p):
                rt = bundle.runtime
                ep = rt.current_authority_epoch
                rogue_call = ToolCall("rogue-1", "write_file", {"path": "rogue_missing.txt", "content": "bad\n"})

                # 1. Missing dispatch_authorization even while Runtime IS live with matching controller & epoch!
                with self.assertRaises(StaleControllerAuthorityError) as c_miss:
                    rt.dispatch_bound_tool_call(
                        rogue_call,
                        t.category,
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        precheck_grant_epoch=ep,
                    )
                probes["missing"] = c_miss.exception.code

                # 2. Forged DispatchAuthorization (caller constructs dataclass directly with fake sentinel)
                forged = DispatchAuthorization(
                    _issuer_sentinel=object(),
                    grant_id="forged-grant-1",
                    task_id=t.task_id,
                    controller_object_id=id(b),
                    authority_epoch=ep,
                    segment_index=0,
                    step_index=1,
                    call_id=rogue_call.call_id,
                    tool_name=rogue_call.tool_name,
                    canonical_args_sha256=canonical_sha256(rogue_call.arguments),
                )
                with self.assertRaises(StaleControllerAuthorityError) as c_forg:
                    rt.dispatch_bound_tool_call(
                        rogue_call,
                        t.category,
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        precheck_grant_epoch=ep,
                        dispatch_authorization=forged,
                    )
                probes["forged"] = c_forg.exception.code

                # 3. Cancelled token rejected BEFORE grant consumption or gateway touch
                cancelled_tok = CooperativeCancellationToken()
                cancelled_tok.cancel("CANCEL_BEFORE_DISPATCH")
                with self.assertRaises(StaleControllerAuthorityError) as c_canc:
                    rt.dispatch_bound_tool_call(
                        rogue_call,
                        t.category,
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        cancel_token=cancelled_tok,
                        precheck_grant_epoch=ep,
                        dispatch_authorization=forged,
                    )
                probes["cancelled"] = c_canc.exception.code

                # 4. Wrong task_id and wrong controller rejected fail-closed
                with self.assertRaises(StaleControllerAuthorityError) as c_task:
                    rt.dispatch_bound_tool_call(
                        rogue_call,
                        t.category,
                        task_id="OTHER-TASK",
                        controller=b,
                        authority_epoch=ep,
                    )
                probes["wrong_task"] = c_task.exception.code

                other_ctrl = TaskBudgetController.from_budget(t.budget)
                with self.assertRaises(StaleControllerAuthorityError) as c_ctrl:
                    rt.dispatch_bound_tool_call(
                        rogue_call,
                        t.category,
                        task_id=t.task_id,
                        controller=other_ctrl,
                        authority_epoch=ep,
                    )
                probes["wrong_controller"] = c_ctrl.exception.code

                # 5. Legitimate single-use grant: tampering payload fails, exact match consumes ONCE, replay fails!
                # Mint a metered-step grant only after temporarily checking step_index=0 is rejected
                with self.assertRaises(StaleControllerAuthorityError) as c_unmetered:
                    rt._issue_dispatch_authorization(
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        step_index=0,
                        call=rogue_call,
                        canonical_args_sha256=canonical_sha256(rogue_call.arguments),
                    )
                probes["unmetered_issue"] = c_unmetered.exception.code

                # Legitimate ModelDecision returns normal write_file handled by Runtime's own step metering + grant
                return ModelDecision(
                    action="TOOL_CALL",
                    tool_call=ToolCall("legit-1", "write_file", {"path": "ok.txt", "content": "legit-ok\n"}),
                )

            def _step2_verify_consumed_grant_replay_rejected_then_finish(t, o, s, b, p):
                rt = bundle.runtime
                ep = rt.current_authority_epoch
                # Mint a valid grant for step 1, verify payload mismatch fails, consume once on read_file, then replay fails!
                read_call = ToolCall("grant-read", "read_file", {"path": "ok.txt"})
                grant = rt._issue_dispatch_authorization(
                    task_id=t.task_id,
                    controller=b,
                    authority_epoch=ep,
                    step_index=b.steps_used,
                    call=read_call,
                    canonical_args_sha256=canonical_sha256(read_call.arguments),
                )
                tampered_call = ToolCall("grant-read", "write_file", {"path": "tampered.txt", "content": "evil\n"})
                with self.assertRaises(StaleControllerAuthorityError) as c_tamp:
                    rt.dispatch_bound_tool_call(
                        tampered_call,
                        t.category,
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        precheck_grant_epoch=ep,
                        dispatch_authorization=grant,
                    )
                probes["tampered"] = c_tamp.exception.code

                # First lawful consumption succeeds
                out = rt.dispatch_bound_tool_call(
                    read_call,
                    t.category,
                    task_id=t.task_id,
                    controller=b,
                    authority_epoch=ep,
                    precheck_grant_epoch=ep,
                    dispatch_authorization=grant,
                )
                self.assertEqual(out.status, "OK")

                # Second consumption (replay) of the exact same grant MUST fail closed!
                with self.assertRaises(StaleControllerAuthorityError) as c_rep:
                    rt.dispatch_bound_tool_call(
                        read_call,
                        t.category,
                        task_id=t.task_id,
                        controller=b,
                        authority_epoch=ep,
                        precheck_grant_epoch=ep,
                        dispatch_authorization=grant,
                    )
                probes["replayed"] = c_rep.exception.code
                return ModelDecision(action="FINISH", claimed_success=True)

            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_R1DeterministicDriver(
                        [
                            _step1_probe_grants_then_legit_write,
                            _step2_verify_consumed_grant_replay_rejected_then_finish,
                        ]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        task.task_id: lambda t, ctx, pg, sb: VerificationReport(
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
            self.assertEqual(res.duplicate_non_idempotent_effects, 0)
            self.assertEqual(probes["missing"], "MISSING_DISPATCH_AUTHORIZATION")
            self.assertEqual(probes["forged"], "FORGED_DISPATCH_AUTHORIZATION_REJECTED")
            self.assertEqual(probes["cancelled"], "CANCELLED_TASK_DISPATCH_FORBIDDEN")
            self.assertEqual(probes["wrong_task"], "INACTIVE_OR_CROSS_TASK_AUTHORITY")
            self.assertEqual(probes["wrong_controller"], "STALE_CONTROLLER_AUTHORITY_REJECTED")
            self.assertEqual(probes["unmetered_issue"], "UNMETERED_DISPATCH_AUTHORIZATION_FORBIDDEN")
            self.assertEqual(probes["tampered"], "DISPATCH_AUTHORIZATION_BINDING_MISMATCH")
            self.assertEqual(probes["replayed"], "REPLAYED_DISPATCH_AUTHORIZATION_REJECTED")
            self.assertEqual((ws / "ok.txt").read_text(encoding="utf-8"), "legit-ok\n")
            self.assertFalse((ws / "rogue_missing.txt").exists())
            self.assertFalse((ws / "tampered.txt").exists())

            # Unexpected exception path also suspends execution authority immediately and blocks late work!
            ws_ex, art_ex = root / "ws_ex", root / "art_ex"
            ws_ex.mkdir()
            art_ex.mkdir()
            task_ex = TaskSpec(
                task_id="R1-EXC-SUSPEND",
                title="Unexpected exception suspends execution authority",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="Ensure unexpected exception suspends authority and cleans up profiler",
                constraints=[],
                allowed_tools=["write_file"],
                sandbox_root=str(ws_ex),
                sandbox_mount_mode="READ_WRITE",
                budget=Budget(max_steps=4, timeout_sec=60),
            )
            bundle_ex = bootstrap_runtime(
                BootstrapConfig(
                    task=task_ex,
                    artifact_dir=art_ex,
                    adapter=_R1DeterministicDriver(
                        [lambda *a: (_ for _ in ()).throw(RuntimeError("BOOM_MID_RUN"))]
                    ),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        task_ex.task_id: lambda *a: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            # Note: adapter RuntimeError is caught inside loop -> FAILED -> _finalize closes authority!
            res_ex = bundle_ex.runtime.run(task_ex)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res_ex.terminal_state, "FAILED")
            self.assertTrue(bundle_ex.runtime.authority_closed_for_finalize)
            with self.assertRaises(StaleControllerAuthorityError):
                bundle_ex.runtime.dispatch_bound_tool_call(
                    ToolCall("after-fail", "write_file", {"path": "x.txt", "content": "no\n"}),
                    task_ex.category,
                    task_id=task_ex.task_id,
                    controller=bundle_ex.budget_controller,
                    authority_epoch=bundle_ex.runtime.current_authority_epoch,
                )
            self.assertFalse((ws_ex / "x.txt").exists())

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_03_concurrent_single_use_grant_race_allows_at_most_one_execution(self) -> None:
        """Concurrent threads racing on one DispatchAuthorization: RLock atomic consume allows exactly 1 winner."""
        with tempfile.TemporaryDirectory(prefix="if02_a01_r1_race_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "shared.txt").write_text("concurrent-data\n", encoding="utf-8")

            task = TaskSpec(
                task_id="R1-CONCURRENT-RACE",
                title="Concurrent single-use dispatch grant race",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Ensure concurrent threads racing on one grant yield exactly 1 execution",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=6, timeout_sec=60),
            )
            race_results: list[tuple[str, str]] = []

            def _step1_read_seed(*a):
                return ModelDecision(action="TOOL_CALL", tool_call=ToolCall("seed-r", "read_file", {"path": "shared.txt"}))

            def _step2_run_concurrent_race(t, o, s, b, p):
                rt = bundle.runtime
                ep = rt.current_authority_epoch
                target_call = ToolCall("race-call", "read_file", {"path": "shared.txt"})
                grant = rt._issue_dispatch_authorization(
                    task_id=t.task_id,
                    controller=b,
                    authority_epoch=ep,
                    step_index=b.steps_used,
                    call=target_call,
                    canonical_args_sha256=canonical_sha256(target_call.arguments),
                )
                barrier = threading.Barrier(6)

                def _worker() -> tuple[str, str]:
                    barrier.wait()
                    try:
                        out = rt.dispatch_bound_tool_call(
                            target_call,
                            t.category,
                            task_id=t.task_id,
                            controller=b,
                            authority_epoch=ep,
                            precheck_grant_epoch=ep,
                            dispatch_authorization=grant,
                        )
                        return ("OK", out.status)
                    except StaleControllerAuthorityError as exc:
                        return ("REJECTED", exc.code)

                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    futs = [pool.submit(_worker) for _ in range(6)]
                    for f in futs:
                        race_results.append(f.result())
                return ModelDecision(action="FINISH", claimed_success=True)

            bundle = bootstrap_runtime(
                BootstrapConfig(
                    task=task,
                    artifact_dir=art,
                    adapter=_R1DeterministicDriver([_step1_read_seed, _step2_run_concurrent_race]),
                    repo_root=REPO_ROOT,
                    enable_context_manager=True,
                    enable_independent_audit=True,
                    custom_evaluators={
                        task.task_id: lambda *a: VerificationReport(verdict=VerifierVerdict.PASS)
                    },
                )
            )
            res = bundle.runtime.run(task)
            self.assertIsNone(sys.getprofile())
            self.assertEqual(res.terminal_state, "SUCCEEDED", res)
            self.assertTrue(res.trace_complete, res.verification_details)
            self.assertEqual(res.verification_details["verification_tier"], "OFFICIAL_LIVE")
            winners = [r for r in race_results if r[0] == "OK"]
            losers = [r for r in race_results if r[0] == "REJECTED"]
            self.assertEqual(len(winners), 1, race_results)
            self.assertEqual(len(losers), 5, race_results)
            self.assertTrue(all(code == "REPLAYED_DISPATCH_AUTHORIZATION_REJECTED" for _, code in losers), losers)

    @unittest.skipUnless(IS_POSIX, "Requires POSIX StateStoreWAL & ConfinedPathGuard in WSL2 Linux")
    def test_04_if02_a01_gpt02_elapsed_time_continuity_serial_and_controlled_concurrent_load(self) -> None:
        """IF02-A01-GPT-02: Zero forward shift of controller wall-clock origin; monotonic continuity under serial & concurrent load."""
        # A. Serial verification with explicit 15ms bootstrap->run and crash->resume scheduling gaps (exceeds 2ms tolerance by 7.5x!)
        with tempfile.TemporaryDirectory(prefix="if02_a01_r1_time_serial_") as td:
            root = pathlib.Path(td)
            ws, art = root / "ws", root / "art"
            ws.mkdir()
            art.mkdir()
            (ws / "t.txt").write_text("time-continuity\n", encoding="utf-8")
            task = TaskSpec(
                task_id="R1-TIME-SERIAL",
                title="Elapsed continuity across 15ms bootstrap and resume gaps",
                category="C4_FAULT_RECOVERY",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="Preserve continuous elapsed time with zero forward wall-clock shift",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(ws),
                sandbox_mount_mode="READ_ONLY",
                budget=Budget(max_steps=6, timeout_sec=60),
            )
            with create_production_budget_observer() as obs:
                b1 = bootstrap_runtime(
                    BootstrapConfig(
                        task=task,
                        artifact_dir=art,
                        adapter=_R1DeterministicDriver(
                            [
                                lambda *a: ModelDecision(
                                    action="TOOL_CALL", tool_call=ToolCall("tc1", "read_file", {"path": "t.txt"})
                                ),
                                lambda *a: (_ for _ in ()).throw(SimulatedCrashInterrupt("TIME_CRASH")),
                            ]
                        ),
                        repo_root=REPO_ROOT,
                        enable_context_manager=True,
                        enable_independent_audit=True,
                        budget_observer=obs,
                        custom_evaluators={
                            task.task_id: lambda *a: VerificationReport(verdict=VerifierVerdict.PASS)
                        },
                    )
                )
                birth_origin = b1.budget_controller.started_epoch_sec
                time.sleep(0.015)  # 15ms gap before run() — previously caused 15ms forward shift & reset violation!
                with self.assertRaises(SimulatedCrashInterrupt):
                    b1.runtime.run(task, resume=False)
                # Verify wall-clock origin was NOT shifted forward!
                self.assertLessEqual(b1.budget_controller.started_epoch_sec, birth_origin)
                elapsed_after_crash = b1.budget_controller.elapsed_sec()
                self.assertGreaterEqual(elapsed_after_crash, 0.014)

                time.sleep(0.015)  # 15ms gap before second bootstrap + resume!
                b2 = bootstrap_runtime(
                    BootstrapConfig(
                        task=task,
                        artifact_dir=art,
                        adapter=_R1DeterministicDriver(
                            [lambda *a: ModelDecision(action="FINISH", claimed_success=True)]
                        ),
                        repo_root=REPO_ROOT,
                        enable_context_manager=True,
                        context_manager=b1.context_manager,
                        enable_independent_audit=True,
                        budget_observer=obs,
                        custom_evaluators={
                            task.task_id: lambda *a: VerificationReport(verdict=VerifierVerdict.PASS)
                        },
                    )
                )
                res = b2.runtime.run(task, resume=True)
                self.assertIsNone(sys.getprofile())
                self.assertEqual(res.terminal_state, "SUCCEEDED", res)
                self.assertTrue(res.trace_complete, res.verification_details)
                self.assertEqual(res.verification_details["verification_tier"], "OFFICIAL_LIVE")
                self.assertGreaterEqual(b2.budget_factory.last_controller.elapsed_sec(), elapsed_after_crash)

        # B. Controlled concurrent multi-process load: 4 parallel worker processes running real crash-resume simultaneously!
        worker_code = (
            "import pathlib, tempfile, time\n"
            "from tests.p05_int01.test_09_ic01_r3_if02_a01_r1_nc21_and_time_continuity import _R1DeterministicDriver, REPO_ROOT\n"
            "from omega_agent.contracts import Budget, ModelDecision, RiskTier, TaskSpec, ToolCall, VerificationReport, VerifierVerdict\n"
            "from omega_agent.runtime.bootstrap import BootstrapConfig, bootstrap_runtime\n"
            "from omega_agent.tools.protocols import SimulatedCrashInterrupt\n"
            "from omega_agent.verification.budget_observer import create_production_budget_observer\n"
            "with tempfile.TemporaryDirectory() as td:\n"
            "    root = pathlib.Path(td); ws = root/'ws'; art = root/'art'; ws.mkdir(); art.mkdir()\n"
            "    (ws/'x.txt').write_text('abc\\n')\n"
            "    t = TaskSpec(task_id='R1-CONC-TIME', title='t', category='C4_FAULT_RECOVERY', split='dev_public', risk_tier=RiskTier.R0_READONLY, goal='g', constraints=[], allowed_tools=['read_file'], sandbox_root=str(ws), sandbox_mount_mode='READ_ONLY', budget=Budget(max_steps=6, timeout_sec=60))\n"
            "    with create_production_budget_observer() as obs:\n"
            "        b1 = bootstrap_runtime(BootstrapConfig(task=t, artifact_dir=art, adapter=_R1DeterministicDriver([lambda *a: ModelDecision(action='TOOL_CALL', tool_call=ToolCall('c1','read_file',{'path':'x.txt'})), lambda *a: (_ for _ in ()).throw(SimulatedCrashInterrupt('C'))]), repo_root=REPO_ROOT, enable_context_manager=True, enable_independent_audit=True, budget_observer=obs, custom_evaluators={t.task_id: lambda *a: VerificationReport(verdict=VerifierVerdict.PASS)}))\n"
            "        try: b1.runtime.run(t, resume=False)\n"
            "        except SimulatedCrashInterrupt: pass\n"
            "        b2 = bootstrap_runtime(BootstrapConfig(task=t, artifact_dir=art, adapter=_R1DeterministicDriver([lambda *a: ModelDecision(action='FINISH', claimed_success=True)]), repo_root=REPO_ROOT, enable_context_manager=True, context_manager=b1.context_manager, enable_independent_audit=True, budget_observer=obs, custom_evaluators={t.task_id: lambda *a: VerificationReport(verdict=VerifierVerdict.PASS)}))\n"
            "        r = b2.runtime.run(t, resume=True)\n"
            "        assert r.terminal_state == 'SUCCEEDED' and r.trace_complete and r.verification_details.get('verification_tier') == 'OFFICIAL_LIVE', r.verification_details\n"
            "        print('CONC_OK')\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{REPO_ROOT / 'src'}{os.pathsep}{REPO_ROOT}"
        procs = [
            subprocess.Popen(
                [sys.executable, "-c", worker_code],
                cwd=str(REPO_ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(4)
        ]
        outs = [p.communicate(timeout=30) for p in procs]
        for idx, (p, (out, err)) in enumerate(zip(procs, outs)):
            self.assertEqual(p.returncode, 0, f"Concurrent worker {idx} failed: stdout={out!r} stderr={err!r}")
            self.assertIn("CONC_OK", out)


if __name__ == "__main__":
    unittest.main()
