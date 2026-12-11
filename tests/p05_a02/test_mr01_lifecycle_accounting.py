"""MR-01 Wave 1A targeted unit tests for TaskBudgetController lifecycle & ordinary step accounting.

Covers UC01-REQ-03 (bounded irreversible terminal lifecycle, outstanding reservation conflict blocking,
read-only audit preservation, repeat-termination idempotency) and UC02-REQ-01 (unified
consume_ordinary_step accounting with time/step/cancel/L2/termination fail-closed boundaries).
Pure local synthetic test data only; zero external I/O or real model calls.
"""

from __future__ import annotations

from dataclasses import dataclass
import time
import unittest

from omega_agent.security._protocols import SimpleCancellationToken
from omega_agent.security.budget import (
    TRUSTED_MODEL_PRICING,
    AnomalousBillingError,
    BatchCircuitBreaker,
    BudgetExceededError,
    BudgetLifecycleError,
    BudgetLifecycleState,
    TaskBudgetController,
)


@dataclass(frozen=True)
class _SyntheticBudget:
    max_steps: int = 5
    timeout_sec: int = 60
    max_tokens: int = 10_000
    max_cost_usd: float = 0.25
    max_retries: int = 2


class TestTaskBudgetControllerLifecycle(unittest.TestCase):
    def test_default_active_lifecycle_and_legacy_checkpoint_compatibility(self) -> None:
        ctrl = TaskBudgetController.from_budget(_SyntheticBudget())
        self.assertIs(ctrl.lifecycle_state, BudgetLifecycleState.ACTIVE)
        self.assertTrue(ctrl.is_active)
        self.assertFalse(ctrl.is_terminated)
        self.assertIsNone(ctrl.terminal_reason)
        self.assertIsNone(ctrl.terminated_at_epoch_sec)
        self.assertFalse(ctrl.has_outstanding_reservations)

        status = ctrl.lifecycle_status()
        self.assertEqual(status["lifecycle_state"], "ACTIVE")
        self.assertEqual(status["outstanding_reservations"], 0)
        self.assertEqual(status["termination_event_count"], 0)

        # Checkpoint schema remains backward compatible (no checkpoint lifecycle migration in Wave 1A)
        ckpt = ctrl.to_checkpoint()
        expected_legacy_keys = {
            "started_epoch_sec",
            "prior_elapsed_sec",
            "steps_used",
            "tokens_used",
            "cost_usd_used",
            "actual_settled_tokens",
            "actual_settled_usd",
            "anomalous_fallback_tokens",
            "anomalous_fallback_usd",
            "max_retries",
            "retries_used",
            "failed_attempts_used",
            "pending_error_retry",
            "retrieve_evidence_steps_used",
            "max_input_bytes",
        }
        self.assertEqual(set(ckpt.keys()), expected_legacy_keys)

    def test_irreversible_termination_repeat_idempotency_and_readonly_audit(self) -> None:
        pricing = TRUSTED_MODEL_PRICING["loopback-protocol-test"]
        ctrl = TaskBudgetController(max_steps=6, timeout_sec=60.0, max_retries=2)
        ctrl.consume_ordinary_step()
        ctrl.consume_retrieve_evidence_step(requested_slice_bytes=1024)
        res = ctrl.precheck_and_reserve_model_call(
            pricing=pricing,
            payload={"model": "loopback-protocol-test", "messages": [{"role": "user", "content": "hi"}]},
        )
        ctrl.reconcile_model_call(res, actual_prompt_tokens=15, actual_completion_tokens=5, pricing=pricing)
        ctrl.record_tool_error()
        ctrl.consume_retry_if_pending()

        # Invalid empty reason fails without transitioning
        with self.assertRaises(ValueError):
            ctrl.terminate(reason="   ")
        self.assertTrue(ctrl.is_active)

        # Terminate cleanly once all reservations are settled
        s1 = ctrl.terminate(reason="TASK_SUCCEEDED")
        self.assertEqual(s1["lifecycle_state"], "TERMINATED")
        self.assertEqual(s1["terminal_reason"], "TASK_SUCCEEDED")
        self.assertEqual(s1["termination_event_count"], 1)
        self.assertIsNotNone(s1["terminated_at_epoch_sec"])
        orig_ts = ctrl.terminated_at_epoch_sec

        # Repeat terminate / finalize / retire must NEVER reset historical metering or original reason
        s2 = ctrl.terminate(reason="REPEAT_IGNORED")
        s3 = ctrl.finalize(reason="FINALIZE_IGNORED")
        s4 = ctrl.retire(reason="RETIRE_IGNORED")
        self.assertEqual(s2["terminal_reason"], "TASK_SUCCEEDED")
        self.assertEqual(s3["terminal_reason"], "TASK_SUCCEEDED")
        self.assertEqual(s4["terminal_reason"], "TASK_SUCCEEDED")
        self.assertEqual(ctrl.terminated_at_epoch_sec, orig_ts)
        self.assertEqual(s4["termination_event_count"], 4)
        self.assertEqual(ctrl.steps_used, 2)
        self.assertEqual(ctrl.ordinary_steps_used, 1)
        self.assertEqual(ctrl.retrieve_evidence_steps_used, 1)
        self.assertEqual(ctrl.tokens_used, 20)
        self.assertEqual(ctrl.actual_settled_tokens, 20)
        self.assertEqual(ctrl.retries_used, 1)
        self.assertEqual(ctrl.failed_attempts_used, 1)

        # Reactivation and invalid target states are strictly forbidden
        with self.assertRaises(BudgetLifecycleError) as ctx:
            ctrl.transition_lifecycle(BudgetLifecycleState.ACTIVE)
        self.assertIsInstance(ctx.exception, BudgetExceededError)
        self.assertEqual(ctx.exception.code, "BUDGET_LIFECYCLE_REACTIVATION_FORBIDDEN")

        with self.assertRaises(BudgetLifecycleError) as ctx2:
            ctrl.transition_lifecycle("PAUSED")
        self.assertEqual(ctx2.exception.code, "BUDGET_LIFECYCLE_INVALID_TRANSITION")

        # All new work / state-mutating operations are rejected fail-closed with zero counter change
        for op in (
            lambda: ctrl.check_time_and_steps(),
            lambda: ctrl.consume_ordinary_step(),
            lambda: ctrl.consume_retrieve_evidence_step(requested_slice_bytes=512),
            lambda: ctrl.precheck_tool_call(),
            lambda: ctrl.precheck_and_reserve_model_call(
                pricing=pricing,
                payload={"model": "loopback-protocol-test", "messages": [{"role": "user", "content": "x"}]},
            ),
            lambda: ctrl.consume_retry_if_pending(),
            lambda: ctrl.record_tool_error(),
            lambda: ctrl.record_tool_success(),
        ):
            with self.assertRaises(BudgetLifecycleError) as exc_ctx:
                op()
            self.assertEqual(exc_ctx.exception.code, "BUDGET_CONTROLLER_TERMINATED")

        # Counters unchanged after all rejected attempts
        self.assertEqual(ctrl.steps_used, 2)
        self.assertEqual(ctrl.ordinary_steps_used, 1)
        self.assertEqual(ctrl.retrieve_evidence_steps_used, 1)
        self.assertEqual(ctrl.failed_attempts_used, 1)

        # Read-only inspection and audit remain fully operational after termination
        summary = ctrl.metering_summary()
        self.assertEqual(summary["lifecycle_state"], "TERMINATED")
        self.assertEqual(summary["ordinary_steps_used"], 1)
        self.assertEqual(summary["retrieve_evidence_steps_used"], 1)
        self.assertEqual(summary["actual_settled_tokens"], 20)
        self.assertEqual(ctrl.remaining_steps(), 4)
        self.assertGreaterEqual(ctrl.elapsed_sec(), 0.0)
        self.assertGreater(ctrl.remaining_sec(), 0.0)
        self.assertEqual(ctrl.remaining_retries(), 1)
        self.assertEqual(ctrl.effective_input_byte_cap(), 32_000)
        self.assertEqual(ctrl.to_checkpoint()["steps_used"], 2)

    def test_outstanding_reservation_blocks_termination_until_reconciled_or_released(self) -> None:
        # Case 1: Paid model with BatchCircuitBreaker - must settle before terminating
        breaker = BatchCircuitBreaker(max_tasks=6, max_total_usd=0.50)
        breaker.check_before_task()
        pricing = TRUSTED_MODEL_PRICING["loopback-protocol-test"]
        ctrl = TaskBudgetController(max_steps=5, timeout_sec=60.0, batch_breaker=breaker)
        payload = {"model": "loopback-protocol-test", "messages": [{"role": "user", "content": "budget check"}]}

        res = ctrl.precheck_and_reserve_model_call(pricing=pricing, payload=payload)
        self.assertTrue(ctrl.has_outstanding_reservations)
        saved_res_tokens = ctrl.reserved_tokens
        saved_res_usd = ctrl.reserved_usd

        # Attempt to terminate with unresolved reservation -> BLOCKED, stays ACTIVE, preserves evidence
        with self.assertRaises(BudgetLifecycleError) as ctx:
            ctrl.terminate(reason="PREMATURE_STOP")
        self.assertEqual(ctx.exception.code, "BUDGET_TERMINATION_BLOCKED_OUTSTANDING_RESERVATION")
        self.assertTrue(ctrl.is_active)
        self.assertEqual(ctrl.reserved_tokens, saved_res_tokens)
        self.assertEqual(ctrl.reserved_usd, saved_res_usd)
        self.assertGreater(breaker.reserved_usd, 0.0)

        # Reconcile actual billing honestly -> then termination succeeds
        settled_tokens, settled_usd = ctrl.reconcile_model_call(
            res, actual_prompt_tokens=20, actual_completion_tokens=10, pricing=pricing
        )
        self.assertEqual(settled_tokens, 30)
        self.assertAlmostEqual(settled_usd, 0.00004, places=6)
        self.assertFalse(ctrl.has_outstanding_reservations)
        ctrl.terminate(reason="SETTLED_AND_DONE")
        self.assertTrue(ctrl.is_terminated)
        self.assertEqual(ctrl.actual_settled_tokens, 30)
        self.assertAlmostEqual(breaker.actual_settled_usd, 0.00004, places=6)

        # Case 2: Zero-cost deterministic model - still blocks until release_reservation()
        mock_pricing = TRUSTED_MODEL_PRICING["deterministic-scripted-v0.1"]
        ctrl_mock = TaskBudgetController(max_steps=5, timeout_sec=60.0)
        res_mock = ctrl_mock.precheck_and_reserve_model_call(
            pricing=mock_pricing,
            payload={"model": "deterministic-scripted-v0.1", "messages": [{"role": "user", "content": "m"}]},
        )
        with self.assertRaises(BudgetLifecycleError) as ctx_m:
            ctrl_mock.terminate(reason="UNRELEASED_MOCK")
        self.assertEqual(ctx_m.exception.code, "BUDGET_TERMINATION_BLOCKED_OUTSTANDING_RESERVATION")
        ctrl_mock.release_reservation(res_mock)
        ctrl_mock.terminate(reason="RELEASED_OK")
        self.assertTrue(ctrl_mock.is_terminated)

        # Case 3: Anomalous provider billing settles fallback penalty & allows subsequent termination
        ctrl_anom = TaskBudgetController(max_steps=5, timeout_sec=60.0)
        res_anom = ctrl_anom.precheck_and_reserve_model_call(pricing=pricing, payload=payload)
        with self.assertRaises(AnomalousBillingError):
            ctrl_anom.reconcile_model_call(
                res_anom, actual_prompt_tokens=None, actual_completion_tokens=None, pricing=pricing
            )
        self.assertFalse(ctrl_anom.has_outstanding_reservations)
        ctrl_anom.terminate(reason="ANOMALOUS_BILLING_HALT")
        self.assertTrue(ctrl_anom.is_terminated)
        self.assertEqual(ctrl_anom.actual_settled_tokens, 0)
        self.assertGreater(ctrl_anom.anomalous_fallback_tokens, 0)

        # Case 4: Corrupted negative reservation state blocks transition with accounting conflict
        ctrl_bad = TaskBudgetController(max_steps=5, timeout_sec=60.0)
        ctrl_bad.reserved_tokens = -1
        with self.assertRaises(BudgetLifecycleError) as ctx_bad:
            ctrl_bad.terminate(reason="CORRUPT")
        self.assertEqual(ctx_bad.exception.code, "BUDGET_LIFECYCLE_ACCOUNTING_CONFLICT")
        self.assertTrue(ctrl_bad.is_active)


class TestUnifiedOrdinaryStepAccounting(unittest.TestCase):
    def test_ordinary_step_metering_exact_increment_and_last_legal_step(self) -> None:
        ctrl = TaskBudgetController(max_steps=3, timeout_sec=60.0)
        self.assertEqual(ctrl.consume_ordinary_step(), 1)
        self.assertEqual(ctrl.steps_used, 1)
        self.assertEqual(ctrl.ordinary_steps_used, 1)
        self.assertEqual(ctrl.remaining_steps(), 2)

        # Interleave with retrieve_evidence_step; both share max_steps cleanly
        ctrl.consume_retrieve_evidence_step(requested_slice_bytes=512)
        self.assertEqual(ctrl.steps_used, 2)
        self.assertEqual(ctrl.ordinary_steps_used, 1)
        self.assertEqual(ctrl.retrieve_evidence_steps_used, 1)

        # Last legal step (2 -> 3) succeeds
        self.assertEqual(ctrl.consume_ordinary_step(), 3)
        self.assertEqual(ctrl.steps_used, 3)
        self.assertEqual(ctrl.ordinary_steps_used, 2)
        self.assertEqual(ctrl.remaining_steps(), 0)

        # Over step cap fails closed with zero mutation
        with self.assertRaises(BudgetExceededError) as ctx:
            ctrl.consume_ordinary_step()
        self.assertEqual(ctx.exception.code, "MAX_STEPS_EXCEEDED")
        self.assertEqual(ctrl.steps_used, 3)
        self.assertEqual(ctrl.ordinary_steps_used, 2)

    def test_ordinary_step_rejects_cancel_timeout_l2_without_counter_mutation(self) -> None:
        # Cooperative cancellation
        ctrl_cancel = TaskBudgetController(max_steps=5, timeout_sec=60.0)
        tok = SimpleCancellationToken()
        tok.cancel("USER_STOP")
        with self.assertRaises(BudgetExceededError) as ctx_c:
            ctrl_cancel.consume_ordinary_step(cancel_token=tok)
        self.assertEqual(ctx_c.exception.code, "TASK_CANCELLED")
        self.assertEqual(ctrl_cancel.steps_used, 0)
        self.assertEqual(ctrl_cancel.ordinary_steps_used, 0)

        # Wall-clock timeout
        ctrl_to = TaskBudgetController(max_steps=5, timeout_sec=5.0, started_epoch_sec=time.time() - 10.0)
        with self.assertRaises(BudgetExceededError) as ctx_t:
            ctrl_to.consume_ordinary_step()
        self.assertEqual(ctx_t.exception.code, "TIMEOUT_EXCEEDED")
        self.assertEqual(ctrl_to.steps_used, 0)
        self.assertEqual(ctrl_to.ordinary_steps_used, 0)

        # L2 token exhaustion
        ctrl_tok = TaskBudgetController(max_steps=5, timeout_sec=60.0, max_tokens=100, tokens_used=101)
        with self.assertRaises(BudgetExceededError) as ctx_l2t:
            ctrl_tok.consume_ordinary_step()
        self.assertEqual(ctx_l2t.exception.code, "L2_BUDGET_EXCEEDED")
        self.assertEqual(ctrl_tok.steps_used, 0)
        self.assertEqual(ctrl_tok.ordinary_steps_used, 0)

        # L2 USD exhaustion
        ctrl_usd = TaskBudgetController(max_steps=5, timeout_sec=60.0, max_cost_usd=0.10, cost_usd_used=0.11)
        with self.assertRaises(BudgetExceededError) as ctx_l2u:
            ctrl_usd.consume_ordinary_step()
        self.assertEqual(ctx_l2u.exception.code, "L2_BUDGET_EXCEEDED")
        self.assertEqual(ctrl_usd.steps_used, 0)
        self.assertEqual(ctrl_usd.ordinary_steps_used, 0)


if __name__ == "__main__":
    unittest.main()
