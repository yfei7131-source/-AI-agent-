"""T02: BudgetControllerContract L2 caps, effective_hard_cap_bytes, metering separation & crash continuity tests."""

from __future__ import annotations

import json
import time
import unittest

from omega_agent.security import (
    A04_CONTEXT_REFERENCE_CAP_BYTES,
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    PER_MESSAGE_FRAMING_UPPER_BOUND,
    R4_DEFAULT_MAX_INPUT_BYTES,
    REQUEST_ENVELOPE_FRAMING_UPPER_BOUND,
    TRUSTED_MODEL_PRICING,
    AnomalousBillingError,
    BatchCircuitBreaker,
    BatchCircuitBreakerError,
    BudgetEstimationError,
    BudgetExceededError,
    ModelPricing,
    SimpleCancellationToken,
    TaskBudgetController,
    compute_proven_prompt_token_upper_bound,
    effective_hard_cap_bytes,
)


class TestBudgetController(unittest.TestCase):
    def test_l2_immutable_hard_ceilings_and_effective_hard_cap_bytes(self) -> None:
        self.assertEqual(L2_HARD_MAX_TOKENS, 100_000)
        self.assertEqual(L2_HARD_MAX_COST_USD, 0.50)
        self.assertEqual(L2_HARD_MAX_TIMEOUT_SEC, 300.0)
        self.assertEqual(A04_CONTEXT_REFERENCE_CAP_BYTES, 32_768)
        self.assertEqual(R4_DEFAULT_MAX_INPUT_BYTES, 32_000)

        # Stricter A02 default (32,000) ALWAYS wins over A04 reference cap (32,768)
        self.assertEqual(effective_hard_cap_bytes(), 32_000)
        self.assertEqual(effective_hard_cap_bytes(pricing=TRUSTED_MODEL_PRICING["gpt-4o-mini"]), 32_000)
        self.assertEqual(effective_hard_cap_bytes(pricing=TRUSTED_MODEL_PRICING["gemini-2.5-flash"]), 32_000)
        self.assertEqual(effective_hard_cap_bytes(pricing=TRUSTED_MODEL_PRICING["loopback-protocol-test"]), 24_000)
        self.assertEqual(effective_hard_cap_bytes(pricing=TRUSTED_MODEL_PRICING["deterministic-scripted-v0.1"]), 32_768)

        # Constructor rejects L2 ceiling violations
        with self.assertRaises(ValueError):
            TaskBudgetController(max_steps=5, timeout_sec=301.0)
        with self.assertRaises(ValueError):
            TaskBudgetController(max_steps=5, timeout_sec=60.0, max_tokens=100_001)
        with self.assertRaises(ValueError):
            TaskBudgetController(max_steps=5, timeout_sec=60.0, max_cost_usd=0.51)
        with self.assertRaises(ValueError):
            TaskBudgetController(max_steps=0, timeout_sec=60.0)
        with self.assertRaises(ValueError):
            TaskBudgetController(max_steps=5, timeout_sec=60.0, max_retries=-1)

    def test_proven_byte_level_upper_bound_and_ic01_cf_08_native_tools_fail_closed(self) -> None:
        pricing = TRUSTED_MODEL_PRICING["gpt-4o-mini"]
        payload = {
            "model": "gpt-4o-mini",
            "messages": [
                {"role": "system", "content": "You are a strict security verifier."},
                {"role": "user", "content": "测试 UTF-8 多字节字节级上界 🔒"},
            ],
            "n": 1,
        }
        pbytes, upper = compute_proven_prompt_token_upper_bound(payload, pricing)
        expected_bytes = len(json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8"))
        self.assertEqual(pbytes, expected_bytes)
        self.assertEqual(upper, expected_bytes + 2 * PER_MESSAGE_FRAMING_UPPER_BOUND + REQUEST_ENVELOPE_FRAMING_UPPER_BOUND)

        # IC01-CF-08 gate MUST NOT be lifted: provider-native 'tools' fails closed BEFORE network I/O
        for bad_key_payload in (
            {**payload, "tools": [{"type": "function", "function": {"name": "read_file"}}]},
            {**payload, "tool_choice": "auto"},
            {**payload, "functions": []},
        ):
            with self.assertRaises(BudgetEstimationError) as ctx:
                compute_proven_prompt_token_upper_bound(bad_key_payload, pricing)
            self.assertEqual(ctx.exception.code, "UNMETERED_PAYLOAD_FIELDS")

        # Multi-choice n != 1 or bool n=True fails closed
        for bad_n in (2, 0, True):
            with self.assertRaises(BudgetEstimationError) as ctx:
                compute_proven_prompt_token_upper_bound({**payload, "n": bad_n}, pricing)
            self.assertEqual(ctx.exception.code, "UNSUPPORTED_MULTI_CHOICE_N")

        # Multimodal / non-text fails closed
        with self.assertRaises(BudgetEstimationError) as ctx:
            compute_proven_prompt_token_upper_bound({**payload, "modalities": ["text", "audio"]}, pricing)
        self.assertEqual(ctx.exception.code, "UNMETERABLE_NON_TEXT_MODALITY")

        with self.assertRaises(BudgetEstimationError) as ctx:
            compute_proven_prompt_token_upper_bound(
                {
                    "model": "gpt-4o-mini",
                    "messages": [{"role": "user", "content": [{"type": "image_url", "url": "data:..."}]}],
                },
                pricing,
            )
        self.assertEqual(ctx.exception.code, "UNMETERABLE_NON_TEXT_CONTENT")

        # Unverified tokenizer mode fails closed
        bad_pricing = ModelPricing(
            model_id="unverified-model",
            usd_per_1k_prompt=0.001,
            usd_per_1k_completion=0.002,
            token_bound_mode="heuristic_char_div_4",
        )
        with self.assertRaises(BudgetEstimationError) as ctx:
            compute_proven_prompt_token_upper_bound(payload, bad_pricing)
        self.assertEqual(ctx.exception.code, "UNVERIFIED_TOKEN_METERING_MODE")

        # Oversized UTF-8 payload > max_input_bytes (32,000) fails closed
        oversized = {
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "A" * 32_100}],
        }
        with self.assertRaises(BudgetExceededError) as ctx:
            compute_proven_prompt_token_upper_bound(oversized, pricing)
        self.assertEqual(ctx.exception.code, "INPUT_SIZE_LIMIT_EXCEEDED")

    def test_estimates_strictly_separated_from_actual_metering_and_anomalies(self) -> None:
        pricing = TRUSTED_MODEL_PRICING["loopback-protocol-test"]
        breaker = BatchCircuitBreaker(max_tasks=6, max_total_usd=0.50)
        breaker.check_before_task()
        ctrl = TaskBudgetController(max_steps=10, timeout_sec=60.0, batch_breaker=breaker)

        payload = {
            "model": "loopback-protocol-test",
            "messages": [{"role": "user", "content": "hello world"}],
        }
        res = ctrl.precheck_and_reserve_model_call(pricing=pricing, payload=payload)
        self.assertTrue(res.is_estimate_only)
        # Before settlement: ONLY reserved_* is populated; actual_settled_* MUST stay 0!
        summary_pre = ctrl.metering_summary()
        self.assertGreater(summary_pre["reserved_tokens_estimate_only"], 0)
        self.assertEqual(summary_pre["actual_settled_tokens"], 0)
        self.assertEqual(summary_pre["actual_settled_usd"], 0.0)
        self.assertEqual(summary_pre["total_budget_consumed_tokens"], 0)

        # Valid settlement records real provider usage into actual_settled_* and clears reserved_*
        settled_tokens, settled_usd = ctrl.reconcile_model_call(
            res, actual_prompt_tokens=20, actual_completion_tokens=10, pricing=pricing
        )
        self.assertEqual(settled_tokens, 30)
        self.assertAlmostEqual(settled_usd, 0.00004, places=6)
        summary_post = ctrl.metering_summary()
        self.assertEqual(summary_post["reserved_tokens_estimate_only"], 0)
        self.assertEqual(summary_post["actual_settled_tokens"], 30)
        self.assertEqual(summary_post["anomalous_fallback_tokens"], 0)

        # Missing provider usage charges conservative fallback penalty WITHOUT inflating actual_settled_tokens!
        res2 = ctrl.precheck_and_reserve_model_call(pricing=pricing, payload=payload)
        with self.assertRaises(AnomalousBillingError) as ctx:
            ctrl.reconcile_model_call(res2, actual_prompt_tokens=None, actual_completion_tokens=None, pricing=pricing)
        self.assertEqual(ctx.exception.code, "ANOMALOUS_PROVIDER_BILLING")
        summary_anom = ctrl.metering_summary()
        self.assertEqual(summary_anom["actual_settled_tokens"], 30)
        self.assertEqual(
            summary_anom["anomalous_fallback_tokens"],
            res2.reserved_prompt_tokens + res2.reserved_completion_tokens,
        )
        self.assertEqual(
            summary_anom["total_budget_consumed_tokens"],
            30 + res2.reserved_prompt_tokens + res2.reserved_completion_tokens,
        )

        # Provider reporting prompt tokens > proven upper bound raises AnomalousBillingError
        res3 = ctrl.precheck_and_reserve_model_call(pricing=pricing, payload=payload)
        with self.assertRaises(AnomalousBillingError):
            ctrl.reconcile_model_call(
                res3,
                actual_prompt_tokens=res3.reserved_prompt_tokens + 50,
                actual_completion_tokens=1,
                pricing=pricing,
            )

        # Unregistered model (pricing=None) fails closed
        with self.assertRaises(BudgetEstimationError) as ctx:
            ctrl.precheck_and_reserve_model_call(pricing=None, payload=payload)
        self.assertEqual(ctx.exception.code, "BUDGET_ESTIMATION_UNAVAILABLE")

    def test_crash_continuous_wall_clock_max_retries_and_retrieve_evidence_metering(self) -> None:
        # Simulate task started 15s ago before a crash, restored with timeout_sec=10.0 -> immediate TIMEOUT_EXCEEDED
        old_origin = time.time() - 15.0
        restored_timed_out = TaskBudgetController(
            max_steps=10,
            timeout_sec=10.0,
            started_epoch_sec=old_origin,
            prior_elapsed_sec=1.0,
        )
        self.assertGreaterEqual(restored_timed_out.elapsed_sec(), 14.0)
        with self.assertRaises(BudgetExceededError) as ctx:
            restored_timed_out.precheck_tool_call()
        self.assertEqual(ctx.exception.code, "TIMEOUT_EXCEEDED")

        # Persisted max_retries enforcement across checkpoint reload
        ctrl = TaskBudgetController(max_steps=10, timeout_sec=60.0, max_retries=2)
        ctrl.record_tool_error()
        self.assertTrue(ctrl.consume_retry_if_pending())  # retry 1/2
        ctrl.record_tool_error()
        ckpt = ctrl.to_checkpoint()

        # Reload after simulated crash
        reloaded = TaskBudgetController(
            max_steps=10,
            timeout_sec=60.0,
            max_retries=ckpt["max_retries"],
            started_epoch_sec=ckpt["started_epoch_sec"],
            prior_elapsed_sec=ckpt["prior_elapsed_sec"],
            steps_used=ckpt["steps_used"],
            tokens_used=ckpt["tokens_used"],
            cost_usd_used=ckpt["cost_usd_used"],
            retries_used=ckpt["retries_used"],
            failed_attempts_used=ckpt["failed_attempts_used"],
            pending_error_retry=ckpt["pending_error_retry"],
        )
        self.assertTrue(reloaded.consume_retry_if_pending())  # retry 2/2
        reloaded.record_tool_error()
        with self.assertRaises(BudgetExceededError) as ctx:
            reloaded.consume_retry_if_pending()  # retry 3/2 -> MUST fail closed!
        self.assertEqual(ctx.exception.code, "MAX_RETRIES_EXCEEDED")

        # RETRIEVE_EVIDENCE metering consumes step & enforces effective_hard_cap_bytes
        cap = reloaded.consume_retrieve_evidence_step(requested_slice_bytes=32_000)
        self.assertEqual(cap, 32_000)
        self.assertEqual(reloaded.steps_used, 1)
        self.assertEqual(reloaded.retrieve_evidence_steps_used, 1)
        with self.assertRaises(BudgetExceededError) as ctx:
            reloaded.consume_retrieve_evidence_step(requested_slice_bytes=32_001)
        self.assertEqual(ctx.exception.code, "RETRIEVE_EVIDENCE_CAP_EXCEEDED")

        # Cooperative cancellation blocks precheck before dispatch
        tok = SimpleCancellationToken()
        tok.cancel("STOP_NOW")
        with self.assertRaises(BudgetExceededError) as ctx:
            reloaded.precheck_tool_call(cancel_token=tok)
        self.assertEqual(ctx.exception.code, "TASK_CANCELLED")

    def test_batch_circuit_breaker_hard_caps(self) -> None:
        with self.assertRaises(ValueError):
            BatchCircuitBreaker(max_tasks=7, max_total_usd=0.50)
        with self.assertRaises(ValueError):
            BatchCircuitBreaker(max_tasks=6, max_total_usd=0.51)

        breaker = BatchCircuitBreaker(max_tasks=2, max_total_usd=0.10)
        breaker.check_before_task()
        breaker.reserve(0.06)
        with self.assertRaises(BatchCircuitBreakerError) as ctx:
            breaker.reserve(0.05)
        self.assertEqual(ctx.exception.code, "BATCH_PRECALL_USD_EXCEEDED")
        breaker.reconcile(0.06, 0.04)
        self.assertAlmostEqual(breaker.actual_settled_usd, 0.04, places=6)

        breaker.check_before_task()
        with self.assertRaises(BatchCircuitBreakerError) as ctx:
            breaker.check_before_task()
        self.assertEqual(ctx.exception.code, "BATCH_MAX_TASKS_EXCEEDED")


if __name__ == "__main__":
    unittest.main()
