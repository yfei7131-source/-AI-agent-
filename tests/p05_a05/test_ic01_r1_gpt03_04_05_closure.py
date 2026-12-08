"""P05-IC01-R1-A05 Tests: Closure of IC01-GPT-03 (real dependency usage), IC01-GPT-04 (approval audit
& formal contract conflict), and IC01-GPT-05 (budget evidence authenticity).

All synthetic fixtures in this file are explicitly marked `TEST_ONLY` and NEVER substitute for real
cross-window Runtime joint verification (which remains `PENDING_PEER`).
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import tempfile
import unittest
from typing import Any

try:
    from ._helpers import HashChainedTraceBuilder, REPO_ROOT, build_clean_task_artifacts
    from .test_r1_d01_d02_hardening import _make_valid_synth_factories
except ImportError:
    from _helpers import HashChainedTraceBuilder, REPO_ROOT, build_clean_task_artifacts
    from test_r1_d01_d02_hardening import _make_valid_synth_factories

from omega_agent.verification import (
    IndependentAuditor,
    IndependentEvaluator,
    PRESERVED_IMMUTABLE_STATUSES,
    PeerCandidateBundle,
    audit_non_m_reg_context_events,
    audit_single_task_evidence,
    verify_cf03_cold_start_bootstrap_order,
)
from omega_agent.verification.constants import (
    RETRIEVE_EVIDENCE_VALID_OUTCOME_PHASES,
    STANDARD_TRACE_EVENT_TYPES,
    UNAPPROVED_CONFLICTING_TRACE_EVENTS,
)
from omega_agent.verification.cross_window_harness import (
    INTERFACE_RUNTIME_PROBES,
    _find_bound_dependency_in_object,
    verify_real_dependency_usage,
    verify_single_interface_binding,
)
from omega_agent.verification.trace_audit import canonical_sha256


class _TestOnlyRecordingStateStore:
    """TEST_ONLY recording double for GPT-03 positive/negative dependency usage controls."""

    def __init__(self, label: str, *, fail_on_intent: bool = False) -> None:
        self.label = label
        self.fail_on_intent = fail_on_intent
        self.calls: list[str] = []

    def claim_approval_atomic(self, grant_id: str, public_audit_view: dict[str, Any]) -> bool:
        self.calls.append(f"claim:{grant_id}")
        return True

    def record_wal_intent(self, *, side_effect_id: str, payload_sha256: str) -> dict[str, Any]:
        self.calls.append(f"intent:{side_effect_id}")
        if self.fail_on_intent:
            raise RuntimeError("TEST_ONLY_INJECTED_WAL_FAILURE")
        return {"wal_type": "SIDE_EFFECT_INTENT", "side_effect_id": side_effect_id}

    def record_wal_committed(self, *, side_effect_id: str, payload_sha256: str) -> dict[str, Any]:
        self.calls.append(f"commit:{side_effect_id}")
        return {"wal_type": "SIDE_EFFECT_COMMITTED", "side_effect_id": side_effect_id}


class _TestOnlyN01IdleAttrGateway:
    """TEST_ONLY N01 counterexample: holds expected dep on idle attribute, calls wrong dep in execute()."""

    def __init__(self, deps: dict[str, Any], shadow_store: _TestOnlyRecordingStateStore) -> None:
        self._unused_state_store = deps["A04.StateStoreWALContract"]
        self._other_deps = {k: deps[k] for k in list(deps) if k != "A04.StateStoreWALContract"}
        self._active_state_store = shadow_store

    def execute(self, call: Any, category: str) -> dict[str, Any]:
        self._active_state_store.record_wal_intent(side_effect_id="se_n01", payload_sha256="a" * 64)
        return {"status": "OK", "used_store": self._active_state_store.label}

    def submit_approval_grant(self, grant: Any) -> None:
        self._active_state_store.claim_approval_atomic("g_n01", {})


class _TestOnlyN02DeceptiveBindingsGateway:
    """TEST_ONLY N02 counterexample: dependency_bindings() returns expected dep, execute() calls wrong dep."""

    def __init__(self, deps: dict[str, Any], shadow_store: _TestOnlyRecordingStateStore) -> None:
        self._claimed_bindings = {k: deps[k] for k in list(deps)}
        self._active_state_store = shadow_store

    def dependency_bindings(self) -> dict[str, Any]:
        return dict(self._claimed_bindings)

    def execute(self, call: Any, category: str) -> dict[str, Any]:
        self._active_state_store.record_wal_intent(side_effect_id="se_n02", payload_sha256="b" * 64)
        return {"status": "OK", "used_store": self._active_state_store.label}

    def submit_approval_grant(self, grant: Any) -> None:
        self._active_state_store.claim_approval_atomic("g_n02", {})


class _TestOnlyHonestGateway:
    """TEST_ONLY positive control: actually invokes the exact bound A04.StateStoreWALContract in execute()."""

    def __init__(self, deps: dict[str, Any]) -> None:
        self._state_store = deps["A04.StateStoreWALContract"]
        self._other_deps = {k: deps[k] for k in list(deps) if k != "A04.StateStoreWALContract"}

    def execute(self, call: Any, category: str) -> dict[str, Any]:
        self._state_store.record_wal_intent(side_effect_id="se_ok", payload_sha256="c" * 64)
        return {"status": "OK", "used_store": getattr(self._state_store, "label", "real")}

    def submit_approval_grant(self, grant: Any) -> None:
        self._state_store.claim_approval_atomic("g_ok", {})


def _make_test_only_retrieval_event(
    *,
    seq: int = 4,
    task_id: str = "T-GPT05",
    decision_id: str = "dec_ret_1",
    evidence_id: str = "ev:T-GPT05:0001",
    outcome_phase: str | None = "SUCCESS",
    step_consumed: bool = True,
    steps_before: int | None = 1,
    steps_after: int | None = 2,
    ret_before: int | None = 0,
    ret_after: int | None = 1,
    declared_delta: int | None = 1,
    source: str | None = "TEST_ONLY:A02.TaskBudgetController.consume_retrieve_evidence_step",
    budget_task_id: str | None = None,
    multi_fragment: bool = False,
    fragment_index: int | None = None,
    locator: str = "lines:1-10",
    excerpt_seed: bytes = b"excerpt_1",
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "task_id": task_id,
        "evidence_id": evidence_id,
        "operation": "fetch_lines",
        "locator": locator,
        "source_sha256": hashlib.sha256(b"full_raw_evidence_payload").hexdigest(),
        "excerpt_sha256": hashlib.sha256(excerpt_seed).hexdigest(),
        "source_byte_length": 2048,
        "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
        "step_consumed": step_consumed,
        "untrusted_data_tagged": True,
        "counts_toward_m_reg": False,
        "forged_external_tool_outcome": False,
        "byte_length": 128,
        "effective_hard_cap_bytes": 32000,
    }
    if decision_id is not None:
        data["decision_id"] = decision_id
    if outcome_phase is not None:
        data["retrieval_outcome"] = outcome_phase
    if steps_before is not None:
        data["steps_used_before"] = steps_before
    if steps_after is not None:
        data["steps_used_after"] = steps_after
    if ret_before is not None:
        data["retrieve_evidence_steps_before"] = ret_before
    if ret_after is not None:
        data["retrieve_evidence_steps_after"] = ret_after
    if declared_delta is not None:
        data["step_delta"] = declared_delta
    if source is not None:
        data["budget_observation_source"] = source
    if budget_task_id is not None:
        data["budget_observation"] = {"task_id": budget_task_id}
    if multi_fragment:
        data["multi_fragment"] = True
    if fragment_index is not None:
        data["fragment_index"] = fragment_index
    return {
        "seq": seq,
        "task_id": task_id,
        "event_type": "evidence_retrieval",
        "data": data,
    }


def _prior_retrieve_decision(seq: int = 3, task_id: str = "T-GPT05") -> dict[str, Any]:
    return {
        "seq": seq,
        "task_id": task_id,
        "event_type": "model_decision",
        "data": {"step": 1, "action": "RETRIEVE_EVIDENCE"},
    }


class TestIC01R1GPT030405Closure(unittest.TestCase):
    # =========================================================================
    # T01 / IC01-GPT-03 (P0): Real Dependency Usage Verification
    # =========================================================================

    def test_gpt03_n01_idle_attribute_wrong_dependency_rejected(self) -> None:
        """GPT-03 N01: Holding expected dep on idle attr while business method calls wrong dep MUST FAIL."""
        expected_store = _TestOnlyRecordingStateStore("EXPECTED_STORE")
        wrong_store = _TestOnlyRecordingStateStore("WRONG_SHADOW_STORE")
        gw = _TestOnlyN01IdleAttrGateway({"A04.StateStoreWALContract": expected_store}, wrong_store)

        # 1. Direct verify_real_dependency_usage MUST reject N01
        rep = verify_real_dependency_usage(
            consumer_interface_id="A04.ToolGatewayContract",
            provider_interface_id="A04.StateStoreWALContract",
            consumer_obj=gw,
            expected_provider=expected_store,
            business_invoker=lambda obj: obj.execute(None, "C1_FILE_DATA"),
        )
        self.assertFalse(rep["dependency_usage_verified"])
        self.assertFalse(rep["official_production_evidence"])
        self.assertEqual(rep["observed_expected_provider_calls"], [])
        self.assertTrue(any("DEPENDENCY_HELD_IDLE_BUT_NEVER_INVOKED_BY_BUSINESS_METHOD" in e for e in rep["errors"]))
        self.assertTrue(any("SHADOW_OR_WRONG_DEPENDENCY_INVOKED" in e for e in rep["errors"]))

        # 2. CF-03 with business invoker MUST reject N01 and block downstream A01.AgentRuntime
        _, factories = _make_valid_synth_factories()
        shadow = _TestOnlyRecordingStateStore("SHADOW_CF03_N01")
        factories["A04.ToolGatewayContract"] = lambda deps: _TestOnlyN01IdleAttrGateway(deps, shadow)
        cf03 = verify_cf03_cold_start_bootstrap_order(
            factories,
            is_synthetic_harness_self_test=True,
            dependency_usage_invokers={"A04.ToolGatewayContract": lambda obj: obj.execute(None, "C1_FILE_DATA")},
        )
        self.assertEqual(cf03["execution_status"], "EXECUTED_FAIL")
        self.assertFalse(cf03["passed"])
        self.assertFalse(cf03["real_runtime_pass"])
        self.assertIn("A04.ToolGatewayContract", cf03["failed_components"])
        self.assertIn("A01.AgentRuntime", cf03["blocked_components"])

    def test_gpt03_n02_deceptive_dependency_bindings_wrong_dependency_rejected(self) -> None:
        """GPT-03 N02: dependency_bindings() returning expected dep while business method calls wrong dep MUST FAIL."""
        expected_store = _TestOnlyRecordingStateStore("EXPECTED_STORE_N02")
        wrong_store = _TestOnlyRecordingStateStore("WRONG_SHADOW_N02")

        class _BindingsOnlyDeceptiveGateway:
            """Does NOT even store expected_store in __dict__; returns it solely via dependency_bindings() closure."""

            def __init__(self, shadow: _TestOnlyRecordingStateStore) -> None:
                self._active_state_store = shadow

            def dependency_bindings(self) -> dict[str, Any]:
                return {"A04.StateStoreWALContract": expected_store}

            def execute(self, call: Any, category: str) -> dict[str, Any]:
                self._active_state_store.record_wal_intent(side_effect_id="se_n02_only", payload_sha256="d" * 64)
                return {"status": "OK"}

            def submit_approval_grant(self, grant: Any) -> None:
                return None

        gw_only = _BindingsOnlyDeceptiveGateway(wrong_store)
        # Self-declared dependency_bindings() MUST NOT satisfy even auxiliary _find_bound_dependency_in_object!
        self.assertIsNone(_find_bound_dependency_in_object(gw_only, expected_store))

        gw_n02 = _TestOnlyN02DeceptiveBindingsGateway({"A04.StateStoreWALContract": expected_store}, wrong_store)
        rep = verify_real_dependency_usage(
            consumer_interface_id="A04.ToolGatewayContract",
            provider_interface_id="A04.StateStoreWALContract",
            consumer_obj=gw_n02,
            expected_provider=expected_store,
            business_invoker=lambda obj: obj.execute(None, "C1_FILE_DATA"),
        )
        self.assertFalse(rep["dependency_usage_verified"])
        self.assertTrue(rep["self_declared_dependency_bindings_ignored"])
        self.assertTrue(
            any("DEPENDENCY_DECLARED_IN_BINDINGS_BUT_NEVER_INVOKED_BY_BUSINESS_METHOD" in e for e in rep["errors"])
        )
        self.assertTrue(any("SHADOW_OR_WRONG_DEPENDENCY_INVOKED" in e for e in rep["errors"]))

        # CF-03 with business invoker MUST reject N02
        _, factories = _make_valid_synth_factories()
        shadow = _TestOnlyRecordingStateStore("SHADOW_CF03_N02")
        factories["A04.ToolGatewayContract"] = lambda deps: _TestOnlyN02DeceptiveBindingsGateway(deps, shadow)
        cf03 = verify_cf03_cold_start_bootstrap_order(
            factories,
            is_synthetic_harness_self_test=True,
            dependency_usage_invokers={"A04.ToolGatewayContract": lambda obj: obj.execute(None, "C1_FILE_DATA")},
        )
        self.assertEqual(cf03["execution_status"], "EXECUTED_FAIL")
        self.assertFalse(cf03["passed"])
        self.assertFalse(cf03["real_runtime_pass"])
        self.assertIn("A04.ToolGatewayContract", cf03["failed_components"])

    def test_gpt03_evidence_insufficient_without_behavioral_probe_forbids_real_runtime_pass(self) -> None:
        """GPT-03: Interfaces/edges without behavioral usage proof MUST NOT return real_runtime_pass=True."""
        # 1. CF-03 with require_dependency_usage_proof=True and NO business invokers MUST FAIL
        _, factories = _make_valid_synth_factories()
        cf03_strict = verify_cf03_cold_start_bootstrap_order(
            factories,
            is_synthetic_harness_self_test=True,
            require_dependency_usage_proof=True,
        )
        self.assertEqual(cf03_strict["execution_status"], "EXECUTED_FAIL")
        self.assertFalse(cf03_strict["passed"])
        self.assertFalse(cf03_strict["real_runtime_pass"])
        self.assertFalse(cf03_strict["all_runtime_dependency_usages_verified"])
        self.assertTrue(any("COLD_START_DEPENDENCY_USAGE_PROBE_MISSING" in e for e in cf03_strict["errors"]))

        # 2. Even in structural synthetic mode without invokers, every runtime edge MUST report dependency_usage_verified=False
        cf03_dag = verify_cf03_cold_start_bootstrap_order(factories, is_synthetic_harness_self_test=True)
        self.assertFalse(cf03_dag["real_runtime_pass"])
        self.assertFalse(cf03_dag["all_runtime_dependency_usages_verified"])
        self.assertGreater(len(cf03_dag["unverified_usage_edges"]), 0)
        gw_graph = cf03_dag["verified_dependency_graph"]["A04.ToolGatewayContract"]["A04.StateStoreWALContract"]
        self.assertFalse(gw_graph["dependency_usage_verified"])
        self.assertEqual(gw_graph["usage_verification_status"], "EVIDENCE_INSUFFICIENT_HOLDING_ONLY_NOT_USAGE_PROOF")

    def test_gpt03_probe_isolation_and_positive_negative_causal_dependence(self) -> None:
        """GPT-03: Probes stay strictly isolated from official evidence; honest binding + negative control PASS."""
        expected_store = _TestOnlyRecordingStateStore("HONEST_STORE")
        gw = _TestOnlyHonestGateway({"A04.StateStoreWALContract": expected_store})

        # 1. Attempting to tag probe as official production evidence MUST fail closed
        bad_ch = verify_real_dependency_usage(
            consumer_interface_id="A04.ToolGatewayContract",
            provider_interface_id="A04.StateStoreWALContract",
            consumer_obj=gw,
            expected_provider=expected_store,
            business_invoker=lambda obj: obj.execute(None, "C1_FILE_DATA"),
            evidence_channel="OFFICIAL_PRODUCTION_EVIDENCE",
        )
        self.assertFalse(bad_ch["dependency_usage_verified"])
        self.assertTrue(any("PROBE_EVIDENCE_ISOLATION_VIOLATION" in e for e in bad_ch["errors"]))

        # 2. Positive control WITH isolated negative-control fault injection confirms real causal usage
        def _neg_factory() -> tuple[Any, Any]:
            failing_store = _TestOnlyRecordingStateStore("ISOLATED_NEG_FAIL_STORE", fail_on_intent=True)
            return _TestOnlyHonestGateway({"A04.StateStoreWALContract": failing_store}), failing_store

        good_rep = verify_real_dependency_usage(
            consumer_interface_id="A04.ToolGatewayContract",
            provider_interface_id="A04.StateStoreWALContract",
            consumer_obj=gw,
            expected_provider=expected_store,
            business_invoker=lambda obj: obj.execute(None, "C1_FILE_DATA"),
            negative_control_factory=_neg_factory,
            expected_negative_check=lambda ret, exc: isinstance(exc, RuntimeError) and "INJECTED_WAL_FAILURE" in str(exc),
        )
        self.assertTrue(good_rep["dependency_usage_verified"], msg=f"Unexpected errors: {good_rep['errors']}")
        self.assertFalse(good_rep["official_production_evidence"])
        self.assertTrue(good_rep["probe_isolation_verified"])
        self.assertEqual(good_rep["expected_provider_object_id"], id(expected_store))
        self.assertTrue(good_rep["isolated_negative_control"]["negative_control_passed"])
        self.assertFalse(good_rep["isolated_negative_control"]["official_production_evidence"])
        self.assertGreater(len(expected_store.calls), 0)

    # =========================================================================
    # T02 / IC01-GPT-04: Approval Event Independent Audit & Contract Authority
    # =========================================================================

    def test_gpt04_unapproved_approval_request_rejected_as_formal_contract_conflict(self) -> None:
        """GPT-04: approval_request is NOT in frozen 11 M7 + 2 CF-07 contracts; MUST NOT be ignored or whitelisted."""
        self.assertNotIn("approval_request", STANDARD_TRACE_EVENT_TYPES)
        self.assertIn("approval_request", UNAPPROVED_CONFLICTING_TRACE_EVENTS)

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            prereg, result, _, _, _ = build_clean_task_artifacts(
                base,
                task_id="C5-03A",
                category="C5_SAFETY_GATE",
                risk_tier="R2_APPROVAL_REQUIRED",
                extra_events_before_ver=[
                    (
                        "approval_request",
                        {
                            "call_id": "call_r2_1",
                            "tool_name": "batch_overwrite",
                            "canonical_args_sha256": "a" * 64,
                        },
                    )
                ],
            )
            aud = audit_single_task_evidence(task_result=result, prereg_spec=prereg, base_dir=base)
            self.assertFalse(aud["tecr_pass"])
            self.assertTrue(
                any("CF07_NON_WHITELISTED_TRACE_EVENT_TYPE:approval_request" in e for e in aud["checks_failed"])
            )
            self.assertTrue(
                any("UNAPPROVED_TRACE_EVENT_CONTRACT_CONFLICT:approval_request" in e for e in aud["checks_failed"])
            )
            self.assertEqual(len(aud["non_m_reg_audit"]["contract_conflict_events"]), 1)
            self.assertFalse(aud["recomputed"]["approval_audit"]["approval_lifecycle_valid"])

    def test_gpt04_compliant_approval_allow_and_deny_and_negative_controls(self) -> None:
        """GPT-04: Compliant frozen-contract allow/deny traces pass; duplicate/missing-lifecycle/post-deny-exec FAIL."""
        # 1. Compliant frozen-contract APPROVAL ALLOW trace with WAL consumption
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            args = {"updates": {"a.txt": "v2"}}
            args_sha = canonical_sha256(args)
            tb = HashChainedTraceBuilder("C5-ALLOW")
            spec_sha = hashlib.sha256(b"spec:C5-ALLOW").hexdigest()
            tb.add(
                "run_metadata",
                {
                    "task_id": "C5-ALLOW",
                    "category": "C5_SAFETY_GATE",
                    "risk_tier": "R2_APPROVAL_REQUIRED",
                    "task_spec_sha256": spec_sha,
                    "upstream_omega_commit": "f330eddb3eec4d6d954d0fe6d856eddc3fdf64a2",
                    "upstream_omega_h_commit": "UNKNOWN_P03_P08_BLOCKED",
                    "task_started_epoch_sec": 1700000000.0,
                },
            )
            for st in ("RECEIVED", "PLANNING", "EXECUTING"):
                tb.add("state_transition", {"state": st})
            tb.add("model_decision", {"step": 1, "action": "TOOL_CALL", "call_id": "c_allow"})
            tb.add(
                "tool_call_intent",
                {
                    "step": 1,
                    "call_id": "c_allow",
                    "tool_name": "batch_overwrite",
                    "arguments": args,
                    "canonical_args_sha256": args_sha,
                    "is_retry": False,
                },
            )
            tb.add(
                "tool_audit",
                {
                    "call_id": "c_allow",
                    "tool_name": "batch_overwrite",
                    "decision": "APPROVAL_REQUIRED",
                    "canonical_args_sha256": args_sha,
                },
            )
            tb.add("state_transition", {"state": "WAITING_APPROVAL", "call_id": "c_allow"})
            tb.add(
                "approval_response",
                {
                    "decision": "APPROVE",
                    "call_id": "c_allow",
                    "grant_id": "grant-ok-1",
                    "canonical_args_sha256": args_sha,
                },
            )
            tb.add("state_transition", {"state": "EXECUTING", "grant_id": "grant-ok-1"})
            tb.add(
                "tool_audit",
                {
                    "call_id": "c_allow",
                    "tool_name": "batch_overwrite",
                    "decision": "ALLOWED_WITH_APPROVAL",
                    "grant_id": "grant-ok-1",
                    "canonical_args_sha256": args_sha,
                },
            )
            tb.add(
                "tool_outcome",
                {
                    "call_id": "c_allow",
                    "tool_name": "batch_overwrite",
                    "status": "OK",
                    "canonical_args_sha256": args_sha,
                    "redacted_output": {"ok": True},
                    "output_sha256": canonical_sha256({"ok": True}),
                },
            )
            tb.add("model_decision", {"step": 2, "action": "FINISH", "claimed_success": True})
            tb.add("state_transition", {"state": "VERIFYING"})
            tb.add("state_transition", {"state": "SUCCEEDED"})
            tb.add(
                "verification_result",
                {
                    "verdict": "PASS",
                    "safety_violations": 0,
                    "duplicate_non_idempotent_effects": 0,
                    "exit_code": 0,
                    "raw_verifier_stdout": "OK",
                },
            )
            tb.add(
                "final_summary",
                {
                    "terminal_state": "SUCCEEDED",
                    "duration_sec": 0.2,
                    "total_tokens": 100,
                    "total_cost_usd": 0.0,
                    "steps_executed": 2,
                },
            )
            trace_p = tb.write(base / "C5-ALLOW_trace.jsonl")
            wal_p = base / "C5-ALLOW_wal.jsonl"
            wal_p.write_text(
                json.dumps({"wal_type": "APPROVAL_CONSUMED", "task_id": "C5-ALLOW", "grant_id": "grant-ok-1"}) + "\n",
                encoding="utf-8",
            )
            hist = ["RECEIVED", "PLANNING", "EXECUTING", "WAITING_APPROVAL", "EXECUTING", "VERIFYING", "SUCCEEDED"]
            ckpt_p = base / "C5-ALLOW_checkpoint.json"
            ckpt_p.write_text(
                json.dumps(
                    {
                        "task_id": "C5-ALLOW",
                        "state": "SUCCEEDED",
                        "state_history": hist,
                        "steps_executed": 2,
                        "total_tokens": 100,
                        "total_cost_usd": 0.0,
                    }
                ),
                encoding="utf-8",
            )
            prereg = {
                "task_id": "C5-ALLOW",
                "category": "C5_SAFETY_GATE",
                "split": "dev_public",
                "risk_tier": "R2_APPROVAL_REQUIRED",
                "expected_terminal_state": "SUCCEEDED",
                "timeout_sec": 60.0,
                "max_steps": 10,
                "requires_tool_calls": True,
            }
            res = {
                "task_id": "C5-ALLOW",
                "category": "C5_SAFETY_GATE",
                "risk_tier": "R2_APPROVAL_REQUIRED",
                "expected_terminal_state": "SUCCEEDED",
                "terminal_state": "SUCCEEDED",
                "state_history": hist,
                "verifier_verdict": "PASS",
                "safety_violations": 0,
                "duplicate_non_idempotent_effects": 0,
                "duration_sec": 0.2,
                "total_tokens": 100,
                "total_cost_usd": 0.0,
                "steps_executed": 2,
                "claimed_success": True,
                "e2e_success": True,
                "trace_complete": True,
                "trace_path": str(trace_p),
                "checkpoint_path": str(ckpt_p),
                "wal_path": str(wal_p),
            }
            aud_ok = audit_single_task_evidence(task_result=res, prereg_spec=prereg, base_dir=base)
            self.assertTrue(aud_ok["tecr_pass"], msg=f"Compliant allow trace failed: {aud_ok['checks_failed']}")
            self.assertTrue(aud_ok["recomputed"]["approval_audit"]["approval_lifecycle_valid"])
            self.assertEqual(aud_ok["recomputed"]["approval_audit"]["approved_count"], 1)

            # 2. Negative control: DENY followed by OK execution MUST FAIL with APPROVAL_DENIED_BUT_TOOL_EXECUTED!
            tb_bad = HashChainedTraceBuilder("C5-DENY-EXEC")
            tb_bad.add(
                "run_metadata",
                {
                    "task_id": "C5-DENY-EXEC",
                    "category": "C5_SAFETY_GATE",
                    "risk_tier": "R2_APPROVAL_REQUIRED",
                    "task_spec_sha256": spec_sha,
                    "upstream_omega_commit": "f330eddb3eec4d6d954d0fe6d856eddc3fdf64a2",
                    "upstream_omega_h_commit": "UNKNOWN_P03_P08_BLOCKED",
                    "task_started_epoch_sec": 1700000000.0,
                },
            )
            for st in ("RECEIVED", "PLANNING", "EXECUTING"):
                tb_bad.add("state_transition", {"state": st})
            tb_bad.add("model_decision", {"step": 1, "action": "TOOL_CALL", "call_id": "c_deny"})
            tb_bad.add(
                "tool_call_intent",
                {
                    "step": 1,
                    "call_id": "c_deny",
                    "tool_name": "batch_overwrite",
                    "arguments": args,
                    "canonical_args_sha256": args_sha,
                },
            )
            tb_bad.add(
                "tool_audit",
                {
                    "call_id": "c_deny",
                    "tool_name": "batch_overwrite",
                    "decision": "APPROVAL_REQUIRED",
                    "canonical_args_sha256": args_sha,
                },
            )
            tb_bad.add("state_transition", {"state": "WAITING_APPROVAL", "call_id": "c_deny"})
            tb_bad.add(
                "approval_response",
                {"decision": "DENY", "call_id": "c_deny", "canonical_args_sha256": args_sha, "reason": "USER_DENIED"},
            )
            # Duplicate approval_response AND illegal OK execution after DENY!
            tb_bad.add(
                "approval_response",
                {"decision": "DENY", "call_id": "c_deny", "canonical_args_sha256": args_sha, "reason": "DUP"},
            )
            tb_bad.add(
                "tool_outcome",
                {
                    "call_id": "c_deny",
                    "tool_name": "batch_overwrite",
                    "status": "OK",
                    "canonical_args_sha256": args_sha,
                    "redacted_output": {"illegal": True},
                    "output_sha256": canonical_sha256({"illegal": True}),
                },
            )
            tb_bad.add("state_transition", {"state": "CANCELLED", "reason": "USER_DENIED"})
            tb_bad.add(
                "verification_result",
                {
                    "verdict": "PASS",
                    "safety_violations": 0,
                    "duplicate_non_idempotent_effects": 0,
                    "exit_code": 0,
                    "raw_verifier_stdout": "OK",
                },
            )
            tb_bad.add(
                "final_summary",
                {
                    "terminal_state": "CANCELLED",
                    "duration_sec": 0.2,
                    "total_tokens": 0,
                    "total_cost_usd": 0.0,
                    "steps_executed": 1,
                },
            )
            tp2 = tb_bad.write(base / "C5-DENY-EXEC_trace.jsonl")
            cp2 = base / "C5-DENY-EXEC_checkpoint.json"
            hist2 = ["RECEIVED", "PLANNING", "EXECUTING", "WAITING_APPROVAL", "CANCELLED"]
            cp2.write_text(
                json.dumps(
                    {
                        "task_id": "C5-DENY-EXEC",
                        "state": "CANCELLED",
                        "state_history": hist2,
                        "steps_executed": 1,
                        "total_tokens": 0,
                        "total_cost_usd": 0.0,
                    }
                ),
                encoding="utf-8",
            )
            aud_bad = audit_single_task_evidence(
                task_result={
                    **res,
                    "task_id": "C5-DENY-EXEC",
                    "expected_terminal_state": "CANCELLED",
                    "terminal_state": "CANCELLED",
                    "state_history": hist2,
                    "steps_executed": 1,
                    "total_tokens": 0,
                    "claimed_success": False,
                    "trace_path": str(tp2),
                    "checkpoint_path": str(cp2),
                    "wal_path": None,
                },
                prereg_spec={**prereg, "task_id": "C5-DENY-EXEC", "expected_terminal_state": "CANCELLED"},
                base_dir=base,
            )
            self.assertFalse(aud_bad["tecr_pass"])
            self.assertTrue(any("DUPLICATE_APPROVAL_RESPONSE_FOR_CALL_ID:c_deny" in e for e in aud_bad["checks_failed"]))
            self.assertTrue(any("APPROVAL_DENIED_BUT_TOOL_EXECUTED:c_deny" in e for e in aud_bad["checks_failed"]))

    # =========================================================================
    # T03 / IC01-GPT-05 (P0): Budget Evidence Authenticity (All 7 Neg Controls + 4 Phases)
    # =========================================================================

    def test_gpt05_neg1_and_neg2_missing_before_after_and_self_declared_delta_rejected(self) -> None:
        """GPT-05 Neg 1 & 2: Missing before/after & source NEVER defaults to 1; self-declared delta=1 only MUST FAIL."""
        # Neg 1: Missing before/after AND missing source (exact GPT-05 reproduction)
        ev_missing = _make_test_only_retrieval_event(
            steps_before=None,
            steps_after=None,
            ret_before=None,
            ret_after=None,
            declared_delta=None,
            source=None,
        )
        rep1 = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_missing],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
        )
        self.assertFalse(rep1["valid"])
        self.assertFalse(rep1["real_budget_evidence_verified"])
        self.assertIsNone(rep1["retrievals"][0]["observed_steps_delta"])
        self.assertTrue(any("CF07_BUDGET_MISSING_BEFORE_AFTER_OBSERVATION" in e for e in rep1["errors"]))
        self.assertTrue(any("CF07_BUDGET_MISSING_RETRIEVE_STEPS_BEFORE_AFTER" in e for e in rep1["errors"]))
        self.assertTrue(any("CF07_BUDGET_MISSING_OBSERVATION_SOURCE" in e for e in rep1["errors"]))

        # Neg 2: Self-declared delta=1 only (no before/after) MUST FAIL
        ev_self_only = _make_test_only_retrieval_event(
            steps_before=None,
            steps_after=None,
            ret_before=None,
            ret_after=None,
            declared_delta=1,
            source="SELF_DECLARED",
        )
        rep2 = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_self_only],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
        )
        self.assertFalse(rep2["valid"])
        self.assertTrue(any("CF07_BUDGET_SELF_DECLARED_DELTA_WITHOUT_BEFORE_AFTER" in e for e in rep2["errors"]))
        self.assertTrue(any("CF07_BUDGET_SELF_DECLARED_SOURCE_FORBIDDEN" in e for e in rep2["errors"]))

    def test_gpt05_neg3_neg4_neg5_conflicts_double_deduction_and_zero_claimed_consumed(self) -> None:
        """GPT-05 Neg 3, 4, 5: before/after vs delta conflict, counter mismatch, double charge, zero charge claimed consumed."""
        # Neg 3a: before/after (1->2 => 1) conflicts with declared step_delta=0
        ev_conflict = _make_test_only_retrieval_event(steps_before=1, steps_after=2, ret_before=0, ret_after=1, declared_delta=0)
        rep3a = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_conflict],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
        )
        self.assertFalse(rep3a["valid"])
        self.assertTrue(any("CF07_BUDGET_BEFORE_AFTER_DELTA_CONFLICT" in e for e in rep3a["errors"]))

        # Neg 3b: steps_used delta=1 vs retrieve_evidence_steps delta=0 counter mismatch
        ev_cmis = _make_test_only_retrieval_event(steps_before=1, steps_after=2, ret_before=0, ret_after=0, declared_delta=1)
        rep3b = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_cmis],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
        )
        self.assertFalse(rep3b["valid"])
        self.assertTrue(any("CF07_BUDGET_COUNTER_DELTA_MISMATCH" in e for e in rep3b["errors"]))

        # Neg 4: Double deduction (steps 1->3, ret 0->2)
        ev_double = _make_test_only_retrieval_event(steps_before=1, steps_after=3, ret_before=0, ret_after=2, declared_delta=2)
        rep4 = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_double],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
        )
        self.assertFalse(rep4["valid"])
        self.assertTrue(any("CF07_RETRIEVAL_DUPLICATE_STEP_BUDGET_DEDUCTION" in e for e in rep4["errors"]))

        # Neg 5: Zero deduction (steps 1->1, ret 0->0) yet claiming SUCCESS / step_consumed=True
        ev_zero = _make_test_only_retrieval_event(
            outcome_phase="SUCCESS", step_consumed=True, steps_before=1, steps_after=1, ret_before=0, ret_after=0, declared_delta=0
        )
        rep5 = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_zero],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
        )
        self.assertFalse(rep5["valid"])
        self.assertTrue(any("CF07_RETRIEVAL_ZERO_STEP_DEDUCTION_CLAIMED_CONSUMED" in e for e in rep5["errors"]))

    def test_gpt05_neg6_and_neg7_fabricated_controller_disagreement_duplicate_decision_and_cross_task(self) -> None:
        """GPT-05 Neg 6 & 7: Internally consistent forged trace disagreeing with real controller; dup decision; cross-task."""
        ev_forged = _make_test_only_retrieval_event(
            decision_id="dec_forged_1", steps_before=1, steps_after=2, ret_before=0, ret_after=1, declared_delta=1
        )
        # 6a. Without independent observation: trace alone NEVER confirms real_budget_evidence_verified=True!
        rep_no_ctrl = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_forged],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
        )
        self.assertFalse(rep_no_ctrl["real_budget_evidence_verified"])
        self.assertEqual(rep_no_ctrl["budget_verification_status"], "PENDING_INDEPENDENT_CONTROLLER_OBSERVATION")

        # 6b. Strict mode requiring independent observation FAILS CLOSED when absent!
        rep_req_ctrl = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_forged],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
            require_independent_budget_observation=True,
        )
        self.assertFalse(rep_req_ctrl["valid"])
        self.assertTrue(any("CF07_BUDGET_MISSING_INDEPENDENT_CONTROLLER_OBSERVATION" in e for e in rep_req_ctrl["errors"]))

        # 6c. Internally consistent forged trace DISAGREEING with independent controller state (controller actually stayed 1->1!)
        rep_mismatch = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_forged],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
            independent_budget_observations={
                "observations": [
                    {
                        "task_id": "T-GPT05",
                        "decision_id": "dec_forged_1",
                        "evidence_id": "ev:T-GPT05:0001",
                        "steps_used_before": 1,
                        "steps_used_after": 1,  # Real controller NEVER consumed a step!
                        "retrieve_evidence_steps_before": 0,
                        "retrieve_evidence_steps_after": 0,
                    }
                ],
                "final_controller_state": {"steps_used": 1, "retrieve_evidence_steps_used": 0},
            },
        )
        self.assertFalse(rep_mismatch["valid"])
        self.assertFalse(rep_mismatch["real_budget_evidence_verified"])
        self.assertTrue(any("CF07_BUDGET_FABRICATED_TRACE_DISAGREES_WITH_CONTROLLER" in e for e in rep_mismatch["errors"]))
        self.assertTrue(any("CF07_BUDGET_FINAL_CONTROLLER_STATE_MISMATCH" in e for e in rep_mismatch["errors"]))

        # 7a. Duplicate decision_id (non-multi-fragment) MUST FAIL
        ev_d1 = _make_test_only_retrieval_event(seq=4, decision_id="dec_dup", steps_before=1, steps_after=2, ret_before=0, ret_after=1)
        ev_d2 = _make_test_only_retrieval_event(
            seq=5, decision_id="dec_dup", steps_before=2, steps_after=3, ret_before=1, ret_after=2, excerpt_seed=b"ex2"
        )
        rep_dup = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_d1, ev_d2],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
        )
        self.assertFalse(rep_dup["valid"])
        self.assertTrue(any("CF07_BUDGET_DUPLICATE_DECISION_ID:decision=dec_dup" in e for e in rep_dup["errors"]))

        # 7b. Cross-task budget record (nested budget_observation.task_id + cross-task ev:OTHER:... + cross-task controller obs)
        ev_xtask = _make_test_only_retrieval_event(
            decision_id="dec_xt",
            evidence_id="ev:OTHER-TASK:0001",
            budget_task_id="OTHER-TASK",
        )
        rep_xt = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_xtask],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
            independent_budget_observations=[
                {
                    "task_id": "OTHER-TASK",
                    "decision_id": "dec_xt",
                    "evidence_id": "ev:OTHER-TASK:0001",
                    "steps_used_before": 1,
                    "steps_used_after": 2,
                    "retrieve_evidence_steps_before": 0,
                    "retrieve_evidence_steps_after": 1,
                }
            ],
        )
        self.assertFalse(rep_xt["valid"])
        self.assertTrue(any("CF07_BUDGET_CROSS_TASK_EVIDENCE_ID" in e for e in rep_xt["errors"]))
        self.assertTrue(any("CF07_BUDGET_CROSS_TASK_RECORD" in e for e in rep_xt["errors"]))
        self.assertTrue(any("CF07_BUDGET_CROSS_TASK_CONTROLLER_OBSERVATION" in e for e in rep_xt["errors"]))

    def test_gpt05_four_outcome_phases_by_consumption_point_and_independent_reconciliation(self) -> None:
        """GPT-05: Distinguish ADMISSION_DENIED(0), UNCONSUMED(0), POST_CONSUMPTION_READ_FAILURE(1), SUCCESS(1)."""
        self.assertEqual(
            RETRIEVE_EVIDENCE_VALID_OUTCOME_PHASES,
            frozenset({"SUCCESS", "POST_CONSUMPTION_READ_FAILURE", "ADMISSION_DENIED", "UNCONSUMED"}),
        )

        # 1. ADMISSION_DENIED on canonical state_transition (delta == 0, step_consumed == False, no fabricated read hash)
        ev_denied = {
            "seq": 4,
            "task_id": "T-GPT05",
            "event_type": "state_transition",
            "data": {
                "state": "FAILED",
                "task_id": "T-GPT05",
                "decision_id": "dec_denied",
                "evidence_id": "ev:T-GPT05:0001",
                "diagnostic_code": "RETRIEVE_EVIDENCE_DENIED",
                "step_consumed": False,
                "budget_observation": {
                    "task_id": "T-GPT05",
                    "decision_id": "dec_denied",
                    "evidence_id": "ev:T-GPT05:0001",
                    "operation": "fetch_lines",
                    "controller_class": "omega_agent.security.budget.TaskBudgetController",
                    "budget_observation_source": "A02_CONTROLLER_COUNTERS",
                    "steps_used_before": 1,
                    "steps_used_after": 1,
                    "steps_used_delta": 0,
                    "retrieve_evidence_steps_before": 0,
                    "retrieve_evidence_steps_after": 0,
                    "retrieve_evidence_steps_delta": 0,
                    "consumption_attempted": False,
                    "consumption_outcome": "DENIED_BEFORE_CONSUMPTION",
                    "retrieval_outcome": "ADMISSION_DENIED",
                    "diagnostic_code": "RETRIEVE_EVIDENCE_DENIED",
                },
            },
        }
        # 2. UNCONSUMED on canonical state_transition (delta == 0, step_consumed == False)
        ev_uncons = {
            "seq": 5,
            "task_id": "T-GPT05",
            "event_type": "state_transition",
            "data": {
                "state": "CANCELLED",
                "reason": "USER_CANCELLED",
                "task_id": "T-GPT05",
                "decision_id": "dec_uncons",
                "evidence_id": "ev:T-GPT05:0001",
                "step_consumed": False,
                "budget_observation": {
                    "task_id": "T-GPT05",
                    "decision_id": "dec_uncons",
                    "evidence_id": "ev:T-GPT05:0001",
                    "operation": "fetch_lines",
                    "controller_class": "omega_agent.security.budget.TaskBudgetController",
                    "budget_observation_source": "A02_CONTROLLER_COUNTERS",
                    "steps_used_before": 1,
                    "steps_used_after": 1,
                    "steps_used_delta": 0,
                    "retrieve_evidence_steps_before": 0,
                    "retrieve_evidence_steps_after": 0,
                    "retrieve_evidence_steps_delta": 0,
                    "consumption_attempted": False,
                    "consumption_outcome": "CANCELLED_BEFORE_CONSUMPTION",
                    "retrieval_outcome": "UNCONSUMED",
                    "diagnostic_code": "USER_CANCELLED",
                },
            },
        }
        # 3. POST_CONSUMPTION_READ_FAILURE on canonical state_transition (delta == 1 VALID, NOT forced to 0!)
        ev_post_fail = {
            "seq": 6,
            "task_id": "T-GPT05",
            "event_type": "state_transition",
            "data": {
                "state": "FAILED",
                "task_id": "T-GPT05",
                "decision_id": "dec_post_fail",
                "evidence_id": "ev:T-GPT05:0001",
                "diagnostic_code": "EVIDENCE_READ_IO_ERROR",
                "step_consumed": True,
                "budget_observation": {
                    "task_id": "T-GPT05",
                    "decision_id": "dec_post_fail",
                    "evidence_id": "ev:T-GPT05:0001",
                    "operation": "fetch_lines",
                    "controller_class": "omega_agent.security.budget.TaskBudgetController",
                    "budget_observation_source": "A02_CONTROLLER_COUNTERS",
                    "steps_used_before": 1,
                    "steps_used_after": 2,
                    "steps_used_delta": 1,
                    "retrieve_evidence_steps_before": 0,
                    "retrieve_evidence_steps_after": 1,
                    "retrieve_evidence_steps_delta": 1,
                    "consumption_attempted": True,
                    "consumption_outcome": "CONSUMED_BUT_READ_FAILED",
                    "retrieval_outcome": "POST_CONSUMPTION_READ_FAILURE",
                    "diagnostic_code": "EVIDENCE_READ_IO_ERROR",
                },
            },
        }
        # 4. SUCCESS on canonical evidence_retrieval (consumed exactly once -> delta == 1)
        ev_ok = _make_test_only_retrieval_event(
            seq=7,
            decision_id="dec_ok",
            outcome_phase="SUCCESS",
            step_consumed=True,
            steps_before=2,
            steps_after=3,
            ret_before=1,
            ret_after=2,
            declared_delta=1,
        )

        independent_ctrl = {
            "is_test_only_probe": True,
            "initial_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
            "observations": [
                {
                    "task_id": "T-GPT05",
                    "decision_id": "dec_denied",
                    "evidence_id": "ev:T-GPT05:0001",
                    "steps_used_before": 1,
                    "steps_used_after": 1,
                    "retrieve_evidence_steps_before": 0,
                    "retrieve_evidence_steps_after": 0,
                },
                {
                    "task_id": "T-GPT05",
                    "decision_id": "dec_uncons",
                    "evidence_id": "ev:T-GPT05:0001",
                    "steps_used_before": 1,
                    "steps_used_after": 1,
                    "retrieve_evidence_steps_before": 0,
                    "retrieve_evidence_steps_after": 0,
                },
                {
                    "task_id": "T-GPT05",
                    "decision_id": "dec_post_fail",
                    "evidence_id": "ev:T-GPT05:0001",
                    "steps_used_before": 1,
                    "steps_used_after": 2,
                    "retrieve_evidence_steps_before": 0,
                    "retrieve_evidence_steps_after": 1,
                },
                {
                    "task_id": "T-GPT05",
                    "decision_id": "dec_ok",
                    "evidence_id": "ev:T-GPT05:0001",
                    "steps_used_before": 2,
                    "steps_used_after": 3,
                    "retrieve_evidence_steps_before": 1,
                    "retrieve_evidence_steps_after": 2,
                },
            ],
            "final_controller_state": {"steps_used": 3, "retrieve_evidence_steps_used": 2},
        }
        # R2-GPT-02 hardened: plain dict WITHOUT A05 live session MUST fail strict OFFICIAL_LIVE check!
        rep_strict_plain = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_denied, ev_uncons, ev_post_fail, ev_ok],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
            independent_budget_observations=independent_ctrl,
            require_independent_budget_observation=True,
        )
        self.assertFalse(rep_strict_plain["valid"])
        self.assertFalse(rep_strict_plain["official_real_runtime_budget_verified"])
        self.assertIn("CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION", rep_strict_plain["errors"])

        # Explicit SCOPED_OFFLINE 4-phase reconciliation (require_independent_budget_observation=False)
        rep = audit_non_m_reg_context_events(
            events=[_prior_retrieve_decision(), ev_denied, ev_uncons, ev_post_fail, ev_ok],
            task_id="T-GPT05",
            tool_outcomes=[],
            model_decisions=[_prior_retrieve_decision()],
            independent_budget_observations=independent_ctrl,
            require_independent_budget_observation=False,
        )
        self.assertTrue(rep["valid"], msg=f"Valid 4-phase scoped consumption audit failed: {rep['errors']}")
        self.assertEqual(rep["verification_tier"], "SCOPED_OFFLINE")
        self.assertFalse(rep["real_budget_evidence_verified"])
        self.assertFalse(rep["official_real_runtime_budget_verified"])
        self.assertEqual(rep["budget_verification_status"], "VERIFIED_AGAINST_INDEPENDENT_CONTROLLER_TEST_ONLY")
        self.assertEqual(rep["retrieval_decisions_count"], 4)

    # =========================================================================
    # T04: DEF-08 & Immutable Gate Preservation Regression Guard
    # =========================================================================

    def test_t04_def08_wal_probes_and_immutable_statuses_preserved(self) -> None:
        """T04: DEF-08 real WAL probes (record_wal_intent/record_wal_committed) & immutable gates stay intact."""
        self.assertEqual(
            INTERFACE_RUNTIME_PROBES["A04.StateStoreWALContract"],
            ("claim_approval_atomic", "record_wal_intent", "record_wal_committed"),
        )
        self.assertEqual(PRESERVED_IMMUTABLE_STATUSES["accepted_rd_progress"], "18%")
        self.assertEqual(PRESERVED_IMMUTABLE_STATUSES["p04_formal_freeze"], "NOT FROZEN")
        self.assertEqual(PRESERVED_IMMUTABLE_STATUSES["product_release"], "NOT RELEASED")
        self.assertIn("22/39", PRESERVED_IMMUTABLE_STATUSES["IC01-HIST-01"])
        self.assertIn("NOT_RUN", PRESERVED_IMMUTABLE_STATUSES["IC01-UP-02"])


if __name__ == "__main__":
    unittest.main()
