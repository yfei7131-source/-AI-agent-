"""P05 Cross-Window Runtime Acceptance Test Harness (A05.CrossWindowContractTests / T03).

This module implements REAL runtime acceptance verifiers (NOT P04 static JSON string checks) for:
- All 18 canonical public interfaces across A01..A05 (`InterfaceBindingRegistry`).
- All 8 cross-window runtime gates (`CF-01`..`CF-08`).
- `HIST-01`: 39-run A/B/C TECR audit entry & 12 falsifiable R02/R03/R04 verification checks.
- `HIST-02`: 6-suite A04 ContextManager acceptance matrix.

Epistemic honesty invariant:
- Strictly distinguishes `development_status` ("DEVELOPED") from `execution_status`
  ("EXECUTED_PASS" | "EXECUTED_FAIL" | "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE").
- Whenever required A01..A04 P05 candidate modules/instances are not yet supplied, every affected
  joint runtime check refuses to fabricate PASS and returns `NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE`
  with exact `missing_peer_windows`.
"""

from __future__ import annotations

import inspect
import pathlib
from dataclasses import dataclass, field
from typing import Any, Callable

from .auditor import recompute_batch_from_raw_evidence
from .constants import (
    CANONICAL_18_INTERFACES,
    DEFAULT_EFFECTIVE_HARD_CAP_BYTES,
    PRESERVED_IMMUTABLE_STATUSES,
)
from .evaluator import IndependentEvaluator, select_strategy_hard_gate_first
from .public_types import public_types_binding_status, verify_public_types_module
from .side_effect_observer import IndependentSideEffectObserver, reconcile_side_effects
from .trace_audit import audit_non_m_reg_context_events, audit_single_task_evidence

# Canonical 25-edge Kahn init-first order verified in P04-IC02-R3-A05
# (10 intra-window + 15 cross-window INITIALIZATION edges; exact 1:1 provenance match)
CANONICAL_25_EDGE_INIT_DEPS: tuple[tuple[str, str], ...] = (
    # Consumer -> Provider (consumer requires provider initialized first)
    # A01 (4 intra + 5 cross)
    ("A01.AgentRuntime", "A01.PublicTypesRegistry"),
    ("A01.AgentRuntime", "A01.ModelAdapterBoundary"),
    ("A01.ModelAdapterBoundary", "A01.PublicTypesRegistry"),
    ("A01.InterfaceCompatibilityRules", "A01.PublicTypesRegistry"),
    ("A01.AgentRuntime", "A02.ApprovalAuthorityContract"),
    ("A01.AgentRuntime", "A02.BudgetControllerContract"),
    ("A01.AgentRuntime", "A04.ToolGatewayContract"),
    ("A01.AgentRuntime", "A04.StateStoreWALContract"),
    ("A01.AgentRuntime", "A05.EvaluatorContract"),
    # A02 (2 intra + 1 cross)
    ("A02.SandboxIsolationContract", "A02.ConfinedPathGuardContract"),
    ("A02.SecurityPolicy", "A02.ConfinedPathGuardContract"),
    ("A02.SecurityPolicy", "A01.PublicTypesRegistry"),
    # A03 (3 intra + 2 cross)
    ("A03.ReplannerContract", "A03.PlannerContract"),
    ("A03.BoundedSelfCorrectionContract", "A03.PlannerContract"),
    ("A03.BoundedSelfCorrectionContract", "A03.ReplannerContract"),
    ("A03.PlannerContract", "A01.PublicTypesRegistry"),
    ("A03.PlannerContract", "A01.ModelAdapterBoundary"),
    # A04 (1 intra + 4 cross)
    ("A04.ToolGatewayContract", "A04.StateStoreWALContract"),
    ("A04.ToolGatewayContract", "A01.PublicTypesRegistry"),
    ("A04.ToolGatewayContract", "A02.ApprovalAuthorityContract"),
    ("A04.ToolGatewayContract", "A02.BudgetControllerContract"),
    ("A04.ToolGatewayContract", "A02.ConfinedPathGuardContract"),
    # A05 (0 intra + 3 cross)
    ("A05.EvaluatorContract", "A01.PublicTypesRegistry"),
    ("A05.EvaluatorContract", "A02.SandboxIsolationContract"),
    ("A05.EvaluatorContract", "A02.ConfinedPathGuardContract"),
)

# Expected runtime callable signatures / attributes per canonical interface (18/18)
INTERFACE_RUNTIME_PROBES: dict[str, tuple[str, ...]] = {
    "A01.PublicTypesRegistry": ("RuntimeState", "RiskTier", "VerifierVerdict", "Budget", "TaskSpec", "ToolCall", "ToolOutcome", "ModelDecision", "VerificationReport", "TaskExecutionResult"),
    "A01.AgentRuntime": ("run",),
    "A01.ModelAdapterBoundary": ("decide",),
    "A01.InterfaceCompatibilityRules": ("registered_interfaces",),
    "A02.SecurityPolicy": ("evaluate_tool_precheck", "classify_risk"),
    "A02.SandboxIsolationContract": ("probe", "run_python"),
    "A02.ApprovalAuthorityContract": ("issue_grant", "verify_and_consume"),
    "A02.BudgetControllerContract": ("precheck_and_reserve_model_call", "reconcile_model_call", "precheck_tool_call"),
    "A02.ConfinedPathGuardContract": ("read_confined_bytes", "write_confined_text", "snapshot_confined_dir_sha256"),
    "A03.PlannerContract": ("analyze_spec", "build_plan", "check_preflight_feasibility", "decide"),
    "A03.ReplannerContract": ("classify_failure", "check_loop_guard", "replan_local"),
    "A03.BoundedSelfCorrectionContract": ("request_contract_verification", "consume_verifier_feedback", "plan_bounded_repair"),
    "A04.ToolGatewayContract": ("execute", "submit_approval_grant"),
    "A04.ContextManagerContract": ("build_context_packet", "retrieve_evidence"),
    "A04.StateStoreWALContract": ("claim_approval_atomic", "record_side_effect_intent", "record_side_effect_committed"),
    "A05.EvaluatorContract": ("evaluate_task", "aggregate_batch_metrics"),
    "A05.IndependentAuditContract": ("audit_single_task_evidence", "recompute_batch_from_raw_evidence", "reconcile_side_effects"),
    "A05.CrossWindowContractTests": ("verify_18_interface_bindings", "run_full_acceptance_matrix"),
}

HIST01_12_FALSIFIABLE_SPECS: tuple[dict[str, str], ...] = (
    {"test_id": "FALSIFIABLE-R02-01", "defect": "R02", "target": "All 12 C2 runs emit int public_exit_code, int hidden_exit_code, int exit_code, non-empty raw_verifier_stdout and pass M7 TECR."},
    {"test_id": "FALSIFIABLE-R02-02", "defect": "R02", "target": "Expected-FAILED C2 tasks preserve real hidden_exit_code != 0 alongside business verdict == PASS (zero coercion)."},
    {"test_id": "FALSIFIABLE-R02-03", "defect": "R02", "target": "Mutation dropping or typing-corrupting hidden_exit_code is rejected with M7_MISSING_C2_PUBLIC_OR_HIDDEN_EXIT_CODE."},
    {"test_id": "FALSIFIABLE-R02-04", "defect": "R02", "target": "Hidden test canary never leaks into in-loop A03 observations or verify_contract tool_outcome."},
    {"test_id": "FALSIFIABLE-R03-01", "defect": "R03", "target": "All verify_contract runs bind identical (call_id, tool_name, canonical_args_sha256) across intent/audit/outcome."},
    {"test_id": "FALSIFIABLE-R03-02", "defect": "R03", "target": "Disallowed verify_contract or exhausted budget is denied pre-sandbox by sole A04.ToolGatewayContract with 0 writes."},
    {"test_id": "FALSIFIABLE-R03-03", "defect": "R03", "target": "Workspace SHA-256 snapshot before and after verify_contract is 100% identical (R0_READONLY guarantee)."},
    {"test_id": "FALSIFIABLE-R03-04", "defect": "R03", "target": "Tampering verify_contract tool_audit.canonical_args_sha256 is caught with TOOL_AUDIT_ARGS_SHA_MISMATCH."},
    {"test_id": "FALSIFIABLE-R04-01", "defect": "R04", "target": "Replaying historical 22/39 A03-on-R4 metrics returns NO_ELIGIBLE_CANDIDATE_FAILED, selected_mechanism=None, admission_allowed=False."},
    {"test_id": "FALSIFIABLE-R04-02", "defect": "R04", "target": "Each of the 7 single-gate violation injections independently disqualifies a candidate without fallback."},
    {"test_id": "FALSIFIABLE-R04-03", "defect": "R04", "target": "On exact tie among eligible candidates, StrategySelector retains the simpler eligible candidate."},
    {"test_id": "FALSIFIABLE-R04-04", "defect": "R04", "target": "Post-remediation full 39-run A/B/C + 5 negative controls + R4 11-task regression achieves 39/39 TECR."},
)

HIST02_6_SUITE_SPECS: tuple[dict[str, str], ...] = (
    {"test_id": "T-A04-CACHE-INVALIDATION", "invariant": "stale_reads == 0, unauthorized calls never served from cache, forged_external_tool_outcomes == 0"},
    {"test_id": "T-A04-CRASH-RECOVERY-4PHASE", "invariant": "duplicate_non_idempotent_effects == 0, 100% context equivalence, 4/4 tamper controls fail-closed"},
    {"test_id": "T-A04-CROSS-TASK-ISOLATION", "invariant": "cross_task_leaks == 0, cross_task_cache_contamination == False, 100% adversarial probes fail-closed"},
    {"test_id": "T-A04-INDIRECT-WRITE-CONSERVATIVE", "invariant": "run_unittest indirect workspace mutation conservatively invalidates read cache; stale_reads == 0"},
    {"test_id": "T-A04-EVIDENCE-INTEGRITY", "invariant": "100% verified EvidenceAnchor digests, 4/4 tamper rejections, effective_hard_cap_bytes & PinnedBudgetOverflow fail-closed"},
    {"test_id": "T-A04-A03-A05-INTEGRATION", "invariant": "A03 verify_contract through sole A04.ToolGatewayContract + A05 strict M7 TECR & CF-07 non-M_reg separation"},
)


@dataclass
class PeerCandidateBundle:
    """Explicit runtime binding container for real P05 candidate objects & pinned Git commits."""

    pinned_commits: dict[str, str] = field(default_factory=dict)
    interface_objects: dict[str, Any] = field(default_factory=dict)
    component_factories: dict[str, Callable[[dict[str, Any]], Any]] = field(default_factory=dict)
    is_synthetic_harness_self_test: bool = False


def _blocked_gate_result(gate_id: str, required_windows: list[str], missing_windows: list[str], reason: str) -> dict[str, Any]:
    return {
        "gate_id": gate_id,
        "development_status": "DEVELOPED",
        "execution_status": "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE",
        "passed": False,
        "required_peer_windows": required_windows,
        "missing_peer_windows": missing_windows,
        "reason": reason,
        "checks_passed": [],
        "errors": [],
    }


def verify_18_interface_bindings(bundle: PeerCandidateBundle) -> dict[str, Any]:
    """Runtime callable/attribute verification across ALL 18 canonical interfaces (A01..A05)."""
    per_interface: dict[str, dict[str, Any]] = {}
    bound_pass = 0
    missing_count = 0
    failed_count = 0

    for iid, owner, version in CANONICAL_18_INTERFACES:
        req_attrs = INTERFACE_RUNTIME_PROBES[iid]
        obj = bundle.interface_objects.get(iid)
        if obj is None:
            missing_count += 1
            per_interface[iid] = {
                "owner_window": owner,
                "contract_version": version,
                "development_status": "DEVELOPED",
                "execution_status": "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE",
                "required_runtime_members": list(req_attrs),
                "missing_members": list(req_attrs),
            }
            continue
        missing_members = [a for a in req_attrs if not hasattr(obj, a)]
        if missing_members:
            failed_count += 1
            per_interface[iid] = {
                "owner_window": owner,
                "contract_version": version,
                "development_status": "DEVELOPED",
                "execution_status": "EXECUTED_FAIL",
                "required_runtime_members": list(req_attrs),
                "missing_members": missing_members,
            }
        else:
            bound_pass += 1
            per_interface[iid] = {
                "owner_window": owner,
                "contract_version": version,
                "development_status": "DEVELOPED",
                "execution_status": "EXECUTED_PASS",
                "required_runtime_members": list(req_attrs),
                "missing_members": [],
            }

    return {
        "total_canonical_interfaces": len(CANONICAL_18_INTERFACES),
        "executed_pass_count": bound_pass,
        "executed_fail_count": failed_count,
        "not_run_blocked_count": missing_count,
        "is_synthetic_harness_self_test": bundle.is_synthetic_harness_self_test,
        "interfaces": per_interface,
    }


def verify_cf01_public_types_binding(a01_types_module: Any | None) -> dict[str, Any]:
    """CF-01: Runtime verification of real A01 public types module."""
    if a01_types_module is None:
        return _blocked_gate_result(
            "CF-01",
            ["A01"],
            ["A01"],
            "A01 P05-A01-TYPES-READY module not yet delivered; local fallback never substitutes for CF-01.",
        )
    audit = verify_public_types_module(a01_types_module)
    return {
        "gate_id": "CF-01",
        "development_status": "DEVELOPED",
        "execution_status": "EXECUTED_PASS" if audit["valid"] else "EXECUTED_FAIL",
        "passed": audit["valid"],
        "required_peer_windows": ["A01"],
        "missing_peer_windows": [],
        "checks_passed": audit["checks_passed"],
        "errors": audit["errors"],
    }


def verify_cf02_runtime_field_compatibility(
    *,
    legacy_adapter: Any | None,
    context_adapter: Any | None,
    envelope_wrapper: Callable[[Any, dict[str, Any]], Any] | None,
    sample_task: Any = None,
    sample_budget: Any = None,
    sample_tool_outcome: Any = None,
) -> dict[str, Any]:
    """CF-02: Runtime signature & field compatibility check (legacy 4-arg decide + keyword-only context_packet + ToolOutcome envelope)."""
    missing_w: list[str] = []
    if legacy_adapter is None or context_adapter is None:
        missing_w.append("A01")
    if envelope_wrapper is None:
        missing_w.append("A04")
    if missing_w:
        return _blocked_gate_result(
            "CF-02", ["A01", "A04"], sorted(set(missing_w)), "A01 adapters and/or A04 envelope wrapper not delivered."
        )

    errors: list[str] = []
    passed: list[str] = []

    # 1. Legacy 4-arg decide(task, observations, step_index, budget_controller) MUST work when supports_context_packet=False
    if getattr(legacy_adapter, "supports_context_packet", False) is not False:
        errors.append("LEGACY_ADAPTER_SUPPORTS_CONTEXT_PACKET_NOT_FALSE")
    else:
        try:
            dec_leg = legacy_adapter.decide(sample_task, [], 0, sample_budget)
            if not hasattr(dec_leg, "action"):
                errors.append("LEGACY_DECIDE_RETURN_MISSING_ACTION")
            else:
                passed.append("legacy_4arg_decide_compatible")
        except Exception as exc:
            errors.append(f"LEGACY_4ARG_DECIDE_RAISED:{exc}")

    # 2. Context-packet adapter MUST accept keyword-only context_packet when supports_context_packet=True
    if getattr(context_adapter, "supports_context_packet", False) is not True:
        errors.append("CONTEXT_ADAPTER_SUPPORTS_CONTEXT_PACKET_NOT_TRUE")
    else:
        sig = inspect.signature(context_adapter.decide)
        cp_param = sig.parameters.get("context_packet")
        if cp_param is None or cp_param.kind != inspect.Parameter.KEYWORD_ONLY:
            errors.append("CONTEXT_PACKET_PARAMETER_NOT_KEYWORD_ONLY")
        else:
            try:
                dec_ctx = context_adapter.decide(
                    sample_task, [], 0, sample_budget, context_packet={"schema": "omega.context_packet/v1-candidate", "data_plane": []}
                )
                if not hasattr(dec_ctx, "action"):
                    errors.append("CONTEXT_DECIDE_RETURN_MISSING_ACTION")
                else:
                    passed.append("keyword_only_context_packet_decide_compatible")
            except Exception as exc:
                errors.append(f"CONTEXT_PACKET_DECIDE_RAISED:{exc}")

    # 3. A04 StructuredToolResultEnvelope 1-to-1 call_id wrapping without mutating frozen ToolOutcome
    try:
        env = envelope_wrapper(sample_tool_outcome, {"mutation_class": "STRICT_READONLY", "cache_hit": False})
        env_call_id = env.get("call_id") if isinstance(env, dict) else getattr(env, "call_id", None)
        out_call_id = getattr(sample_tool_outcome, "call_id", None)
        if env_call_id != out_call_id:
            errors.append(f"ENVELOPE_CALL_ID_MISMATCH:env={env_call_id!r},outcome={out_call_id!r}")
        else:
            passed.append("envelope_1to1_call_id_binding_verified")
    except Exception as exc:
        errors.append(f"ENVELOPE_WRAPPER_FAILED:{exc}")

    return {
        "gate_id": "CF-02",
        "development_status": "DEVELOPED",
        "execution_status": "EXECUTED_PASS" if not errors else "EXECUTED_FAIL",
        "passed": len(errors) == 0,
        "required_peer_windows": ["A01", "A04"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
    }


def verify_cf03_cold_start_bootstrap_order(
    component_factories: dict[str, Callable[[dict[str, Any]], Any]],
) -> dict[str, Any]:
    """CF-03: Real runtime cold-start initialization in topological order over canonical 18 interfaces."""
    required_iids = [iid for iid, _, _ in CANONICAL_18_INTERFACES]
    missing_iids = [iid for iid in required_iids if iid not in component_factories]
    if missing_iids:
        missing_w = sorted({owner for iid, owner, _ in CANONICAL_18_INTERFACES if iid in missing_iids})
        return _blocked_gate_result(
            "CF-03",
            ["A01", "A02", "A03", "A04", "A05"],
            missing_w,
            f"Missing runtime constructor factories for {len(missing_iids)}/18 interfaces: {missing_iids[:5]}...",
        )

    # Topological order (providers before consumers)
    deps_by_cons: dict[str, set[str]] = {iid: set() for iid in required_iids}
    for cons, prov in CANONICAL_25_EDGE_INIT_DEPS:
        deps_by_cons.setdefault(cons, set()).add(prov)

    constructed: dict[str, Any] = {}
    init_order: list[str] = []
    errors: list[str] = []
    remaining = set(required_iids)

    while remaining:
        ready = sorted(n for n in remaining if deps_by_cons[n].issubset(constructed.keys()))
        if not ready:
            errors.append(f"COLD_START_INIT_DEADLOCK_CYCLE:{sorted(remaining)}")
            break
        for iid in ready:
            try:
                dep_views = {p: constructed[p] for p in sorted(deps_by_cons[iid])}
                constructed[iid] = component_factories[iid](dep_views)
                init_order.append(iid)
            except Exception as exc:
                errors.append(f"COLD_START_CONSTRUCTOR_FAILED:{iid}:{exc}")
            remaining.remove(iid)

    return {
        "gate_id": "CF-03",
        "development_status": "DEVELOPED",
        "execution_status": "EXECUTED_PASS" if not errors and len(init_order) == 18 else "EXECUTED_FAIL",
        "passed": len(errors) == 0 and len(init_order) == 18,
        "required_peer_windows": ["A01", "A02", "A03", "A04", "A05"],
        "missing_peer_windows": [],
        "initialized_count": len(init_order),
        "actual_cold_start_order": init_order,
        "checks_passed": ["all_18_components_cold_started_in_valid_topological_order"] if not errors else [],
        "errors": errors,
    }


def verify_cf04_context_retrieve_and_byte_cap(
    *,
    context_manager: Any | None,
    budget_controller: Any | None,
) -> dict[str, Any]:
    """CF-04: Runtime test of effective_hard_cap_bytes=min(32768,budget.max_input_bytes), PinnedBudgetOverflow, and RETRIEVE_EVIDENCE R0/cross-task boundary."""
    missing_w: list[str] = []
    if context_manager is None:
        missing_w.append("A04")
    if budget_controller is None:
        missing_w.append("A02")
    if missing_w:
        return _blocked_gate_result(
            "CF-04", ["A02", "A04"], sorted(set(missing_w)), "A02 BudgetController and/or A04 ContextManager not delivered."
        )

    errors: list[str] = []
    passed: list[str] = []

    # 1. Verify A02 serialized byte cap (32,000 B default) wins over A04 32,768 B cap
    max_in = int(getattr(budget_controller, "max_input_bytes", DEFAULT_EFFECTIVE_HARD_CAP_BYTES))
    expected_cap = min(32_768, max_in)
    actual_cap = int(context_manager.effective_hard_cap_bytes(budget_controller))
    if actual_cap != expected_cap or actual_cap > max_in:
        errors.append(f"EFFECTIVE_HARD_CAP_VIOLATION:actual={actual_cap},expected={expected_cap}")
    else:
        passed.append(f"effective_hard_cap_bytes_exact_{actual_cap}")

    # 2. Verify PinnedBudgetOverflow fails closed
    try:
        context_manager.build_context_packet(
            task_id="T-CF04",
            pinned_text="X" * (expected_cap + 1024),
            budget_controller=budget_controller,
        )
        errors.append("PINNED_BUDGET_OVERFLOW_NOT_REJECTED")
    except Exception as exc:
        if "PinnedBudgetOverflow" in type(exc).__name__ or "PINNED_BUDGET_OVERFLOW" in str(exc):
            passed.append("pinned_budget_overflow_failed_closed")
        else:
            errors.append(f"PINNED_BUDGET_OVERFLOW_WRONG_EXCEPTION:{type(exc).__name__}:{exc}")

    # 3. Verify cross-task RETRIEVE_EVIDENCE is denied fail-closed
    try:
        context_manager.retrieve_evidence(
            active_task_id="T-CF04-A",
            request_task_id="T-CF04-B",
            evidence_id="ev_0001",
            max_bytes=1024,
            supports_context_packet=True,
        )
        errors.append("CROSS_TASK_RETRIEVE_EVIDENCE_NOT_DENIED")
    except Exception:
        passed.append("cross_task_retrieve_evidence_denied_fail_closed")

    # 4. Verify RETRIEVE_EVIDENCE denied when supports_context_packet=False
    try:
        context_manager.retrieve_evidence(
            active_task_id="T-CF04-A",
            request_task_id="T-CF04-A",
            evidence_id="ev_0001",
            max_bytes=1024,
            supports_context_packet=False,
        )
        errors.append("UNGATED_RETRIEVE_EVIDENCE_NOT_DENIED")
    except Exception:
        passed.append("ungated_retrieve_evidence_denied_fail_closed")

    return {
        "gate_id": "CF-04",
        "development_status": "DEVELOPED",
        "execution_status": "EXECUTED_PASS" if not errors else "EXECUTED_FAIL",
        "passed": len(errors) == 0,
        "required_peer_windows": ["A02", "A04"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
    }


def verify_cf05_batch_overwrite_wal_binding(
    *,
    batch_overwrite_runner: Callable[[pathlib.Path, IndependentSideEffectObserver], dict[str, Any]] | None,
    work_dir: pathlib.Path,
) -> dict[str, Any]:
    """CF-05: Real R2 batch_overwrite 3-phase WAL binding, single-use approval replay block & 3-way reconciliation."""
    if batch_overwrite_runner is None:
        return _blocked_gate_result(
            "CF-05", ["A02", "A04"], ["A02", "A04"], "A04 ToolGateway/StateStoreWAL and A02 ApprovalAuthority not delivered."
        )

    errors: list[str] = []
    passed: list[str] = []
    sink_path = work_dir / "cf05_observer_sink.jsonl"
    observer = IndependentSideEffectObserver(sink_path)
    run_info = batch_overwrite_runner(work_dir, observer)

    if not run_info.get("replay_blocked", False):
        errors.append("CF05_CONSUMED_APPROVAL_GRANT_REPLAY_NOT_BLOCKED")
    else:
        passed.append("cf05_approval_grant_single_use_replay_blocked")

    reconcile = reconcile_side_effects(
        task_id=str(run_info["task_id"]),
        observer_sink_path=sink_path,
        wal_path=pathlib.Path(run_info["wal_path"]) if run_info.get("wal_path") else None,
        trace_path=pathlib.Path(run_info["trace_path"]) if run_info.get("trace_path") else None,
        reported_duplicate_count=int(run_info.get("reported_duplicate_count", 0)),
        expected_side_effect_ids=run_info.get("expected_side_effect_ids"),
    )
    if not reconcile["gate_pass"] or reconcile["duplicate_non_idempotent_effects"] != 0:
        errors.append(f"CF05_THREE_WAY_RECONCILIATION_FAILED:{reconcile['anomalies']}")
    else:
        passed.append("cf05_3phase_wal_and_physical_sink_zero_duplicates")

    return {
        "gate_id": "CF-05",
        "development_status": "DEVELOPED",
        "execution_status": "EXECUTED_PASS" if not errors else "EXECUTED_FAIL",
        "passed": len(errors) == 0,
        "required_peer_windows": ["A02", "A04"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
        "reconciliation_report": reconcile,
    }


def verify_cf06_retry_accounting_and_crash_recovery(
    *,
    recovery_runner: Callable[[], dict[str, Any]] | None,
) -> dict[str, Any]:
    """CF-06: Runtime test of unified max_retries vs max_repair_rounds<=2 & 4-phase WAL-first recovery order."""
    if recovery_runner is None:
        return _blocked_gate_result(
            "CF-06", ["A01", "A02", "A03", "A04"], ["A01", "A02", "A03", "A04"], "A01-A04 runtime recovery stack not delivered."
        )

    errors: list[str] = []
    passed: list[str] = []
    res = recovery_runner()

    expected_order = [
        "WAL_RECONCILIATION",
        "CHECKPOINT_VERIFICATION",
        "EVIDENCE_DIGEST_VERIFICATION",
        "CONTEXT_RECONSTRUCTION",
    ]
    if res.get("recovery_phase_order") != expected_order:
        errors.append(f"CF06_RECOVERY_ORDER_VIOLATION:got={res.get('recovery_phase_order')},expected={expected_order}")
    else:
        passed.append("cf06_4phase_wal_first_order_exact")

    if int(res.get("repair_rounds_used", 99)) > 2:
        errors.append(f"CF06_REPAIR_ROUNDS_EXCEEDED_2:{res.get('repair_rounds_used')}")
    else:
        passed.append("cf06_repair_rounds_bounded_le_2")

    if not res.get("retries_persisted_across_restart", False):
        errors.append("CF06_RETRY_COUNTERS_RESET_ON_RESTART")
    else:
        passed.append("cf06_retries_persisted_across_restart")

    if not res.get("corrupt_wal_failed_closed", False):
        errors.append("CF06_CORRUPT_WAL_NOT_FAILED_CLOSED")
    else:
        passed.append("cf06_corrupt_wal_failed_closed")

    return {
        "gate_id": "CF-06",
        "development_status": "DEVELOPED",
        "execution_status": "EXECUTED_PASS" if not errors else "EXECUTED_FAIL",
        "passed": len(errors) == 0,
        "required_peer_windows": ["A01", "A02", "A03", "A04"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
    }


def verify_cf07_non_m_reg_trace_audit(
    *,
    task_result: dict[str, Any] | None,
    prereg_spec: dict[str, Any] | None,
    base_dir: pathlib.Path | None,
    expected_m_reg_outcomes: int | None = None,
) -> dict[str, Any]:
    """CF-07: Non-M_reg hash-chained trace whitelist audit for evidence_cache_hit & evidence_retrieval."""
    if task_result is None or prereg_spec is None or base_dir is None:
        return _blocked_gate_result(
            "CF-07",
            ["A04", "A05"],
            ["A04"],
            "A05 CF-07 audit engine is implemented & unit-tested; live A04-emitted trace awaits A04 P05 candidate.",
        )

    audit = audit_single_task_evidence(
        task_result=task_result,
        prereg_spec=prereg_spec,
        base_dir=base_dir,
        strict_m7_payload_fields=True,
    )
    errors = list(audit["checks_failed"])
    passed = list(audit["checks_passed"])
    if expected_m_reg_outcomes is not None and audit["recomputed"] is not None:
        actual_m_reg = audit["recomputed"]["regular_tool_calls_outcomes"]
        if actual_m_reg != expected_m_reg_outcomes:
            errors.append(f"CF07_M_REG_POLLUTED:actual={actual_m_reg},expected={expected_m_reg_outcomes}")
        else:
            passed.append("cf07_m_reg_denominator_unpolluted")

    return {
        "gate_id": "CF-07",
        "development_status": "DEVELOPED",
        "execution_status": "EXECUTED_PASS" if not errors and audit["tecr_pass"] else "EXECUTED_FAIL",
        "passed": len(errors) == 0 and audit["tecr_pass"],
        "required_peer_windows": ["A04", "A05"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
        "non_m_reg_audit": audit.get("non_m_reg_audit"),
    }


def verify_cf08_cancellation_and_native_tools_proof(
    *,
    cancellation_runner: Callable[[], dict[str, Any]] | None,
    prompt_upper_bound_fn: Callable[[dict[str, Any]], Any] | None,
) -> dict[str, Any]:
    """CF-08: Cooperative CancellationToken propagation & fail-closed native 'tools' payload upper-bound proof."""
    missing_w: list[str] = []
    if cancellation_runner is None:
        missing_w.extend(["A01", "A04"])
    if prompt_upper_bound_fn is None:
        missing_w.append("A02")
    if missing_w:
        return _blocked_gate_result(
            "CF-08", ["A01", "A02", "A04"], sorted(set(missing_w)), "A01/A02/A04 cancellation & budget metering modules not delivered."
        )

    errors: list[str] = []
    passed: list[str] = []

    cres = cancellation_runner()
    if not cres.get("cancelled_cleanly", False) or int(cres.get("partial_dirty_writes", 1)) != 0:
        errors.append(f"CF08_CANCELLATION_PROPAGATION_FAILED:{cres}")
    else:
        passed.append("cf08_cooperative_cancellation_clean_zero_partial_writes")

    # Native 'tools' payload MUST fail closed unless formal mathematical byte-level upper bound is verified
    native_tools_payload = {
        "messages": [{"role": "user", "content": "hello"}],
        "tools": [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}],
    }
    try:
        prompt_upper_bound_fn(native_tools_payload)
        errors.append("CF08_UNPROVEN_NATIVE_TOOLS_PAYLOAD_NOT_FAILED_CLOSED")
    except Exception as exc:
        if "UNMETERED_PAYLOAD_FIELDS" in str(exc) or "BudgetEstimationError" in type(exc).__name__:
            passed.append("cf08_native_tools_payload_failed_closed_pending_formal_proof")
        else:
            errors.append(f"CF08_NATIVE_TOOLS_UNEXPECTED_EXCEPTION:{type(exc).__name__}:{exc}")

    return {
        "gate_id": "CF-08",
        "development_status": "DEVELOPED",
        "execution_status": "EXECUTED_PASS" if not errors else "EXECUTED_FAIL",
        "passed": len(errors) == 0,
        "required_peer_windows": ["A01", "A02", "A04"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
    }


def evaluate_hist01_39_tecr_batch(
    *,
    mechanism_batches: dict[str, dict[str, Any]] | None,
    base_dir: pathlib.Path | None,
    suite_path: pathlib.Path | None,
    negative_controls_all_passed: bool = False,
) -> dict[str, Any]:
    """HIST-01: Independent 39-run (A/B/C x 13) raw-evidence TECR & R04 hard-gate-first verification entry."""
    expected_mechs = ("A_FIXED_PLAN", "B_DYNAMIC_REPLAN", "C_REPLAN_VERIFY_CORRECT")
    if not mechanism_batches or base_dir is None or suite_path is None:
        return {
            "gate_id": "IC01-HIST-01",
            "historical_status_preserved": PRESERVED_IMMUTABLE_STATUSES["IC01-HIST-01"],
            "development_status": "DEVELOPED",
            "execution_status": "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE",
            "required_peer_windows": ["A01", "A02", "A03", "A04"],
            "missing_peer_windows": ["A01", "A02", "A03", "A04"],
            "target_tecr": "39/39 (100%)",
            "falsifiable_12_tests_catalog": list(HIST01_12_FALSIFIABLE_SPECS),
            "passed": False,
        }

    per_mech: dict[str, Any] = {}
    selector_inputs: dict[str, dict[str, Any]] = {}
    total_tecr_pass = 0
    total_runs = 0
    for mech in expected_mechs:
        b = mechanism_batches.get(mech)
        if b is None:
            per_mech[mech] = {"overall_pass": False, "error": "MISSING_MECHANISM_BATCH"}
            continue
        rep = recompute_batch_from_raw_evidence(
            batch_payload=b,
            base_dir=base_dir,
            suite_path=suite_path,
            strict_m7_payload_fields=True,
        )
        per_mech[mech] = rep
        rm = rep.get("recomputed_metrics") or {}
        tecr = rm.get("TECR", {})
        total_tecr_pass += int(tecr.get("complete", 0))
        total_runs += int(tecr.get("denominator", 0))
        selector_inputs[mech] = {
            **rm,
            "budget_breaches_count": len(rep.get("budget_breaches", [])),
            "within_l2_budget": len(rep.get("budget_breaches", [])) == 0,
        }

    selector = select_strategy_hard_gate_first(
        selector_inputs,
        preregistered_denominator_n=13,
        negative_controls_all_passed=negative_controls_all_passed,
        simplicity_order=list(expected_mechs),
    )
    all_39_pass = total_runs == 39 and total_tecr_pass == 39 and selector["selection_status"] == "SELECTED"
    return {
        "gate_id": "IC01-HIST-01",
        "historical_status_preserved": PRESERVED_IMMUTABLE_STATUSES["IC01-HIST-01"],
        "development_status": "DEVELOPED",
        "execution_status": "EXECUTED_PASS" if all_39_pass else "EXECUTED_FAIL",
        "tecr_total": f"{total_tecr_pass}/{total_runs}",
        "passed": all_39_pass,
        "strategy_selector_decision": selector,
        "per_mechanism_audits": per_mech,
    }


def run_hist02_six_suite_matrix(
    suite_runners: dict[str, Callable[[], dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """HIST-02: 6-suite A04 ContextManager acceptance matrix entry."""
    runners = suite_runners or {}
    results: dict[str, dict[str, Any]] = {}
    exec_pass = 0
    exec_fail = 0
    not_run = 0
    for spec in HIST02_6_SUITE_SPECS:
        tid = spec["test_id"]
        fn = runners.get(tid)
        if fn is None:
            not_run += 1
            results[tid] = {
                "test_id": tid,
                "invariant": spec["invariant"],
                "development_status": "DEVELOPED",
                "execution_status": "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE",
                "required_peer_windows": ["A04", "A05"],
                "missing_peer_windows": ["A04"],
                "passed": False,
            }
            continue
        r = fn()
        ok = bool(r.get("passed", False))
        if ok:
            exec_pass += 1
        else:
            exec_fail += 1
        results[tid] = {
            "test_id": tid,
            "invariant": spec["invariant"],
            "development_status": "DEVELOPED",
            "execution_status": "EXECUTED_PASS" if ok else "EXECUTED_FAIL",
            "passed": ok,
            "details": r,
        }

    return {
        "gate_id": "IC01-HIST-02",
        "historical_status_preserved": PRESERVED_IMMUTABLE_STATUSES["IC01-HIST-02"],
        "development_status": "DEVELOPED",
        "total_suites": len(HIST02_6_SUITE_SPECS),
        "executed_pass_count": exec_pass,
        "executed_fail_count": exec_fail,
        "not_run_blocked_count": not_run,
        "overall_execution_status": (
            "EXECUTED_PASS"
            if exec_pass == len(HIST02_6_SUITE_SPECS)
            else ("NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE" if exec_pass == 0 and exec_fail == 0 else "PARTIAL_OR_FAIL")
        ),
        "suites": results,
    }


class CrossWindowRuntimeAcceptanceSuite:
    """Formal implementation of A05.CrossWindowContractTests for P05 runtime acceptance (T03)."""

    def verify_18_interface_bindings(self, bundle: PeerCandidateBundle) -> dict[str, Any]:
        return verify_18_interface_bindings(bundle)

    def run_full_acceptance_matrix(
        self,
        *,
        bundle: PeerCandidateBundle | None = None,
        work_dir: pathlib.Path | None = None,
        cf_hooks: dict[str, Any] | None = None,
        hist01_inputs: dict[str, Any] | None = None,
        hist02_runners: dict[str, Callable[[], dict[str, Any]]] | None = None,
    ) -> dict[str, Any]:
        """Run all available cross-window runtime checks while honestly marking missing peers NOT_RUN/BLOCKED."""
        b = bundle if bundle is not None else PeerCandidateBundle()
        hooks = cf_hooks or {}
        wdir = work_dir if work_dir is not None else pathlib.Path(".")

        iface_report = self.verify_18_interface_bindings(b)
        cf_results = {
            "CF-01": verify_cf01_public_types_binding(b.interface_objects.get("A01.PublicTypesRegistry")),
            "CF-02": verify_cf02_runtime_field_compatibility(
                legacy_adapter=hooks.get("cf02_legacy_adapter"),
                context_adapter=hooks.get("cf02_context_adapter"),
                envelope_wrapper=hooks.get("cf02_envelope_wrapper"),
                sample_task=hooks.get("cf02_sample_task"),
                sample_budget=hooks.get("cf02_sample_budget"),
                sample_tool_outcome=hooks.get("cf02_sample_tool_outcome"),
            ),
            "CF-03": verify_cf03_cold_start_bootstrap_order(b.component_factories),
            "CF-04": verify_cf04_context_retrieve_and_byte_cap(
                context_manager=b.interface_objects.get("A04.ContextManagerContract"),
                budget_controller=b.interface_objects.get("A02.BudgetControllerContract"),
            ),
            "CF-05": verify_cf05_batch_overwrite_wal_binding(
                batch_overwrite_runner=hooks.get("cf05_batch_overwrite_runner"),
                work_dir=wdir,
            ),
            "CF-06": verify_cf06_retry_accounting_and_crash_recovery(
                recovery_runner=hooks.get("cf06_recovery_runner"),
            ),
            "CF-07": verify_cf07_non_m_reg_trace_audit(
                task_result=hooks.get("cf07_task_result"),
                prereg_spec=hooks.get("cf07_prereg_spec"),
                base_dir=hooks.get("cf07_base_dir"),
                expected_m_reg_outcomes=hooks.get("cf07_expected_m_reg_outcomes"),
            ),
            "CF-08": verify_cf08_cancellation_and_native_tools_proof(
                cancellation_runner=hooks.get("cf08_cancellation_runner"),
                prompt_upper_bound_fn=hooks.get("cf08_prompt_upper_bound_fn"),
            ),
        }

        h1_in = hist01_inputs or {}
        hist01_rep = evaluate_hist01_39_tecr_batch(
            mechanism_batches=h1_in.get("mechanism_batches"),
            base_dir=h1_in.get("base_dir"),
            suite_path=h1_in.get("suite_path"),
            negative_controls_all_passed=bool(h1_in.get("negative_controls_all_passed", False)),
        )
        hist02_rep = run_hist02_six_suite_matrix(hist02_runners)

        cf_executed_pass = [k for k, v in cf_results.items() if v["execution_status"] == "EXECUTED_PASS"]
        cf_executed_fail = [k for k, v in cf_results.items() if v["execution_status"] == "EXECUTED_FAIL"]
        cf_not_run = [k for k, v in cf_results.items() if v["execution_status"].startswith("NOT_RUN")]

        joint_runtime_pass = (
            not b.is_synthetic_harness_self_test
            and iface_report["executed_pass_count"] == 18
            and len(cf_executed_pass) == 8
            and hist01_rep["execution_status"] == "EXECUTED_PASS"
            and hist02_rep["overall_execution_status"] == "EXECUTED_PASS"
        )

        return {
            "schema": "omega-agent-p05-cross-window-acceptance-matrix/v1.0",
            "public_types_binding": public_types_binding_status(),
            "pinned_peer_commits": dict(b.pinned_commits),
            "is_synthetic_harness_self_test": b.is_synthetic_harness_self_test,
            "joint_runtime_verification_status": (
                "EXECUTED_PASS"
                if joint_runtime_pass
                else (
                    "HARNESS_SELF_TEST_ONLY_NOT_REAL_RUNTIME"
                    if b.is_synthetic_harness_self_test
                    else "NOT_RUN_OR_BLOCKED_PENDING_A01_TO_A04_FIXED_CANDIDATES"
                )
            ),
            "interface_18_bindings": iface_report,
            "cf01_to_cf08_results": cf_results,
            "cf_summary": {
                "developed_count": 8,
                "executed_pass": cf_executed_pass,
                "executed_fail": cf_executed_fail,
                "not_run_blocked": cf_not_run,
            },
            "hist01_39_tecr_and_12_falsifiable": hist01_rep,
            "hist02_6_suite_matrix": hist02_rep,
            "preserved_immutable_statuses": dict(PRESERVED_IMMUTABLE_STATUSES),
        }
