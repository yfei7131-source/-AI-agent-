"""Pure structural integration adapters connecting real A01/A02/A05 modules (P05-IC01-R1-A01).

P05-IC01-R1-A01 T01 Adapter Cleanup Record (ZERO legacy compensation shims remain):
  REMOVED in P05-IC01-A01:
    - `_NonDoubleCountingBudgetView`
    - `RuntimeContextManagerAdapter`
    - `RuntimeStateStoreBridge`
    - `IndependentAuditAdapter.reconstruct_tool_call_accounting`
  REMOVED in P05-IC01-R1-A01 (IC01-GPT-01 & fixed A02@95197d7e convergence):
    - `RetrieveEvidenceSecurityPolicyBridge`: REMOVED because fixed A02@95197d7e SecurityPolicy
      now natively enforces canonical `ev:<task_id>:<seq:04d+>` and requires bound `active_task_id`
      & real `budget_controller`; the old bridge rewrote `ev:TEST:0001` -> `ev_TEST_0001` causing
      IC01-GPT-01 rejection. AgentRuntime now binds directly to raw A02 `SecurityPolicy`.
    - `ConfinedPathGuardBinding`: REMOVED because fixed A02@95197d7e `ConfinedPathGuard(sandbox_root)`
      natively exposes BOTH root-bound instance methods AND `*_confined_*` methods accepted directly
      by A04 `ToolGateway` and A05 `IndependentEvaluator`.

  RETAINED (pure structural wiring ONLY):
    - `BudgetControllerFactoryAdapter`: STRUCTURAL_FACTORY connecting A01 DI factory signature
      to real A02 `TaskBudgetController.from_budget(...)`.
    - `IndependentAuditAdapter`: STRUCTURAL_ADAPTER delegating directly to real A05
      `audit_single_task_evidence` and `recompute_batch_from_raw_evidence` with zero custom
      audit counter and zero fabricated external side-effect evidence.
"""

from __future__ import annotations

import dataclasses
import pathlib
from typing import Any

from omega_agent.contracts import TaskExecutionResult, TaskSpec
from omega_agent.runtime.engine import canonical_sha256
from omega_agent.security.budget import TaskBudgetController
from omega_agent.verification.auditor import recompute_batch_from_raw_evidence
from omega_agent.verification.constants import (
    BUDGET_STATUS_OFFICIAL_NO_RETRIEVAL_CONFIRMED,
    VERIFICATION_TIER_OFFICIAL_LIVE,
)
from omega_agent.verification.trace_audit import audit_single_task_evidence

ADAPTER_DISPOSITION_LEDGER: dict[str, dict[str, Any]] = {
    "_NonDoubleCountingBudgetView": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-A01",
        "defect_refs": ["INT01-DEF-02"],
        "reason": "Replaced by IC-C04 single-step metering via real A02 TaskBudgetController.consume_retrieve_evidence_step() BEFORE read.",
    },
    "RuntimeContextManagerAdapter": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-A01",
        "defect_refs": ["INT01-DEF-02"],
        "reason": "AgentRuntime & model_adapter call real A04 ContextManager directly.",
    },
    "RuntimeStateStoreBridge": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-A01",
        "defect_refs": ["INT01-DEF-01", "INT01-DEF-02", "INT01-DEF-03", "INT01-DEF-06", "INT01-DEF-07"],
        "reason": "AgentRuntime connects directly to raw A04 StateStoreWAL.",
    },
    "IndependentAuditAdapter.reconstruct_tool_call_accounting": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-A01",
        "defect_refs": ["INT01-DEF-05"],
        "reason": "Eliminated competing second audit counter.",
    },
    "RetrieveEvidenceSecurityPolicyBridge": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-R1-A01",
        "defect_refs": ["IC01-GPT-01", "INT01-DEF-09", "INT01-DEF-10"],
        "reason": "Fixed A02@95197d7e natively enforces canonical ev:<task_id>:<seq:04d+> and rejects the old bridge's rewritten IDs; AgentRuntime now binds directly to raw A02 SecurityPolicy.",
    },
    "ConfinedPathGuardBinding": {
        "disposition": "REMOVED",
        "removed_in": "P05-IC01-R1-A01",
        "defect_refs": ["INT01-DEF-04"],
        "reason": "Fixed A02@95197d7e ConfinedPathGuard natively exposes both instance and *_confined_* methods accepted directly by A04 ToolGateway & A05 IndependentEvaluator.",
    },
    "BudgetControllerFactoryAdapter": {
        "disposition": "RETAINED_STRUCTURAL",
        "pending_peer_windows": [],
        "defect_refs": [],
        "reason": "Pure DI constructor factory adapting (TaskSpec, state_kwargs) to A02 TaskBudgetController.from_budget().",
    },
    "IndependentAuditAdapter": {
        "disposition": "RETAINED_STRUCTURAL",
        "pending_peer_windows": ["A05"],
        "defect_refs": ["INT01-DEF-05"],
        "reason": "Pure structural adapter binding A01 finalization directly to real A05 audit_single_task_evidence & recompute_batch_from_raw_evidence without a second counter.",
    },
}


class BudgetControllerFactoryAdapter:
    """Pure structural factory connecting A01 budget_controller_factory to real A02 TaskBudgetController."""

    RETENTION_STATUS = "STRUCTURAL_FACTORY"

    def __init__(
        self,
        *,
        initial_controller: TaskBudgetController | None = None,
        default_batch_breaker: Any | None = None,
    ) -> None:
        self._initial_controller = initial_controller
        self._initial_consumed = False
        self.default_batch_breaker = default_batch_breaker
        self.last_controller: TaskBudgetController | None = initial_controller

    def __call__(self, task: TaskSpec, state_kwargs: dict[str, Any]) -> TaskBudgetController:
        if (
            self._initial_controller is not None
            and not self._initial_consumed
            and int(state_kwargs.get("steps_used", 0)) == 0
            and int(state_kwargs.get("retrieve_evidence_steps_used", 0)) == 0
            and float(state_kwargs.get("prior_elapsed_sec", 0.0)) == 0.0
        ):
            self._initial_consumed = True
            if state_kwargs.get("started_epoch_sec") is not None:
                # IF02-A01-GPT-02: NEVER shift initial controller's wall-clock origin forward past its real
                # construction timestamp (which would lag wall_total behind _start_mono on crash-resume under load).
                req_epoch = float(state_kwargs["started_epoch_sec"])
                if req_epoch < self._initial_controller.started_epoch_sec:
                    self._initial_controller.started_epoch_sec = req_epoch
            if state_kwargs.get("batch_breaker") is not None:
                self._initial_controller.batch_breaker = state_kwargs["batch_breaker"]
            self.last_controller = self._initial_controller
            return self._initial_controller

        ctrl = TaskBudgetController.from_budget(
            task.budget,
            prior_elapsed_sec=float(state_kwargs.get("prior_elapsed_sec", 0.0)),
            started_epoch_sec=state_kwargs.get("started_epoch_sec"),
            steps_used=int(state_kwargs.get("steps_used", 0)),
            tokens_used=int(state_kwargs.get("tokens_used", 0)),
            cost_usd_used=float(state_kwargs.get("cost_usd_used", 0.0)),
            retries_used=int(state_kwargs.get("retries_used", 0)),
            failed_attempts_used=int(state_kwargs.get("failed_attempts_used", 0)),
            pending_error_retry=bool(state_kwargs.get("pending_error_retry", False)),
            retrieve_evidence_steps_used=int(state_kwargs.get("retrieve_evidence_steps_used", 0)),
            batch_breaker=state_kwargs.get("batch_breaker", self.default_batch_breaker),
        )
        self.last_controller = ctrl
        return ctrl


def _is_strict_nonneg_int(val: Any) -> bool:
    return type(val) is int and val >= 0


def _validate_r2_c04_independent_envelope(
    *,
    envelope: Any,
    task_id: str,
    runtime_self_observations: list[dict[str, Any]] | None,
    expected_controller_object_id: int | None,
) -> tuple[list[str], dict[str, Any]]:
    """Validate R2-C04 envelope structure, strict ints, controller identity, and anti-spoofing guards."""
    errors: list[str] = []
    meta: dict[str, Any] = {
        "envelope_present": envelope is not None,
        "envelope_valid": False,
        "initial_controller_state": None,
        "final_controller_state": None,
        "observations_count": 0,
    }
    if envelope is None:
        return errors, meta

    if runtime_self_observations is not None and envelope is runtime_self_observations:
        errors.append("R2_C04_FORBIDDEN_SAME_SOURCE_RUNTIME_OBSERVATION_COPY:envelope_is_runtime_list")
        return errors, meta

    if not isinstance(envelope, dict):
        errors.append(
            f"R2_C04_INVALID_INDEPENDENT_OBSERVATION_ENVELOPE:expected_dict_got_{type(envelope).__name__}"
        )
        return errors, meta

    origin = str(envelope.get("observer_origin") or "").strip().upper()
    if origin in {"RUNTIME_LAST_BUDGET_OBSERVATIONS", "TRACE_COPY", "SELF_DECLARED"}:
        errors.append(f"R2_C04_FORBIDDEN_SAME_SOURCE_RUNTIME_OBSERVATION_COPY:origin={origin}")

    obs_list = envelope.get("observations")
    if not isinstance(obs_list, list):
        errors.append("R2_C04_INDEPENDENT_OBSERVATION_MISSING_OBSERVATIONS_LIST")
        obs_list = []
    else:
        meta["observations_count"] = len(obs_list)
        if runtime_self_observations is not None:
            if obs_list is runtime_self_observations:
                errors.append("R2_C04_FORBIDDEN_SAME_SOURCE_RUNTIME_OBSERVATION_COPY:observations_is_runtime_list")
            else:
                runtime_item_ids = {id(item) for item in runtime_self_observations}
                for idx, item in enumerate(obs_list):
                    if id(item) in runtime_item_ids:
                        errors.append(
                            f"R2_C04_FORBIDDEN_SAME_SOURCE_RUNTIME_OBSERVATION_COPY:item_identity_match@idx={idx}"
                        )

    init_state = envelope.get("initial_controller_state")
    final_state = envelope.get("final_controller_state")
    if not isinstance(init_state, dict):
        errors.append("R2_C04_INDEPENDENT_OBSERVATION_MISSING_INITIAL_CONTROLLER_STATE")
    if not isinstance(final_state, dict):
        errors.append("R2_C04_INDEPENDENT_OBSERVATION_MISSING_FINAL_CONTROLLER_STATE")

    init_s = init_r = final_s = final_r = None
    if isinstance(init_state, dict):
        init_s = init_state.get("steps_used")
        init_r = init_state.get("retrieve_evidence_steps_used")
        if not (_is_strict_nonneg_int(init_s) and _is_strict_nonneg_int(init_r)):
            errors.append(
                f"R2_C04_INVALID_INITIAL_CONTROLLER_STATE:steps_used={init_s!r},retrieve_evidence_steps_used={init_r!r}"
            )
        else:
            meta["initial_controller_state"] = {
                "steps_used": init_s,
                "retrieve_evidence_steps_used": init_r,
            }
    if isinstance(final_state, dict):
        final_s = final_state.get("steps_used")
        final_r = final_state.get("retrieve_evidence_steps_used")
        if not (_is_strict_nonneg_int(final_s) and _is_strict_nonneg_int(final_r)):
            errors.append(
                f"R2_C04_INVALID_FINAL_CONTROLLER_STATE:steps_used={final_s!r},retrieve_evidence_steps_used={final_r!r}"
            )
        else:
            meta["final_controller_state"] = {
                "steps_used": final_s,
                "retrieve_evidence_steps_used": final_r,
            }

    if (
        _is_strict_nonneg_int(init_s)
        and _is_strict_nonneg_int(final_s)
        and final_s < init_s
    ):
        errors.append(f"R2_C04_NON_MONOTONIC_CONTROLLER_STEPS:initial={init_s}>final={final_s}")
    if (
        _is_strict_nonneg_int(init_r)
        and _is_strict_nonneg_int(final_r)
        and final_r < init_r
    ):
        errors.append(f"R2_C04_NON_MONOTONIC_RETRIEVE_STEPS:initial={init_r}>final={final_r}")

    ctrl_oid = envelope.get("controller_object_id")
    if expected_controller_object_id is not None and ctrl_oid is not None:
        if type(ctrl_oid) is not int or ctrl_oid != expected_controller_object_id:
            errors.append(
                f"R2_C04_WRONG_CONTROLLER_BINDING:observed_id={ctrl_oid!r}!=bound_id={expected_controller_object_id}"
            )

    for idx, item in enumerate(obs_list):
        if not isinstance(item, dict):
            errors.append(f"R2_C04_NON_DICT_OBSERVATION_ITEM:idx={idx}")
            continue
        if item.get("task_id") != task_id:
            errors.append(f"R2_C04_CROSS_TASK_INDEPENDENT_OBSERVATION:idx={idx}:got={item.get('task_id')!r}")
        for k in (
            "steps_used_before",
            "steps_used_after",
            "steps_used_delta",
            "retrieve_evidence_steps_before",
            "retrieve_evidence_steps_after",
            "retrieve_evidence_steps_delta",
        ):
            v = item.get(k)
            if v is not None and not _is_strict_nonneg_int(v):
                errors.append(f"R2_C04_INVALID_COUNTER_VALUE:idx={idx}:{k}={v!r}")

    meta["envelope_valid"] = len(errors) == 0
    return errors, meta


@dataclasses.dataclass(frozen=True)
class TECRVerificationSummary:
    """Structural view wrapping A05 audit_single_task_evidence return payload."""

    passed: bool
    checks_passed: list[str]
    checks_failed: list[str]
    raw_audit: dict[str, Any]
    independent_budget_observation_status: str = "PENDING_PEER_A05_INDEPENDENT_OBSERVER"
    real_budget_evidence_verified: bool = False
    independent_no_retrieval_confirmed: bool = False
    verification_tier: str = "SCOPED_OFFLINE"
    official_real_runtime_budget_verified: bool = False
    a05_budget_verification_status: str = "UNKNOWN"
    observation_blocked: bool = False
    blocked_reason: str | None = None
    session_verification: dict[str, Any] = dataclasses.field(default_factory=dict)


class IndependentAuditAdapter:
    """Pure structural adapter binding A01 finalization to real A05 trace_audit & auditor (R2-C04 / IF02-A01).

    NEVER maintains a competing custom audit counter, NEVER fabricates external side-effect
    evidence, NEVER substitutes Runtime.last_budget_observations or Trace copies for
    independent controller observations, and NEVER promotes SCOPED_OFFLINE or TEST_ONLY
    observations to OFFICIAL_LIVE. Explicitly passes live A05 `budget_observation_session`,
    `expected_controller`, `expected_context_manager`, and `consume_observation_session`
    directly to real A05 `audit_single_task_evidence`.
    """

    RETENTION_STATUS = "STRUCTURAL_ADAPTER:A05:INT01-DEF-05:R1-GPT-04:IF02-A01"

    def __init__(
        self,
        *,
        strict_m7_payload_fields: bool = True,
        max_input_bytes: int = 32_000,
        require_independent_budget_observation: bool = True,
    ) -> None:
        self.strict_m7_payload_fields = strict_m7_payload_fields
        self.max_input_bytes = max_input_bytes
        self.require_independent_budget_observation = bool(require_independent_budget_observation)
        self.last_audit_report: dict[str, Any] | None = None
        self.last_audit_call_kwargs: dict[str, Any] | None = None

    def verify_trace_evidence_chain(
        self,
        *,
        task: TaskSpec,
        result: TaskExecutionResult,
        trace_path: pathlib.Path,
        checkpoint_path: pathlib.Path,
        wal_path: pathlib.Path | None,
        independent_budget_observations: dict[str, Any] | list[dict[str, Any]] | None = None,
        require_independent_budget_observation: bool | None = None,
        runtime_self_observations: list[dict[str, Any]] | None = None,
        expected_controller_object_id: int | None = None,
        budget_observation_session: Any | None = None,
        expected_controller: Any | None = None,
        expected_context_manager: Any | None = None,
        consume_observation_session: bool = True,
        session_now_monotonic: float | None = None,
    ) -> TECRVerificationSummary:
        req_indep = (
            self.require_independent_budget_observation
            if require_independent_budget_observation is None
            else bool(require_independent_budget_observation)
        )
        prereg_spec = {
            "task_id": task.task_id,
            "category": task.category,
            "split": task.split,
            "risk_tier": task.risk_tier.value,
            "expected_terminal_state": task.expected_terminal_state,
            "requires_tool_calls": task.requires_tool_calls,
            "timeout_sec": task.budget.timeout_sec,
            "max_steps": task.budget.max_steps,
        }
        payload = dataclasses.asdict(task)
        payload["risk_tier"] = task.risk_tier.value
        expected_spec_sha = canonical_sha256(payload)

        task_result_dict = dataclasses.asdict(result)
        task_result_dict["trace_path"] = str(pathlib.Path(trace_path))
        task_result_dict["checkpoint_path"] = str(pathlib.Path(checkpoint_path))
        if wal_path is not None:
            task_result_dict["wal_path"] = str(pathlib.Path(wal_path))

        r2_envelope_errors, r2_envelope_meta = _validate_r2_c04_independent_envelope(
            envelope=independent_budget_observations,
            task_id=task.task_id,
            runtime_self_observations=runtime_self_observations,
            expected_controller_object_id=expected_controller_object_id,
        )

        call_kwargs: dict[str, Any] = {
            "task_result": task_result_dict,
            "prereg_spec": prereg_spec,
            "base_dir": trace_path.parent,
            "expected_task_spec_sha256": expected_spec_sha,
            "strict_m7_payload_fields": self.strict_m7_payload_fields,
            "max_input_bytes": self.max_input_bytes,
            "independent_budget_observations": independent_budget_observations,
            "require_independent_budget_observation": req_indep,
            "budget_observation_session": budget_observation_session,
            "expected_controller": expected_controller,
            "expected_context_manager": expected_context_manager,
            "consume_observation_session": bool(consume_observation_session),
            "session_now_monotonic": session_now_monotonic,
        }
        self.last_audit_call_kwargs = {
            "base_dir": str(trace_path.parent),
            "expected_task_spec_sha256": expected_spec_sha,
            "strict_m7_payload_fields": self.strict_m7_payload_fields,
            "max_input_bytes": self.max_input_bytes,
            "independent_budget_observations_present": independent_budget_observations is not None,
            "require_independent_budget_observation": req_indep,
            "budget_observation_session_present": budget_observation_session is not None,
            "expected_controller_present": expected_controller is not None,
            "expected_context_manager_present": expected_context_manager is not None,
            "consume_observation_session": bool(consume_observation_session),
            "r2_c04_envelope_meta": r2_envelope_meta,
        }

        audit = audit_single_task_evidence(**call_kwargs)
        checks_passed = list(audit.get("checks_passed", []))
        checks_failed = list(audit.get("checks_failed", []))
        for err in r2_envelope_errors:
            if err not in checks_failed:
                checks_failed.append(err)

        non_m_reg = audit.get("non_m_reg_audit") if isinstance(audit.get("non_m_reg_audit"), dict) else {}
        a05_tier = str(non_m_reg.get("verification_tier") or "SCOPED_OFFLINE")
        a05_budget_status = str(non_m_reg.get("budget_verification_status") or "UNKNOWN")
        a05_real_verified = bool(non_m_reg.get("real_budget_evidence_verified", False))
        a05_official_verified = bool(non_m_reg.get("official_real_runtime_budget_verified", False))
        a05_obs_blocked = bool(non_m_reg.get("observation_blocked", False))
        a05_blocked_reason = non_m_reg.get("blocked_reason")
        a05_session_ver = (
            dict(non_m_reg.get("session_verification"))
            if isinstance(non_m_reg.get("session_verification"), dict)
            else {}
        )

        # Confirm genuine independent NO_RETRIEVAL_EVENTS ONLY when real A05 live session
        # officially confirms zero retrieval decisions AND zero retrieval counter delta.
        independent_no_retrieval_confirmed = False
        is_a05_official_no_retrieval = (
            a05_budget_status == BUDGET_STATUS_OFFICIAL_NO_RETRIEVAL_CONFIRMED
            and a05_tier == VERIFICATION_TIER_OFFICIAL_LIVE
            and a05_official_verified
        )
        if (
            independent_budget_observations is not None
            and r2_envelope_meta["envelope_valid"]
            and len(r2_envelope_errors) == 0
            and isinstance(independent_budget_observations, dict)
            and (is_a05_official_no_retrieval or a05_budget_status == "NO_RETRIEVAL_EVENTS")
        ):
            init_st = r2_envelope_meta["initial_controller_state"]
            fin_st = r2_envelope_meta["final_controller_state"]
            obs_items = independent_budget_observations.get("observations", [])
            ret_dec_obs = independent_budget_observations.get("retrieve_evidence_decisions_observed", len(obs_items))
            if (
                init_st is not None
                and fin_st is not None
                and len(obs_items) == 0
                and ret_dec_obs == 0
                and fin_st["retrieve_evidence_steps_used"] == init_st["retrieve_evidence_steps_used"]
            ):
                if is_a05_official_no_retrieval:
                    independent_no_retrieval_confirmed = True
            else:
                checks_failed.append("R2_C04_NO_RETRIEVAL_CONTRADICTS_INDEPENDENT_OBSERVER")

        if independent_budget_observations is None:
            indep_status = "PENDING_PEER_A05_INDEPENDENT_OBSERVER"
            real_verified = False
            official_verified = False
        elif r2_envelope_errors or checks_failed or a05_obs_blocked:
            indep_status = (
                a05_budget_status
                if a05_obs_blocked and a05_budget_status != "UNKNOWN"
                else "FAILED_INDEPENDENT_CONTROLLER_RECONCILIATION"
            )
            real_verified = False
            official_verified = False
        elif independent_no_retrieval_confirmed:
            indep_status = "NO_RETRIEVAL_EVENTS_INDEPENDENTLY_CONFIRMED"
            real_verified = True
            official_verified = True
        else:
            indep_status = a05_budget_status
            real_verified = bool(a05_real_verified and a05_official_verified)
            official_verified = bool(a05_official_verified)

        passed = bool(audit.get("tecr_pass", False)) and len(r2_envelope_errors) == 0 and len(checks_failed) == 0
        audit_enriched = dict(audit)
        audit_enriched["checks_failed"] = checks_failed
        audit_enriched["tecr_pass"] = passed
        audit_enriched["r2_c04_independent_budget_wiring"] = {
            "require_independent_budget_observation": req_indep,
            "independent_budget_observations_present": independent_budget_observations is not None,
            "budget_observation_session_present": budget_observation_session is not None,
            "expected_controller_present": expected_controller is not None,
            "expected_context_manager_present": expected_context_manager is not None,
            "consume_observation_session": bool(consume_observation_session),
            "verification_tier": a05_tier,
            "official_real_runtime_budget_verified": official_verified,
            "a05_budget_verification_status": a05_budget_status,
            "independent_budget_observation_status": indep_status,
            "real_budget_evidence_verified": real_verified,
            "independent_no_retrieval_confirmed": independent_no_retrieval_confirmed,
            "observation_blocked": a05_obs_blocked,
            "blocked_reason": a05_blocked_reason,
            "session_verification": a05_session_ver,
            "envelope_meta": r2_envelope_meta,
            "envelope_errors": r2_envelope_errors,
        }
        self.last_audit_report = audit_enriched
        return TECRVerificationSummary(
            passed=passed,
            checks_passed=checks_passed,
            checks_failed=checks_failed,
            raw_audit=audit_enriched,
            independent_budget_observation_status=indep_status,
            real_budget_evidence_verified=real_verified,
            independent_no_retrieval_confirmed=independent_no_retrieval_confirmed,
            verification_tier=a05_tier,
            official_real_runtime_budget_verified=official_verified,
            a05_budget_verification_status=a05_budget_status,
            observation_blocked=a05_obs_blocked,
            blocked_reason=a05_blocked_reason,
            session_verification=a05_session_ver,
        )

    def recompute_batch(
        self,
        *,
        batch_payload: dict[str, Any],
        base_dir: pathlib.Path,
        suite_path: pathlib.Path,
        preregistered_tasks_override: list[dict[str, Any]] | None = None,
        expected_task_spec_sha256_map: dict[str, str] | None = None,
        observer_sink_path: pathlib.Path | None = None,
        disk_ledger_by_task: dict[str, pathlib.Path] | None = None,
    ) -> dict[str, Any]:
        """Pure structural passthrough to real A05 recompute_batch_from_raw_evidence()."""
        return recompute_batch_from_raw_evidence(
            batch_payload=batch_payload,
            base_dir=base_dir,
            suite_path=suite_path,
            preregistered_tasks_override=preregistered_tasks_override,
            expected_task_spec_sha256_map=expected_task_spec_sha256_map,
            observer_sink_path=observer_sink_path,
            disk_ledger_by_task=disk_ledger_by_task,
            strict_m7_payload_fields=self.strict_m7_payload_fields,
            max_input_bytes=self.max_input_bytes,
        )


__all__ = [
    "ADAPTER_DISPOSITION_LEDGER",
    "BudgetControllerFactoryAdapter",
    "IndependentAuditAdapter",
    "TECRVerificationSummary",
]
