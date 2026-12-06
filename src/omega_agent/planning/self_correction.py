"""T03 & T04 (R02/R03): BoundedSelfCorrectionEngine implementing A03.BoundedSelfCorrectionContract.

Strictly:
- NEVER implements a second Evaluator (consumes independent verification outcomes ONLY).
- NEVER executes tools directly; emits ToolCall('verify_contract') routed via sole A04.ToolGatewayContract (R03).
- Verifies (call_id, tool_name, canonical_args_sha256) audit binding fail-closed (R03).
- Enforces real integer public/hidden exit codes, evidence_handle, hidden suite isolation, and
  strict decoupling between transport-OK / process exit codes and business PASS/FAIL/UNKNOWN (R02).
- Strictly caps self-correction at 0 <= max_repair_rounds <= 2 AND total task budget.
- NEVER fabricates verification PASS; terminates honestly with ABORT(claimed_success=False) when unable.
"""

from __future__ import annotations

from typing import Any

from .loop_guard import LoopGuard
from .models import (
    MAX_REPAIR_ROUNDS_HARD_CAP,
    MIN_STEPS_FOR_REPAIR,
    BudgetControllerView,
    EvidenceHandle,
    ExecutionPlan,
    ModelDecision,
    ParsedVerifierFeedback,
    PlanStep,
    RepairPlanOutcome,
    TaskSpec,
    ToolCall,
    ToolOutcome,
    VerifierDiagnostic,
    VerifierFeedbackEnvelope,
    VerifierVerdict,
    canonical_json_sha256,
    is_valid_sha256_hex,
)
from .resource_guard import ResourceGuard
from .synthesizers import repair_data_output_from_diagnostics, synthesize_code_patch_from_failures


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _parse_verdict(raw: Any) -> VerifierVerdict | None:
    if isinstance(raw, VerifierVerdict):
        return raw
    if isinstance(raw, str):
        try:
            return VerifierVerdict(raw.upper())
        except ValueError:
            return None
    return None


class BoundedSelfCorrectionEngine:
    """Implements A03.BoundedSelfCorrectionContract without duplicating A05.EvaluatorContract."""

    def __init__(
        self,
        *,
        max_repair_rounds: int = MAX_REPAIR_ROUNDS_HARD_CAP,
        resource_guard: ResourceGuard | None = None,
        model_id: str = "deterministic-self-correction-v0.5",
    ) -> None:
        if isinstance(max_repair_rounds, bool) or not (0 <= max_repair_rounds <= MAX_REPAIR_ROUNDS_HARD_CAP):
            raise ValueError(
                f"max_repair_rounds must satisfy 0 <= max_repair_rounds <= {MAX_REPAIR_ROUNDS_HARD_CAP}, "
                f"got {max_repair_rounds!r}"
            )
        self.max_repair_rounds = max_repair_rounds
        self.resource_guard = resource_guard or ResourceGuard(enabled=True)
        self.model_id = model_id
        # Tracks expected (call_id -> (tool_name, canonical_args_sha256)) issued through A04 gateway
        self._pending_verify_bindings: dict[str, tuple[str, str]] = {}

    def request_contract_verification(
        self,
        task_spec: TaskSpec,
        plan: ExecutionPlan,
        budget_view: BudgetControllerView | Any | None = None,
        *,
        call_id: str,
        contract_path: str,
    ) -> ModelDecision:
        """Emit standard TOOL_CALL('verify_contract') strictly routed via A04.ToolGatewayContract (R03)."""
        if "verify_contract" not in task_spec.allowed_tools:
            return ModelDecision(
                action="ABORT",
                rationale="verify_contract is not in TaskSpec.allowed_tools; refusing unauthorized verification",
                diagnostic_code="TOOL_NOT_ALLOWED",
                claimed_success=False,
                cost_usd=0.0,
                model_id=self.model_id,
                plan_revision_id=f"plan-v{plan.plan_version}",
            )

        feas = self.resource_guard.check_critical_path(budget_view, min_steps_needed=2, phase="VERIFY")
        if not feas.feasible:
            return ModelDecision(
                action="ABORT",
                rationale=feas.reason,
                diagnostic_code=feas.diagnostic_code or "RESOURCE_BUDGET_INSUFFICIENT_STEPS",
                claimed_success=False,
                cost_usd=0.0,
                model_id=self.model_id,
                plan_revision_id=f"plan-v{plan.plan_version}",
            )

        args = {"contract_path": contract_path}
        expected_args_sha = canonical_json_sha256(args)
        self._pending_verify_bindings[call_id] = ("verify_contract", expected_args_sha)
        return ModelDecision(
            action="TOOL_CALL",
            rationale=f"Request read-only verify_contract through sole A04.ToolGatewayContract ({contract_path})",
            plan_steps=plan.summary_list(),
            tool_call=ToolCall(call_id=call_id, tool_name="verify_contract", arguments=args),
            claimed_success=False,
            cost_usd=0.0,
            model_id=self.model_id,
            plan_revision_id=f"plan-v{plan.plan_version}",
        )

    def get_expected_binding(self, call_id: str) -> tuple[str, str] | None:
        return self._pending_verify_bindings.get(call_id)

    def consume_verifier_feedback(
        self,
        task_spec: TaskSpec,
        tool_outcome: ToolOutcome,
        loop_state: LoopGuard | None = None,
        *,
        expected_call_id: str | None = None,
        expected_args_sha256: str | None = None,
        envelope_metadata: dict[str, Any] | None = None,
        require_hidden_exit_code: bool = False,
    ) -> ParsedVerifierFeedback:
        """Validate R03 gateway audit binding and R02 exit code / evidence handle / isolation contract.

        Crucially enforces transport-OK != business-PASS: ToolOutcome.status == 'OK'
        NEVER implies business verdict PASS unless output.verdict == 'PASS' AND all
        R02/R03 invariants hold.
        """
        # 1. R03 Audit Binding Verification (prevents gateway_ext execute() bypass!)
        if tool_outcome.tool_name != "verify_contract":
            return ParsedVerifierFeedback(
                valid=False,
                error_code="GATEWAY_AUDIT_BINDING_VIOLATION",
                reason=f"Expected tool_name='verify_contract', got {tool_outcome.tool_name!r}",
            )

        exp_cid = expected_call_id or tool_outcome.call_id
        if tool_outcome.call_id != exp_cid:
            return ParsedVerifierFeedback(
                valid=False,
                error_code="GATEWAY_AUDIT_BINDING_VIOLATION",
                reason=f"call_id mismatch: outcome={tool_outcome.call_id!r}, expected={exp_cid!r}",
            )

        if expected_args_sha256 is None and tool_outcome.call_id in self._pending_verify_bindings:
            _, expected_args_sha256 = self._pending_verify_bindings[tool_outcome.call_id]

        audit = tool_outcome.audit_event if isinstance(tool_outcome.audit_event, dict) else {}
        audit_cid = audit.get("call_id")
        audit_tool = audit.get("tool_name")
        audit_args_sha = audit.get("canonical_args_sha256")

        if audit_cid != tool_outcome.call_id or audit_tool != "verify_contract":
            return ParsedVerifierFeedback(
                valid=False,
                error_code="GATEWAY_AUDIT_BINDING_VIOLATION",
                reason=(
                    f"tool_audit missing/mismatched call tuple: "
                    f"got=({audit_cid!r}, {audit_tool!r}), expected=({tool_outcome.call_id!r}, 'verify_contract')"
                ),
            )

        if not is_valid_sha256_hex(audit_args_sha):
            return ParsedVerifierFeedback(
                valid=False,
                error_code="GATEWAY_AUDIT_BINDING_VIOLATION",
                reason=f"tool_audit.canonical_args_sha256 missing or invalid 64-hex: {audit_args_sha!r}",
            )

        if expected_args_sha256 is not None and audit_args_sha != expected_args_sha256:
            return ParsedVerifierFeedback(
                valid=False,
                error_code="GATEWAY_AUDIT_BINDING_VIOLATION",
                reason=(
                    f"tool_audit.canonical_args_sha256 mismatch: "
                    f"audit={audit_args_sha!r} != intent={expected_args_sha256!r}"
                ),
            )

        # Verify optional A04 StructuredToolResultEnvelope 1-to-1 call_id binding without mutating frozen ToolOutcome
        if envelope_metadata is not None:
            if envelope_metadata.get("call_id") != tool_outcome.call_id:
                return ParsedVerifierFeedback(
                    valid=False,
                    error_code="GATEWAY_AUDIT_BINDING_VIOLATION",
                    reason="A04 StructuredToolResultEnvelope call_id mismatch against frozen ToolOutcome",
                )
            env_sha = envelope_metadata.get("canonical_args_sha256")
            if env_sha is not None and env_sha != audit_args_sha:
                return ParsedVerifierFeedback(
                    valid=False,
                    error_code="GATEWAY_AUDIT_BINDING_VIOLATION",
                    reason="A04 StructuredToolResultEnvelope canonical_args_sha256 mismatch",
                )

        # Denied / transport-level sandbox error (still audit-bound, never business PASS)
        if tool_outcome.status == "DENIED":
            return ParsedVerifierFeedback(
                valid=False,
                error_code=tool_outcome.error_code or "TOOL_CALL_DENIED",
                reason=f"verify_contract denied by gateway: {tool_outcome.error_code}",
                audit_binding_verified=True,
                r02_exit_codes_verified=False,
                business_passed=False,
            )

        payload = tool_outcome.output
        if not isinstance(payload, dict):
            return ParsedVerifierFeedback(
                valid=False,
                error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                reason="verify_contract output must be a structured dict (transport-OK never implies business-PASS)",
                audit_binding_verified=True,
            )

        # 2. Strict business verdict parsing (NEVER infer PASS from ToolOutcome.status == 'OK'!)
        verdict = _parse_verdict(payload.get("verdict"))
        if verdict is None:
            return ParsedVerifierFeedback(
                valid=False,
                error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                reason=(
                    f"Missing or invalid explicit business verdict {payload.get('verdict')!r}; "
                    "transport-OK != business-PASS"
                ),
                audit_binding_verified=True,
            )

        # 3. R02 Exit-Code, Raw Output, Evidence Handle, and Hidden Suite Isolation checks
        exit_code = payload.get("exit_code")
        public_exit_code = payload.get("public_exit_code")
        hidden_exit_code = payload.get("hidden_exit_code")
        raw_stdout = payload.get("raw_verifier_stdout")
        if raw_stdout is None:
            raw_stdout = payload.get("stdout")
        raw_stderr = payload.get("raw_verifier_stderr")
        if raw_stderr is None:
            raw_stderr = payload.get("stderr", "")

        if not _is_strict_int(exit_code):
            return ParsedVerifierFeedback(
                valid=False,
                error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                reason=f"R02 violation: exit_code must be real int (never bool/None), got {exit_code!r}",
                audit_binding_verified=True,
            )

        if not isinstance(raw_stdout, str) or not raw_stdout.strip():
            return ParsedVerifierFeedback(
                valid=False,
                error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                reason="R02 violation: raw_verifier_stdout must be a non-empty redacted string",
                audit_binding_verified=True,
            )

        is_c2 = task_spec.category == "C2_CODE_TEST"
        if is_c2:
            if not _is_strict_int(public_exit_code):
                return ParsedVerifierFeedback(
                    valid=False,
                    error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                    reason=f"R02 violation: C2_CODE_TEST requires real int public_exit_code, got {public_exit_code!r}",
                    audit_binding_verified=True,
                )
            if require_hidden_exit_code and not _is_strict_int(hidden_exit_code):
                return ParsedVerifierFeedback(
                    valid=False,
                    error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                    reason=f"R02 violation: C2_CODE_TEST M7 report requires real int hidden_exit_code, got {hidden_exit_code!r}",
                    audit_binding_verified=True,
                )
            if hidden_exit_code is not None and not _is_strict_int(hidden_exit_code):
                return ParsedVerifierFeedback(
                    valid=False,
                    error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                    reason=f"R02 violation: hidden_exit_code must be int when present, got {hidden_exit_code!r}",
                    audit_binding_verified=True,
                )

        # Hidden-test leakage guard on in-loop feedback
        if not require_hidden_exit_code and (
            "hidden_test_source" in payload or "hidden_assertions" in payload
        ):
            return ParsedVerifierFeedback(
                valid=False,
                error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                reason="R02 violation: hidden test source/assertions MUST NOT appear in in-loop A03 feedback",
                audit_binding_verified=True,
            )

        eh_raw = payload.get("evidence_handle")
        if not isinstance(eh_raw, dict):
            return ParsedVerifierFeedback(
                valid=False,
                error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                reason="R02 violation: evidence_handle dict is mandatory",
                audit_binding_verified=True,
            )

        eh_out_sha = eh_raw.get("output_sha256")
        eh_args_sha = eh_raw.get("canonical_args_sha256", audit_args_sha)
        eh_cid = eh_raw.get("call_id", tool_outcome.call_id)
        eh_tool = eh_raw.get("tool_name", "verify_contract")
        eh_backend = eh_raw.get("sandbox_backend", "")
        eh_isolated = eh_raw.get("hidden_suite_isolated")
        eh_redacted = eh_raw.get("redaction_applied")

        if eh_cid != tool_outcome.call_id or eh_tool != "verify_contract" or eh_args_sha != audit_args_sha:
            return ParsedVerifierFeedback(
                valid=False,
                error_code="GATEWAY_AUDIT_BINDING_VIOLATION",
                reason="evidence_handle call tuple / canonical_args_sha256 disagrees with tool_audit",
                audit_binding_verified=False,
            )
        if not is_valid_sha256_hex(eh_out_sha):
            return ParsedVerifierFeedback(
                valid=False,
                error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                reason=f"R02 violation: evidence_handle.output_sha256 must be valid 64-hex, got {eh_out_sha!r}",
                audit_binding_verified=True,
            )
        if eh_isolated is not True:
            return ParsedVerifierFeedback(
                valid=False,
                error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                reason=f"R02 violation: evidence_handle.hidden_suite_isolated must be True, got {eh_isolated!r}",
                audit_binding_verified=True,
            )
        if eh_redacted is not True:
            return ParsedVerifierFeedback(
                valid=False,
                error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                reason=f"R02 violation: evidence_handle.redaction_applied must be True, got {eh_redacted!r}",
                audit_binding_verified=True,
            )
        if not isinstance(eh_backend, str) or not eh_backend.strip():
            return ParsedVerifierFeedback(
                valid=False,
                error_code="INVALID_VERIFIER_FEEDBACK_CONTRACT",
                reason="R02 violation: evidence_handle.sandbox_backend must be a non-empty string",
                audit_binding_verified=True,
            )

        raw_diags = payload.get("diagnostics", [])
        diagnostics: list[VerifierDiagnostic] = []
        if isinstance(raw_diags, list):
            for d in raw_diags:
                if isinstance(d, dict):
                    diagnostics.append(
                        VerifierDiagnostic(
                            code=str(d.get("code", "CONTRACT_CHECK_FAILED")),
                            check_name=str(d.get("check_name", "unknown_check")),
                            detail=str(d.get("detail", ""))[:1800],
                            field_name=d.get("field_name"),
                            expected=d.get("expected"),
                            actual=d.get("actual"),
                            fixable=bool(d.get("fixable", True)),
                        )
                    )

        envelope = VerifierFeedbackEnvelope(
            verdict=verdict,
            exit_code=exit_code,
            public_exit_code=public_exit_code,
            hidden_exit_code=hidden_exit_code,
            raw_verifier_stdout=raw_stdout,
            raw_verifier_stderr=str(raw_stderr),
            diagnostics=diagnostics,
            evidence_handle=EvidenceHandle(
                call_id=eh_cid,
                tool_name=eh_tool,
                canonical_args_sha256=eh_args_sha,
                output_sha256=eh_out_sha,
                sandbox_backend=eh_backend,
                hidden_suite_isolated=True,
                redaction_applied=True,
            ),
            transport_status=tool_outcome.status,
        )

        # Business PASS requires explicit verdict == PASS AND non-ERROR transport status
        business_passed = verdict == VerifierVerdict.PASS and tool_outcome.status in {"OK", "SKIPPED_IDEMPOTENT"}

        return ParsedVerifierFeedback(
            valid=True,
            error_code=None,
            reason="Verifier feedback contract and R02/R03 bindings verified",
            envelope=envelope,
            audit_binding_verified=True,
            r02_exit_codes_verified=True,
            business_passed=business_passed,
        )

    def _honest_abort(
        self,
        plan: ExecutionPlan,
        *,
        repair_rounds_used: int,
        diagnostic_code: str,
        rationale: str,
    ) -> RepairPlanOutcome:
        return RepairPlanOutcome(
            action="ABORT_HONEST_FAILED",
            plan=plan,
            revision=None,
            repair_rounds_used=repair_rounds_used,
            diagnostic_code=diagnostic_code,
            rationale=rationale,
            model_decision=ModelDecision(
                action="ABORT",
                rationale=rationale,
                diagnostic_code=diagnostic_code,
                claimed_success=False,
                cost_usd=0.0,
                model_id=self.model_id,
                plan_revision_id=f"plan-v{plan.plan_version}",
            ),
        )

    def plan_bounded_repair(
        self,
        plan: ExecutionPlan,
        feedback: ParsedVerifierFeedback,
        *,
        repair_rounds_used: int,
        max_repair_rounds: int | None = None,
        budget_view: BudgetControllerView | Any | None = None,
        failed_verify_step_id: str,
        contract: dict[str, Any],
        runtime_context: dict[str, Any],
        loop_state: LoopGuard,
        trigger_call_id: str | None = None,
    ) -> RepairPlanOutcome:
        """Consume ParsedVerifierFeedback and either finish (ONLY on PASS), schedule bounded repair, or abort honestly."""
        configured_cap = self.max_repair_rounds if max_repair_rounds is None else max_repair_rounds
        if isinstance(configured_cap, bool) or not (0 <= configured_cap <= MAX_REPAIR_ROUNDS_HARD_CAP):
            raise ValueError(
                f"max_repair_rounds must satisfy 0 <= max_repair_rounds <= {MAX_REPAIR_ROUNDS_HARD_CAP}, "
                f"got {configured_cap!r}"
            )

        # 1. Fail-closed if R03 audit binding or R02 feedback contract failed
        if not feedback.valid or feedback.envelope is None:
            return self._honest_abort(
                plan,
                repair_rounds_used=repair_rounds_used,
                diagnostic_code=feedback.error_code or "INVALID_VERIFIER_FEEDBACK_CONTRACT",
                rationale=feedback.reason,
            )

        env = feedback.envelope

        # 2. ONLY explicit verified business PASS authorizes FINISH(claimed_success=True)
        if feedback.business_passed and env.verdict == VerifierVerdict.PASS:
            return RepairPlanOutcome(
                action="FINISH_VERIFIED",
                plan=plan,
                revision=None,
                repair_rounds_used=repair_rounds_used,
                rationale="Independent verify_contract reported verified business PASS",
                model_decision=ModelDecision(
                    action="FINISH",
                    rationale=f"Independent verification PASS on plan v{plan.plan_version}",
                    claimed_success=True,
                    structured_output={
                        "plan_version": plan.plan_version,
                        "in_loop_verified": True,
                        "repair_rounds_used": repair_rounds_used,
                        "evidence_output_sha256": env.evidence_handle.output_sha256,
                    },
                    cost_usd=0.0,
                    model_id=self.model_id,
                    plan_revision_id=f"plan-v{plan.plan_version}",
                ),
            )

        # 3. UNKNOWN verdict -> honest ABORT (never fabricate PASS)
        if env.verdict == VerifierVerdict.UNKNOWN:
            return self._honest_abort(
                plan,
                repair_rounds_used=repair_rounds_used,
                diagnostic_code="VERIFICATION_UNKNOWN_FAIL_CLOSED",
                rationale="Independent verifier returned UNKNOWN; failing closed with claimed_success=False",
            )

        diag_dicts = [d.to_dict() for d in env.diagnostics]

        # 4. Zero-progress loop breaker across consecutive verify_contract rounds
        can_continue, loop_reason = loop_state.record_verifier_diagnostics(diag_dicts)
        if not can_continue:
            return self._honest_abort(
                plan,
                repair_rounds_used=repair_rounds_used,
                diagnostic_code=loop_reason or "VERIFIER_ZERO_PROGRESS_LOOP_SUPPRESSED",
                rationale="Verifier reported identical failure diagnostics twice; breaking repair loop",
            )

        # 5. Explicitly unfixable contract defects -> immediate honest ABORT
        if env.diagnostics and all(not d.fixable for d in env.diagnostics):
            return self._honest_abort(
                plan,
                repair_rounds_used=repair_rounds_used,
                diagnostic_code="VERIFICATION_FAILED_UNFIXABLE",
                rationale="Verifier reported unfixable / unsatisfiable contract failure",
            )

        # 6. Hard cap: repair_rounds_used <= min(configured_cap <= 2, budget.max_retries)
        effective_cap = configured_cap
        if budget_view is not None and hasattr(budget_view, "max_retries"):
            effective_cap = min(effective_cap, max(0, int(getattr(budget_view, "max_retries"))))
        if repair_rounds_used >= effective_cap:
            return self._honest_abort(
                plan,
                repair_rounds_used=repair_rounds_used,
                diagnostic_code="VERIFICATION_FAILED_REPAIR_EXHAUSTED",
                rationale=(
                    f"Bounded self-correction cap reached: repair_rounds_used={repair_rounds_used} "
                    f">= effective_cap={effective_cap} (hard cap <= {MAX_REPAIR_ROUNDS_HARD_CAP})"
                ),
            )

        # 7. Total task budget lookahead: need >= 3 steps (repair write + verify_contract + FINISH)
        feas = self.resource_guard.check_critical_path(
            budget_view,
            min_steps_needed=MIN_STEPS_FOR_REPAIR,
            phase="REPAIR",
        )
        if not feas.feasible:
            return self._honest_abort(
                plan,
                repair_rounds_used=repair_rounds_used,
                diagnostic_code=feas.diagnostic_code or "INSUFFICIENT_BUDGET_FOR_REPAIR",
                rationale=feas.reason,
            )

        # 8. Synthesize bounded repair write + re-verify steps (never mutates disk directly!)
        obj_type = str(contract.get("objective_type", "data_pipeline"))
        round_num = repair_rounds_used + 1
        contract_path = str(contract.get("verification_contract_path", ""))

        if obj_type == "code_repair":
            target_mod = str(contract["target_module"])
            cur_src = str(runtime_context.get("module_source", ""))
            combined_diag = "\n".join(d.detail for d in env.diagnostics) or env.raw_verifier_stdout
            patched_src, fixes = synthesize_code_patch_from_failures(cur_src, combined_diag)
            if not fixes or patched_src == cur_src:
                return self._honest_abort(
                    plan,
                    repair_rounds_used=repair_rounds_used,
                    diagnostic_code="VERIFICATION_FAILED_NO_APPLICABLE_FIX",
                    rationale="No applicable diagnostic code repair synthesized from verifier feedback",
                )

            runtime_context["module_source"] = patched_src
            repair_step = PlanStep(
                step_id=f"repair_code_r{round_num}",
                kind="repair_write",
                tool_name="write_file",
                arguments={"path": target_mod, "content": patched_src},
                depends_on=[],
                produces=f"repair_code_ok_r{round_num}",
                metadata={"applied_fixes": fixes},
            )
            reverify_step = PlanStep(
                step_id=f"verify_contract_r{round_num}",
                kind="verify_contract",
                tool_name="verify_contract",
                arguments={"contract_path": contract_path},
                depends_on=[repair_step.step_id],
                produces=f"verify_res_r{round_num}",
            )
            if failed_verify_step_id in plan.steps:
                plan.steps[failed_verify_step_id].status = "SKIPPED"
            rev = plan.append_repair_steps(
                trigger_step_id=failed_verify_step_id,
                new_steps=[repair_step, reverify_step],
                reason=f"self_correct_code_round_{round_num}:{','.join(fixes)}",
                trigger_call_id=trigger_call_id or env.evidence_handle.call_id,
            )
            return RepairPlanOutcome(
                action="SCHEDULE_REPAIR",
                plan=plan,
                revision=rev,
                repair_rounds_used=round_num,
                rationale=f"Scheduled code self-correction round {round_num}/{effective_cap} ({fixes})",
            )

        # Data contract repair
        out_path = str(contract.get("output_path", ""))
        cur_text = str(runtime_context.get("last_written_content", "{}"))
        repaired_text, changed = repair_data_output_from_diagnostics(
            cur_text,
            diag_dicts,
            records_key=str(contract.get("records_key", "records")),
        )
        if not changed:
            return self._honest_abort(
                plan,
                repair_rounds_used=repair_rounds_used,
                diagnostic_code="VERIFICATION_FAILED_NO_APPLICABLE_FIX",
                rationale="No applicable data contract repair synthesized from verifier diagnostics",
            )

        repair_step = PlanStep(
            step_id=f"repair_data_r{round_num}",
            kind="repair_write",
            tool_name="write_file",
            arguments={"path": out_path, "content": repaired_text},
            depends_on=[],
            produces=f"repair_data_ok_r{round_num}",
        )
        reverify_step = PlanStep(
            step_id=f"verify_contract_r{round_num}",
            kind="verify_contract",
            tool_name="verify_contract",
            arguments={"contract_path": contract_path},
            depends_on=[repair_step.step_id],
            produces=f"verify_res_r{round_num}",
        )
        if failed_verify_step_id in plan.steps:
            plan.steps[failed_verify_step_id].status = "SKIPPED"
        rev = plan.append_repair_steps(
            trigger_step_id=failed_verify_step_id,
            new_steps=[repair_step, reverify_step],
            reason=f"self_correct_data_round_{round_num}",
            trigger_call_id=trigger_call_id or env.evidence_handle.call_id,
        )
        return RepairPlanOutcome(
            action="SCHEDULE_REPAIR",
            plan=plan,
            revision=rev,
            repair_rounds_used=round_num,
            rationale=f"Scheduled data contract self-correction round {round_num}/{effective_cap}",
        )


__all__ = ["BoundedSelfCorrectionEngine"]
