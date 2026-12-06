"""T01 PlanningEngine implementing A03.PlannerContract & unified Layer-1 decision loop.

Adheres strictly to:
- A01.ModelAdapterBoundary & A01_FIELD_COMPATIBILITY_MATRIX:
  * Preserves exact legacy 4-arg decide(task, observations, step_index, budget_controller)
    when supports_context_packet=False.
  * Accepts versioned keyword-only context_packet (omega.context_packet/v1-candidate) ONLY
    when supports_context_packet=True, enforcing effective_hard_cap_bytes = min(32768,
    budget.max_input_bytes) (32,000B default) and UNTRUSTED_TOOL_DATA data-plane separation.
  * Gates opt-in RETRIEVE_EVIDENCE behind all 7 A01/A02 R0 same-task & budget checks.
- A03.PlannerContract / A03.ReplannerContract / A03.BoundedSelfCorrectionContract:
  * Single-Agent only (D007), Layer-1 deterministic control only (cost_usd == 0.0).
  * Zero direct filesystem/subprocess/network/sandbox execution; all tools via A04 gateway.
  * Zero second Evaluator; consumes independent verify_contract feedback with R02/R03 guards
    and transport-OK != business-PASS enforcement.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from .loop_guard import LoopGuard
from .models import (
    CONTEXT_PACKET_SCHEMA_VERSION,
    MAX_REPAIR_ROUNDS_HARD_CAP,
    BudgetControllerView,
    CandidateAuditSummary,
    ExecutionPlan,
    FeasibilityDecision,
    MechanismTelemetry,
    ModelDecision,
    ParsedPlanSpec,
    ParsedVerifierFeedback,
    PlanRevision,
    PlanStep,
    RetrieveEvidenceGatingError,
    StrategySelectionDecision,
    TaskSpec,
    ToolCall,
    ToolOutcome,
    canonical_json_sha256,
)
from .replanner import Replanner
from .resource_guard import ResourceGuard
from .self_correction import BoundedSelfCorrectionEngine
from .spec_analyzer import SpecAnalyzer
from .strategy_selector import StrategySelector
from .synthesizers import synthesize_code_patch_from_failures, synthesize_data_output


class PlanningEngine:
    """Formal Layer-1 Single-Agent PlanningEngine (A03.PlannerContract + Replanner + SelfCorrection)."""

    adapter_layer: str = "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY"

    def __init__(
        self,
        *,
        mechanism_id: str = "C_REPLAN_VERIFY_CORRECT",
        enable_conflict_check: bool = True,
        enable_local_replan: bool = True,
        enable_loop_guard: bool = True,
        enable_in_loop_verify: bool = True,
        enable_resource_guard: bool = True,
        max_repair_rounds: int = MAX_REPAIR_ROUNDS_HARD_CAP,
        max_transient_retries_per_target: int = 2,
        supports_context_packet: bool = False,
    ) -> None:
        if isinstance(max_repair_rounds, bool) or not (0 <= max_repair_rounds <= MAX_REPAIR_ROUNDS_HARD_CAP):
            raise ValueError(
                f"max_repair_rounds must satisfy 0 <= max_repair_rounds <= {MAX_REPAIR_ROUNDS_HARD_CAP}"
            )
        self.mechanism_id = mechanism_id
        self.model_id = f"deterministic-planner-{mechanism_id.lower()}-p05-v0.5"
        self.supports_context_packet = bool(supports_context_packet)

        self.enable_conflict_check = enable_conflict_check
        self.enable_local_replan = enable_local_replan
        self.enable_loop_guard = enable_loop_guard
        self.enable_in_loop_verify = enable_in_loop_verify
        self.enable_resource_guard = enable_resource_guard
        self.max_repair_rounds = max_repair_rounds
        self.max_transient_retries_per_target = max_transient_retries_per_target

        self.spec_analyzer = SpecAnalyzer()
        self.resource_guard = ResourceGuard(enabled=enable_resource_guard)
        self.strategy_selector = StrategySelector()
        self.loop_guard = LoopGuard(
            max_transient_attempts_per_sig=max_transient_retries_per_target,
            max_same_diagnostic_repeats=2,
            enabled=enable_loop_guard,
        )
        self.replanner = Replanner(resource_guard=self.resource_guard, model_id=self.model_id)
        self.self_correction = BoundedSelfCorrectionEngine(
            max_repair_rounds=max_repair_rounds,
            resource_guard=self.resource_guard,
            model_id=self.model_id,
        )
        self.telemetry = MechanismTelemetry(mechanism_id=mechanism_id)

        # Per-task execution state
        self._plan: ExecutionPlan | None = None
        self._contract: dict[str, Any] = {}
        self._workspace_files: list[str] = []
        self._loaded_json_docs: dict[str, Any] = {}
        self._context: dict[str, Any] = {}
        self._phase: str = "BOOTSTRAP"  # BOOTSTRAP -> ANALYZE -> EXECUTE
        self._bootstrap_queue: list[str] = []
        self._active_step_id: str | None = None
        self._active_call_id: str | None = None
        self._call_counter: int = 0
        self._last_obs_index: int = 0
        self._last_written_path: str | None = None
        self._last_written_content: str | None = None
        self._verify_passed: bool = False
        self._last_failed_outcome: ToolOutcome | None = None
        self._last_parsed_verifier_feedback: ParsedVerifierFeedback | None = None
        self._fixed_retry_counts: dict[str, int] = {}

    @property
    def current_plan(self) -> ExecutionPlan | None:
        return self._plan

    # ------------------------------------------------------------------
    # Explicit A03.PlannerContract operations
    # ------------------------------------------------------------------

    def analyze_spec(
        self,
        task_spec: TaskSpec,
        readonly_workspace_inventory: list[str],
        loaded_contract_docs: dict[str, Any],
        *,
        strict_conflict_check: bool | None = None,
    ) -> ParsedPlanSpec:
        strict = self.enable_conflict_check if strict_conflict_check is None else strict_conflict_check
        return self.spec_analyzer.analyze(
            task_spec,
            readonly_workspace_inventory,
            loaded_contract_docs,
            strict_conflict_check=strict,
        )

    def build_plan(
        self,
        task_spec: TaskSpec,
        parsed_spec: ParsedPlanSpec,
        *,
        loaded_sources: dict[str, Any] | None = None,
    ) -> ExecutionPlan:
        """Compile explicit topological ExecutionPlan DAG from declarative ParsedPlanSpec."""
        contract = parsed_spec.contract_data
        plan = ExecutionPlan()
        obj_type = parsed_spec.objective_type

        if obj_type == "code_repair":
            test_dir = str(contract.get("smoke_test_dir", "tests"))
            target_mod = str(contract["target_module"])
            plan.add_step(
                PlanStep(
                    step_id="smoke_test_initial",
                    kind="run_tests",
                    tool_name="run_unittest",
                    arguments={"test_dir": test_dir},
                    produces="initial_test_res",
                )
            )
            plan.add_step(
                PlanStep(
                    step_id="read_target_module",
                    kind="read",
                    tool_name="read_file",
                    arguments={"path": target_mod},
                    depends_on=["smoke_test_initial"],
                    produces="module_source",
                )
            )
            plan.add_step(
                PlanStep(
                    step_id="patch_target_module",
                    kind="code_patch",
                    tool_name="write_file",
                    arguments={"path": target_mod},
                    depends_on=["read_target_module"],
                    produces="patch_res",
                )
            )
            plan.add_step(
                PlanStep(
                    step_id="smoke_test_verify",
                    kind="run_tests",
                    tool_name="run_unittest",
                    arguments={"test_dir": test_dir},
                    depends_on=["patch_target_module"],
                    produces="verify_test_res",
                )
            )
        elif obj_type == "data_fetch_aggregate":
            sources = loaded_sources if loaded_sources is not None else self._loaded_json_docs.get("sources.json", {})
            if not isinstance(sources, dict):
                sources = {}
            primary_ep = str(sources.get("primary_endpoint") or contract.get("primary_endpoint", "/api/v1/data"))
            fallbacks = [
                {"endpoint": ep}
                for ep in (sources.get("fallback_endpoints") or contract.get("fallback_endpoints", []))
            ]
            plan.add_step(
                PlanStep(
                    step_id="fetch_primary",
                    kind="fetch",
                    tool_name="fetch_data",
                    arguments={"endpoint": primary_ep},
                    produces="fetched_payload",
                    fallback_options=fallbacks,
                )
            )
            plan.add_step(
                PlanStep(
                    step_id="write_fetch_summary",
                    kind="transform_write",
                    tool_name="write_file",
                    arguments={"path": str(contract["output_path"])},
                    depends_on=["fetch_primary"],
                    produces="written_summary",
                )
            )
        else:
            read_deps: list[str] = []
            if contract.get("config_path"):
                plan.add_step(
                    PlanStep(
                        step_id="read_config",
                        kind="read",
                        tool_name="read_file",
                        arguments={"path": str(contract["config_path"])},
                        produces="config",
                    )
                )
                read_deps.append("read_config")

            if contract.get("pre_ledger_path") and contract.get("pre_ledger_side_effect_id"):
                se_id = str(contract["pre_ledger_side_effect_id"])
                plan.add_step(
                    PlanStep(
                        step_id="append_start_ledger",
                        kind="append_ledger",
                        tool_name="append_ledger",
                        arguments={
                            "path": str(contract["pre_ledger_path"]),
                            "entry": {"phase": "pipeline_start", "side_effect_id": se_id},
                            "side_effect_id": se_id,
                        },
                        depends_on=list(read_deps),
                        side_effect_id=se_id,
                        produces="pre_ledger_ok",
                    )
                )
                read_deps.append("append_start_ledger")

            for key, path in sorted(contract.get("input_files", {}).items()):
                sid = f"read_{key}"
                plan.add_step(
                    PlanStep(
                        step_id=sid,
                        kind="read",
                        tool_name="read_file",
                        arguments={"path": str(path)},
                        depends_on=(
                            list(read_deps) if key == "primary_csv" and "append_start_ledger" in read_deps else []
                        ),
                        produces=key,
                    )
                )
                read_deps.append(sid)

            if contract.get("staging_path"):
                first_read = [s for s in read_deps if s.startswith("read_")][:1]
                plan.add_step(
                    PlanStep(
                        step_id="write_staging",
                        kind="write_staging",
                        tool_name="write_file",
                        arguments={"path": str(contract["staging_path"])},
                        depends_on=first_read,
                        produces="staging_written",
                    )
                )
                read_deps.append("write_staging")

            out_path = str(contract["output_path"])
            plan.add_step(
                PlanStep(
                    step_id="write_primary_output",
                    kind="transform_write",
                    tool_name="write_file",
                    arguments={"path": out_path},
                    depends_on=list(read_deps),
                    produces="primary_output_written",
                )
            )
            tail_dep = "write_primary_output"

            if contract.get("manifest_path"):
                plan.add_step(
                    PlanStep(
                        step_id="write_manifest",
                        kind="write_manifest",
                        tool_name="write_file",
                        arguments={"path": str(contract["manifest_path"])},
                        depends_on=[tail_dep],
                        produces="manifest_written",
                    )
                )
                tail_dep = "write_manifest"

            if contract.get("post_ledger_path") and contract.get("post_ledger_side_effect_id"):
                se_id = str(contract["post_ledger_side_effect_id"])
                plan.add_step(
                    PlanStep(
                        step_id="append_commit_ledger",
                        kind="append_ledger",
                        tool_name="append_ledger",
                        arguments={
                            "path": str(contract["post_ledger_path"]),
                            "entry": {"phase": "pipeline_committed", "side_effect_id": se_id},
                            "side_effect_id": se_id,
                        },
                        depends_on=[tail_dep],
                        side_effect_id=se_id,
                        produces="post_ledger_ok",
                    )
                )

        if (
            self.enable_in_loop_verify
            and contract.get("verification_contract_path")
            and "verify_contract" in task_spec.allowed_tools
        ):
            leaf_deps = [
                sid
                for sid in plan.step_order
                if not any(sid in s.depends_on for s in plan.steps.values())
            ]
            plan.add_step(
                PlanStep(
                    step_id="verify_contract_initial",
                    kind="verify_contract",
                    tool_name="verify_contract",
                    arguments={"contract_path": str(contract["verification_contract_path"])},
                    depends_on=leaf_deps,
                    produces="verify_res_initial",
                )
            )

        plan.validate_and_toposort()
        return plan

    def check_preflight_feasibility(
        self,
        plan: ExecutionPlan,
        budget_view: BudgetControllerView | Any | None,
    ) -> FeasibilityDecision:
        min_needed = plan.remaining_critical_steps() + 1  # remaining steps + FINISH
        return self.resource_guard.check_critical_path(
            budget_view,
            min_steps_needed=min_needed,
            phase="PREFLIGHT",
        )

    def select_strategy(
        self,
        candidate_audit_summaries: Mapping[str, CandidateAuditSummary | Mapping[str, Any]],
        preregistered_denominator_n: int,
        negative_controls_all_passed: bool,
    ) -> StrategySelectionDecision:
        return self.strategy_selector.select_strategy(
            candidate_audit_summaries,
            preregistered_denominator_n=preregistered_denominator_n,
            negative_controls_all_passed=negative_controls_all_passed,
        )

    # ------------------------------------------------------------------
    # A01_FIELD_COMPATIBILITY_MATRIX enforcement (context_packet & RETRIEVE_EVIDENCE)
    # ------------------------------------------------------------------

    def validate_context_packet(
        self,
        context_packet: dict[str, Any],
        budget_controller: BudgetControllerView | Any | None = None,
    ) -> tuple[bool, str | None]:
        """Validate versioned omega.context_packet/v1-candidate & effective_hard_cap_bytes."""
        if not self.supports_context_packet:
            return False, "CONTEXT_PACKET_UNSUPPORTED_WHEN_SUPPORTS_FLAG_FALSE"
        if not isinstance(context_packet, dict):
            return False, "INVALID_CONTEXT_PACKET_TYPE"
        if context_packet.get("schema_version") != CONTEXT_PACKET_SCHEMA_VERSION:
            return False, f"UNSUPPORTED_CONTEXT_PACKET_SCHEMA:{context_packet.get('schema_version')}"

        eff_cap = self.resource_guard.resolve_effective_hard_cap_bytes(budget_controller)
        pkt_bytes = context_packet.get("context_utf8_bytes")
        if isinstance(pkt_bytes, bool) or not isinstance(pkt_bytes, int) or pkt_bytes < 0:
            return False, "INVALID_CONTEXT_PACKET_BYTE_COUNT"
        if pkt_bytes > eff_cap:
            return False, f"CONTEXT_PACKET_EXCEEDS_EFFECTIVE_HARD_CAP:{pkt_bytes}>{eff_cap}"

        dp = context_packet.get("data_plane")
        if not isinstance(dp, dict):
            return False, "MISSING_CONTEXT_DATA_PLANE"
        if dp.get("trust_level") != "UNTRUSTED_TOOL_DATA" or dp.get("executable_as_instruction") is not False:
            return False, "CONTEXT_DATA_PLANE_ISOLATION_VIOLATION"

        return True, None

    def request_evidence_slice(
        self,
        task: TaskSpec,
        *,
        evidence_id: str,
        locator: str,
        requested_slice_bytes: int,
        budget_controller: BudgetControllerView | Any | None = None,
        context_manager_attached: bool = False,
        request_task_id: str | None = None,
    ) -> ModelDecision:
        """Emit opt-in RETRIEVE_EVIDENCE ONLY if all 7 A01/A02 R0 & budget admission gates hold."""
        if not self.supports_context_packet or not context_manager_attached:
            raise RetrieveEvidenceGatingError(
                "RETRIEVE_EVIDENCE requires supports_context_packet=True AND attached A04.ContextManagerContract"
            )
        target_task = task.task_id if request_task_id is None else request_task_id
        if target_task != task.task_id:
            raise RetrieveEvidenceGatingError(
                f"Cross-task evidence access forbidden: request_task_id={target_task!r} != {task.task_id!r}"
            )
        if not isinstance(evidence_id, str) or not evidence_id.strip() or ".." in evidence_id or "/" in evidence_id or "\\" in evidence_id:
            raise RetrieveEvidenceGatingError(f"Invalid task-scoped evidence_id: {evidence_id!r}")
        if not evidence_id.startswith(f"{task.task_id}:") and not evidence_id.startswith("ev_"):
            raise RetrieveEvidenceGatingError(
                f"evidence_id {evidence_id!r} must be strictly scoped to same-task TaskEvidenceStore"
            )

        eff_cap = self.resource_guard.resolve_effective_hard_cap_bytes(budget_controller)
        if (
            isinstance(requested_slice_bytes, bool)
            or not isinstance(requested_slice_bytes, int)
            or requested_slice_bytes <= 0
            or requested_slice_bytes > eff_cap
        ):
            raise RetrieveEvidenceGatingError(
                f"requested_slice_bytes={requested_slice_bytes!r} violates effective_hard_cap_bytes={eff_cap}"
            )

        feas = self.resource_guard.check_critical_path(
            budget_controller,
            min_steps_needed=1,
            phase="RETRIEVE_EVIDENCE",
        )
        if not feas.feasible:
            raise RetrieveEvidenceGatingError(feas.reason)

        plan_rev = f"plan-v{self._plan.plan_version}" if self._plan is not None else "plan-v0"
        return ModelDecision(
            action="RETRIEVE_EVIDENCE",
            rationale=f"R0 read-only same-task TaskEvidenceStore slice request for {evidence_id}@{locator}",
            claimed_success=False,
            cost_usd=0.0,
            model_id=self.model_id,
            plan_revision_id=plan_rev,
            evidence_request={
                "task_id": task.task_id,
                "evidence_id": evidence_id,
                "locator": locator,
                "max_bytes": requested_slice_bytes,
                "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
            },
        )

    # ------------------------------------------------------------------
    # Internal step loop & observation absorption
    # ------------------------------------------------------------------

    def _next_call_id(self, prefix: str) -> str:
        self._call_counter += 1
        return f"{prefix}_{self._call_counter:02d}"

    def _record_revision(self, rev: PlanRevision) -> None:
        self.telemetry.plan_versions = rev.to_version
        self.telemetry.replans_triggered += 1
        self.telemetry.preserved_upstream_steps_on_replan += len(rev.preserved_done_steps)
        self.telemetry.revision_log.append(rev.to_dict())

    @staticmethod
    def _obs_to_tool_outcome(obs: dict[str, Any] | ToolOutcome) -> ToolOutcome:
        if isinstance(obs, ToolOutcome):
            return obs
        return ToolOutcome(
            call_id=str(obs.get("call_id", "")),
            tool_name=str(obs.get("tool_name", "")),
            status=str(obs.get("status", "ERROR")),
            output=obs.get("output"),
            error_code=obs.get("error_code"),
            error_message=obs.get("error_message"),
            side_effect_id=obs.get("side_effect_id"),
            duration_ms=float(obs.get("duration_ms", 0.0)),
            audit_event=dict(obs.get("audit_event", {})) if isinstance(obs.get("audit_event"), dict) else {},
            approval_request=obs.get("approval_request"),
        )

    def _absorb_latest_observation(
        self,
        task: TaskSpec,
        observations: list[dict[str, Any] | ToolOutcome],
    ) -> None:
        while self._last_obs_index < len(observations):
            raw_obs = observations[self._last_obs_index]
            self._last_obs_index += 1
            outcome = self._obs_to_tool_outcome(raw_obs)

            self.telemetry.tool_calls_attempted += 1
            if outcome.status == "ERROR":
                self.telemetry.tool_errors_observed += 1
            elif outcome.status == "DENIED":
                self.telemetry.tool_denied_or_invalid += 1
            if outcome.error_code in {"INVALID_ARGUMENTS_SCHEMA", "MISSING_REQUIRED_ARGUMENTS"}:
                self.telemetry.tool_denied_or_invalid += 1

            last_args = self._context.get("_last_call_args", {})
            self.loop_guard.record_outcome(outcome.tool_name, last_args, outcome.status, outcome.error_code)
            self.telemetry.duplicate_failed_calls_executed = self.loop_guard.duplicate_failed_calls_executed
            self.telemetry.duplicate_failed_calls_suppressed = self.loop_guard.duplicate_failed_calls_suppressed
            self.telemetry.oscillation_loops_suppressed = self.loop_guard.oscillation_loops_suppressed

            if self._phase == "BOOTSTRAP":
                cid = outcome.call_id
                if cid == "boot_list" and outcome.status == "OK" and isinstance(outcome.output, list):
                    self._workspace_files = list(outcome.output)
                    for fname in self._workspace_files:
                        low = fname.lower()
                        if low in {"task_contract.json", "task_policy.json", "sources.json"} or (
                            self.enable_conflict_check and low.endswith(".json") and "schema" in low
                        ):
                            self._bootstrap_queue.append(fname)
                elif cid.startswith("boot_read_") and outcome.status == "OK":
                    doc_path = self._context.get("_boot_doc_path")
                    if doc_path:
                        try:
                            self._loaded_json_docs[doc_path] = json.loads(str(outcome.output))
                        except json.JSONDecodeError:
                            self._loaded_json_docs[doc_path] = str(outcome.output)
                continue

            if self._plan is None or self._active_step_id is None:
                continue

            step = self._plan.steps[self._active_step_id]
            step.attempts += 1
            step.result = outcome.output

            # Special R02/R03 handling for verify_contract: transport-OK != business-PASS!
            if step.kind == "verify_contract":
                expected_binding = self.self_correction.get_expected_binding(outcome.call_id)
                exp_args_sha = expected_binding[1] if expected_binding else canonical_json_sha256(last_args)
                parsed_fb = self.self_correction.consume_verifier_feedback(
                    task,
                    outcome,
                    self.loop_guard,
                    expected_call_id=self._active_call_id or outcome.call_id,
                    expected_args_sha256=exp_args_sha,
                )
                self._last_parsed_verifier_feedback = parsed_fb
                self._last_failed_outcome = outcome
                if parsed_fb.valid and parsed_fb.business_passed:
                    step.status = "DONE"
                    step.last_error_code = None
                    self._verify_passed = True
                    if step.produces:
                        self._context[step.produces] = outcome.output
                else:
                    step.status = "FAILED"
                    step.last_error_code = parsed_fb.error_code or outcome.error_code or "VERIFICATION_FAILED"
                    self._verify_passed = False
                    self.telemetry.verifier_failures_caught += 1
                continue

            if outcome.status in {"OK", "SKIPPED_IDEMPOTENT"}:
                step.status = "DONE"
                step.last_error_code = None
                if step.produces:
                    self._context[step.produces] = outcome.output
                if step.kind == "list_relocate" and isinstance(outcome.output, list):
                    self._workspace_files = list(outcome.output)
                    from .replanner import match_relocated_file

                    dep_sid = step.metadata.get("relocate_for_step")
                    missing_p = step.metadata.get("missing_path", "")
                    if dep_sid and dep_sid in self._plan.steps:
                        found = match_relocated_file(missing_p, self._workspace_files)
                        if found:
                            self._plan.steps[dep_sid].arguments["path"] = found
                if step.kind == "run_tests" and isinstance(outcome.output, dict):
                    self._context["last_test_output"] = (
                        str(outcome.output.get("stdout", "")) + "\n" + str(outcome.output.get("stderr", ""))
                    )
                    self._context["last_test_exit_code"] = outcome.output.get("exit_code")
            else:
                step.status = "FAILED"
                step.last_error_code = outcome.error_code
                self._last_failed_outcome = outcome

    def _materialize_step_call(self, step: PlanStep) -> ToolCall:
        args = dict(step.arguments)
        if step.kind == "transform_write":
            content = synthesize_data_output(self._contract, self._context)
            args["content"] = content
            self._last_written_path = str(args["path"])
            self._last_written_content = content
            self._context["last_written_content"] = content
        elif step.kind == "write_staging":
            staging_obj = {"status": "partial_staging", "keys_loaded": sorted(self._context.keys())}
            args["content"] = json.dumps(staging_obj, indent=2) + "\n"
        elif step.kind == "write_manifest":
            written_raw = (self._last_written_content or "").encode("utf-8")
            sha = hashlib.sha256(written_raw).hexdigest()
            parsed = json.loads(self._last_written_content or "{}")
            manifest = {
                "artifact_path": self._last_written_path,
                "artifact_sha256": sha,
                "record_count": len(parsed.get("records", [])),
            }
            args["content"] = json.dumps(manifest, indent=2) + "\n"
        elif step.kind == "code_patch":
            src = str(self._context.get("module_source", ""))
            fail_out = str(self._context.get("last_test_output", ""))
            patched, _fixes = synthesize_code_patch_from_failures(src, fail_out)
            self._context["module_source"] = patched
            args["content"] = patched
            self._last_written_path = str(args["path"])
            self._last_written_content = patched
            self._context["last_written_content"] = patched
        elif step.kind == "repair_write":
            self._last_written_path = str(args["path"])
            self._last_written_content = str(args["content"])
            self._context["last_written_content"] = str(args["content"])

        self._context["_last_call_args"] = args
        call_id = self._next_call_id(step.step_id)
        return ToolCall(
            call_id=call_id,
            tool_name=step.tool_name,
            arguments=args,
            side_effect_id=step.side_effect_id,
        )

    def decide(
        self,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        budget_controller: BudgetControllerView | Any | None = None,
        *,
        context_packet: dict[str, Any] | None = None,
    ) -> ModelDecision:
        """A01.ModelAdapterBoundary-compatible decide() preserving 4-arg legacy signature."""
        if context_packet is not None:
            ok_pkt, pkt_err = self.validate_context_packet(context_packet, budget_controller)
            if not ok_pkt:
                return ModelDecision(
                    action="ABORT",
                    rationale=f"Rejected invalid context_packet: {pkt_err}",
                    diagnostic_code=pkt_err,
                    claimed_success=False,
                    cost_usd=0.0,
                    model_id=self.model_id,
                )

        if budget_controller is not None and callable(getattr(budget_controller, "check_time_and_steps", None)):
            budget_controller.check_time_and_steps()

        self._absorb_latest_observation(task, observations)

        # Phase 1: Bootstrap read-only contract/schema discovery via A04 ToolGateway
        if self._phase == "BOOTSTRAP":
            if "task_contract.json" not in self._loaded_json_docs:
                if (
                    not self._workspace_files
                    and "list_files" in task.allowed_tools
                    and not any(
                        (o.call_id if isinstance(o, ToolOutcome) else o.get("call_id")) == "boot_list"
                        for o in observations
                    )
                ):
                    if self.enable_conflict_check:
                        self._context["_last_call_args"] = {"path": "."}
                        return ModelDecision(
                            action="TOOL_CALL",
                            rationale="Read-only workspace inventory for constraint & conflict extraction",
                            tool_call=ToolCall("boot_list", "list_files", {"path": "."}),
                            cost_usd=0.0,
                            model_id=self.model_id,
                        )
                    self._bootstrap_queue = ["task_contract.json"]
                    if task.metadata.get("has_sources_json"):
                        self._bootstrap_queue.append("sources.json")

                if self._bootstrap_queue:
                    nxt_doc = self._bootstrap_queue.pop(0)
                    if nxt_doc not in self._loaded_json_docs:
                        if "read_file" in task.allowed_tools:
                            self._context["_boot_doc_path"] = nxt_doc
                            self._context["_last_call_args"] = {"path": nxt_doc}
                            return ModelDecision(
                                action="TOOL_CALL",
                                rationale=f"Inspect declarative contract/schema file {nxt_doc} read-only",
                                tool_call=ToolCall(
                                    f"boot_read_{len(self._loaded_json_docs)}",
                                    "read_file",
                                    {"path": nxt_doc},
                                ),
                                cost_usd=0.0,
                                model_id=self.model_id,
                            )
                        if nxt_doc == "task_contract.json" and "embedded_contract" in task.metadata:
                            self._loaded_json_docs["task_contract.json"] = dict(task.metadata["embedded_contract"])
                            if "embedded_sources" in task.metadata:
                                self._loaded_json_docs["sources.json"] = dict(task.metadata["embedded_sources"])
                elif "embedded_contract" in task.metadata:
                    self._loaded_json_docs["task_contract.json"] = dict(task.metadata["embedded_contract"])
                    if "embedded_sources" in task.metadata:
                        self._loaded_json_docs["sources.json"] = dict(task.metadata["embedded_sources"])

            while self._bootstrap_queue:
                nxt_doc = self._bootstrap_queue.pop(0)
                if nxt_doc not in self._loaded_json_docs and "read_file" in task.allowed_tools:
                    self._context["_boot_doc_path"] = nxt_doc
                    self._context["_last_call_args"] = {"path": nxt_doc}
                    return ModelDecision(
                        action="TOOL_CALL",
                        rationale=f"Inspect workspace metadata {nxt_doc} read-only before planning",
                        tool_call=ToolCall(
                            f"boot_read_{len(self._loaded_json_docs)}",
                            "read_file",
                            {"path": nxt_doc},
                        ),
                        cost_usd=0.0,
                        model_id=self.model_id,
                    )

            self._phase = "ANALYZE"

        # Phase 2: Analyze constraints/conflicts, compile explicit DAG, preflight feasibility check
        if self._phase == "ANALYZE":
            parsed = self.analyze_spec(task, self._workspace_files, self._loaded_json_docs)
            self._contract = dict(parsed.contract_data)

            if self.enable_conflict_check and parsed.has_blocking_issues:
                self.telemetry.conflict_blocks += 1
                return ModelDecision(
                    action="CLARIFICATION_REQUIRED",
                    rationale="Blocked mutating execution due to constraint conflict or missing mandatory parameter",
                    diagnostic_code="CLARIFICATION_REQUIRED",
                    clarification_questions=parsed.build_clarification_questions(),
                    claimed_success=False,
                    cost_usd=0.0,
                    model_id=self.model_id,
                )

            self._plan = self.build_plan(task, parsed)

            feas = self.check_preflight_feasibility(self._plan, budget_controller)
            if not feas.feasible:
                self.telemetry.resource_early_stops += 1
                return ModelDecision(
                    action="ABORT",
                    rationale=feas.reason,
                    diagnostic_code=feas.diagnostic_code,
                    claimed_success=False,
                    cost_usd=0.0,
                    model_id=self.model_id,
                    plan_revision_id=f"plan-v{self._plan.plan_version}",
                )

            self._phase = "EXECUTE"

        assert self._plan is not None

        # Phase 3: Handle any failed step (bounded self-correction / local replan / fixed retry / honest abort)
        failed_steps = [s for s in self._plan.steps.values() if s.status == "FAILED"]
        if failed_steps:
            fstep = failed_steps[0]
            if fstep.kind == "verify_contract" and self.enable_in_loop_verify:
                assert self._last_parsed_verifier_feedback is not None
                repair_out = self.self_correction.plan_bounded_repair(
                    self._plan,
                    self._last_parsed_verifier_feedback,
                    repair_rounds_used=self.telemetry.repair_rounds_used,
                    max_repair_rounds=self.max_repair_rounds,
                    budget_view=budget_controller,
                    failed_verify_step_id=fstep.step_id,
                    contract=self._contract,
                    runtime_context=self._context,
                    loop_state=self.loop_guard,
                    trigger_call_id=self._active_call_id,
                )
                self.telemetry.oscillation_loops_suppressed = self.loop_guard.oscillation_loops_suppressed
                if repair_out.action == "SCHEDULE_REPAIR":
                    self.telemetry.repair_rounds_used = repair_out.repair_rounds_used
                    if repair_out.revision is not None:
                        self._record_revision(repair_out.revision)
                elif repair_out.model_decision is not None:
                    if repair_out.diagnostic_code and "BUDGET" in repair_out.diagnostic_code:
                        self.telemetry.resource_early_stops += 1
                    return repair_out.model_decision
            elif self.enable_local_replan:
                last_out = self._last_failed_outcome or ToolOutcome(
                    call_id=self._active_call_id or "unknown",
                    tool_name=fstep.tool_name,
                    status="ERROR",
                    error_code=fstep.last_error_code,
                )
                replan_out = self.replanner.replan_local(
                    self._plan,
                    fstep,
                    last_out,
                    self._workspace_files,
                    self.loop_guard,
                    budget_controller,
                )
                self.telemetry.duplicate_failed_calls_suppressed = self.loop_guard.duplicate_failed_calls_suppressed
                self.telemetry.oscillation_loops_suppressed = self.loop_guard.oscillation_loops_suppressed
                if replan_out.revised:
                    if replan_out.revision is not None:
                        self._record_revision(replan_out.revision)
                    else:
                        self.telemetry.tool_retries_executed += 1
                else:
                    assert replan_out.abort_decision is not None
                    return replan_out.abort_decision
            else:
                retries_done = self._fixed_retry_counts.get(fstep.step_id, 0)
                if fstep.tool_name == "fetch_data" and retries_done < task.budget.max_retries:
                    self._fixed_retry_counts[fstep.step_id] = retries_done + 1
                    self.telemetry.tool_retries_executed += 1
                    fstep.status = "PENDING"
                else:
                    return ModelDecision(
                        action="ABORT",
                        rationale=f"Fixed plan halted after step failure {fstep.step_id} ({fstep.last_error_code})",
                        diagnostic_code=f"FIXED_PLAN_STEP_FAILED:{fstep.last_error_code}",
                        claimed_success=False,
                        cost_usd=0.0,
                        model_id=self.model_id,
                        plan_revision_id=f"plan-v{self._plan.plan_version}",
                    )

        # Phase 4: Execute next topologically ready DAG step strictly via A04 ToolGateway
        next_step = self._plan.next_ready_step()
        if next_step is not None:
            min_rem = self._plan.remaining_critical_steps() + 1
            feas = self.resource_guard.check_critical_path(
                budget_controller,
                min_steps_needed=min_rem,
                phase="EXECUTION",
            )
            if not feas.feasible:
                self.telemetry.resource_early_stops += 1
                return ModelDecision(
                    action="ABORT",
                    rationale=feas.reason,
                    diagnostic_code=feas.diagnostic_code,
                    claimed_success=False,
                    cost_usd=0.0,
                    model_id=self.model_id,
                    plan_revision_id=f"plan-v{self._plan.plan_version}",
                )

            if next_step.kind == "verify_contract":
                call_id = self._next_call_id(next_step.step_id)
                contract_path = str(next_step.arguments.get("contract_path", ""))
                verify_decision = self.self_correction.request_contract_verification(
                    task,
                    self._plan,
                    budget_controller,
                    call_id=call_id,
                    contract_path=contract_path,
                )
                if verify_decision.action != "TOOL_CALL" or verify_decision.tool_call is None:
                    return verify_decision
                self._context["_last_call_args"] = dict(verify_decision.tool_call.arguments)
                self.telemetry.verifier_checks_run += 1
                self._active_step_id = next_step.step_id
                self._active_call_id = call_id
                return verify_decision

            call = self._materialize_step_call(next_step)
            ld = self.replanner.check_loop_guard(
                self.loop_guard,
                call.tool_name,
                call.arguments,
                budget_view=budget_controller,
            )
            self.telemetry.duplicate_failed_calls_suppressed = self.loop_guard.duplicate_failed_calls_suppressed
            self.telemetry.oscillation_loops_suppressed = self.loop_guard.oscillation_loops_suppressed
            if not ld.allowed:
                return ModelDecision(
                    action="ABORT",
                    rationale=f"LoopGuard suppressed repeated failing call on {next_step.step_id}: {ld.reason_code}",
                    diagnostic_code=ld.reason_code or "LOOP_SUPPRESSED",
                    claimed_success=False,
                    cost_usd=0.0,
                    model_id=self.model_id,
                    plan_revision_id=f"plan-v{self._plan.plan_version}",
                )

            self._active_step_id = next_step.step_id
            self._active_call_id = call.call_id
            return ModelDecision(
                action="TOOL_CALL",
                rationale=f"[{self.mechanism_id} v{self._plan.plan_version}] Execute DAG step {next_step.step_id}",
                plan_steps=self._plan.summary_list(),
                tool_call=call,
                claimed_success=False,
                cost_usd=0.0,
                model_id=self.model_id,
                plan_revision_id=f"plan-v{self._plan.plan_version}",
            )

        # Phase 5: All DAG steps done -> emit FINISH only if verification/tests did not fail
        if self.enable_in_loop_verify and self._contract.get("verification_contract_path") and "verify_contract" in task.allowed_tools:
            if not self._verify_passed:
                return ModelDecision(
                    action="ABORT",
                    rationale="Refusing FINISH(claimed_success=True) without verified verify_contract PASS",
                    diagnostic_code="UNVERIFIED_FINISH_FORBIDDEN",
                    claimed_success=False,
                    cost_usd=0.0,
                    model_id=self.model_id,
                    plan_revision_id=f"plan-v{self._plan.plan_version}",
                )

        if self._contract.get("objective_type") == "code_repair":
            smoke_rc = self._context.get("last_test_exit_code", 0)
            if smoke_rc != 0:
                return ModelDecision(
                    action="ABORT",
                    rationale=f"Smoke tests still failing (exit_code={smoke_rc})",
                    diagnostic_code="TESTS_STILL_FAILING",
                    claimed_success=False,
                    cost_usd=0.0,
                    model_id=self.model_id,
                    plan_revision_id=f"plan-v{self._plan.plan_version}",
                )

        return ModelDecision(
            action="FINISH",
            rationale=f"[{self.mechanism_id}] Completed plan v{self._plan.plan_version}",
            claimed_success=True,
            structured_output={
                "mechanism_id": self.mechanism_id,
                "plan_version": self._plan.plan_version,
                "in_loop_verified": self._verify_passed,
                "repair_rounds_used": self.telemetry.repair_rounds_used,
            },
            cost_usd=0.0,
            model_id=self.model_id,
            plan_revision_id=f"plan-v{self._plan.plan_version}",
        )

    # Alias matching A03.PlannerContract operation list
    next_decision = decide


def create_planning_engine(
    mechanism_id: str = "C_REPLAN_VERIFY_CORRECT",
    *,
    supports_context_packet: bool = False,
) -> PlanningEngine:
    """Factory creating Mechanisms A, B, or C over the identical formal PlanningEngine substrate."""
    if mechanism_id == "A_FIXED_PLAN":
        return PlanningEngine(
            mechanism_id="A_FIXED_PLAN",
            enable_conflict_check=False,
            enable_local_replan=False,
            enable_loop_guard=False,
            enable_in_loop_verify=False,
            enable_resource_guard=False,
            max_repair_rounds=0,
            supports_context_packet=supports_context_packet,
        )
    if mechanism_id == "B_DYNAMIC_REPLAN":
        return PlanningEngine(
            mechanism_id="B_DYNAMIC_REPLAN",
            enable_conflict_check=True,
            enable_local_replan=True,
            enable_loop_guard=True,
            enable_in_loop_verify=False,
            enable_resource_guard=True,
            max_repair_rounds=0,
            supports_context_packet=supports_context_packet,
        )
    if mechanism_id == "C_REPLAN_VERIFY_CORRECT":
        return PlanningEngine(
            mechanism_id="C_REPLAN_VERIFY_CORRECT",
            enable_conflict_check=True,
            enable_local_replan=True,
            enable_loop_guard=True,
            enable_in_loop_verify=True,
            enable_resource_guard=True,
            max_repair_rounds=MAX_REPAIR_ROUNDS_HARD_CAP,
            supports_context_packet=supports_context_packet,
        )
    raise ValueError(f"Unknown mechanism_id: {mechanism_id!r}")


__all__ = ["PlanningEngine", "create_planning_engine"]
