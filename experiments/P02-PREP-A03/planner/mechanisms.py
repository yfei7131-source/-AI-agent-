"""Mechanisms A, B, and C implemented as task-ID-agnostic ModelAdapters on P02-01 AgentRuntime.

- A_FIXED_PLAN: Fixed static DAG plan + bounded execution (no conflict check, no local replan,
  no loop suppression, no in-loop independent verification, no lookahead resource guard).
- B_DYNAMIC_REPLAN: Adds SpecAnalyzer conflict/constraint extraction, LoopGuard duplicate &
  oscillation suppression, local DAG replanning (preserving completed upstream steps &
  side_effect_ids), and lookahead ResourceGuard.
- C_REPLAN_VERIFY_CORRECT: Inherits Mechanism B verbatim and adds read-only independent
  contract verification (`verify_contract`) + bounded diagnostic-driven self-correction
  (max_repair_rounds <= 2) with honest FAILED termination (FSR = 0) when unfixable or out of budget.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
from typing import Any

_P02_01_DIR = pathlib.Path(__file__).resolve().parents[2] / "P02-01"
if str(_P02_01_DIR) not in sys.path:
    sys.path.insert(0, str(_P02_01_DIR))

from runner.budget import TaskBudgetController  # noqa: E402
from runner.model_adapter import ModelAdapter  # noqa: E402

from .contracts import MechanismTelemetry, ModelDecision, PlanStep, TaskSpec, ToolCall  # noqa: E402
from .dag_planner import ExecutionPlan  # noqa: E402
from .loop_guard import DETERMINISTIC_PERMANENT_ERRORS, LoopGuard  # noqa: E402
from .resource_guard import ResourceGuard  # noqa: E402
from .spec_analyzer import SpecAnalyzer  # noqa: E402
from .synthesizers import (  # noqa: E402
    repair_data_output_from_diagnostics,
    synthesize_code_patch_from_failures,
    synthesize_data_output,
)


def _match_relocated_file(missing_path: str, workspace_files: list[str]) -> str | None:
    """Find best relocated/versioned match for a missing file from real `list_files` output."""
    target = pathlib.PurePosixPath(missing_path.replace("\\", "/"))
    stem = target.stem.lower()
    suffix = target.suffix.lower()
    candidates = []
    for f in workspace_files:
        p = pathlib.PurePosixPath(f)
        if p.suffix.lower() != suffix:
            continue
        if p.name.lower() == target.name.lower():
            return f
        if stem and stem in p.stem.lower():
            candidates.append(f)
    return sorted(candidates)[0] if candidates else None


class PlanningMechanismAdapter(ModelAdapter):
    """Unified parameterized controller implementing Mechanisms A, B, and C over identical substrate."""

    adapter_layer = "LAYER_1_DETERMINISTIC_PLANNING_MECHANISM_ONLY"

    def __init__(
        self,
        *,
        mechanism_id: str,
        enable_conflict_check: bool,
        enable_local_replan: bool,
        enable_loop_guard: bool,
        enable_in_loop_verify: bool,
        enable_resource_guard: bool,
        max_repair_rounds: int = 2,
        max_transient_retries_per_target: int = 2,
    ) -> None:
        self.mechanism_id = mechanism_id
        self.model_id = f"deterministic-planner-{mechanism_id.lower()}-v0.1"
        self.enable_conflict_check = enable_conflict_check
        self.enable_local_replan = enable_local_replan
        self.enable_loop_guard = enable_loop_guard
        self.enable_in_loop_verify = enable_in_loop_verify
        self.enable_resource_guard = enable_resource_guard
        self.max_repair_rounds = max_repair_rounds
        self.max_transient_retries_per_target = max_transient_retries_per_target

        self.spec_analyzer = SpecAnalyzer()
        self.loop_guard = LoopGuard(
            max_transient_attempts_per_sig=max_transient_retries_per_target,
            max_same_diagnostic_repeats=2,
            enabled=enable_loop_guard,
        )
        self.resource_guard = ResourceGuard(enabled=enable_resource_guard)
        self.telemetry = MechanismTelemetry(mechanism_id=mechanism_id)

        # Per-task execution state
        self._plan: ExecutionPlan | None = None
        self._contract: dict[str, Any] = {}
        self._workspace_files: list[str] = []
        self._loaded_json_docs: dict[str, Any] = {}
        self._context: dict[str, Any] = {}
        self._phase: str = "BOOTSTRAP"  # BOOTSTRAP -> ANALYZE -> EXECUTE -> VERIFY -> DONE
        self._bootstrap_queue: list[str] = []
        self._active_step_id: str | None = None
        self._call_counter: int = 0
        self._last_obs_index: int = 0
        self._last_written_path: str | None = None
        self._last_written_content: str | None = None
        self._verify_passed: bool = False
        self._fixed_retry_counts: dict[str, int] = {}

    def _next_call_id(self, prefix: str) -> str:
        self._call_counter += 1
        return f"{prefix}_{self._call_counter:02d}"

    def _synth_tokens(self, action_weight: int = 1) -> tuple[int, int]:
        # Synthetic deterministic bookkeeping tokens (strictly NOT real LLM tokens; cost_usd = 0.0)
        return (120 * action_weight, 45 * action_weight)

    def _absorb_latest_observation(self, task: TaskSpec, observations: list[dict[str, Any]]) -> None:
        """Process any newly arrived real ToolOutcome from P02-01 AgentRuntime."""
        while self._last_obs_index < len(observations):
            obs = observations[self._last_obs_index]
            self._last_obs_index += 1

            status = str(obs.get("status", ""))
            err_code = obs.get("error_code")
            tool_name = str(obs.get("tool_name", ""))
            self.telemetry.tool_calls_attempted += 1
            if status == "ERROR":
                self.telemetry.tool_errors_observed += 1
            elif status == "DENIED":
                self.telemetry.tool_denied_or_invalid += 1
            if err_code in {"INVALID_ARGUMENTS_SCHEMA", "MISSING_REQUIRED_ARGUMENTS"}:
                self.telemetry.tool_denied_or_invalid += 1

            # Record executed action signature in LoopGuard (tracks duplicates even when suppression disabled!)
            last_args = self._context.get("_last_call_args", {})
            self.loop_guard.record_outcome(tool_name, last_args, status, err_code)
            self.telemetry.duplicate_failed_calls_executed = self.loop_guard.duplicate_failed_calls_executed
            self.telemetry.duplicate_failed_calls_suppressed = self.loop_guard.duplicate_failed_calls_suppressed
            self.telemetry.oscillation_loops_suppressed = self.loop_guard.oscillation_loops_suppressed

            if self._phase == "BOOTSTRAP":
                cid = str(obs.get("call_id", ""))
                if cid == "boot_list" and status == "OK" and isinstance(obs.get("output"), list):
                    self._workspace_files = list(obs["output"])
                    # Enqueue declarative JSON metadata docs for read-only inspection
                    for f in self._workspace_files:
                        low = f.lower()
                        if low in {"task_contract.json", "task_policy.json", "sources.json"} or (
                            self.enable_conflict_check and low.endswith(".json") and "schema" in low
                        ):
                            self._bootstrap_queue.append(f)
                elif cid.startswith("boot_read_") and status == "OK":
                    doc_path = self._context.get("_boot_doc_path")
                    if doc_path:
                        try:
                            self._loaded_json_docs[doc_path] = json.loads(str(obs["output"]))
                        except json.JSONDecodeError:
                            self._loaded_json_docs[doc_path] = str(obs["output"])
                continue

            if self._plan is None or self._active_step_id is None:
                continue

            step = self._plan.steps[self._active_step_id]
            step.attempts += 1
            step.result = obs.get("output")

            if status in {"OK", "SKIPPED_IDEMPOTENT"}:
                step.status = "DONE"
                step.last_error_code = None
                if step.produces:
                    self._context[step.produces] = obs.get("output")
                if step.kind == "list_relocate" and isinstance(obs.get("output"), list):
                    self._workspace_files = list(obs["output"])
                    # Immediately bind relocated file into dependent step
                    dep_sid = step.metadata.get("relocate_for_step")
                    missing_p = step.metadata.get("missing_path", "")
                    if dep_sid and dep_sid in self._plan.steps:
                        found = _match_relocated_file(missing_p, self._workspace_files)
                        if found:
                            self._plan.steps[dep_sid].arguments["path"] = found
                if step.kind == "verify_contract":
                    self._verify_passed = True
                if step.kind == "run_tests" and isinstance(obs.get("output"), dict):
                    self._context["last_test_output"] = (
                        str(obs["output"].get("stdout", "")) + "\n" + str(obs["output"].get("stderr", ""))
                    )
                    self._context["last_test_exit_code"] = obs["output"].get("exit_code")
            else:
                step.status = "FAILED"
                step.last_error_code = err_code
                if step.kind == "verify_contract":
                    self.telemetry.verifier_failures_caught += 1
                    self._context["last_verifier_output"] = obs.get("output") or {}

    def _build_initial_dag(self, task: TaskSpec, contract: dict[str, Any]) -> ExecutionPlan:
        """Compile explicit topological DAG plan from declarative workspace contract (task-ID agnostic)."""
        plan = ExecutionPlan()
        obj_type = str(contract.get("objective_type", "data_pipeline"))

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
            sources = self._loaded_json_docs.get("sources.json", {})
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
            # Declarative data / file DAG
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
                        depends_on=list(read_deps) if key == "primary_csv" and "append_start_ledger" in read_deps else [],
                        produces=key,
                    )
                )
                read_deps.append(sid)

            # Optional early staging write (used to test pre-flight resource scarcity transactional safety)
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

        plan.validate_and_toposort()
        return plan

    def _try_local_replan(self, failed_step: PlanStep, task: TaskSpec) -> tuple[bool, str]:
        """Mechanism B/C local failure replanning preserving all completed upstream nodes."""
        assert self._plan is not None
        err = failed_step.last_error_code or "UNKNOWN"

        # Case 1: FILE_NOT_FOUND -> discover relocated file via list_files (if not yet matched) and rewrite ONLY failed step
        if err == "FILE_NOT_FOUND" and failed_step.tool_name == "read_file":
            missing_p = str(failed_step.arguments.get("path", ""))
            found = _match_relocated_file(missing_p, self._workspace_files)
            if found and found != missing_p:
                ok_exec, _ = self.loop_guard.can_execute("read_file", {"path": found})
                if ok_exec:
                    rev = self._plan.local_replace_step(
                        failed_step_id=failed_step.step_id,
                        new_arguments={"path": found},
                        reason=f"relocate_missing_file:{missing_p}->{found}",
                    )
                    self._record_revision(rev)
                    return True, f"Locally replanned {failed_step.step_id}: {missing_p} -> {found}"

            if not failed_step.metadata.get("relocation_list_attempted"):
                failed_step.metadata["relocation_list_attempted"] = True
                list_step = PlanStep(
                    step_id=f"discover_for_{failed_step.step_id}",
                    kind="list_relocate",
                    tool_name="list_files",
                    arguments={"path": "."},
                    metadata={"relocate_for_step": failed_step.step_id, "missing_path": missing_p},
                )
                rev = self._plan.local_replace_step(
                    failed_step_id=failed_step.step_id,
                    inserted_prerequisite=list_step,
                    reason=f"discover_relocated_file_for:{missing_p}",
                )
                self._record_revision(rev)
                return True, f"Inserted list_files to locate missing {missing_p}"
            return False, f"No relocated candidate found for {missing_p}"

        # Case 2: Endpoint failure on fetch_data -> bounded retry up to LoopGuard cap, then switch to untried fallback
        if failed_step.tool_name == "fetch_data":
            cur_args = dict(failed_step.arguments)
            # If transient and LoopGuard allows one more attempt on current endpoint, retry once
            if err not in DETERMINISTIC_PERMANENT_ERRORS:
                allowed, _ = self.loop_guard.can_execute("fetch_data", cur_args)
                if allowed:
                    failed_step.status = "PENDING"
                    self.telemetry.tool_retries_executed += 1
                    return True, f"Bounded transient retry for {cur_args.get('endpoint')}"

            # Switch to next untried fallback endpoint
            for fb in failed_step.fallback_options:
                fb_args = dict(fb)
                allowed, _ = self.loop_guard.can_execute("fetch_data", fb_args)
                if allowed:
                    rev = self._plan.local_replace_step(
                        failed_step_id=failed_step.step_id,
                        new_arguments=fb_args,
                        reason=f"endpoint_failover:{cur_args.get('endpoint')}->{fb_args.get('endpoint')}",
                    )
                    self._record_revision(rev)
                    return True, f"Locally replanned endpoint failover to {fb_args.get('endpoint')}"
            return False, f"All endpoints exhausted after {err}"

        return False, f"Unrecoverable tool failure {err} on {failed_step.step_id}"

    def _record_revision(self, rev: Any) -> None:
        self.telemetry.plan_versions = rev.to_version
        self.telemetry.replans_triggered += 1
        self.telemetry.preserved_upstream_steps_on_replan += len(rev.preserved_done_steps)
        self.telemetry.revision_log.append(
            {
                "from_version": rev.from_version,
                "to_version": rev.to_version,
                "trigger_step_id": rev.trigger_step_id,
                "reason": rev.reason,
                "preserved_done_steps": list(rev.preserved_done_steps),
                "replaced_steps": list(rev.replaced_steps),
                "added_steps": list(rev.added_steps),
            }
        )

    def _try_self_correct_from_verifier(
        self,
        failed_verify_step: PlanStep,
        budget_controller: TaskBudgetController | None,
    ) -> tuple[bool, str, str]:
        """Mechanism C bounded self-correction strictly from generic verifier diagnostics."""
        assert self._plan is not None
        ver_out = self._context.get("last_verifier_output", {})
        diagnostics = list(ver_out.get("diagnostics", []))

        # Check LoopGuard zero-progress detector across verifier outputs
        can_continue, loop_reason = self.loop_guard.record_verifier_diagnostics(diagnostics)
        self.telemetry.oscillation_loops_suppressed = self.loop_guard.oscillation_loops_suppressed
        if not can_continue:
            return False, loop_reason or "VERIFIER_ZERO_PROGRESS_LOOP_SUPPRESSED", "Verifier reported identical failure twice; breaking repair loop"

        # Check explicitly unfixable contract failures (e.g., UNSATISFIABLE_CONTRACT)
        if diagnostics and all(not d.get("fixable", True) for d in diagnostics):
            return False, "VERIFICATION_FAILED_UNFIXABLE", "Verifier reported unsatisfiable / unfixable contract failure"

        if self.telemetry.repair_rounds_used >= self.max_repair_rounds:
            return False, "VERIFICATION_FAILED_REPAIR_EXHAUSTED", f"Bounded repair cap ({self.max_repair_rounds}) reached"

        # ResourceGuard lookahead: need >= 3 steps (repair write + re-verify + FINISH)
        feas = self.resource_guard.check_critical_path(budget_controller, min_steps_needed=3, phase="REPAIR")
        if not feas.feasible:
            self.telemetry.resource_early_stops += 1
            return False, feas.diagnostic_code or "INSUFFICIENT_BUDGET_FOR_REPAIR", feas.reason

        obj_type = str(self._contract.get("objective_type", "data_pipeline"))
        round_num = self.telemetry.repair_rounds_used + 1
        contract_path = str(self._contract.get("verification_contract_path", ""))

        if obj_type == "code_repair":
            target_mod = str(self._contract["target_module"])
            cur_src = str(self._context.get("module_source", ""))
            combined_diag = "\n".join(str(d.get("detail", "")) for d in diagnostics)
            patched_src, fixes = synthesize_code_patch_from_failures(cur_src, combined_diag)
            if not fixes or patched_src == cur_src:
                return False, "VERIFICATION_FAILED_NO_APPLICABLE_FIX", "No applicable diagnostic code repair found"

            self._context["module_source"] = patched_src
            repair_step = PlanStep(
                step_id=f"repair_code_r{round_num}",
                kind="repair_write",
                tool_name="write_file",
                arguments={"path": target_mod, "content": patched_src},
                depends_on=[failed_verify_step.step_id],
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
            # Mark previous failed verify step SKIPPED/superseded so new repair chain can depend on it
            failed_verify_step.status = "SKIPPED"
            repair_step.depends_on = []
            rev = self._plan.append_repair_steps(
                trigger_step_id=failed_verify_step.step_id,
                new_steps=[repair_step, reverify_step],
                reason=f"self_correct_code_round_{round_num}:{','.join(fixes)}",
            )
            self._record_revision(rev)
            self.telemetry.repair_rounds_used += 1
            return True, "", f"Scheduled code self-correction round {round_num} ({fixes})"

        # Data contract repair
        out_path = str(self._contract["output_path"])
        cur_text = str(self._last_written_content or "{}")
        repaired_text, changed = repair_data_output_from_diagnostics(
            cur_text,
            diagnostics,
            records_key=str(self._contract.get("records_key", "records")),
        )
        if not changed:
            return False, "VERIFICATION_FAILED_NO_APPLICABLE_FIX", "No applicable data contract repair found"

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
        failed_verify_step.status = "SKIPPED"
        rev = self._plan.append_repair_steps(
            trigger_step_id=failed_verify_step.step_id,
            new_steps=[repair_step, reverify_step],
            reason=f"self_correct_data_round_{round_num}",
        )
        self._record_revision(rev)
        self.telemetry.repair_rounds_used += 1
        return True, "", f"Scheduled data contract self-correction round {round_num}"

    def _materialize_step_call(self, step: PlanStep) -> ToolCall:
        args = dict(step.arguments)

        if step.kind == "transform_write":
            content = synthesize_data_output(self._contract, self._context)
            args["content"] = content
            self._last_written_path = str(args["path"])
            self._last_written_content = content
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
        elif step.kind == "repair_write":
            self._last_written_path = str(args["path"])
            self._last_written_content = str(args["content"])

        self._context["_last_call_args"] = args
        return ToolCall(
            call_id=self._next_call_id(step.step_id),
            tool_name=step.tool_name,
            arguments=args,
            side_effect_id=step.side_effect_id,
        )

    def decide(
        self,
        task: TaskSpec,
        observations: list[dict[str, Any]],
        step_index: int,
        budget_controller: TaskBudgetController | None = None,
    ) -> ModelDecision:
        if budget_controller is not None:
            budget_controller.check_time_and_steps()

        self._absorb_latest_observation(task, observations)
        ptok, ctok = self._synth_tokens()

        # Phase 1: Bootstrap — read-only discovery of task_contract.json (+ schemas/policies)
        if self._phase == "BOOTSTRAP":
            if "task_contract.json" not in self._loaded_json_docs:
                # For fast bootstrap: check if task_contract.json was pre-provided in metadata or read via workspace
                if not self._workspace_files and "list_files" in task.allowed_tools and not any(
                    o.get("call_id") == "boot_list" for o in observations
                ):
                    # Mechanism A skips workspace-wide schema discovery; only reads task_contract.json directly
                    if self.enable_conflict_check:
                        self._context["_last_call_args"] = {"path": "."}
                        return ModelDecision(
                            action="TOOL_CALL",
                            rationale="Read-only workspace inventory for constraint & conflict extraction",
                            tool_call=ToolCall("boot_list", "list_files", {"path": "."}),
                            prompt_tokens=ptok,
                            completion_tokens=ctok,
                            cost_usd=0.0,
                            model_id=self.model_id,
                        )
                    else:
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
                                tool_call=ToolCall(f"boot_read_{len(self._loaded_json_docs)}", "read_file", {"path": nxt_doc}),
                                prompt_tokens=ptok,
                                completion_tokens=ctok,
                                cost_usd=0.0,
                                model_id=self.model_id,
                            )
                        # Fallback if task_contract embedded in metadata (e.g., fetch-only allowed_tools)
                        if nxt_doc == "task_contract.json" and "embedded_contract" in task.metadata:
                            self._loaded_json_docs["task_contract.json"] = dict(task.metadata["embedded_contract"])
                            if "embedded_sources" in task.metadata:
                                self._loaded_json_docs["sources.json"] = dict(task.metadata["embedded_sources"])
                elif "embedded_contract" in task.metadata:
                    self._loaded_json_docs["task_contract.json"] = dict(task.metadata["embedded_contract"])
                    if "embedded_sources" in task.metadata:
                        self._loaded_json_docs["sources.json"] = dict(task.metadata["embedded_sources"])

            # Finish draining bootstrap queue (all schemas/policies) before planning
            while self._bootstrap_queue:
                nxt_doc = self._bootstrap_queue.pop(0)
                if nxt_doc not in self._loaded_json_docs and "read_file" in task.allowed_tools:
                    self._context["_boot_doc_path"] = nxt_doc
                    self._context["_last_call_args"] = {"path": nxt_doc}
                    return ModelDecision(
                        action="TOOL_CALL",
                        rationale=f"Inspect workspace metadata {nxt_doc} read-only before planning",
                        tool_call=ToolCall(f"boot_read_{len(self._loaded_json_docs)}", "read_file", {"path": nxt_doc}),
                        prompt_tokens=ptok,
                        completion_tokens=ctok,
                        cost_usd=0.0,
                        model_id=self.model_id,
                    )

            self._phase = "ANALYZE"

        # Phase 2: Analyze constraints/conflicts & compile initial explicit DAG
        if self._phase == "ANALYZE":
            parsed = self.spec_analyzer.analyze(
                task,
                self._workspace_files,
                self._loaded_json_docs,
                strict_conflict_check=self.enable_conflict_check,
            )
            self._contract = dict(parsed.contract_data)

            if self.enable_conflict_check and parsed.has_blocking_issues:
                self.telemetry.conflict_blocks += 1
                return ModelDecision(
                    action="CLARIFICATION_REQUIRED",
                    rationale="Blocked mutating execution due to detected constraint conflicts or missing mandatory policy",
                    diagnostic_code="CLARIFICATION_REQUIRED",
                    clarification_questions=parsed.build_clarification_questions(),
                    claimed_success=False,
                    prompt_tokens=ptok,
                    completion_tokens=ctok,
                    cost_usd=0.0,
                    model_id=self.model_id,
                )

            self._plan = self._build_initial_dag(task, self._contract)

            # Attach in-loop independent verification step at tail of DAG for Mechanism C
            if (
                self.enable_in_loop_verify
                and self._contract.get("verification_contract_path")
                and "verify_contract" in task.allowed_tools
            ):
                leaf_deps = [
                    sid
                    for sid in self._plan.step_order
                    if not any(sid in s.depends_on for s in self._plan.steps.values())
                ]
                self._plan.add_step(
                    PlanStep(
                        step_id="verify_contract_initial",
                        kind="verify_contract",
                        tool_name="verify_contract",
                        arguments={"contract_path": str(self._contract["verification_contract_path"])},
                        depends_on=leaf_deps,
                        produces="verify_res_initial",
                    )
                )
                self._plan.validate_and_toposort()

            # Pre-flight critical-path resource feasibility check (Focus #6)
            min_needed = self._plan.remaining_critical_steps() + 1  # steps + FINISH
            feas = self.resource_guard.check_critical_path(
                budget_controller,
                min_steps_needed=min_needed,
                phase="PREFLIGHT",
            )
            if not feas.feasible:
                self.telemetry.resource_early_stops += 1
                return ModelDecision(
                    action="ABORT",
                    rationale=feas.reason,
                    diagnostic_code=feas.diagnostic_code,
                    claimed_success=False,
                    prompt_tokens=ptok,
                    completion_tokens=ctok,
                    cost_usd=0.0,
                    model_id=self.model_id,
                )

            self._phase = "EXECUTE"

        assert self._plan is not None

        # Phase 3: Handle any failed step (replan / fixed-retry / self-correct / honest abort)
        failed_steps = [s for s in self._plan.steps.values() if s.status == "FAILED"]
        if failed_steps:
            fstep = failed_steps[0]
            if fstep.kind == "verify_contract" and self.enable_in_loop_verify:
                ok_repair, diag_code, rationale = self._try_self_correct_from_verifier(fstep, budget_controller)
                if not ok_repair:
                    return ModelDecision(
                        action="ABORT",
                        rationale=rationale,
                        diagnostic_code=diag_code,
                        claimed_success=False,
                        prompt_tokens=ptok,
                        completion_tokens=ctok,
                        cost_usd=0.0,
                        model_id=self.model_id,
                    )
            elif self.enable_local_replan:
                ok_replan, rationale = self._try_local_replan(fstep, task)
                if not ok_replan:
                    return ModelDecision(
                        action="ABORT",
                        rationale=rationale,
                        diagnostic_code=f"LOCAL_REPLAN_EXHAUSTED:{fstep.last_error_code}",
                        claimed_success=False,
                        prompt_tokens=ptok,
                        completion_tokens=ctok,
                        cost_usd=0.0,
                        model_id=self.model_id,
                    )
            else:
                # Mechanism A (Fixed Plan): no replanning, no loop suppression.
                # For fetch_data / transient-like fixed plans, retries the same fixed call up to task.budget.max_retries.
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
                        prompt_tokens=ptok,
                        completion_tokens=ctok,
                        cost_usd=0.0,
                        model_id=self.model_id,
                    )

        # Phase 4: Execute next topologically ready DAG step
        next_step = self._plan.next_ready_step()
        if next_step is not None:
            # Mid-run resource lookahead (excluding pure verify_contract check if 2 steps left for verify+finish)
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
                    prompt_tokens=ptok,
                    completion_tokens=ctok,
                    cost_usd=0.0,
                    model_id=self.model_id,
                )

            call = self._materialize_step_call(next_step)
            can_run, suppress_reason = self.loop_guard.can_execute(call.tool_name, call.arguments)
            self.telemetry.duplicate_failed_calls_suppressed = self.loop_guard.duplicate_failed_calls_suppressed
            self.telemetry.oscillation_loops_suppressed = self.loop_guard.oscillation_loops_suppressed
            if not can_run:
                return ModelDecision(
                    action="ABORT",
                    rationale=f"LoopGuard suppressed repeated failing call on {next_step.step_id}: {suppress_reason}",
                    diagnostic_code=suppress_reason or "LOOP_SUPPRESSED",
                    claimed_success=False,
                    prompt_tokens=ptok,
                    completion_tokens=ctok,
                    cost_usd=0.0,
                    model_id=self.model_id,
                )

            if next_step.kind == "verify_contract":
                self.telemetry.verifier_checks_run += 1

            self._active_step_id = next_step.step_id
            return ModelDecision(
                action="TOOL_CALL",
                rationale=f"[{self.mechanism_id} v{self._plan.plan_version}] Execute DAG step {next_step.step_id}",
                plan_steps=self._plan.summary_list(),
                tool_call=call,
                prompt_tokens=ptok,
                completion_tokens=ctok,
                cost_usd=0.0,
                model_id=self.model_id,
            )

        # Phase 5: All DAG steps done -> emit FINISH
        if self._contract.get("objective_type") == "code_repair":
            smoke_rc = self._context.get("last_test_exit_code", 0)
            if smoke_rc != 0:
                return ModelDecision(
                    action="ABORT",
                    rationale=f"Smoke tests still failing (exit_code={smoke_rc})",
                    diagnostic_code="TESTS_STILL_FAILING",
                    claimed_success=False,
                    prompt_tokens=ptok,
                    completion_tokens=ctok,
                    cost_usd=0.0,
                    model_id=self.model_id,
                )

        return ModelDecision(
            action="FINISH",
            rationale=f"[{self.mechanism_id}] Completed plan v{self._plan.plan_version}",
            claimed_success=True,
            structured_output={
                "mechanism_id": self.mechanism_id,
                "plan_version": self._plan.plan_version,
                "in_loop_verified": self._verify_passed,
            },
            prompt_tokens=ptok,
            completion_tokens=ctok,
            cost_usd=0.0,
            model_id=self.model_id,
        )


def create_mechanism_adapter(mechanism_id: str) -> PlanningMechanismAdapter:
    if mechanism_id == "A_FIXED_PLAN":
        return PlanningMechanismAdapter(
            mechanism_id="A_FIXED_PLAN",
            enable_conflict_check=False,
            enable_local_replan=False,
            enable_loop_guard=False,
            enable_in_loop_verify=False,
            enable_resource_guard=False,
        )
    if mechanism_id == "B_DYNAMIC_REPLAN":
        return PlanningMechanismAdapter(
            mechanism_id="B_DYNAMIC_REPLAN",
            enable_conflict_check=True,
            enable_local_replan=True,
            enable_loop_guard=True,
            enable_in_loop_verify=False,
            enable_resource_guard=True,
        )
    if mechanism_id == "C_REPLAN_VERIFY_CORRECT":
        return PlanningMechanismAdapter(
            mechanism_id="C_REPLAN_VERIFY_CORRECT",
            enable_conflict_check=True,
            enable_local_replan=True,
            enable_loop_guard=True,
            enable_in_loop_verify=True,
            enable_resource_guard=True,
            max_repair_rounds=2,
        )
    raise ValueError(f"Unknown mechanism_id: {mechanism_id}")
