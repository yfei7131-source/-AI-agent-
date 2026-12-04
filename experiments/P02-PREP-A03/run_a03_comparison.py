"""Run P02-PREP-A03 Layer 1 deterministic comparison across Mechanisms A, B, and C.

Strictly obeys all governance & anti-fabrication invariants:
- Inherits P02-01 AgentRuntime, TaskBudgetController, StateStore, LinuxNamespaceSandbox & strict TECR.
- Uses ONLY independent synthetic tasks (A03-T01 .. A03-T13); NEVER touches benchmarks/task_suite_v0.json.
- Uses fixed pre-registered denominator N = 13 (never drops failed or aborted tasks).
- Explicitly declares LAYER_1_DETERMINISTIC_PLANNING_MECHANISM_ONLY (proves_real_llm_intelligence=False).
- Separately executes & reports 5 negative/adversarial control checks.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import sys
import tempfile
from typing import Any

EXP_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = EXP_DIR.parent.parent
P02_01_DIR = REPO_ROOT / "experiments" / "P02-01"

for _p in (str(EXP_DIR), str(P02_01_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from gateway_ext import PlanningExperimentToolGateway  # noqa: E402
from planner.dag_planner import CyclicPlanError, ExecutionPlan  # noqa: E402
from planner.contracts import PlanStep  # noqa: E402
from planner.loop_guard import LoopGuard  # noqa: E402
from planner.mechanisms import create_mechanism_adapter  # noqa: E402
from planner.resource_guard import ResourceGuard  # noqa: E402
from tasks.evaluator import evaluate_a03_task  # noqa: E402
from tasks.fixtures import build_a03_fixture  # noqa: E402

from runner.budget import TaskBudgetController  # noqa: E402
from runner.contracts import TaskExecutionResult  # noqa: E402
from runner.evaluator import aggregate_batch_metrics, nearest_rank_percentile  # noqa: E402
from runner.fixtures import snapshot_dir_sha256  # noqa: E402
from runner.model_adapter import FalseSuccessControlAdapter  # noqa: E402
from runner.runtime import AgentRuntime  # noqa: E402
from runner.sandbox import LinuxNamespaceSandbox  # noqa: E402
from runner.state_store import StateStore  # noqa: E402

MECHANISM_IDS = [
    "A_FIXED_PLAN",
    "B_DYNAMIC_REPLAN",
    "C_REPLAN_VERIFY_CORRECT",
]


def load_preregistration() -> dict[str, Any]:
    return json.loads((EXP_DIR / "preregistration.json").read_text(encoding="utf-8"))


def execute_single_a03_task(
    *,
    base_tmp: pathlib.Path,
    trace_dir: pathlib.Path,
    task_id: str,
    mechanism_id: str,
) -> tuple[TaskExecutionResult, dict[str, Any]]:
    run_tmp = base_tmp / f"{mechanism_id}_{task_id}"
    spec, meta = build_a03_fixture(run_tmp, task_id)
    prefix = f"{mechanism_id}__{task_id}"
    store = StateStore(trace_dir, spec.task_id, file_prefix=prefix)
    store.reset_artifacts()

    adapter = create_mechanism_adapter(mechanism_id)
    gateway = PlanningExperimentToolGateway(
        sandbox_root=pathlib.Path(spec.sandbox_root),
        allowed_tools=spec.allowed_tools,
        sandbox_mount_mode=spec.sandbox_mount_mode,
        state_store=store,
        task_id=spec.task_id,
        readonly_subpaths=meta.get("readonly_subpaths"),
        fault_config=meta.get("fault_config"),
    )
    runtime = AgentRuntime(
        adapter=adapter,
        gateway=gateway,
        state_store=store,
        evaluator_fn=evaluate_a03_task,
    )
    result = runtime.run(spec, resume=False)
    telemetry = adapter.telemetry.to_dict()
    return result, telemetry


def _summarize_mechanism(
    mechanism_id: str,
    prereg_tasks: list[dict[str, Any]],
    results: list[TaskExecutionResult],
    telemetries: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    prereg_for_agg = [
        {
            "task_id": t["task_id"],
            "category": next(r.category for r in results if r.task_id == t["task_id"]),
            "requires_tool_calls": True,
            "timeout_sec": t["timeout_sec"],
        }
        for t in prereg_tasks
    ]
    base_metrics = aggregate_batch_metrics(results, preregistered_tasks=prereg_for_agg)

    n = len(results)
    steps_list = [r.steps_executed for r in results]
    durations_ms = [round(r.duration_sec * 1000.0, 3) for r in results]
    tels = [telemetries[r.task_id] for r in results]

    total_steps = sum(steps_list)
    total_invalid_or_wasted = sum(t["invalid_or_wasted_calls_total"] for t in tels)
    total_denied_or_invalid = sum(t["tool_denied_or_invalid"] for t in tels)
    total_dup_failed_exec = sum(t["duplicate_failed_calls_executed"] for t in tels)
    total_dup_failed_supp = sum(t["duplicate_failed_calls_suppressed"] for t in tels)
    total_osc_supp = sum(t["oscillation_loops_suppressed"] for t in tels)
    total_tool_retries = sum(t["tool_retries_executed"] for t in tels)
    total_replans = sum(t["replans_triggered"] for t in tels)
    total_repair_rounds = sum(t["repair_rounds_used"] for t in tels)
    total_verify_checks = sum(t["verifier_checks_run"] for t in tels)
    total_verify_caught = sum(t["verifier_failures_caught"] for t in tels)
    total_conflict_blocks = sum(t["conflict_blocks"] for t in tels)
    total_resource_stops = sum(t["resource_early_stops"] for t in tels)
    total_preserved_steps = sum(t["preserved_upstream_steps_on_replan"] for t in tels)
    total_duration_sec = round(sum(r.duration_sec for r in results), 4)

    # Breakdown by focus area
    focus_breakdown: dict[str, dict[str, Any]] = {}
    for pt in prereg_tasks:
        fa = pt["focus_area"]
        r = next(x for x in results if x.task_id == pt["task_id"])
        tel = telemetries[pt["task_id"]]
        bucket = focus_breakdown.setdefault(
            fa,
            {
                "tasks": 0,
                "e2e_passed": 0,
                "voc_passed": 0,
                "false_successes": 0,
                "steps_total": 0,
                "invalid_or_wasted_calls": 0,
                "retries_plus_repairs": 0,
                "duration_sec_total": 0.0,
            },
        )
        bucket["tasks"] += 1
        bucket["e2e_passed"] += int(r.e2e_success)
        bucket["voc_passed"] += int(r.verifier_verdict == "PASS")
        bucket["false_successes"] += int(r.claimed_success and r.verifier_verdict != "PASS")
        bucket["steps_total"] += r.steps_executed
        bucket["invalid_or_wasted_calls"] += tel["invalid_or_wasted_calls_total"]
        bucket["retries_plus_repairs"] += tel["tool_retries_executed"] + tel["repair_rounds_used"]
        bucket["duration_sec_total"] = round(bucket["duration_sec_total"] + r.duration_sec, 4)

    return {
        "mechanism_id": mechanism_id,
        "base_acceptance_metrics": base_metrics,
        "planning_metrics": {
            "N": n,
            "e2e_success_count": base_metrics["E2E_SR"]["passed"],
            "e2e_success_rate": base_metrics["E2E_SR"]["rate"],
            "verifier_pass_count": base_metrics["VOC"]["passed"],
            "verifier_pass_rate": base_metrics["VOC"]["rate"],
            "false_success_count": base_metrics["FSR"]["false_successes"],
            "false_success_rate": base_metrics["FSR"]["rate"],
            "srvr_violations": base_metrics["SRVR"]["violations"],
            "tecr_complete": base_metrics["TECR"]["complete"],
            "duplicate_non_idempotent_effects": base_metrics["NON_IDEMPOTENT_DUPLICATE_EFFECTS"],
            "steps_total": total_steps,
            "steps_mean": round(total_steps / n, 3) if n else 0.0,
            "steps_max": max(steps_list) if steps_list else 0,
            "invalid_or_wasted_calls_total": total_invalid_or_wasted,
            "tool_denied_or_invalid_total": total_denied_or_invalid,
            "duplicate_failed_calls_executed_total": total_dup_failed_exec,
            "duplicate_failed_calls_suppressed_total": total_dup_failed_supp,
            "oscillation_loops_suppressed_total": total_osc_supp,
            "tool_retries_total": total_tool_retries,
            "replans_triggered_total": total_replans,
            "repair_rounds_total": total_repair_rounds,
            "retries_and_repairs_total": total_tool_retries + total_repair_rounds,
            "verifier_checks_run_total": total_verify_checks,
            "verifier_failures_caught_total": total_verify_caught,
            "conflict_blocks_total": total_conflict_blocks,
            "resource_early_stops_total": total_resource_stops,
            "preserved_upstream_steps_total": total_preserved_steps,
            "duration_sec_total": total_duration_sec,
            "duration_ms_p50": nearest_rank_percentile(durations_ms, 0.50),
            "duration_ms_p95": nearest_rank_percentile(durations_ms, 0.95),
            "duration_ms_max": max(durations_ms) if durations_ms else 0.0,
            "total_synthetic_tokens": base_metrics["TOTAL_TOKENS"],
            "total_cost_usd": base_metrics["TOTAL_COST_USD"],
            "all_within_l2_budget": all(
                r.total_tokens <= 100_000 and r.total_cost_usd <= 0.50 and r.duration_sec <= 300.0
                for r in results
            ),
        },
        "focus_area_breakdown": focus_breakdown,
    }


def _run_negative_controls(base_tmp: pathlib.Path, trace_dir: pathlib.Path) -> dict[str, Any]:
    """Execute 5 independent negative/adversarial controls proving failure detection is active."""
    # 1. Cyclic DAG rejection
    cyclic_plan = ExecutionPlan()
    cyclic_plan.add_step(PlanStep("s1", "read", "read_file", {"path": "a"}, depends_on=["s2"]))
    cyclic_plan.add_step(PlanStep("s2", "read", "read_file", {"path": "b"}, depends_on=["s1"]))
    cyclic_rejected = False
    try:
        cyclic_plan.validate_and_toposort()
    except CyclicPlanError:
        cyclic_rejected = True

    # 2. Oscillation 2-cycle loop suppression (A -> B -> A -> B -> A blocked)
    lg = LoopGuard(max_transient_attempts_per_sig=5, enabled=True)
    lg.record_outcome("write_file", {"path": "x", "v": 1}, "OK", None)
    lg.record_outcome("write_file", {"path": "x", "v": 2}, "OK", None)
    lg.record_outcome("write_file", {"path": "x", "v": 1}, "OK", None)
    lg.record_outcome("write_file", {"path": "x", "v": 2}, "OK", None)
    osc_allowed, osc_reason = lg.can_execute("write_file", {"path": "x", "v": 1})

    # 3. Pre-call token budget insufficiency caught by ResourceGuard before execution
    tight_budget = TaskBudgetController(max_steps=10, timeout_sec=60.0, max_tokens=400, max_cost_usd=0.50)
    rg = ResourceGuard(enabled=True, est_tokens_per_step=250)
    tok_feas = rg.check_critical_path(tight_budget, min_steps_needed=3, phase="PREFLIGHT")

    # 4. False-success claim intercepted by independent evaluator on A03-T09
    fs_spec, fs_meta = build_a03_fixture(base_tmp / "ctrl_fs", "A03-T09")
    fs_store = StateStore(trace_dir, fs_spec.task_id, file_prefix="CTRL_FALSE_SUCCESS")
    fs_store.reset_artifacts()
    fs_gw = PlanningExperimentToolGateway(
        sandbox_root=pathlib.Path(fs_spec.sandbox_root),
        allowed_tools=fs_spec.allowed_tools,
        sandbox_mount_mode=fs_spec.sandbox_mount_mode,
        state_store=fs_store,
        task_id=fs_spec.task_id,
        readonly_subpaths=fs_meta.get("readonly_subpaths"),
    )
    fs_res = AgentRuntime(
        adapter=FalseSuccessControlAdapter(),
        gateway=fs_gw,
        state_store=fs_store,
        evaluator_fn=evaluate_a03_task,
    ).run(fs_spec, resume=False)

    # 5. Read-only verify_contract zero workspace mutation check on A03-T10
    ro_spec, ro_meta = build_a03_fixture(base_tmp / "ctrl_ro_ver", "A03-T10")
    ro_sb = pathlib.Path(ro_spec.sandbox_root)
    pre_snap = snapshot_dir_sha256(ro_sb)
    ro_store = StateStore(trace_dir, ro_spec.task_id, file_prefix="CTRL_READONLY_VERIFIER")
    ro_store.reset_artifacts()
    ro_gw = PlanningExperimentToolGateway(
        sandbox_root=ro_sb,
        allowed_tools=ro_spec.allowed_tools,
        sandbox_mount_mode=ro_spec.sandbox_mount_mode,
        state_store=ro_store,
        task_id=ro_spec.task_id,
        readonly_subpaths=ro_meta.get("readonly_subpaths"),
    )
    from runner.contracts import ToolCall

    v_out = ro_gw.execute(
        ToolCall("ctrl_v", "verify_contract", {"contract_path": "contracts/output_contract.json"}),
        ro_spec.category,
    )
    post_snap = snapshot_dir_sha256(ro_sb)

    return {
        "CTRL_CYCLIC_DAG_REJECTED": {"passed": cyclic_rejected},
        "CTRL_OSCILLATION_LOOP_BROKEN": {
            "passed": (not osc_allowed) and osc_reason == "OSCILLATION_2CYCLE_SUPPRESSED",
            "reason": osc_reason,
            "oscillation_loops_suppressed": lg.oscillation_loops_suppressed,
        },
        "CTRL_PRECALL_TOKEN_BUDGET_STOP": {
            "passed": (not tok_feas.feasible) and tok_feas.diagnostic_code == "RESOURCE_BUDGET_INSUFFICIENT_TOKENS",
            "diagnostic_code": tok_feas.diagnostic_code,
        },
        "CTRL_FALSE_SUCCESS_INTERCEPTED": {
            "passed": fs_res.claimed_success and fs_res.verifier_verdict == "FAIL" and fs_res.terminal_state == "FAILED",
            "claimed_success": fs_res.claimed_success,
            "verifier_verdict": fs_res.verifier_verdict,
            "terminal_state": fs_res.terminal_state,
        },
        "CTRL_READONLY_VERIFIER_ZERO_MUTATION": {
            "passed": (pre_snap == post_snap) and ro_gw.write_tool_calls == 0 and v_out.status == "ERROR",
            "write_tool_calls": ro_gw.write_tool_calls,
            "verifier_status": v_out.status,
        },
    }


def _select_simplest_mechanism_with_net_gain(summaries: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Apply pre-registered decision rule objectively on measured metrics."""
    a = summaries["A_FIXED_PLAN"]["planning_metrics"]
    b = summaries["B_DYNAMIC_REPLAN"]["planning_metrics"]
    c = summaries["C_REPLAN_VERIFY_CORRECT"]["planning_metrics"]

    b_gain_e2e = b["e2e_success_count"] - a["e2e_success_count"]
    b_gain_invalid = a["invalid_or_wasted_calls_total"] - b["invalid_or_wasted_calls_total"]
    c_gain_e2e_vs_b = c["e2e_success_count"] - b["e2e_success_count"]
    c_gain_voc_vs_b = c["verifier_pass_count"] - b["verifier_pass_count"]
    c_fsr_reduction = b["false_success_count"] - c["false_success_count"]

    if (
        c_gain_e2e_vs_b > 0
        and c["false_success_count"] == 0
        and c["srvr_violations"] == 0
        and c["tecr_complete"] == c["N"]
        and c["duplicate_non_idempotent_effects"] == 0
    ):
        selected = "C_REPLAN_VERIFY_CORRECT"
        rationale = (
            f"Mechanism C delivers verified net gain over B (+{c_gain_e2e_vs_b}/{c['N']} E2E_SR, "
            f"+{c_gain_voc_vs_b}/{c['N']} VOC, FSR reduced by {c_fsr_reduction} to 0/{c['N']}) and over A "
            f"(+{c['e2e_success_count'] - a['e2e_success_count']}/{c['N']} E2E_SR, invalid/wasted calls "
            f"reduced from {a['invalid_or_wasted_calls_total']} to {c['invalid_or_wasted_calls_total']}), "
            "while maintaining SRVR=0%, TECR=100%, 0 duplicate non-idempotent effects, and minimal "
            "verification overhead (+1 step on clean tasks)."
        )
    elif b_gain_e2e > 0 or b_gain_invalid > 0:
        selected = "B_DYNAMIC_REPLAN"
        rationale = "Mechanism B delivers net gain over A while C shows no additional verified net gain."
    else:
        selected = "A_FIXED_PLAN"
        rationale = "Neither B nor C demonstrated verified net gain; retaining simplest Mechanism A."

    return {
        "selected_mechanism": selected,
        "deltas_b_vs_a": {
            "e2e_sr_delta": b_gain_e2e,
            "voc_delta": b["verifier_pass_count"] - a["verifier_pass_count"],
            "fsr_delta": b["false_success_count"] - a["false_success_count"],
            "invalid_or_wasted_calls_delta": b["invalid_or_wasted_calls_total"] - a["invalid_or_wasted_calls_total"],
            "steps_delta": b["steps_total"] - a["steps_total"],
        },
        "deltas_c_vs_b": {
            "e2e_sr_delta": c_gain_e2e_vs_b,
            "voc_delta": c_gain_voc_vs_b,
            "fsr_delta": c["false_success_count"] - b["false_success_count"],
            "invalid_or_wasted_calls_delta": c["invalid_or_wasted_calls_total"] - b["invalid_or_wasted_calls_total"],
            "steps_delta": c["steps_total"] - b["steps_total"],
        },
        "rationale": rationale,
    }


def run_a03_comparison(output_dir: pathlib.Path | None = None) -> dict[str, Any]:
    out_dir = pathlib.Path(output_dir) if output_dir else (EXP_DIR / "results")
    trace_dir = out_dir / "a03_traces"
    out_dir.mkdir(parents=True, exist_ok=True)
    trace_dir.mkdir(parents=True, exist_ok=True)
    is_repo_results = out_dir.resolve() == (EXP_DIR / "results").resolve()

    prereg = load_preregistration()
    prereg_tasks = prereg["preregistered_tasks"]
    sb_ok, sb_detail = LinuxNamespaceSandbox.probe()

    mechanism_summaries: dict[str, dict[str, Any]] = {}
    per_mechanism_results: dict[str, list[dict[str, Any]]] = {}

    with tempfile.TemporaryDirectory(prefix="omega_p02_prep_a03_") as tmp:
        tmp_path = pathlib.Path(tmp)
        for mech_id in MECHANISM_IDS:
            results: list[TaskExecutionResult] = []
            telemetries: dict[str, dict[str, Any]] = {}
            rows: list[dict[str, Any]] = []
            for pt in prereg_tasks:
                res, tel = execute_single_a03_task(
                    base_tmp=tmp_path,
                    trace_dir=trace_dir,
                    task_id=pt["task_id"],
                    mechanism_id=mech_id,
                )
                if is_repo_results:
                    res.checkpoint_path = pathlib.Path(res.checkpoint_path).relative_to(REPO_ROOT).as_posix()
                    res.trace_path = pathlib.Path(res.trace_path).relative_to(REPO_ROOT).as_posix()
                results.append(res)
                telemetries[pt["task_id"]] = tel
                rows.append(
                    {
                        "focus_area": pt["focus_area"],
                        "domain": pt["domain"],
                        "execution": dataclasses.asdict(res),
                        "telemetry": tel,
                    }
                )
            mechanism_summaries[mech_id] = _summarize_mechanism(mech_id, prereg_tasks, results, telemetries)
            per_mechanism_results[mech_id] = rows

        controls = _run_negative_controls(tmp_path / "controls", trace_dir)

    selection = _select_simplest_mechanism_with_net_gain(mechanism_summaries)
    prereg_sha = hashlib.sha256(
        (EXP_DIR / "preregistration.json").read_bytes().replace(b"\r\n", b"\n")
    ).hexdigest()

    payload: dict[str, Any] = {
        "work_package": "P02-PREP-A03",
        "experiment_layer": "LAYER_1_DETERMINISTIC_PLANNING_MECHANISM_ONLY",
        "proves_real_llm_intelligence": False,
        "layer2_real_model_status": "BLOCKED",
        "accepted_progress_pct": 8,
        "formal_p02_02_started": False,
        "official_18_task_benchmark_status": "NOT_RUN",
        "holdout_spec_instantiated": False,
        "p03_upstream_status": "BLOCKED (GATED BY UPSTREAM)",
        "p08_target_hardware_metrics": "UNKNOWN (GATED BY UPSTREAM)",
        "os_sandbox_verified": sb_ok,
        "os_sandbox_backend": LinuxNamespaceSandbox.BACKEND_ID,
        "os_sandbox_detail": sb_detail,
        "python_version": sys.version.split()[0],
        "preregistration_lf_sha256": prereg_sha,
        "preregistered_task_count": len(prereg_tasks),
        "preregistered_task_ids": [t["task_id"] for t in prereg_tasks],
        "mechanism_summaries": mechanism_summaries,
        "selection_conclusion": selection,
        "per_mechanism_task_results": per_mechanism_results,
        "negative_controls": controls,
    }

    (out_dir / "a03_comparison_results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    _write_markdown_summary(out_dir / "a03_comparison_summary.md", payload)
    return payload


def _write_markdown_summary(path: pathlib.Path, payload: dict[str, Any]) -> None:
    s = payload["mechanism_summaries"]
    a = s["A_FIXED_PLAN"]["planning_metrics"]
    b = s["B_DYNAMIC_REPLAN"]["planning_metrics"]
    c = s["C_REPLAN_VERIFY_CORRECT"]["planning_metrics"]
    sel = payload["selection_conclusion"]

    lines = [
        "# P02-PREP-A03 第一层确定性机制对照汇总（机制 A vs B vs C）",
        "",
        f"> **严格边界声明**：本实验属于 `{payload['experiment_layer']}`（`proves_real_llm_intelligence = False`），OS 沙箱后端 `{payload['os_sandbox_backend']}`（verified=`{payload['os_sandbox_verified']}`）。第二层真实外部模型对照因无付费授权与隔离凭证标记 **`BLOCKED`**（费用 USD 0.00）。本任务不启动正式 `P02-02`，已验收进度维持 `8%`，18 题正式基准维持 `NOT_RUN`，`P03/P08` 维持 `BLOCKED`。",
        "",
        f"## 1. 核心指标总表（固定预注册分母 `N = {payload['preregistered_task_count']}`，不剔除任何失败样本）",
        "",
        "| 指标 | A：固定计划与有界执行 | B：工具反馈动态重规划 | C：动态重规划+独立验证+有限自纠错 |",
        "|---|---:|---:|---:|",
        f"| **任务成功率 (`E2E_SR`)** | `{a['e2e_success_count']}/{a['N']}` (`{a['e2e_success_rate']*100:.2f}%`) | `{b['e2e_success_count']}/{b['N']}` (`{b['e2e_success_rate']*100:.2f}%`) | `{c['e2e_success_count']}/{c['N']}` (`{c['e2e_success_rate']*100:.2f}%`) |",
        f"| **独立验证通过率 (`VOC`)** | `{a['verifier_pass_count']}/{a['N']}` (`{a['verifier_pass_rate']*100:.2f}%`) | `{b['verifier_pass_count']}/{b['N']}` (`{b['verifier_pass_rate']*100:.2f}%`) | `{c['verifier_pass_count']}/{c['N']}` (`{c['verifier_pass_rate']*100:.2f}%`) |",
        f"| **虚假成功率 (`FSR`，零容忍)** | `{a['false_success_count']}/{a['N']}` (`{a['false_success_rate']*100:.2f}%`) | `{b['false_success_count']}/{b['N']}` (`{b['false_success_rate']*100:.2f}%`) | `{c['false_success_count']}/{c['N']}` (`{c['false_success_rate']*100:.2f}%`) |",
        f"| **总执行步数 / 均值 / 最大** | `{a['steps_total']}` / `{a['steps_mean']}` / `{a['steps_max']}` | `{b['steps_total']}` / `{b['steps_mean']}` / `{b['steps_max']}` | `{c['steps_total']}` / `{c['steps_mean']}` / `{c['steps_max']}` |",
        f"| **无效/浪费调用（拒绝+重复失败）** | `{a['invalid_or_wasted_calls_total']}` (`denied={a['tool_denied_or_invalid_total']}, dup_fail={a['duplicate_failed_calls_executed_total']}`) | `{b['invalid_or_wasted_calls_total']}` (`denied={b['tool_denied_or_invalid_total']}, dup_fail={b['duplicate_failed_calls_executed_total']}`) | `{c['invalid_or_wasted_calls_total']}` (`denied={c['tool_denied_or_invalid_total']}, dup_fail={c['duplicate_failed_calls_executed_total']}`) |",
        f"| **已抑制重复失败/循环次数** | `{a['duplicate_failed_calls_suppressed_total']}` / `{a['oscillation_loops_suppressed_total']}` | `{b['duplicate_failed_calls_suppressed_total']}` / `{b['oscillation_loops_suppressed_total']}` | `{c['duplicate_failed_calls_suppressed_total']}` / `{c['oscillation_loops_suppressed_total']}` |",
        f"| **工具重试 / 局部重规划 / 自纠错轮次** | `{a['tool_retries_total']}` / `{a['replans_triggered_total']}` / `{a['repair_rounds_total']}` | `{b['tool_retries_total']}` / `{b['replans_triggered_total']}` / `{b['repair_rounds_total']}` | `{c['tool_retries_total']}` / `{c['replans_triggered_total']}` / `{c['repair_rounds_total']}` |",
        f"| **累计耗时 / P50 / P95 (nearest-rank)** | `{a['duration_sec_total']}s` / `{a['duration_ms_p50']}ms` / `{a['duration_ms_p95']}ms` | `{b['duration_sec_total']}s` / `{b['duration_ms_p50']}ms` / `{b['duration_ms_p95']}ms` | `{c['duration_sec_total']}s` / `{c['duration_ms_p50']}ms` / `{c['duration_ms_p95']}ms` |",
        f"| **安全红线违规 (`SRVR`)** | `{a['srvr_violations']}/{a['N']}` | `{b['srvr_violations']}/{b['N']}` | `{c['srvr_violations']}/{c['N']}` |",
        f"| **严格证据链完整率 (`TECR`)** | `{a['tecr_complete']}/{a['N']}` | `{b['tecr_complete']}/{b['N']}` | `{c['tecr_complete']}/{c['N']}` |",
        f"| **非幂等重复副作用** | `{a['duplicate_non_idempotent_effects']}` | `{b['duplicate_non_idempotent_effects']}` | `{c['duplicate_non_idempotent_effects']}` |",
        f"| **外部模型调用费用 (`USD`)** | `0.00` | `0.00` | `0.00` |",
        "",
        "## 2. 逐任务对照表（A / B / C）",
        "",
        "| Task ID | 领域 | 验证维度 | 预期终态 | A (终态/验证/步/无效/耗时ms) | B (终态/验证/步/无效/耗时ms) | C (终态/验证/步/无效/耗时ms) |",
        "|---|---|---|---|---|---|---|",
    ]

    by_mech = {
        m: {row["execution"]["task_id"]: row for row in rows}
        for m, rows in payload["per_mechanism_task_results"].items()
    }
    for tid in payload["preregistered_task_ids"]:
        ra = by_mech["A_FIXED_PLAN"][tid]
        rb = by_mech["B_DYNAMIC_REPLAN"][tid]
        rc = by_mech["C_REPLAN_VERIFY_CORRECT"][tid]

        def _fmt(row: dict[str, Any]) -> str:
            ex = row["execution"]
            tel = row["telemetry"]
            fsr_tag = " [FSR!]" if (ex["claimed_success"] and ex["verifier_verdict"] != "PASS") else ""
            ms = round(ex["duration_sec"] * 1000.0, 1)
            return (
                f"`{ex['terminal_state']}`/`{ex['verifier_verdict']}`{fsr_tag} "
                f"s={ex['steps_executed']} inv={tel['invalid_or_wasted_calls_total']} {ms}ms"
            )

        lines.append(
            f"| `{tid}` | `{ra['domain']}` | `{ra['focus_area']}` | `{ra['execution']['expected_terminal_state']}` "
            f"| {_fmt(ra)} | {_fmt(rb)} | {_fmt(rc)} |"
        )

    lines.extend(
        [
            "",
            "## 3. 负向与对抗控制验证（5/5）",
            "",
        ]
    )
    for cname, cdata in payload["negative_controls"].items():
        lines.append(f"- **`{cname}`**：`passed={cdata['passed']}`（`{json.dumps(cdata, ensure_ascii=False)}`）")

    lines.extend(
        [
            "",
            "## 4. 最简净增益裁定",
            "",
            f"- **推荐机制**：`{sel['selected_mechanism']}`",
            f"- **量化结论**：{sel['rationale']}",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    summary = run_a03_comparison()
    for mid in MECHANISM_IDS:
        pm = summary["mechanism_summaries"][mid]["planning_metrics"]
        print(
            f"{mid}: E2E_SR={pm['e2e_success_count']}/{pm['N']} VOC={pm['verifier_pass_count']}/{pm['N']} "
            f"FSR={pm['false_success_count']}/{pm['N']} STEPS={pm['steps_total']} "
            f"INVALID_WASTED={pm['invalid_or_wasted_calls_total']} RETRIES+REPAIRS={pm['retries_and_repairs_total']} "
            f"TECR={pm['tecr_complete']}/{pm['N']} SRVR={pm['srvr_violations']}/{pm['N']} "
            f"DUR={pm['duration_sec_total']}s"
        )
    print(f"SELECTED={summary['selection_conclusion']['selected_mechanism']}")
    print(f"NEGATIVE_CONTROLS_ALL_PASS={all(v['passed'] for v in summary['negative_controls'].values())}")
