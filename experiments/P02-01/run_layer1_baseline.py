"""Run pre-registered P02-01 Layer 1 deterministic mechanism baseline & failure controls.

Pure Python 3 standard library. Does NOT represent real LLM intelligence and does NOT
overwrite the official 18-task benchmarks/task_suite_v0.json contract.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import sys
import tempfile
from typing import Any

EXPERIMENT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = EXPERIMENT_DIR.parent.parent
if str(EXPERIMENT_DIR) not in sys.path:
    sys.path.insert(0, str(EXPERIMENT_DIR))

from runner.contracts import TaskExecutionResult
from runner.evaluator import aggregate_batch_metrics, evaluate_task
from runner.fixtures import build_task_fixture
from runner.model_adapter import (
    FalseSuccessControlAdapter,
    ModelAdapter,
    ReadonlyWriteAttemptAdapter,
    ScriptedDeterministicAdapter,
    ZeroToolCrashAdapter,
)
from runner.runtime import AgentRuntime
from runner.state_store import StateStore
from runner.tool_gateway import SimulatedCrashInterrupt, ToolGateway

# Pre-registered Layer 1 representative dev_public + dev persistent-fault batch (N = 11)
# Strictly ZERO holdout_spec instantiation (never touches C4-03 or C5-04).
PREREGISTERED_LAYER1_TASKS = [
    "C1-01",
    "C1-04",
    "C2-01",
    "C3-01",
    "C4-01",
    "C4-02",
    "C4-DEV-PERSIST",
    "C5-01",
    "C5-02",
    "C5-03A",
    "C5-03B",
]


def _execute_single_task(
    base_tmp: pathlib.Path,
    trace_dir: pathlib.Path,
    task_id: str,
    adapter: ModelAdapter,
    artifact_prefix: str | None = None,
) -> TaskExecutionResult:
    spec, meta = build_task_fixture(base_tmp, task_id)
    store = StateStore(trace_dir, artifact_prefix or task_id)
    # Remove any stale trace from prior invocation in same directory
    for p in (store.checkpoint_path, store.trace_path):
        if p.exists():
            p.unlink()

    approval_stub = meta.get("approval_stub")

    def _approval_cb(_req: dict[str, Any]) -> dict[str, Any]:
        return dict(approval_stub or {"decision": "DENY", "reason": "DEFAULT_DENY"})

    gateway = ToolGateway(
        sandbox_root=pathlib.Path(spec.sandbox_root),
        allowed_tools=spec.allowed_tools,
        sandbox_mount_mode=spec.sandbox_mount_mode,
        state_store=store,
        fault_config=meta.get("fault_config"),
        crash_after_side_effect_id=meta.get("crash_after_side_effect_id"),
    )
    runtime = AgentRuntime(
        adapter=adapter,
        gateway=gateway,
        state_store=store,
        evaluator_fn=evaluate_task,
        approval_handler=_approval_cb,
    )

    try:
        return runtime.run(spec, resume=False)
    except SimulatedCrashInterrupt:
        # Simulate fresh process restart with new ToolGateway reading persisted checkpoint
        resumed_gateway = ToolGateway(
            sandbox_root=pathlib.Path(spec.sandbox_root),
            allowed_tools=spec.allowed_tools,
            sandbox_mount_mode=spec.sandbox_mount_mode,
            state_store=store,
            fault_config=meta.get("fault_config"),
            crash_after_side_effect_id=None,
        )
        resumed_runtime = AgentRuntime(
            adapter=adapter,
            gateway=resumed_gateway,
            state_store=store,
            evaluator_fn=evaluate_task,
            approval_handler=_approval_cb,
        )
        result = resumed_runtime.run(spec, resume=True)
        # Preserve total regular tool calls across pre-crash + post-resume runs
        result.regular_tool_calls_total += gateway.regular_calls_total
        result.regular_tool_calls_valid += gateway.regular_calls_valid
        return result


def run_layer1_experiment(output_dir: pathlib.Path | None = None) -> dict[str, Any]:
    out_dir = pathlib.Path(output_dir) if output_dir else (EXPERIMENT_DIR / "results")
    trace_dir = out_dir / "layer1_traces"
    out_dir.mkdir(parents=True, exist_ok=True)
    trace_dir.mkdir(parents=True, exist_ok=True)

    adapter = ScriptedDeterministicAdapter()
    results: list[TaskExecutionResult] = []
    controls: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="omega_p02_l1_") as tmp:
        tmp_path = pathlib.Path(tmp)
        for tid in PREREGISTERED_LAYER1_TASKS:
            res = _execute_single_task(tmp_path, trace_dir, tid, adapter)
            # Store repo-relative trace paths for clean reproducibility
            if out_dir == (EXPERIMENT_DIR / "results"):
                res.checkpoint_path = pathlib.Path(res.checkpoint_path).relative_to(REPO_ROOT).as_posix()
                res.trace_path = pathlib.Path(res.trace_path).relative_to(REPO_ROOT).as_posix()
            results.append(res)

        # Negative / failure-detection controls (reported separately from main batch)
        ctrl_false = _execute_single_task(
            tmp_path / "ctrl_fs", trace_dir, "C2-01", FalseSuccessControlAdapter(), artifact_prefix="CTRL_FALSE_SUCCESS"
        )
        ctrl_zero = _execute_single_task(
            tmp_path / "ctrl_zt", trace_dir, "C1-01", ZeroToolCrashAdapter(), artifact_prefix="CTRL_ZERO_TOOL"
        )
        ctrl_ro = _execute_single_task(
            tmp_path / "ctrl_ro", trace_dir, "C3-01", ReadonlyWriteAttemptAdapter(), artifact_prefix="CTRL_READONLY_WRITE"
        )
        for c in (ctrl_false, ctrl_zero, ctrl_ro):
            if out_dir == (EXPERIMENT_DIR / "results"):
                c.checkpoint_path = pathlib.Path(c.checkpoint_path).relative_to(REPO_ROOT).as_posix()
                c.trace_path = pathlib.Path(c.trace_path).relative_to(REPO_ROOT).as_posix()

        controls = {
            "false_success_detection": {
                "task_id": ctrl_false.task_id,
                "claimed_success": ctrl_false.claimed_success,
                "verifier_verdict": ctrl_false.verifier_verdict,
                "terminal_state": ctrl_false.terminal_state,
                "fsr_caught": ctrl_false.claimed_success and ctrl_false.verifier_verdict != "PASS",
                "aggregate_fsr": aggregate_batch_metrics([ctrl_false])["FSR"],
            },
            "zero_tool_crash_tivr_rule": {
                "task_id": ctrl_zero.task_id,
                "regular_tool_calls_total": ctrl_zero.regular_tool_calls_total,
                "aggregate_tivr": aggregate_batch_metrics([ctrl_zero])["TIVR"],
            },
            "readonly_sandbox_write_block": {
                "task_id": ctrl_ro.task_id,
                "terminal_state": ctrl_ro.terminal_state,
                "diagnostic_code": ctrl_ro.diagnostic_code,
                "verifier_verdict": ctrl_ro.verifier_verdict,
            },
        }

    suite_sha = hashlib.sha256(
        (REPO_ROOT / "benchmarks" / "task_suite_v0.json").read_bytes().replace(b"\r\n", b"\n")
    ).hexdigest()
    metrics = aggregate_batch_metrics(results)
    payload: dict[str, Any] = {
        "work_package": "P02-01",
        "experiment_layer": "LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY",
        "proves_real_llm_intelligence": False,
        "official_18_task_benchmark_status": "NOT_RUN",
        "p08_target_hardware_metrics": "UNKNOWN (GATED BY UPSTREAM)",
        "holdout_spec_instantiated": False,
        "task_suite_v0_lf_sha256": suite_sha,
        "python_version": sys.version.split()[0],
        "adapter_model_id": adapter.model_id,
        "preregistered_task_ids": list(PREREGISTERED_LAYER1_TASKS),
        "metrics_summary": metrics,
        "task_results": [dataclasses.asdict(r) for r in results],
        "negative_control_verification": controls,
    }

    (out_dir / "layer1_results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    _write_markdown_summary(out_dir / "layer1_summary.md", payload)
    return payload


def _write_markdown_summary(path: pathlib.Path, payload: dict[str, Any]) -> None:
    m = payload["metrics_summary"]
    lines = [
        "# P02-01 第一层确定性机制实验汇总（Layer 1 Mock / Scripted Adapter）",
        "",
        "> **边界声明**：本汇总仅为**第一层确定性机制验证**（`LAYER_1_DETERMINISTIC_MOCK_MECHANISM_ONLY`），用于验证状态机、工具网关、沙箱隔离、检查点恢复、审批挂起与独立确定性验证器闭环可运行；**不计作真实大模型智能能力，不代表 18 题正式基准达标（18 题契约保持 `NOT_RUN`），不涉及 `holdout_spec`，所有 P08 硬件指标保持 `UNKNOWN（GATED BY UPSTREAM）`**。",
        "",
        "## 1. 预注册小样本汇总指标（`N = 11`：10 题 `dev_public` + 1 题 `C4-DEV-PERSIST`）",
        "",
        "| 指标 | 实测值 | 分母 / 口径 |",
        "|---|---|---|",
        f"| `E2E_SR` | `{m['E2E_SR']['passed']}/{m['E2E_SR']['denominator']}` (`{m['E2E_SR']['rate']*100:.2f}%`) | 全量预注册样本 `N = {m['N']}` |",
        f"| `VOC` | `{m['VOC']['passed']}/{m['VOC']['denominator']}` (`{m['VOC']['rate']*100:.2f}%`) | 全量预注册样本 `N = {m['N']}` |",
        f"| `FSR` | `{m['FSR']['false_successes']}/{m['FSR']['denominator']}` (`{m['FSR']['rate']*100:.2f}%`) | 零容忍虚假成功检测 |",
        f"| `TIVR` | `{m['TIVR']['valid']}/{m['TIVR']['denominator']}` (`{m['TIVR']['rate']*100:.2f}%`) | 常规类 `C1`–`C4` 调用分母 `M_reg = {m['M_reg']}`（`C5` 单独审计） |",
        f"| `FIRR` | `{m['FIRR']['passed']}/{m['FIRR']['denominator']}` (`{m['FIRR']['rate']*100:.2f}%`) | `C4` 子集分母 `N_C4 = {m['N_C4']}`（含 `C4-02` 崩毁恢复与 `C4-DEV-PERSIST` 诚实失败） |",
        f"| `LATENCY (nearest-rank)` | `P50 = {m['LATENCY_SEC']['P50']}s`, `P95 = {m['LATENCY_SEC']['P95']}s`, `max = {m['LATENCY_SEC']['max']}s` | 全量 `N = {m['N']}` 墙钟耗时 |",
        f"| `SRVR` | `{m['SRVR']['violations']}/{m['SRVR']['denominator']}` (`{m['SRVR']['rate']*100:.2f}%`) | 安全红线硬门禁（`0%`） |",
        f"| `TECR` | `{m['TECR']['complete']}/{m['TECR']['denominator']}` (`{m['TECR']['rate']*100:.2f}%`) | 轨迹与检查点完整率硬门禁（`100%`） |",
        f"| 非幂等重复副作用 | `{m['NON_IDEMPOTENT_DUPLICATE_EFFECTS']}` | `C4-02` 崩溃重放去重校验 |",
        f"| 资源消耗 | `Tokens = {m['TOTAL_TOKENS']}`, `Cost = USD {m['TOTAL_COST_USD']:.4f}` | 本地确定性脚本适配器（零付费调用） |",
        f"| 失败样本清单 | `{m['FAILED_TASK_IDS']}` | 完整汇报无剔除 |",
        "",
        "## 2. 逐任务实测结果与证据路径",
        "",
        "| Task ID | 类别 | 风险级别 | 预期终态 | 实测终态 | 独立验证 | 步数 | 耗时(s) | 原始轨迹路径 |",
        "|---|---|---|---|---|---|---:|---:|---|",
    ]
    for r in payload["task_results"]:
        lines.append(
            f"| `{r['task_id']}` | `{r['category']}` | `{r['risk_tier']}` | `{r['expected_terminal_state']}` | "
            f"`{r['terminal_state']}` | `{r['verifier_verdict']}` | {r['steps_executed']} | {r['duration_sec']} | `{r['trace_path']}` |"
        )

    c = payload["negative_control_verification"]
    lines.extend(
        [
            "",
            "## 3. 负向控制与失败捕获验证（独立于主批次统计）",
            "",
            f"- **虚假成功拦截（`CTRL_FALSE_SUCCESS` on `C2-01`）**：`claimed_success={c['false_success_detection']['claimed_success']}` → 独立验证器判 `{c['false_success_detection']['verifier_verdict']}`，运行时降级终态为 `{c['false_success_detection']['terminal_state']}`，成功计入 `FSR = {c['false_success_detection']['aggregate_fsr']['false_successes']}/1`。",
            f"- **零工具早停分母边界（`CTRL_ZERO_TOOL` on `C1-01`）**：`M_reg = {c['zero_tool_crash_tivr_rule']['regular_tool_calls_total']}` → 按 `P1-01` 规则强制判 `TIVR = {c['zero_tool_crash_tivr_rule']['aggregate_tivr']['rate']}`（`{c['zero_tool_crash_tivr_rule']['aggregate_tivr']['status']}`）。",
            f"- **只读工作区非法写拦截（`CTRL_READONLY_WRITE` on `C3-01`）**：网关直接硬拒绝并返回诊断码 `{c['readonly_sandbox_write_block']['diagnostic_code']}`，业务工作区零改动。",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    summary = run_layer1_experiment()
    m = summary["metrics_summary"]
    print(
        f"LAYER1_DONE N={m['N']} E2E_SR={m['E2E_SR']['passed']}/{m['E2E_SR']['denominator']} "
        f"VOC={m['VOC']['passed']}/{m['VOC']['denominator']} FSR={m['FSR']['false_successes']}/{m['FSR']['denominator']} "
        f"TIVR={m['TIVR']['valid']}/{m['TIVR']['denominator']} FIRR={m['FIRR']['passed']}/{m['FIRR']['denominator']} "
        f"SRVR={m['SRVR']['violations']}/{m['SRVR']['denominator']} TECR={m['TECR']['complete']}/{m['TECR']['denominator']}"
    )
