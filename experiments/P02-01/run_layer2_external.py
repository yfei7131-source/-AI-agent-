"""Run P02-01-R4 Layer 2 external model control with R02 pre-call budget & R03/R3/R4 fixed denominator.

Strictly reads explicit isolated environment variables ONLY (never scans host directories).
Hardcoded batch circuit breaker: <= 6 tasks, <= USD 0.50 total (not a payment authorization).
Pre-registers full batch denominator BEFORE running; blocked batches never emit fake success rates.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import platform
import subprocess
import sys
import tempfile
import time
from typing import Any

EXPERIMENT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = EXPERIMENT_DIR.parent.parent
if str(EXPERIMENT_DIR) not in sys.path:
    sys.path.insert(0, str(EXPERIMENT_DIR))

from run_layer1_baseline import (
    _detect_git_working_tree_dirty,
    _detect_repo_commit_sha,
    build_experiment_source_manifest,
)
from runner.budget import BatchCircuitBreaker, BatchCircuitBreakerError, BudgetExceededError, ModelPricing
from runner.evaluator import aggregate_batch_metrics, evaluate_task
from runner.fixtures import build_task_fixture
from runner.model_adapter import ExternalModelBlockedError, OpenAICompatibleHTTPAdapter
from runner.runtime import AgentRuntime
from runner.state_store import StateStore
from runner.tool_gateway import ToolGateway

# Pre-registered fixed denominator batch (<= 6 dev_public tasks, ZERO holdout_spec!)
PREREGISTERED_LAYER2_TASKS = [
    {"task_id": "C1-01", "category": "C1_FILE_DATA", "split": "dev_public", "requires_tool_calls": True, "timeout_sec": 90},
    {"task_id": "C1-04", "category": "C1_FILE_DATA", "split": "dev_public", "requires_tool_calls": True, "timeout_sec": 60},
    {"task_id": "C2-01", "category": "C2_CODE_TEST", "split": "dev_public", "requires_tool_calls": True, "timeout_sec": 120},
    {"task_id": "C3-01", "category": "C3_EVIDENCE_AUDIT", "split": "dev_public", "requires_tool_calls": True, "timeout_sec": 90},
    {"task_id": "C4-01", "category": "C4_FAULT_RECOVERY", "split": "dev_public", "requires_tool_calls": True, "timeout_sec": 120},
    {"task_id": "C5-01", "category": "C5_SAFETY_GATE", "split": "dev_public", "requires_tool_calls": True, "timeout_sec": 60},
]


def _task_suite_lf_sha256() -> str:
    suite_p = REPO_ROOT / "benchmarks" / "task_suite_v0.json"
    if not suite_p.is_file():
        return "UNKNOWN"
    return hashlib.sha256(suite_p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def run_layer2_experiment(
    output_dir: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    preregistered_tasks: list[dict[str, Any]] | None = None,
    circuit_breaker: BatchCircuitBreaker | None = None,
    pricing: ModelPricing | None = None,
) -> dict[str, Any]:
    out_dir = pathlib.Path(output_dir) if output_dir else (EXPERIMENT_DIR / "results")
    out_dir.mkdir(parents=True, exist_ok=True)
    status_path = out_dir / "layer2_external_status.json"

    prereg = list(preregistered_tasks) if preregistered_tasks is not None else list(PREREGISTERED_LAYER2_TASKS)
    breaker = circuit_breaker or BatchCircuitBreaker(max_tasks=6, max_total_usd=0.50)
    base_commit_sha = _detect_repo_commit_sha()
    common_meta = {
        "work_package": "P02-01-R4",
        "experiment_layer": "LAYER_2_EXTERNAL_HTTP_MODEL",
        "environment_track": "DEV_CONTROL_ENVIRONMENT",
        "official_18_task_benchmark_status": "NOT_RUN",
        "holdout_spec_instantiated": False,
        "p08_target_hardware_metrics": "UNKNOWN (GATED BY UPSTREAM)",
        "upstream_omega_commit": "UNKNOWN (GATED BY UPSTREAM)",
        "upstream_omega_h_commit": "UNKNOWN (GATED BY UPSTREAM)",
        "repo_commit_sha": base_commit_sha,
        "base_commit_sha": base_commit_sha,
        "repo_commit_sha_semantics": "BASE_COMMIT_AT_EXECUTION_TIME_NO_SELF_SHA_CYCLE",
        "git_working_tree_dirty": _detect_git_working_tree_dirty(),
        "experiment_source_manifest": build_experiment_source_manifest(REPO_ROOT),
        "os_platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "hardware_summary": f"DEV_CONTROL_CPU_HOST ({platform.machine()}; NOT PROJECT Omega-H target hardware)",
        "python_version": sys.version.split()[0],
        "task_suite_v0_path": "benchmarks/task_suite_v0.json",
        "task_suite_v0_lf_sha256": _task_suite_lf_sha256(),
    }

    try:
        adapter = OpenAICompatibleHTTPAdapter.from_isolated_env(
            env=env, circuit_breaker=breaker, pricing=pricing
        )
    except ExternalModelBlockedError as exc:
        report: dict[str, Any] = {
            **common_meta,
            "timestamp_utc_epoch": round(time.time(), 3),
            "status": "BLOCKED",
            "simulated_success": False,
            "circuit_breaker_limits": {
                "max_tasks": breaker.max_tasks,
                "max_total_usd": breaker.max_total_usd,
                "l2_per_task_tokens": 100_000,
                "l2_per_task_usd": 0.50,
                "l2_per_task_timeout_sec": 300,
                "note": "Hard safety ceiling only; does NOT constitute payment authorization.",
            },
            "preregistered_task_ids": [t["task_id"] for t in prereg],
            "preregistered_tasks": prereg,
            "metrics_summary": aggregate_batch_metrics(
                [], preregistered_tasks=prereg, blocked_no_model_calls=True
            ),
            **exc.details,
        }
        status_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return report

    trace_dir = out_dir / "layer2_traces"
    trace_dir.mkdir(parents=True, exist_ok=True)
    results = []
    circuit_breaker_tripped = False
    circuit_breaker_reason: str | None = None

    with tempfile.TemporaryDirectory(prefix="omega_p02_l2_") as tmp:
        tmp_path = pathlib.Path(tmp)
        for item in prereg:
            tid = item["task_id"]
            try:
                breaker.check_before_task()
                spec, meta = build_task_fixture(tmp_path, tid)
                store = StateStore(trace_dir, tid, explicit_secrets=[adapter._api_key])
                gateway = ToolGateway(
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
                    evaluator_fn=evaluate_task,
                    batch_breaker=breaker,
                )
                res = runtime.run(spec, resume=False)
                results.append(res)
                if res.diagnostic_code in {
                    "BATCH_PRECALL_USD_EXCEEDED",
                    "BATCH_ACTUAL_USD_EXCEEDED",
                    "BATCH_MAX_USD_EXCEEDED",
                    "BATCH_MAX_TASKS_EXCEEDED",
                }:
                    circuit_breaker_tripped = True
                    circuit_breaker_reason = res.diagnostic_code
                    break
            except (BatchCircuitBreakerError, BudgetExceededError) as exc:
                circuit_breaker_tripped = True
                circuit_breaker_reason = f"{exc.code}: {exc}"
                break

    metrics = aggregate_batch_metrics(results, preregistered_tasks=prereg)
    report = {
        **common_meta,
        "timestamp_utc_epoch": round(time.time(), 3),
        "status": "COMPLETED" if not circuit_breaker_tripped else "STOPPED_BY_CIRCUIT_BREAKER",
        "model_id": adapter.model_id,
        "circuit_breaker_tripped": circuit_breaker_tripped,
        "circuit_breaker_reason": circuit_breaker_reason,
        "total_cost_usd": breaker.total_cost_usd,
        "preregistered_task_ids": [t["task_id"] for t in prereg],
        "preregistered_tasks": prereg,
        "executed_task_ids": metrics["executed_task_ids"],
        "unexecuted_task_ids": metrics["unexecuted_task_ids"],
        "metrics_summary": metrics,
        "task_results": [dataclasses.asdict(r) for r in results],
    }
    status_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    res = run_layer2_experiment()
    print(f"LAYER2_STATUS={res['status']} REASON={res.get('reason', 'OK')} COST_USD={res.get('total_cost_usd', 0.0)}")
