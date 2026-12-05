"""Run P02-PREP-A03 Layer 2 real external model planning comparison (honest BLOCKED without paid auth).

Inherits P02-01 OpenAICompatibleHTTPAdapter.from_isolated_env & BatchCircuitBreaker (<=6 tasks, <=USD 0.50).
Never scans host directories, never invokes paid APIs without explicit OMEGA_P02_PAID_AUTHORIZED=1,
and never fabricates real-model planning scores.
"""

from __future__ import annotations

import dataclasses
import json
import pathlib
import sys
import tempfile
import time
from typing import Any

EXP_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = EXP_DIR.parent.parent
P02_01_DIR = REPO_ROOT / "experiments" / "P02-01"

for _p in (str(EXP_DIR), str(P02_01_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from gateway_ext import PlanningExperimentToolGateway  # noqa: E402
from tasks.evaluator import evaluate_a03_task  # noqa: E402
from tasks.fixtures import build_a03_fixture  # noqa: E402

from runner.budget import (  # noqa: E402
    BatchCircuitBreaker,
    BatchCircuitBreakerError,
    BudgetExceededError,
    ModelPricing,
)
from runner.evaluator import aggregate_batch_metrics  # noqa: E402
from runner.model_adapter import ExternalModelBlockedError, OpenAICompatibleHTTPAdapter  # noqa: E402
from runner.runtime import AgentRuntime  # noqa: E402
from runner.state_store import StateStore  # noqa: E402


def _load_layer2_prereg() -> list[dict[str, Any]]:
    raw = json.loads((EXP_DIR / "preregistration.json").read_text(encoding="utf-8"))
    subset_ids = set(raw["layer2_preregistered_subset"])
    fault_focus = {"3_LOCAL_REPLANNING", "4_LOOP_SUPPRESSION", "6_RESOURCE_TERMINATION"}
    out = []
    for t in raw["preregistered_tasks"]:
        if t["task_id"] not in subset_ids:
            continue
        if t["focus_area"] in fault_focus and t["domain"] != "CODE":
            cat = "C4_FAULT_RECOVERY"
        elif t["domain"] == "CODE":
            cat = "C2_CODE_TEST"
        else:
            cat = "C1_FILE_DATA"
        out.append(
            {
                "task_id": t["task_id"],
                "category": cat,
                "requires_tool_calls": True,
                "timeout_sec": t["timeout_sec"],
            }
        )
    return out


def run_a03_layer2_external(
    output_dir: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    circuit_breaker: BatchCircuitBreaker | None = None,
    pricing: ModelPricing | None = None,
) -> dict[str, Any]:
    out_dir = pathlib.Path(output_dir) if output_dir else (EXP_DIR / "results")
    out_dir.mkdir(parents=True, exist_ok=True)
    status_path = out_dir / "a03_layer2_external_status.json"

    prereg = _load_layer2_prereg()
    breaker = circuit_breaker or BatchCircuitBreaker(max_tasks=6, max_total_usd=0.50)

    try:
        adapter = OpenAICompatibleHTTPAdapter.from_isolated_env(
            env=env,
            circuit_breaker=breaker,
            pricing=pricing,
        )
    except ExternalModelBlockedError as exc:
        report: dict[str, Any] = {
            "work_package": "P02-PREP-A03",
            "experiment_layer": "LAYER_2_EXTERNAL_HTTP_MODEL_PLANNING",
            "timestamp_utc_epoch": round(time.time(), 3),
            "status": "BLOCKED",
            "simulated_success": False,
            "proves_real_llm_intelligence": False,
            "accepted_progress_pct": 8,
            "official_18_task_benchmark_status": "NOT_RUN",
            "p03_upstream_status": "BLOCKED (GATED BY UPSTREAM)",
            "p08_target_hardware_metrics": "UNKNOWN (GATED BY UPSTREAM)",
            "circuit_breaker_limits": {
                "max_tasks": breaker.max_tasks,
                "max_total_usd": breaker.max_total_usd,
                "l2_per_task_tokens": 100_000,
                "l2_per_task_usd": 0.50,
                "l2_per_task_timeout_sec": 300,
            },
            "preregistered_task_ids": [t["task_id"] for t in prereg],
            "metrics_summary": aggregate_batch_metrics(
                [], preregistered_tasks=prereg, blocked_no_model_calls=True
            ),
            **exc.details,
        }
        status_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return report

    trace_dir = out_dir / "a03_layer2_traces"
    trace_dir.mkdir(parents=True, exist_ok=True)
    results = []
    tripped = False
    tripped_reason: str | None = None

    with tempfile.TemporaryDirectory(prefix="omega_a03_l2_") as tmp:
        tmp_path = pathlib.Path(tmp)
        for item in prereg:
            tid = item["task_id"]
            try:
                breaker.check_before_task()
                spec, meta = build_a03_fixture(tmp_path, tid)
                store = StateStore(trace_dir, tid, explicit_secrets=[adapter._api_key])
                gateway = PlanningExperimentToolGateway(
                    sandbox_root=pathlib.Path(spec.sandbox_root),
                    allowed_tools=spec.allowed_tools,
                    sandbox_mount_mode=spec.sandbox_mount_mode,
                    state_store=store,
                    task_id=spec.task_id,
                    readonly_subpaths=meta.get("readonly_subpaths"),
                    fault_config=meta.get("fault_config"),
                )
                res = AgentRuntime(
                    adapter=adapter,
                    gateway=gateway,
                    state_store=store,
                    evaluator_fn=evaluate_a03_task,
                    batch_breaker=breaker,
                ).run(spec, resume=False)
                results.append(res)
                if res.diagnostic_code in {
                    "BATCH_PRECALL_USD_EXCEEDED",
                    "BATCH_ACTUAL_USD_EXCEEDED",
                    "BATCH_MAX_USD_EXCEEDED",
                    "BATCH_MAX_TASKS_EXCEEDED",
                }:
                    tripped = True
                    tripped_reason = res.diagnostic_code
                    break
            except (BatchCircuitBreakerError, BudgetExceededError) as exc:
                tripped = True
                tripped_reason = f"{exc.code}: {exc}"
                break

    metrics = aggregate_batch_metrics(results, preregistered_tasks=prereg)
    report = {
        "work_package": "P02-PREP-A03",
        "experiment_layer": "LAYER_2_EXTERNAL_HTTP_MODEL_PLANNING",
        "timestamp_utc_epoch": round(time.time(), 3),
        "status": "COMPLETED" if not tripped else "STOPPED_BY_CIRCUIT_BREAKER",
        "model_id": adapter.model_id,
        "circuit_breaker_tripped": tripped,
        "circuit_breaker_reason": tripped_reason,
        "total_cost_usd": breaker.total_cost_usd,
        "preregistered_task_ids": [t["task_id"] for t in prereg],
        "metrics_summary": metrics,
        "task_results": [dataclasses.asdict(r) for r in results],
    }
    status_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    rep = run_a03_layer2_external()
    print(f"A03_LAYER2_STATUS={rep['status']} REASON={rep.get('reason', 'OK')} COST_USD={rep.get('total_cost_usd', 0.0)}")
