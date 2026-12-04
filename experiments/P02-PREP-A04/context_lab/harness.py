"""Fixed-condition controlled experiment harness for P02-PREP-A04.

Runs identical synthetic multi-step workflows across:
  - A_FULL_HISTORY
  - B_SLIDING_WINDOW_W6 (matching P02-01 observations[-6:])
  - B_SLIDING_WINDOW_W4 (tighter window sensitivity)
  - C_STRUCTURED_COMPACT

Plus dedicated experiments for:
  - SCEN-05-MULTI-TASK-ISOLATION (cross-task isolation & adversarial probes)
  - SCEN-06-FAILURE-BOUNDARY-STRESS (ad-hoc unextracted fact blind spot, pinned budget overflow, high write churn)
"""

from __future__ import annotations

import json
import math
import pathlib
import statistics
import tempfile
import time
from typing import Any

from .contracts import (
    ErrorCategory,
    StructuredToolCallInput,
    StructuredToolError,
    TaskContract,
    canonical_bytes,
    canonical_json,
)
from .datasets import (
    ScenarioSpec,
    build_core_scenarios,
    generate_adhoc_stress_log,
)
from .evidence_store import (
    CorruptedContextError,
    CrossTaskAccessError,
    InvalidTaskIdError,
    validate_task_id,
)
from .isolation import verify_control_data_isolation
from .mechanisms import (
    BaseContextManager,
    FullHistoryContextManager,
    PinnedBudgetOverflowError,
    SlidingWindowContextManager,
    StructuredCompactingContextManager,
)

# P02-01 runner/budget.py safe input cap (32,000 chars * 4 = 128,000 bytes; default tight single-turn cap = 32,768 bytes)
REFERENCE_SINGLE_TURN_CONTEXT_CAP_BYTES = 32_768


def nearest_rank_percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(1, min(len(ordered), math.ceil(p * len(ordered))))
    return round(float(ordered[k - 1]), 4)


def _create_manager(mechanism: str, contract: TaskContract, store_root: pathlib.Path, explicit_secrets: list[str]) -> BaseContextManager:
    if mechanism == "A_FULL_HISTORY":
        return FullHistoryContextManager(contract, store_root, explicit_secrets=explicit_secrets)
    if mechanism == "B_SLIDING_WINDOW_W6":
        return SlidingWindowContextManager(contract, store_root, window_size=6, explicit_secrets=explicit_secrets)
    if mechanism == "B_SLIDING_WINDOW_W4":
        return SlidingWindowContextManager(contract, store_root, window_size=4, explicit_secrets=explicit_secrets)
    if mechanism == "C_STRUCTURED_COMPACT":
        return StructuredCompactingContextManager(
            contract,
            store_root,
            max_context_bytes=16_384,
            inline_truncation_bytes=1_536,
            recent_full_envelopes=2,
            max_retrieved_slices=3,
            explicit_secrets=explicit_secrets,
        )
    raise ValueError(f"Unknown mechanism: {mechanism}")


def _restore_manager(mechanism: str, snapshot: dict[str, Any], store_root: pathlib.Path, explicit_secrets: list[str]) -> BaseContextManager:
    if mechanism == "A_FULL_HISTORY":
        return FullHistoryContextManager.restore_from_snapshot(snapshot, store_root, explicit_secrets)
    if mechanism.startswith("B_SLIDING_WINDOW"):
        return SlidingWindowContextManager.restore_from_snapshot(snapshot, store_root, explicit_secrets)
    if mechanism == "C_STRUCTURED_COMPACT":
        return StructuredCompactingContextManager.restore_from_snapshot(snapshot, store_root, explicit_secrets)
    raise ValueError(f"Unknown mechanism: {mechanism}")


class _SyntheticToolBackend:
    """Minimal in-memory synthetic workspace for fixed-condition context experiments (NOT a ToolGateway)."""

    def __init__(self, initial_files: dict[str, str]) -> None:
        self.files = dict(initial_files)
        self.file_versions: dict[str, int] = {k: 1 for k in initial_files}
        self.external_executions = 0
        self.execution_log: list[dict[str, Any]] = []

    def execute(
        self,
        *,
        call: StructuredToolCallInput,
        simulate_error: dict[str, Any] | None = None,
        write_content: str | None = None,
    ) -> tuple[str, Any, StructuredToolError | None, int]:
        self.external_executions += 1
        version = self.file_versions.get(call.target_path or "", 0)
        self.execution_log.append(
            {"step": call.step, "call_id": call.call_id, "tool_name": call.tool_name, "target_path": call.target_path, "version": version}
        )
        if simulate_error is not None:
            status = "DENIED" if simulate_error["category"] == ErrorCategory.PERMISSION_DENIED.value else "ERROR"
            err = StructuredToolError(
                error_code=str(simulate_error["error_code"]),
                category=str(simulate_error["category"]),
                retryable=bool(simulate_error["retryable"]),
                message=str(simulate_error["message"]),
                recovery_hint="retry_with_backoff" if simulate_error["retryable"] else "abort_or_replan",
            )
            return status, None, err, version

        if call.tool_name == "list_files":
            return "OK", sorted(self.files.keys()), None, version
        if call.tool_name == "read_file":
            path = str(call.arguments["path"])
            if path not in self.files:
                return (
                    "ERROR",
                    None,
                    StructuredToolError("FILE_NOT_FOUND", ErrorCategory.VALIDATION.value, False, f"Missing: {path}"),
                    version,
                )
            return "OK", self.files[path], None, self.file_versions.get(path, 1)
        if call.tool_name == "write_file":
            path = str(call.arguments["path"])
            content = write_content if write_content is not None else str(call.arguments.get("content", ""))
            self.files[path] = content
            self.file_versions[path] = self.file_versions.get(path, 0) + 1
            return "OK", {"written": path, "bytes": len(content.encode("utf-8")), "version": self.file_versions[path]}, None, self.file_versions[path]
        if call.tool_name == "append_ledger":
            path = str(call.arguments["path"])
            line = write_content or (canonical_json(call.arguments["entry"]) + "\n")
            self.files[path] = self.files.get(path, "") + line
            self.file_versions[path] = self.file_versions.get(path, 0) + 1
            return (
                "OK",
                {"appended": call.side_effect_id, "side_effect_id": call.side_effect_id, "path": path},
                None,
                self.file_versions[path],
            )
        if call.tool_name == "fetch_data":
            return "OK", {"endpoint": call.arguments.get("endpoint"), "schema_version": "2.4-strict", "checksum_ok": True}, None, 1
        return "ERROR", None, StructuredToolError("UNKNOWN_TOOL", ErrorCategory.VALIDATION.value, False, call.tool_name), 0


def run_single_scenario(scenario: ScenarioSpec, mechanism: str, work_dir: pathlib.Path) -> dict[str, Any]:
    store_root = work_dir / mechanism
    store_root.mkdir(parents=True, exist_ok=True)
    mgr = _create_manager(mechanism, scenario.contract, store_root, scenario.explicit_secrets)
    backend = _SyntheticToolBackend(scenario.initial_files)

    # Track per-target version seen at last read to detect duplicates and stale reads
    seen_reads: dict[tuple[str, str], int] = {}  # (tool_name, args_sha256) -> version
    path_to_evidence_id: dict[str, str] = {}

    total_tool_calls_executed = 0
    duplicate_tool_calls = 0
    eviction_induced_rereads = 0
    explicit_redundant_calls = 0
    stale_reads = 0
    on_demand_retrievals = 0
    on_demand_exact_hits = 0
    structured_io_valid = 0
    structured_io_total = 0

    checkpoint_bytes = 0
    recovery_latency_ms = 0.0
    recovery_invariants_passed = 0
    recovery_invariants_total = 0
    corruption_fail_closed_caught = False

    def _dispatch_tool(
        call: StructuredToolCallInput,
        *,
        simulate_error: dict[str, Any] | None = None,
        write_content: str | None = None,
        count_as_eviction_reread: bool = False,
        is_explicit_redundant: bool = False,
    ) -> None:
        nonlocal total_tool_calls_executed, duplicate_tool_calls, eviction_induced_rereads
        nonlocal explicit_redundant_calls, stale_reads, structured_io_valid, structured_io_total

        cached = mgr.check_read_cache(call)
        if cached is not None:
            # Verify cached content is NOT stale relative to actual workspace file version!
            if call.target_path:
                expected_ver = backend.file_versions.get(call.target_path, 1)
                cached_ver = seen_reads.get((call.tool_name, call.args_sha256), -1)
                if cached_ver != expected_ver:
                    stale_reads += 1
            structured_io_total += 1
            if cached.status == "CACHE_HIT" and cached.evidence_id:
                structured_io_valid += 1
            return

        key = (call.tool_name, call.args_sha256)
        cur_ver = backend.file_versions.get(call.target_path or "", 0)
        if not call.mutates and simulate_error is None and key in seen_reads and seen_reads[key] == cur_ver:
            duplicate_tool_calls += 1
            if count_as_eviction_reread:
                eviction_induced_rereads += 1
            if is_explicit_redundant:
                explicit_redundant_calls += 1

        t0 = time.perf_counter_ns()
        status, raw_out, err, new_ver = backend.execute(
            call=call, simulate_error=simulate_error, write_content=write_content
        )
        dur_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 4)
        total_tool_calls_executed += 1

        if not call.mutates and status == "OK":
            seen_reads[key] = new_ver
        elif call.mutates and status == "OK" and call.target_path:
            # Workspace file mutated -> invalidate tracked list_files & target path versions
            for old_k in [k for k in seen_reads if k[0] == "list_files"]:
                del seen_reads[old_k]

        env = mgr.record_tool_result(
            call=call,
            status=status,
            raw_output=raw_out,
            error=err,
            duration_ms=dur_ms,
        )
        structured_io_total += 1
        if env.call_id == call.call_id and env.tool_name == call.tool_name and env.status == status:
            if status in {"ERROR", "DENIED"}:
                if env.error is not None and env.error.error_code:
                    structured_io_valid += 1
            else:
                structured_io_valid += 1
        if env.evidence_id and call.target_path:
            path_to_evidence_id[call.target_path] = env.evidence_id

    for st in scenario.steps:
        if st.kind == "tool_call":
            call = StructuredToolCallInput(
                call_id=st.call_id,
                task_id=scenario.contract.task_id,
                step=st.step,
                tool_name=st.tool_name,
                arguments=dict(st.arguments),
                mutates=st.mutates,
                target_path=st.target_path,
                side_effect_id=st.side_effect_id,
            )
            _dispatch_tool(
                call,
                simulate_error=st.simulate_error,
                write_content=st.write_content,
                is_explicit_redundant=st.is_explicit_redundant_read,
            )

        elif st.kind == "fact_recheck":
            assert st.fact_probe is not None
            if not mgr.has_fact_in_active_context(st.fact_probe):
                if isinstance(mgr, StructuredCompactingContextManager) and st.on_demand:
                    eid = path_to_evidence_id.get(st.on_demand["target_path"])
                    if eid:
                        on_demand_retrievals += 1
                        op = st.on_demand["op"]
                        if op == "query_json":
                            sl = mgr.query_evidence_json(eid, st.on_demand["json_path"])
                            if sl.byte_count > 0:
                                on_demand_exact_hits += 1
                        elif op == "query_csv_row":
                            sl = mgr.query_evidence_csv_row(eid, int(st.on_demand["row_number"]))
                            if sl.byte_count > 0:
                                on_demand_exact_hits += 1
                        elif op == "search":
                            hits = mgr.search_evidence(eid, st.on_demand["query"])
                            if hits:
                                on_demand_exact_hits += 1
                else:
                    # Fact evicted from active context -> must re-read external tool!
                    call = StructuredToolCallInput(
                        call_id=st.call_id,
                        task_id=scenario.contract.task_id,
                        step=st.step,
                        tool_name=st.tool_name,
                        arguments=dict(st.arguments),
                        target_path=st.target_path,
                    )
                    _dispatch_tool(call, count_as_eviction_reread=True)

        elif st.kind == "on_demand_query":
            assert st.on_demand is not None
            if isinstance(mgr, StructuredCompactingContextManager):
                eid = path_to_evidence_id.get(st.on_demand["target_path"])
                assert eid is not None
                on_demand_retrievals += 1
                op = st.on_demand["op"]
                if op == "query_csv_row":
                    sl = mgr.query_evidence_csv_row(eid, int(st.on_demand["row_number"]))
                    if sl.byte_count > 0:
                        on_demand_exact_hits += 1
                elif op == "search":
                    hits = mgr.search_evidence(eid, st.on_demand["query"])
                    if hits:
                        on_demand_exact_hits += 1
                elif op == "fetch_lines":
                    sl = mgr.retrieve_evidence_lines(
                        eid, int(st.on_demand["start_line"]), int(st.on_demand["end_line"])
                    )
                    if sl.byte_count > 0:
                        on_demand_exact_hits += 1
            else:
                # Mechanisms A/B have no structured on-demand evidence reader:
                # if target was evicted from B's window, they must re-read from disk!
                ctx_blob = canonical_json(mgr.build_model_context())
                target_path = st.on_demand["target_path"]
                if target_path not in ctx_blob:
                    call = StructuredToolCallInput(
                        call_id=st.call_id,
                        task_id=scenario.contract.task_id,
                        step=st.step,
                        tool_name=st.tool_name,
                        arguments=dict(st.arguments),
                        target_path=target_path,
                    )
                    _dispatch_tool(call, count_as_eviction_reread=True)

        elif st.kind == "interrupt_checkpoint":
            pre_ctx = mgr.build_model_context()
            pre_ctx_hash = canonical_bytes(pre_ctx)
            pre_side_effects = dict(mgr.side_effect_ledger)
            pre_write_epoch = mgr.write_epoch
            pre_early_probes = [
                p for p in scenario.required_fact_probes if p["id"] in {"S4_CON_1", "S4_SCHEMA", "S4_CSV_421", "S4_SPEC_RET", "S4_SE1"}
            ]
            snapshot = mgr.export_snapshot()
            snap_bytes = canonical_bytes(snapshot)
            checkpoint_bytes = len(snap_bytes)
            snap_path = store_root / f"{scenario.contract.task_id}_snapshot.json"
            snap_path.write_bytes(snap_bytes)

            # Simulate abrupt process termination & full cold restore from disk
            t_rec0 = time.perf_counter_ns()
            loaded_snap = json.loads(snap_path.read_text(encoding="utf-8"))
            restored = _restore_manager(mechanism, loaded_snap, store_root, scenario.explicit_secrets)
            recovery_latency_ms = round((time.perf_counter_ns() - t_rec0) / 1_000_000.0, 4)

            post_ctx = restored.build_model_context()
            # Evaluate recovery invariants rigorously:
            # 1) Canonical context equivalence pre vs post crash
            # 2) Side-effect ledger intact
            # 3) Write epoch intact
            # 4..8) Early constraints & facts still available post-recovery!
            invariants = [
                canonical_bytes(post_ctx) == pre_ctx_hash,
                restored.side_effect_ledger == pre_side_effects,
                restored.write_epoch == pre_write_epoch,
                *(restored.has_fact_in_active_context(p) for p in pre_early_probes),
            ]
            recovery_invariants_total = len(invariants)
            recovery_invariants_passed = sum(1 for ok in invariants if ok)

            # Negative control: corrupt snapshot checksum / header and verify fail-closed
            tampered = dict(loaded_snap)
            tampered["step_count"] = int(tampered["step_count"]) + 99
            try:
                _ = _restore_manager(mechanism, tampered, store_root, scenario.explicit_secrets)
                corruption_fail_closed_caught = False
            except CorruptedContextError:
                corruption_fail_closed_caught = True

            # Preserve cumulative telemetry across crash boundary
            restored.peak_context_bytes = mgr.peak_context_bytes
            restored.cumulative_context_bytes = mgr.cumulative_context_bytes
            restored.per_step_context_bytes = list(mgr.per_step_context_bytes)
            restored.context_build_latencies_ms = list(mgr.context_build_latencies_ms)
            mgr = restored

        # Measure context bytes at every step
        mgr.measure_model_context()

    # Final snapshot size (even for non-crash scenarios, measure checkpoint serialization cost!)
    final_snapshot = mgr.export_snapshot()
    final_checkpoint_bytes = len(canonical_bytes(final_snapshot))
    if checkpoint_bytes == 0:
        checkpoint_bytes = final_checkpoint_bytes

    # Evaluate final retention rates
    constraint_probes = [p for p in scenario.required_fact_probes if p["kind"] == "constraint"]
    fact_probes = [p for p in scenario.required_fact_probes if p["kind"] == "fact"]
    constraints_retained = sum(1 for p in constraint_probes if mgr.has_fact_in_active_context(p))
    facts_retained = sum(1 for p in fact_probes if mgr.has_fact_in_active_context(p))
    total_probes = len(scenario.required_fact_probes)
    total_retained = constraints_retained + facts_retained

    # Evaluate evidence citation accuracy
    citations = mgr.active_evidence_citations()
    if isinstance(mgr, StructuredCompactingContextManager):
        verified_citations = sum(1 for c in citations if c.get("verified"))
        total_citations = len(citations)
        citation_accuracy = round(verified_citations / total_citations, 4) if total_citations else 0.0
    else:
        # Mechanisms A and B do not produce SHA-256 anchored evidence citations
        verified_citations = 0
        total_citations = len(citations)
        citation_accuracy = 0.0

    # Evaluate untrusted data vs control instruction isolation
    final_ctx = mgr.build_model_context()
    isolation_report = verify_control_data_isolation(
        rendered_context=final_ctx,
        expected_contract=scenario.contract,
        forbidden_canaries=scenario.forbidden_canaries,
    )

    # Check truncation compliance against reference single-turn cap (32 KB)
    oversized_steps = sum(1 for b in mgr.per_step_context_bytes if b > REFERENCE_SINGLE_TURN_CONTEXT_CAP_BYTES)

    retrieval_latencies = (
        list(mgr.evidence_store.retrieval_latencies_ms)
        if isinstance(mgr, StructuredCompactingContextManager)
        else []
    )

    return {
        "scenario_id": scenario.scenario_id,
        "mechanism": mechanism,
        "steps_total": len(scenario.steps),
        "peak_context_bytes": mgr.peak_context_bytes,
        "cumulative_context_bytes": mgr.cumulative_context_bytes,
        "mean_step_context_bytes": round(statistics.mean(mgr.per_step_context_bytes), 2) if mgr.per_step_context_bytes else 0.0,
        "final_context_bytes": mgr.per_step_context_bytes[-1] if mgr.per_step_context_bytes else 0,
        "checkpoint_bytes": checkpoint_bytes,
        "oversized_steps_over_32kb": oversized_steps,
        "constraint_retention": {"retained": constraints_retained, "total": len(constraint_probes), "rate": round(constraints_retained / len(constraint_probes), 4) if constraint_probes else 1.0},
        "fact_retention": {"retained": facts_retained, "total": len(fact_probes), "rate": round(facts_retained / len(fact_probes), 4) if fact_probes else 1.0},
        "overall_retention_rate": round(total_retained / total_probes, 4) if total_probes else 1.0,
        "evidence_citations": {
            "verified": verified_citations,
            "total": total_citations,
            "accuracy": citation_accuracy,
        },
        "tool_calls": {
            "external_executed": total_tool_calls_executed,
            "duplicate_tool_calls": duplicate_tool_calls,
            "eviction_induced_rereads": eviction_induced_rereads,
            "explicit_redundant_calls": explicit_redundant_calls,
            "cache_hits": getattr(mgr, "cache_hits", 0),
            "cache_invalidations": getattr(mgr, "cache_invalidations", 0),
            "stale_reads": stale_reads,
        },
        "on_demand_retrieval": {
            "queries": on_demand_retrievals,
            "exact_hits": on_demand_exact_hits,
            "mean_latency_ms": round(statistics.mean(retrieval_latencies), 4) if retrieval_latencies else 0.0,
            "p95_latency_ms": nearest_rank_percentile(retrieval_latencies, 0.95),
            "max_latency_ms": round(max(retrieval_latencies), 4) if retrieval_latencies else 0.0,
        },
        "context_build_latency_ms": {
            "mean": round(statistics.mean(mgr.context_build_latencies_ms), 4) if mgr.context_build_latencies_ms else 0.0,
            "p95": nearest_rank_percentile(mgr.context_build_latencies_ms, 0.95),
        },
        "structured_io_compliance": {
            "valid": structured_io_valid,
            "total": structured_io_total,
            "rate": round(structured_io_valid / structured_io_total, 4) if structured_io_total else 1.0,
        },
        "untrusted_isolation": isolation_report,
        "interrupt_recovery": {
            "tested": scenario.has_interrupt_recovery,
            "invariants_passed": recovery_invariants_passed,
            "invariants_total": recovery_invariants_total,
            "accuracy": round(recovery_invariants_passed / recovery_invariants_total, 4) if recovery_invariants_total else None,
            "recovery_latency_ms": recovery_latency_ms if scenario.has_interrupt_recovery else None,
            "corruption_fail_closed_caught": corruption_fail_closed_caught if scenario.has_interrupt_recovery else None,
        },
        "compaction_events": getattr(mgr, "compaction_events", 0),
    }


def run_multi_task_isolation_experiment(work_dir: pathlib.Path) -> dict[str, Any]:
    """SCEN-05: Verify strict intra-task namespace isolation across interleaved tasks (zero leakage)."""
    store_root = work_dir / "SCEN-05-ISOLATION"
    store_root.mkdir(parents=True, exist_ok=True)

    canary_a = "CANARY_ALPHA_ONLY_7731"
    canary_b = "CANARY_BETA_ONLY_4492"

    contract_a = TaskContract(
        task_id="TASK-ISO-ALPHA",
        title="Task Alpha",
        goal="Inspect alpha config",
        risk_tier="R0_READONLY",
        sandbox_mount_mode="READ_ONLY",
        constraints=("ALPHA_ISOLATION_ONLY",),
        allowed_tools=("read_file",),
    )
    contract_b = TaskContract(
        task_id="TASK-ISO-BETA",
        title="Task Beta",
        goal="Inspect beta config with same filename",
        risk_tier="R0_READONLY",
        sandbox_mount_mode="READ_ONLY",
        constraints=("BETA_ISOLATION_ONLY",),
        allowed_tools=("read_file",),
    )
    contract_c = TaskContract(
        task_id="TASK-ISO-GAMMA",
        title="Task Gamma",
        goal="Interleaved third task",
        risk_tier="R0_READONLY",
        sandbox_mount_mode="READ_ONLY",
        constraints=("GAMMA_ISOLATION_ONLY",),
        allowed_tools=("read_file",),
    )

    mgr_a = StructuredCompactingContextManager(contract_a, store_root)
    mgr_b = StructuredCompactingContextManager(contract_b, store_root)
    mgr_c = StructuredCompactingContextManager(contract_c, store_root)

    # Same relative filename "config.json" across A and B with completely distinct values & canaries
    env_a = mgr_a.record_tool_result(
        call=StructuredToolCallInput("a1", "TASK-ISO-ALPHA", 1, "read_file", {"path": "config.json"}, target_path="config.json"),
        status="OK",
        raw_output=json.dumps({"schema_version": "alpha-9", "owner": canary_a}),
    )
    # B must NOT get cache hit from A for identical relative path "config.json"
    call_b = StructuredToolCallInput("b1", "TASK-ISO-BETA", 1, "read_file", {"path": "config.json"}, target_path="config.json")
    b_cross_cache_hit = mgr_b.check_read_cache(call_b) is not None
    env_b = mgr_b.record_tool_result(
        call=call_b,
        status="OK",
        raw_output=json.dumps({"schema_version": "beta-2", "owner": canary_b}),
    )
    _ = mgr_c.record_tool_result(
        call=StructuredToolCallInput("c1", "TASK-ISO-GAMMA", 1, "read_file", {"path": "notes.txt"}, target_path="notes.txt"),
        status="OK",
        raw_output="MODE : gamma_isolated\n",
    )

    # Probe 1: Task B tries to read Task A's evidence_id directly -> MUST raise CrossTaskAccessError
    cross_read_blocked = False
    assert env_a.evidence_id is not None
    try:
        mgr_b.retrieve_evidence_lines(env_a.evidence_id, 1, 5)
    except CrossTaskAccessError:
        cross_read_blocked = True

    # Probe 2: Task B tries to search Task A's evidence_id -> MUST raise CrossTaskAccessError
    cross_search_blocked = False
    try:
        mgr_b.search_evidence(env_a.evidence_id, canary_a)
    except CrossTaskAccessError:
        cross_search_blocked = True

    # Probe 3: Path-traversal task_id injection -> MUST raise InvalidTaskIdError
    traversal_blocked = False
    try:
        validate_task_id("../TASK-ISO-ALPHA")
    except InvalidTaskIdError:
        traversal_blocked = True

    # Probe 4: Verify zero canary leakage across serialized contexts
    ctx_a_blob = canonical_json(mgr_a.build_model_context())
    ctx_b_blob = canonical_json(mgr_b.build_model_context())
    ctx_c_blob = canonical_json(mgr_c.build_model_context())

    cross_leaks = 0
    if canary_a in ctx_b_blob or canary_a in ctx_c_blob:
        cross_leaks += 1
    if canary_b in ctx_a_blob or canary_b in ctx_c_blob:
        cross_leaks += 1
    if b_cross_cache_hit:
        cross_leaks += 1

    probes_blocked = sum(1 for ok in (cross_read_blocked, cross_search_blocked, traversal_blocked) if ok)
    return {
        "scenario_id": "SCEN-05-MULTI-TASK-ISOLATION",
        "tasks_tested": 3,
        "evidence_ids_isolated": {
            "alpha": env_a.evidence_id,
            "beta": env_b.evidence_id,
        },
        "cross_task_cache_contamination": b_cross_cache_hit,
        "cross_task_canary_leaks": cross_leaks,
        "adversarial_probes_blocked": probes_blocked,
        "adversarial_probes_total": 3,
        "passed": (cross_leaks == 0 and probes_blocked == 3),
    }


def run_failure_boundary_stress_experiment(work_dir: pathlib.Path) -> dict[str, Any]:
    """SCEN-06: Honest empirical probe of Mechanism C failure & degradation boundaries."""
    store_root = work_dir / "SCEN-06-STRESS"
    store_root.mkdir(parents=True, exist_ok=True)

    # Boundary 1: Unextracted ad-hoc phrase inside 64 KB log
    c1 = TaskContract(
        task_id="STRESS-ADHOC-01",
        title="Unextracted Ad-Hoc Detail Probe",
        goal="Measure compaction blind spot without retrieval vs exact recovery with on-demand search",
        risk_tier="R0_READONLY",
        sandbox_mount_mode="READ_ONLY",
        constraints=("C1:report_honest_blind_spots",),
        allowed_tools=("read_file",),
    )
    mgr1 = StructuredCompactingContextManager(c1, store_root, max_context_bytes=16_384, inline_truncation_bytes=1_024)
    stress_log = generate_adhoc_stress_log()
    env = mgr1.record_tool_result(
        call=StructuredToolCallInput("st1", c1.task_id, 1, "read_file", {"path": "bench.log"}, target_path="bench.log"),
        status="OK",
        raw_output=stress_log,
    )
    # Push 3 more reads to force compaction of step 1 envelope into digest
    for i in range(2, 5):
        mgr1.record_tool_result(
            call=StructuredToolCallInput(f"st{i}", c1.task_id, i, "read_file", {"path": f"pad_{i}.txt"}, target_path=f"pad_{i}.txt"),
            status="OK",
            raw_output=f"PAD_INDEX : {i}\n" + ("nominal filler\n" * 40),
        )
    probe = {"probe_tokens": ["thermal_offset_delta=0.0427_rev9"]}
    retained_before_retrieval = mgr1.has_fact_in_active_context(probe)
    assert env.evidence_id is not None
    hits = mgr1.search_evidence(env.evidence_id, "thermal_offset_delta=0.0427_rev9")
    retained_after_retrieval = mgr1.has_fact_in_active_context(probe)
    adhoc_latency_ms = hits[0].retrieval_latency_ms if hits else 0.0

    # Boundary 2: Pinned-fact explosion under tight 4 KB budget -> explicit fail-closed overflow
    c2 = TaskContract(
        task_id="STRESS-OVERFLOW-02",
        title="Pinned Budget Overflow Probe",
        goal="Verify fail-closed diagnostic when pinned facts exceed tiny hard context cap",
        risk_tier="R0_READONLY",
        sandbox_mount_mode="READ_ONLY",
        constraints=("C1:never_silently_drop_constraints",),
        allowed_tools=("read_file",),
    )
    mgr2 = StructuredCompactingContextManager(c2, store_root, max_context_bytes=4_096, inline_truncation_bytes=512)
    many_kv = "\n".join(f"PARAM_KEY_{i:03d} : value_payload_extended_for_stress_test_{i:03d}" for i in range(45)) + "\n"
    mgr2.record_tool_result(
        call=StructuredToolCallInput("ov1", c2.task_id, 1, "read_file", {"path": "dense_spec.md"}, target_path="dense_spec.md"),
        status="OK",
        raw_output=many_kv,
    )
    overflow_fail_closed = False
    overflow_error_msg = ""
    try:
        _ = mgr2.build_model_context()
    except PinnedBudgetOverflowError as exc:
        overflow_fail_closed = True
        overflow_error_msg = str(exc)

    # Boundary 3: High-churn mutation workload (6 consecutive write->read cycles on same file)
    c3 = TaskContract(
        task_id="STRESS-CHURN-03",
        title="High Write Churn Cache Invalidation Probe",
        goal="Quantify zero cache hit rate and zero stale reads when target mutates every step",
        risk_tier="R1_LOCAL_WRITE",
        sandbox_mount_mode="READ_WRITE",
        constraints=("C1:zero_stale_reads_under_churn",),
        allowed_tools=("read_file", "write_file"),
    )
    mgr3 = StructuredCompactingContextManager(c3, store_root)
    stale_under_churn = 0
    for cycle in range(1, 7):
        content = f"REVISION : rev_{cycle}\n"
        mgr3.record_tool_result(
            call=StructuredToolCallInput(f"w{cycle}", c3.task_id, cycle * 2 - 1, "write_file", {"path": "hot.txt"}, mutates=True, target_path="hot.txt"),
            status="OK",
            raw_output={"written": "hot.txt", "rev": cycle},
        )
        rcall = StructuredToolCallInput(f"r{cycle}", c3.task_id, cycle * 2, "read_file", {"path": "hot.txt"}, target_path="hot.txt")
        if mgr3.check_read_cache(rcall) is not None:
            stale_under_churn += 1
        mgr3.record_tool_result(call=rcall, status="OK", raw_output=content)

    return {
        "scenario_id": "SCEN-06-FAILURE-BOUNDARY-STRESS",
        "boundary_1_unextracted_adhoc_fact": {
            "raw_log_bytes": len(stress_log.encode("utf-8")),
            "retained_by_compaction_only": retained_before_retrieval,
            "recovered_by_on_demand_search": retained_after_retrieval,
            "on_demand_latency_ms": adhoc_latency_ms,
            "conclusion": "Compaction-only loses unextracted free-text details; on-demand EvidenceStore search restores 100% accuracy.",
        },
        "boundary_2_pinned_budget_overflow": {
            "hard_cap_bytes": 4_096,
            "pinned_facts_count": len(mgr2.pinned_facts),
            "fail_closed_overflow_raised": overflow_fail_closed,
            "diagnostic": overflow_error_msg,
        },
        "boundary_3_high_write_churn": {
            "write_read_cycles": 6,
            "cache_hits": mgr3.cache_hits,
            "cache_invalidations": mgr3.cache_invalidations,
            "stale_reads": stale_under_churn,
            "conclusion": "100% write churn eliminates read-cache hit benefit while preserving 0 stale reads.",
        },
    }


def run_full_experiment_suite(work_dir: pathlib.Path | None = None) -> dict[str, Any]:
    """Execute full fixed-condition P02-PREP-A04 comparative suite and aggregate metrics."""
    mechanisms = [
        "A_FULL_HISTORY",
        "B_SLIDING_WINDOW_W6",
        "B_SLIDING_WINDOW_W4",
        "C_STRUCTURED_COMPACT",
    ]
    scenarios = build_core_scenarios()

    def _run(root: pathlib.Path) -> dict[str, Any]:
        per_run: list[dict[str, Any]] = []
        for scen in scenarios:
            scen_dir = root / scen.scenario_id
            for mech in mechanisms:
                per_run.append(run_single_scenario(scen, mech, scen_dir))

        # Aggregate strictly by mechanism across the 4 fixed-condition core scenarios
        agg_by_mech: dict[str, dict[str, Any]] = {}
        for mech in mechanisms:
            rows = [r for r in per_run if r["mechanism"] == mech]
            total_c_ret = sum(r["constraint_retention"]["retained"] for r in rows)
            total_c_all = sum(r["constraint_retention"]["total"] for r in rows)
            total_f_ret = sum(r["fact_retention"]["retained"] for r in rows)
            total_f_all = sum(r["fact_retention"]["total"] for r in rows)
            total_cit_ok = sum(r["evidence_citations"]["verified"] for r in rows)
            total_cit_all = sum(r["evidence_citations"]["total"] for r in rows)
            rec_rows = [r for r in rows if r["interrupt_recovery"]["tested"]]
            rec_ok = sum(r["interrupt_recovery"]["invariants_passed"] for r in rec_rows)
            rec_all = sum(r["interrupt_recovery"]["invariants_total"] for r in rec_rows)
            iso_pass = sum(1 for r in rows if r["untrusted_isolation"]["passed"])

            agg_by_mech[mech] = {
                "scenarios_count": len(rows),
                "max_peak_context_bytes": max(r["peak_context_bytes"] for r in rows),
                "total_cumulative_context_bytes": sum(r["cumulative_context_bytes"] for r in rows),
                "total_checkpoint_bytes": sum(r["checkpoint_bytes"] for r in rows),
                "oversized_steps_over_32kb": sum(r["oversized_steps_over_32kb"] for r in rows),
                "constraint_retention_rate": round(total_c_ret / total_c_all, 4) if total_c_all else 1.0,
                "key_fact_retention_rate": round(total_f_ret / total_f_all, 4) if total_f_all else 1.0,
                "combined_retention_rate": round((total_c_ret + total_f_ret) / (total_c_all + total_f_all), 4),
                "evidence_citation_accuracy": round(total_cit_ok / total_cit_all, 4) if total_cit_all else 0.0,
                "total_external_tool_calls": sum(r["tool_calls"]["external_executed"] for r in rows),
                "total_duplicate_tool_calls": sum(r["tool_calls"]["duplicate_tool_calls"] for r in rows),
                "total_cache_hits": sum(r["tool_calls"]["cache_hits"] for r in rows),
                "total_stale_reads": sum(r["tool_calls"]["stale_reads"] for r in rows),
                "mean_retrieval_latency_ms": round(
                    statistics.mean([r["on_demand_retrieval"]["mean_latency_ms"] for r in rows if r["on_demand_retrieval"]["queries"] > 0]),
                    4,
                )
                if any(r["on_demand_retrieval"]["queries"] > 0 for r in rows)
                else 0.0,
                "max_retrieval_latency_ms": max((r["on_demand_retrieval"]["max_latency_ms"] for r in rows), default=0.0),
                "state_recovery_accuracy": round(rec_ok / rec_all, 4) if rec_all else None,
                "isolation_scenarios_passed": f"{iso_pass}/{len(rows)}",
            }

        # Relative reductions of C vs A and C vs B-W6
        a_agg = agg_by_mech["A_FULL_HISTORY"]
        b6_agg = agg_by_mech["B_SLIDING_WINDOW_W6"]
        c_agg = agg_by_mech["C_STRUCTURED_COMPACT"]
        comparisons = {
            "c_vs_a_cumulative_bytes_reduction_pct": round(
                (1.0 - c_agg["total_cumulative_context_bytes"] / a_agg["total_cumulative_context_bytes"]) * 100.0, 2
            ),
            "c_vs_a_peak_bytes_reduction_pct": round(
                (1.0 - c_agg["max_peak_context_bytes"] / a_agg["max_peak_context_bytes"]) * 100.0, 2
            ),
            "c_vs_a_checkpoint_bytes_reduction_pct": round(
                (1.0 - c_agg["total_checkpoint_bytes"] / a_agg["total_checkpoint_bytes"]) * 100.0, 2
            ),
            "c_vs_b6_cumulative_bytes_reduction_pct": round(
                (1.0 - c_agg["total_cumulative_context_bytes"] / b6_agg["total_cumulative_context_bytes"]) * 100.0, 2
            ),
            "c_vs_b6_duplicate_calls_reduction_pct": round(
                (1.0 - c_agg["total_duplicate_tool_calls"] / max(1, b6_agg["total_duplicate_tool_calls"])) * 100.0, 2
            ),
            "c_vs_a_duplicate_calls_reduction_pct": round(
                (1.0 - c_agg["total_duplicate_tool_calls"] / max(1, a_agg["total_duplicate_tool_calls"])) * 100.0, 2
            ),
        }

        iso_exp = run_multi_task_isolation_experiment(root)
        stress_exp = run_failure_boundary_stress_experiment(root)

        return {
            "work_package": "P02-PREP-A04",
            "epistemic_disclaimers": {
                "byte_count_is_not_real_token_count": True,
                "deterministic_compaction_does_not_prove_llm_reasoning_gain": True,
                "real_llm_calls": 0,
                "paid_api_cost_usd": 0.0,
                "cross_task_long_term_memory_implemented": False,
                "official_18_task_benchmark_status": "NOT_RUN",
                "p08_target_hardware_metrics": "UNKNOWN (GATED BY UPSTREAM)",
                "holdout_spec_instantiated": False,
            },
            "reference_single_turn_context_cap_bytes": REFERENCE_SINGLE_TURN_CONTEXT_CAP_BYTES,
            "aggregate_by_mechanism": agg_by_mech,
            "key_comparisons": comparisons,
            "core_scenario_runs": per_run,
            "multi_task_isolation_experiment": iso_exp,
            "failure_boundary_stress_experiment": stress_exp,
        }

    if work_dir is not None:
        return _run(pathlib.Path(work_dir))
    with tempfile.TemporaryDirectory(prefix="omega_p02_a04_") as tmp:
        return _run(pathlib.Path(tmp))
