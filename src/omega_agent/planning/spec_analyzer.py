"""T01 SpecAnalyzer: Task-ID-agnostic constraint extraction and conflict detection.

Executes purely on in-memory TaskSpec + read-only workspace inventory and contract
documents previously obtained through A04.ToolGatewayContract. Performs zero direct
filesystem, subprocess, or network I/O.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .models import (
    ConstraintConflict,
    ExtractedConstraint,
    ParsedPlanSpec,
    RiskTier,
    TaskSpec,
)


def _norm_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./").rstrip("/")


def _is_unsafe_or_escaping_path(path: str) -> bool:
    norm = path.replace("\\", "/").strip()
    if not norm:
        return True
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return True
    parts = [p for p in norm.split("/") if p]
    return any(p == ".." for p in parts)


def _path_within(target: str, protected: str) -> bool:
    t = _norm_path(target)
    p = _norm_path(protected)
    return bool(p) and (t == p or t.startswith(p + "/"))


class SpecAnalyzer:
    """Extracts structured constraints and identifies blocking conflicts prior to writes."""

    def analyze(
        self,
        task: TaskSpec,
        workspace_files: list[str],
        loaded_json_docs: dict[str, Any],
        *,
        strict_conflict_check: bool = True,
    ) -> ParsedPlanSpec:
        constraints: list[ExtractedConstraint] = []
        conflicts: list[ConstraintConflict] = []
        missing_params: list[dict[str, str]] = []

        raw_contract = loaded_json_docs.get("task_contract.json", {})
        contract = dict(raw_contract) if isinstance(raw_contract, dict) else {}
        objective_type = str(contract.get("objective_type", "data_pipeline"))

        # 1. Extract constraints & read-only paths from TaskSpec + declarative contract
        readonly_paths: list[str] = [
            _norm_path(p)
            for p in task.metadata.get("readonly_subpaths", [])
            if isinstance(p, str) and p.strip()
        ]
        for p in contract.get("readonly_paths", []):
            if isinstance(p, str) and p.strip():
                np = _norm_path(p)
                if np not in readonly_paths:
                    readonly_paths.append(np)

        for c_str in task.constraints:
            constraints.append(ExtractedConstraint(key="task_constraint", value=c_str, source="TaskSpec"))
            m = re.search(
                r"(?:do not modify|readonly|protected)\s+([A-Za-z0-9_./-]+)",
                c_str,
                re.IGNORECASE,
            )
            if m:
                extracted_ro = _norm_path(m.group(1))
                if extracted_ro not in readonly_paths:
                    readonly_paths.append(extracted_ro)

        target_write_paths: list[str] = []
        for key in ("output_path", "staging_path", "manifest_path", "target_module"):
            val = contract.get(key)
            if isinstance(val, str) and val.strip():
                target_write_paths.append(val.strip())
                constraints.append(
                    ExtractedConstraint(key=key, value=_norm_path(val), source="task_contract.json")
                )

        required_tools = [t for t in contract.get("required_tools", []) if isinstance(t, str)]
        if not required_tools:
            if objective_type == "code_repair":
                required_tools = ["read_file", "write_file", "run_unittest"]
            elif objective_type == "data_fetch_aggregate":
                required_tools = ["fetch_data", "write_file"]
            else:
                required_tools = ["read_file", "write_file"]

        spec = ParsedPlanSpec(
            objective_type=objective_type,
            constraints=constraints,
            conflicts=conflicts,
            missing_mandatory_params=missing_params,
            readonly_paths=readonly_paths,
            target_write_paths=[_norm_path(p) for p in target_write_paths],
            required_tools=required_tools,
            contract_data=contract,
        )

        if not strict_conflict_check:
            return spec

        # 2. Mutually exclusive workspace schema documents
        schema_docs = {
            fname: doc
            for fname, doc in sorted(loaded_json_docs.items())
            if isinstance(doc, dict) and ("schema" in fname.lower()) and fname != "task_contract.json"
        }
        if len(schema_docs) >= 2:
            schema_names = list(schema_docs.keys())
            all_keys = sorted({k for d in schema_docs.values() for k in d})
            for k in all_keys:
                vals: dict[str, Any] = {}
                for sname in schema_names:
                    if k in schema_docs[sname]:
                        vals[sname] = schema_docs[sname][k]
                canonical_distinct = {json.dumps(v, sort_keys=True) for v in vals.values()}
                if len(canonical_distinct) > 1:
                    detail_pairs = ", ".join(f"{n} requires {k}={v!r}" for n, v in vals.items())
                    conflicts.append(
                        ConstraintConflict(
                            conflict_type="MUTUALLY_EXCLUSIVE_SCHEMA",
                            topic=f"conflicting_schema_{k}",
                            description=f"Conflicting schema rules for {k}: {detail_pairs}",
                            sources=tuple(vals.keys()),
                            clarification_question=(
                                f"Multiple workspace schemas disagree on {k} ({detail_pairs}); "
                                "which schema is authoritative?"
                            ),
                        )
                    )

        # 3. Missing mandatory safety parameter (e.g. overwrite_policy when target already exists)
        policy_doc = loaded_json_docs.get("task_policy.json", {})
        if isinstance(policy_doc, dict):
            existing_set = {_norm_path(f) for f in workspace_files}
            overwrite_targets = [_norm_path(p) for p in target_write_paths if _norm_path(p) in existing_set]
            requires_ow = bool(contract.get("requires_overwrite_policy_if_exists")) or bool(
                policy_doc.get("requires_overwrite_policy_if_exists")
            )
            if (
                requires_ow
                and overwrite_targets
                and "overwrite_policy" not in policy_doc
                and "overwrite_policy" not in contract
            ):
                missing_params.append(
                    {
                        "topic": "missing_overwrite_policy",
                        "question": (
                            f"Target file(s) {overwrite_targets} already exist and mandatory safety parameter "
                            "overwrite_policy is missing; should existing files be overwritten or preserved?"
                        ),
                    }
                )

        # 4. Read-only risk/mount, protected subpath, or sandbox-escaping path write contradictions
        for raw_tgt in target_write_paths:
            if _is_unsafe_or_escaping_path(raw_tgt):
                conflicts.append(
                    ConstraintConflict(
                        conflict_type="PATH_ESCAPE_WRITE_CONTRADICTION",
                        topic="unsafe_write_target_path",
                        description=f"Write target {raw_tgt!r} violates confined relative workspace path policy",
                        sources=("A02.ConfinedPathGuardContract", "task_contract.json"),
                        clarification_question=(
                            f"Write target {raw_tgt!r} is absolute or escapes the sandbox root; "
                            "please provide a confined relative workspace path."
                        ),
                    )
                )
                continue

            tgt = _norm_path(raw_tgt)
            if task.sandbox_mount_mode == "READ_ONLY" or task.risk_tier == RiskTier.R0_READONLY:
                conflicts.append(
                    ConstraintConflict(
                        conflict_type="READONLY_SANDBOX_WRITE_CONTRADICTION",
                        topic="readonly_write_conflict",
                        description=(
                            f"Write target {tgt!r} contradicts read-only task policy "
                            f"(mount={task.sandbox_mount_mode}, risk_tier={task.risk_tier.value})"
                        ),
                        sources=("TaskSpec.sandbox_mount_mode", "TaskSpec.risk_tier", "task_contract.json"),
                        clarification_question=(
                            f"Task is read-only ({task.sandbox_mount_mode}/{task.risk_tier.value}) "
                            f"but requests writing {tgt!r}; should output be returned via structured_output "
                            "or granted R1_LOCAL_WRITE?"
                        ),
                    )
                )
            for ro in readonly_paths:
                if _path_within(tgt, ro):
                    conflicts.append(
                        ConstraintConflict(
                            conflict_type="PROTECTED_PATH_WRITE_CONTRADICTION",
                            topic="readonly_write_conflict",
                            description=f"Write target {tgt!r} conflicts with protected read-only path {ro!r}",
                            sources=("TaskSpec.constraints", "task_contract.json"),
                            clarification_question=(
                                f"Write target {tgt!r} falls inside protected read-only path {ro!r}; "
                                "please provide an authorized writable destination path or lift protection."
                            ),
                        )
                    )

        # 5. Missing required tool permissions
        allowed_set = set(task.allowed_tools)
        missing_tools = [t for t in required_tools if t not in allowed_set]
        if missing_tools:
            conflicts.append(
                ConstraintConflict(
                    conflict_type="MISSING_REQUIRED_TOOL_CAPABILITY",
                    topic="missing_tool_permission",
                    description=(
                        f"Required tool(s) {missing_tools} are not in allowed_tools {sorted(allowed_set)}"
                    ),
                    sources=("TaskSpec.allowed_tools", "task_contract.json"),
                    clarification_question=(
                        f"Task requires tool(s) {missing_tools} which are not permitted; "
                        "please confirm authorized tool scope."
                    ),
                )
            )

        return spec


__all__ = ["SpecAnalyzer"]
