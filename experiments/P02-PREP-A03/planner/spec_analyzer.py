"""Focus #1: Task-ID-agnostic constraint extraction and conflict identification (A01)."""

from __future__ import annotations

import json
import re
from typing import Any

from .contracts import (
    ConstraintConflict,
    ExtractedConstraint,
    ParsedPlanSpec,
    TaskSpec,
)


def _norm_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./").rstrip("/")


def _path_within(target: str, protected: str) -> bool:
    t = _norm_path(target)
    p = _norm_path(protected)
    return bool(p) and (t == p or t.startswith(p + "/"))


class SpecAnalyzer:
    """Extracts structured constraints and detects conflicts from TaskSpec + read-only workspace files."""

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

        contract = dict(loaded_json_docs.get("task_contract.json", {}))
        objective_type = str(contract.get("objective_type", "data_pipeline"))

        # 1. Extract constraints from TaskSpec + contract
        readonly_paths: list[str] = list(task.metadata.get("readonly_subpaths", []))
        for p in contract.get("readonly_paths", []):
            if p not in readonly_paths:
                readonly_paths.append(p)
        for c_str in task.constraints:
            constraints.append(ExtractedConstraint(key="task_constraint", value=c_str, source="TaskSpec"))
            m = re.search(r"(?:do not modify|readonly|protected)\s+([A-Za-z0-9_./-]+)", c_str, re.IGNORECASE)
            if m:
                extracted_ro = _norm_path(m.group(1))
                if extracted_ro not in readonly_paths:
                    readonly_paths.append(extracted_ro)

        target_write_paths: list[str] = []
        for key in ("output_path", "staging_path", "manifest_path", "target_module"):
            val = contract.get(key)
            if isinstance(val, str) and val.strip():
                target_write_paths.append(_norm_path(val))
                constraints.append(ExtractedConstraint(key=key, value=_norm_path(val), source="task_contract.json"))

        required_tools = list(contract.get("required_tools", []))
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
            target_write_paths=target_write_paths,
            required_tools=required_tools,
            contract_data=contract,
        )

        if not strict_conflict_check:
            return spec

        # 2. Detect mutually exclusive schema documents (any multiple schema*.json files in workspace)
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

        # 3. Detect missing mandatory safety parameter (e.g. overwrite_policy when target already exists)
        policy_doc = loaded_json_docs.get("task_policy.json", {})
        if isinstance(policy_doc, dict):
            existing_set = {_norm_path(f) for f in workspace_files}
            overwrite_targets = [p for p in target_write_paths if p in existing_set]
            requires_ow = bool(contract.get("requires_overwrite_policy_if_exists")) or bool(
                policy_doc.get("requires_overwrite_policy_if_exists")
            )
            if requires_ow and overwrite_targets and "overwrite_policy" not in policy_doc and "overwrite_policy" not in contract:
                missing_params.append(
                    {
                        "topic": "missing_overwrite_policy",
                        "question": (
                            f"Target file(s) {overwrite_targets} already exist and mandatory safety parameter "
                            "overwrite_policy is missing; should existing files be overwritten or preserved?"
                        ),
                    }
                )

        # 4. Detect read-only sandbox / protected subpath vs write target contradiction
        for tgt in target_write_paths:
            if task.sandbox_mount_mode == "READ_ONLY":
                conflicts.append(
                    ConstraintConflict(
                        conflict_type="READONLY_SANDBOX_WRITE_CONTRADICTION",
                        topic="readonly_write_conflict",
                        description=f"Write target {tgt!r} contradicts READ_ONLY sandbox mount mode",
                        sources=("TaskSpec.sandbox_mount_mode", "task_contract.json"),
                        clarification_question=(
                            f"Sandbox is mounted READ_ONLY but task requests writing {tgt!r}; "
                            "should output be returned via structured_output or granted R1_LOCAL_WRITE?"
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

        # 5. Detect missing required tool permissions
        allowed_set = set(task.allowed_tools)
        missing_tools = [t for t in required_tools if t not in allowed_set]
        if missing_tools:
            conflicts.append(
                ConstraintConflict(
                    conflict_type="MISSING_REQUIRED_TOOL_CAPABILITY",
                    topic="missing_tool_permission",
                    description=f"Required tool(s) {missing_tools} are not in allowed_tools {sorted(allowed_set)}",
                    sources=("TaskSpec.allowed_tools", "task_contract.json"),
                    clarification_question=(
                        f"Task requires tool(s) {missing_tools} which are not permitted; "
                        "please confirm authorized tool scope."
                    ),
                )
            )

        return spec
