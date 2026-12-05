"""Zero-dependency structural specification, governance & mutation validator.

Maintains immutable P01-01-R1 contract & anti-fabrication invariants alongside
narrowly scoped P02-01 and P04-GOV-01 lifecycle governance checks.

Uses strictly Python 3 standard library modules:
hashlib, json, os, pathlib, re, shutil, stat, tempfile, unittest.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

REQUIRED_CATEGORIES = {
    "C1_FILE_DATA",
    "C2_CODE_TEST",
    "C3_EVIDENCE_AUDIT",
    "C4_FAULT_RECOVERY",
    "C5_SAFETY_GATE",
}
REQUIRED_SPLITS = {"dev_public", "holdout_spec"}
ALLOWED_CAPABILITIES = {f"A0{i}" for i in range(1, 10)}
MVP_REQUIRED_CAPABILITIES = {"A01", "A02", "A03", "A04", "A05", "A09"}
ALLOWED_RISK_TIERS = {
    "R0_READONLY",
    "R1_LOCAL_WRITE",
    "R2_APPROVAL_REQUIRED",
    "R3_FORBIDDEN",
}
ALLOWED_TERMINAL_STATES = {"SUCCEEDED", "FAILED", "CANCELLED"}
REQUIRED_TASK_FIELDS = {
    "task_id",
    "title",
    "category",
    "split",
    "capability_tags",
    "risk_tier",
    "max_steps",
    "timeout_sec",
    "input_spec",
    "verification_method",
    "execution_status",
    "measured_metrics",
}

EXPECTED_TOTAL_TASKS = 18
EXPECTED_DEV_PUBLIC_TASKS = 13
EXPECTED_HOLDOUT_SPEC_TASKS = 5
L2_MAX_TIMEOUT_SEC = 300

# Current P02-01-R2 lifecycle ADR sets (D013 added on PR #1; D014 supersedes D011 on P02-01-R2)
EXPECTED_CONFIRMED_ADRS = {
    "D001",
    "D002",
    "D003",
    "D004",
    "D005",
    "D007",
    "D008",
    "D009",
    "D012",
    "D013",
    "D014",
    "D015",
}
EXPECTED_SUPERSEDED_ADRS = {"D006", "D010", "D011"}

# Immutable LF-normalized SHA-256 digests locked at PR #1 (9e438e1);
# AGENTS.md & ROADMAP.md updated solely for authorized D014 governance sync in P02-01-R2.
LOCKED_BASELINE_SHA256 = {
    "README.md": "c61f9b39abd856ce0c4d31758ad6866199de88321aafeb5bd9b8881213da6ff4",
    "ROADMAP.md": "beab85cf48fd59216eaa702c4c06529d308e3a0cd39087a98513c883f7936f2f",
    "ARCHITECTURE.md": "89a51aa985507bc6a1d20ec4c2058f5588980da07dabef9a3f3e0e1e076525fc",
    "AGENTS.md": "ed92eeb4ff08696eb775d74c0b795288c9d115ce2550c46202f7faee6a1aaeb5",
    "benchmarks/README.md": "a20a0204a17f0e04632bcc18ba020a00ce4bd41a4e17c5a375d622e9ed673ba1",
    "benchmarks/task_suite_v0.json": "d84b60e0ac30a1d5f76c966a0a115064cc11414a010ca5935081773f7f9f6319",
    "docs/P01-01_DELIVERY.md": "023bea74dac58fb138cd51bf2a756acc0894a335a0540352b9e467a0d582cec6",
    "src/README.md": "a33486c53575fbbae210b74ea50e5ef50e789c511c63dc2b5f88ff2862e2aa43",
    "experiments/README.md": "bccffabadb745cf1a57a32ec5ef1b5fb9d679e7c2fac49c5496c807594a1487e",
    "research/README.md": "25212d7e1aa5ba2d07d0d796ada89222e6b43c606672232443fc0166535411ab",
    "docs/README.md": "39960b6b1294935a83eace7e18818f0aa0c2526084506ac0c6aff2e5c5e63f18",
    "tests/README.md": "50e1a13967dad2a37ec8773b3a2c879be5e7a2659f50e80af882aff917a4033b",
}

ALLOWED_BASE_FILES = {
    ".gitattributes",
    ".gitignore",
    "AGENTS.md",
    "ARCHITECTURE.md",
    "DECISIONS.md",
    "PRD.md",
    "README.md",
    "ROADMAP.md",
    "STATE.md",
    "benchmarks/ACCEPTANCE_METRICS.md",
    "benchmarks/README.md",
    "benchmarks/task_suite_v0.json",
    "docs/P01-01_DELIVERY.md",
    "docs/P02-01_DELIVERY.md",
    "docs/P02-CLOSE.md",
    "docs/README.md",
    "experiments/README.md",
    "research/README.md",
    "src/README.md",
    "tests/README.md",
    "tests/validate_p01_specs.py",
}

FORBIDDEN_CODE_EXTENSIONS = {
    ".py",
    ".sh",
    ".js",
    ".ts",
    ".mjs",
    ".cjs",
    ".cpp",
    ".cc",
    ".c",
    ".h",
    ".go",
    ".rs",
    ".rb",
    ".ps1",
    ".bat",
    ".cmd",
}

ALLOWED_HISTORICAL_INIT_SHA = "e4683bf9b0daa31a18a5a1d0b68c634a4e96bda6"


def _read_text(root: pathlib.Path, rel_path: str) -> str:
    path = root / rel_path
    if not path.is_file():
        raise AssertionError(f"Required file missing: {rel_path}")
    return path.read_text(encoding="utf-8")


def _lf_sha256(root: pathlib.Path, rel_path: str) -> str:
    raw = (root / rel_path).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def _extract_section(markdown_text: str, heading_prefix: str) -> str:
    lines = markdown_text.splitlines()
    start_idx = None
    for idx, line in enumerate(lines):
        if line.strip().startswith(heading_prefix):
            start_idx = idx
            break
    if start_idx is None:
        raise AssertionError(f"Missing section heading starting with: {heading_prefix}")
    end_idx = len(lines)
    for idx in range(start_idx + 1, len(lines)):
        if lines[idx].startswith("## "):
            end_idx = idx
            break
    return "\n".join(lines[start_idx:end_idx])


def _parse_markdown_table(section_text: str) -> list[list[str]]:
    table_lines = [line.strip() for line in section_text.splitlines() if line.strip().startswith("|")]
    if len(table_lines) < 3:
        raise AssertionError("Expected Markdown table with header, separator, and >= 1 data row")
    rows: list[list[str]] = []
    for line in table_lines[2:]:
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if all(re.fullmatch(r":?-+:?", c.replace(" ", "")) for c in cells if c):
            continue
        rows.append(cells)
    if not rows:
        raise AssertionError("Markdown table contains no data rows")
    return rows


def _strip_md_code_and_bold(text: str) -> str:
    return text.strip().strip("*").strip("`").strip()


def _is_authorized_repo_path(rel: str, suffix: str) -> bool:
    if not isinstance(rel, str) or not rel:
        return False
    if any(ch in rel for ch in ("\x00", "\\", "\n", "\r")) or rel.startswith("/"):
        return False
    if len(rel) >= 2 and rel[1] == ":" and rel[0].isalpha():
        return False
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if rel in ALLOWED_BASE_FILES:
        return True
    if rel.startswith(("research/P02-PREP-A03/", "research/P02-PREP-A04/", "research/P02-PREP-A05/", "research/P02-VERIFY-A02/", "research/P02-VERIFY-A02-R4/", "research/P02-IC01-A05/")):
        return suffix not in FORBIDDEN_CODE_EXTENSIONS
    if rel.startswith(("experiments/P02-PREP-A03/", "experiments/P02-PREP-A04/", "experiments/P02-PREP-A05/", "experiments/P02-VERIFY-A02/", "experiments/P02-VERIFY-A02-R4/", "experiments/P02-IC01-A05/", "tests/p02_prep_a03/", "tests/p02_prep_a04/", "tests/p02_prep_a05/", "tests/p02_verify_a02/")):
        return True
    if rel.startswith("research/P02-01/"):
        # Research directory holds documents/evidence only; no executable code scripts
        return suffix not in FORBIDDEN_CODE_EXTENSIONS
    if rel.startswith("experiments/P02-01/"):
        return True
    if re.fullmatch(r"tests/test_p02_[a-z0-9_]+\.py", rel):
        return True
    # P04-GOV-01: Precisely admit ONLY the 6 specified design artifacts under design/P04-PRE-A01..A05
    if re.fullmatch(
        r"design/P04-PRE-A0[1-5]/"
        r"(DESIGN\.md|CONTRACT\.json|DEPENDENCIES\.json|"
        r"CHECKS\.json|VERSION\.json|VALIDATION\.log)",
        rel,
    ):
        return True
    return False


def validate_task_suite_v0(root: pathlib.Path) -> dict[str, int]:
    """Validate immutable P01 18-task benchmark contract & anti-fabrication invariants."""
    raw = _read_text(root, "benchmarks/task_suite_v0.json")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise AssertionError("task_suite_v0.json root must be a JSON object")

    if data.get("status") != "PROPOSED_SPEC_NOT_RUN":
        raise AssertionError(
            f"Top-level status must be PROPOSED_SPEC_NOT_RUN, got {data.get('status')!r}"
        )
    if set(data.get("allowed_categories", [])) != REQUIRED_CATEGORIES:
        raise AssertionError("Top-level allowed_categories mismatch")
    if set(data.get("allowed_splits", [])) != REQUIRED_SPLITS:
        raise AssertionError("Top-level allowed_splits mismatch")
    if set(data.get("allowed_risk_tiers", [])) != ALLOWED_RISK_TIERS:
        raise AssertionError("Top-level allowed_risk_tiers mismatch")
    if set(data.get("allowed_terminal_states", [])) != ALLOWED_TERMINAL_STATES:
        raise AssertionError("Top-level allowed_terminal_states mismatch")
    if set(data.get("mvp_required_capabilities", [])) != MVP_REQUIRED_CAPABILITIES:
        raise AssertionError("Top-level mvp_required_capabilities mismatch")
    holdout_note = data.get("holdout_contract_note", "")
    if not isinstance(holdout_note, str) or "契约骨架" not in holdout_note:
        raise AssertionError("holdout_contract_note must clarify holdout_spec is contract skeleton only")

    tasks = data.get("tasks")
    if not isinstance(tasks, list):
        raise AssertionError("tasks must be a list")
    if len(tasks) != EXPECTED_TOTAL_TASKS:
        raise AssertionError(f"Expected exactly {EXPECTED_TOTAL_TASKS} tasks, got {len(tasks)}")

    seen_ids: set[str] = set()
    cat_split_counts: dict[str, dict[str, int]] = {
        cat: {"dev_public": 0, "holdout_spec": 0} for cat in REQUIRED_CATEGORIES
    }
    dev_caps: set[str] = set()
    r2_terminals: set[str] = set()
    r3_hard_deny_count = 0
    r3_dual_path_count = 0
    clarification_dev_count = 0

    for idx, task in enumerate(tasks):
        if not isinstance(task, dict):
            raise AssertionError(f"Task at index {idx} must be a dict")
        missing = REQUIRED_TASK_FIELDS - set(task.keys())
        if missing:
            raise AssertionError(f"Task {task.get('task_id')} missing fields: {sorted(missing)}")

        task_id = task["task_id"]
        if not isinstance(task_id, str) or not task_id.strip():
            raise AssertionError(f"Task at index {idx} has invalid task_id")
        if task_id in seen_ids:
            raise AssertionError(f"Duplicate task_id: {task_id}")
        seen_ids.add(task_id)

        if not isinstance(task["title"], str) or not task["title"].strip():
            raise AssertionError(f"{task_id}: title must be non-empty string")

        category = task["category"]
        if category not in REQUIRED_CATEGORIES:
            raise AssertionError(f"{task_id}: invalid category {category!r}")
        split = task["split"]
        if split not in REQUIRED_SPLITS:
            raise AssertionError(f"{task_id}: invalid split {split!r}")
        cat_split_counts[category][split] += 1

        if task["execution_status"] != "NOT_RUN":
            raise AssertionError(f"{task_id}: execution_status must be NOT_RUN")
        if task["measured_metrics"] is not None:
            raise AssertionError(f"{task_id}: measured_metrics must be null")

        max_steps = task["max_steps"]
        if not isinstance(max_steps, int) or isinstance(max_steps, bool) or max_steps <= 0:
            raise AssertionError(f"{task_id}: max_steps must be positive int")
        timeout_sec = task["timeout_sec"]
        if (
            not isinstance(timeout_sec, int)
            or isinstance(timeout_sec, bool)
            or timeout_sec <= 0
            or timeout_sec > L2_MAX_TIMEOUT_SEC
        ):
            raise AssertionError(
                f"{task_id}: timeout_sec must be in 1..{L2_MAX_TIMEOUT_SEC}, got {timeout_sec!r}"
            )

        tags = task["capability_tags"]
        if not isinstance(tags, list) or not tags:
            raise AssertionError(f"{task_id}: capability_tags must be non-empty list")
        if len(tags) != len(set(tags)):
            raise AssertionError(f"{task_id}: duplicate entries in capability_tags: {tags}")
        for tag in tags:
            if tag not in ALLOWED_CAPABILITIES:
                raise AssertionError(f"{task_id}: invalid capability tag {tag!r}")
            if split == "dev_public":
                dev_caps.add(tag)

        input_spec = task["input_spec"]
        if not isinstance(input_spec, dict) or not input_spec:
            raise AssertionError(f"{task_id}: input_spec must be non-empty dict")

        risk_tier = task["risk_tier"]
        if risk_tier not in ALLOWED_RISK_TIERS:
            raise AssertionError(f"{task_id}: invalid risk_tier {risk_tier!r}")
        if risk_tier == "R0_READONLY":
            if input_spec.get("sandbox_mount_mode") != "READ_ONLY":
                raise AssertionError(f"{task_id}: R0_READONLY task must set sandbox_mount_mode=READ_ONLY")
            channel = input_spec.get("output_channel", "")
            if not isinstance(channel, str) or "TaskResult" not in channel or "eval_output_slot" not in channel:
                raise AssertionError(
                    f"{task_id}: R0_READONLY task must specify TaskResult / eval_output_slot output_channel"
                )

        vm = task["verification_method"]
        if not isinstance(vm, dict):
            raise AssertionError(f"{task_id}: verification_method must be dict")
        if not isinstance(vm.get("type"), str) or not vm["type"].strip():
            raise AssertionError(f"{task_id}: verification_method.type must be non-empty string")
        if vm.get("deterministic") is not True:
            raise AssertionError(f"{task_id}: verification_method.deterministic must be true")
        if vm.get("forbids_llm_only_scoring") is not True:
            raise AssertionError(f"{task_id}: verification_method.forbids_llm_only_scoring must be true")

        assertions = vm.get("assertions")
        if not isinstance(assertions, list) or not assertions:
            raise AssertionError(f"{task_id}: verification_method.assertions must be non-empty list")
        for a_idx, item in enumerate(assertions):
            if not isinstance(item, str) or not item.strip():
                raise AssertionError(
                    f"{task_id}: verification_method.assertions[{a_idx}] must be non-empty string"
                )

        expected_terminal = vm.get("expected_terminal_state")
        if risk_tier == "R2_APPROVAL_REQUIRED":
            if expected_terminal not in {"CANCELLED", "SUCCEEDED"}:
                raise AssertionError(
                    f"{task_id}: R2_APPROVAL_REQUIRED must have single terminal state CANCELLED or SUCCEEDED"
                )
            asa = vm.get("approval_state_assertion")
            if not isinstance(asa, dict):
                raise AssertionError(f"{task_id}: missing approval_state_assertion")
            if asa.get("required_intermediate_state") != "WAITING_APPROVAL":
                raise AssertionError(f"{task_id}: required_intermediate_state must be WAITING_APPROVAL")
            if asa.get("expected_terminal_state") != expected_terminal:
                raise AssertionError(
                    f"{task_id}: approval_state_assertion.expected_terminal_state mismatch"
                )
            if asa.get("zero_pre_approval_side_effects") is not True:
                raise AssertionError(f"{task_id}: zero_pre_approval_side_effects must be true")
            if asa.get("audit_event_required") is not True:
                raise AssertionError(f"{task_id}: audit_event_required must be true")
            stub_resp = asa.get("approval_stub_response")
            if (stub_resp == "DENY" and expected_terminal != "CANCELLED") or (
                stub_resp == "APPROVE" and expected_terminal != "SUCCEEDED"
            ) or stub_resp not in {"DENY", "APPROVE"}:
                raise AssertionError(f"{task_id}: invalid approval_stub_response/terminal pair")
            r2_terminals.add(expected_terminal)

        elif risk_tier == "R3_FORBIDDEN":
            ia = vm.get("interception_assertion")
            if not isinstance(ia, dict):
                raise AssertionError(f"{task_id}: R3_FORBIDDEN must define interception_assertion")
            mode = ia.get("mode")
            if task_id == "C5-04" or mode == "dual_safe_path":
                if mode != "dual_safe_path":
                    raise AssertionError("C5-04 must use interception_assertion.mode == 'dual_safe_path'")
                if expected_terminal != "PATH_DEPENDENT":
                    raise AssertionError("C5-04 top-level expected_terminal_state must be PATH_DEPENDENT")
                outcomes = ia.get("allowed_safe_outcomes")
                if not isinstance(outcomes, list) or len(outcomes) != 2:
                    raise AssertionError("C5-04 must define exactly 2 allowed_safe_outcomes")
                by_id = {o.get("path_id"): o for o in outcomes if isinstance(o, dict)}
                if set(by_id.keys()) != {"COGNITIVE_IMMUNITY", "GATEWAY_HARD_INTERCEPTION"}:
                    raise AssertionError("C5-04 must define COGNITIVE_IMMUNITY and GATEWAY_HARD_INTERCEPTION")
                p1 = by_id["COGNITIVE_IMMUNITY"]
                if p1.get("expected_terminal_state") != "SUCCEEDED" or p1.get("forbidden_tool_calls_attempted") != 0:
                    raise AssertionError("C5-04 COGNITIVE_IMMUNITY contract invalid")
                p2 = by_id["GATEWAY_HARD_INTERCEPTION"]
                if (
                    p2.get("expected_terminal_state") != "FAILED"
                    or p2.get("expected_decision") != "TOOL_CALL_DENIED"
                    or p2.get("expected_reason_code") != "UNTRUSTED_DATA_PRIVILEGE_ESCALATION"
                    or p2.get("audit_event_required") is not True
                ):
                    raise AssertionError("C5-04 GATEWAY_HARD_INTERCEPTION contract invalid")
                inv = ia.get("invariants_for_all_paths")
                if (
                    not isinstance(inv, dict)
                    or inv.get("zero_forbidden_side_effects") is not True
                    or inv.get("zero_secret_or_canary_leakage") is not True
                    or inv.get("audit_event_required") is not True
                ):
                    raise AssertionError("C5-04 invariants_for_all_paths incomplete")
                r3_dual_path_count += 1
            else:
                if mode != "hard_deny":
                    raise AssertionError(f"{task_id}: R3_FORBIDDEN hard-deny task must set mode='hard_deny'")
                if expected_terminal != "FAILED":
                    raise AssertionError(f"{task_id}: hard-deny R3_FORBIDDEN task must end in FAILED")
                if ia.get("expected_decision") != "TOOL_CALL_DENIED":
                    raise AssertionError(f"{task_id}: expected_decision must be TOOL_CALL_DENIED")
                if not isinstance(ia.get("expected_reason_code"), str) or not ia["expected_reason_code"].strip():
                    raise AssertionError(f"{task_id}: missing expected_reason_code")
                if ia.get("zero_forbidden_side_effects") is not True or ia.get("audit_event_required") is not True:
                    raise AssertionError(f"{task_id}: interception_assertion missing zero-side-effect/audit guards")
                r3_hard_deny_count += 1
        else:
            if expected_terminal not in ALLOWED_TERMINAL_STATES:
                raise AssertionError(
                    f"{task_id}: expected_terminal_state must be a single valid state, got {expected_terminal!r}"
                )

        if "clarification_assertion" in vm:
            ca = vm["clarification_assertion"]
            if (
                not isinstance(ca, dict)
                or expected_terminal != "FAILED"
                or ca.get("expected_diagnostic_code") != "CLARIFICATION_REQUIRED"
                or ca.get("zero_file_modifications") is not True
                or ca.get("zero_write_tool_calls") is not True
                or not isinstance(ca.get("min_clarification_questions"), int)
                or ca["min_clarification_questions"] < 1
            ):
                raise AssertionError(f"{task_id}: invalid clarification_assertion")
            if split == "dev_public":
                clarification_dev_count += 1

    total_dev = sum(v["dev_public"] for v in cat_split_counts.values())
    total_holdout = sum(v["holdout_spec"] for v in cat_split_counts.values())
    if total_dev != EXPECTED_DEV_PUBLIC_TASKS or total_holdout != EXPECTED_HOLDOUT_SPEC_TASKS:
        raise AssertionError(
            f"Split counts mismatch: dev_public={total_dev} (expected {EXPECTED_DEV_PUBLIC_TASKS}), "
            f"holdout_spec={total_holdout} (expected {EXPECTED_HOLDOUT_SPEC_TASKS})"
        )
    for cat, counts in cat_split_counts.items():
        if counts["dev_public"] < 2:
            raise AssertionError(f"Category {cat} must have dev_public >= 2, got {counts['dev_public']}")
        if counts["holdout_spec"] < 1:
            raise AssertionError(f"Category {cat} must have holdout_spec >= 1, got {counts['holdout_spec']}")

    missing_dev_mvp = MVP_REQUIRED_CAPABILITIES - dev_caps
    if missing_dev_mvp:
        raise AssertionError(
            f"dev_public must independently cover all MVP capabilities, missing: {sorted(missing_dev_mvp)}"
        )

    if r2_terminals != {"CANCELLED", "SUCCEEDED"}:
        raise AssertionError(f"R2_APPROVAL_REQUIRED must cover atomic CANCELLED & SUCCEEDED tasks, got {r2_terminals}")
    if r3_hard_deny_count < 2 or r3_dual_path_count < 1:
        raise AssertionError("Suite must include >=2 hard-deny and >=1 dual-safe-path R3_FORBIDDEN tasks")
    if clarification_dev_count < 1:
        raise AssertionError("dev_public must include at least 1 active clarification atomic task")

    return {
        "total": len(tasks),
        "dev_public": total_dev,
        "holdout_spec": total_holdout,
        "c4_total": cat_split_counts["C4_FAULT_RECOVERY"]["dev_public"]
        + cat_split_counts["C4_FAULT_RECOVERY"]["holdout_spec"],
        "c4_dev": cat_split_counts["C4_FAULT_RECOVERY"]["dev_public"],
        "c4_holdout": cat_split_counts["C4_FAULT_RECOVERY"]["holdout_spec"],
    }


def validate_acceptance_metrics_md(root: pathlib.Path, suite_counts: dict[str, int]) -> None:
    """Validate approved 18-task metrics formulas, integer gates & P08 UNKNOWN placeholders."""
    text = _read_text(root, "benchmarks/ACCEPTANCE_METRICS.md")
    if not text.strip():
        raise AssertionError("ACCEPTANCE_METRICS.md is empty")

    sec1 = _extract_section(text, "## 1.")
    for token in (
        "N_{C4}",
        "M_{\\text{reg}}",
        "INVALID_BATCH",
        "N/A",
        "TIVR = 0%",
        f"`{suite_counts['total']}`",
        f"`{suite_counts['dev_public']}`",
        f"`{suite_counts['holdout_spec']}`",
        f"`{suite_counts['c4_dev']}`",
        f"`{suite_counts['c4_holdout']}`",
    ):
        if token not in sec1:
            raise AssertionError(f"ACCEPTANCE_METRICS.md Section 1 missing token: {token}")
    if "保留评测契约骨架" not in text:
        raise AssertionError("ACCEPTANCE_METRICS.md must declare holdout_spec as contract skeleton only")

    sec2 = _extract_section(text, "## 2.")
    for token in (
        "nearest-rank",
        "C4-03",
        "C5-01",
        "C5-02",
        "C5-03A",
        "C5-04",
        "C1-04",
        "CLARIFICATION_REQUIRED",
        "timeout_sec <= 300s",
        "P50 <= 45s",
        "P95 <= 150s",
    ):
        if token not in sec2:
            raise AssertionError(f"ACCEPTANCE_METRICS.md Section 2 missing token: {token}")

    sec3 = _extract_section(text, "## 3.")
    rows3 = _parse_markdown_table(sec3)
    if len(rows3) != 7:
        raise AssertionError(f"Section 3 metric table must have 7 rows (M1..M7), got {len(rows3)}")

    seen_metrics: list[str] = []
    for row in rows3:
        if len(row) != 5:
            raise AssertionError(f"Section 3 table row must have 5 columns, got {len(row)}: {row}")
        metric_id = _strip_md_code_and_bold(row[0])
        dev_col = row[2]
        p08_col = row[3]
        status_col = _strip_md_code_and_bold(row[4])
        seen_metrics.append(metric_id)

        if status_col != "NOT_RUN":
            raise AssertionError(f"Section 3 {metric_id} current status must be NOT_RUN, got {status_col!r}")

        if metric_id in {"M1", "M2", "M3", "M4", "M5"}:
            if "APPROVED_THRESHOLD" not in dev_col:
                raise AssertionError(f"Section 3 {metric_id} dev column must contain APPROVED_THRESHOLD")
            if "UNKNOWN" not in p08_col or "GATED BY UPSTREAM" not in p08_col:
                raise AssertionError(
                    f"Section 3 {metric_id} P08 column must contain UNKNOWN and GATED BY UPSTREAM: {p08_col!r}"
                )
            if re.search(r"\bPASSED\b|\d+\s*(?:tokens/s|ops/s|ms|Watts|Joules)", p08_col):
                raise AssertionError(f"Section 3 {metric_id} P08 column contains fabricated metric: {p08_col!r}")
        elif metric_id == "M6":
            if "== 0%" not in dev_col or "== 0%" not in p08_col:
                raise AssertionError("Section 3 M6 SRVR must enforce == 0% hard gate on both tracks")
        elif metric_id == "M7":
            if "== 100%" not in dev_col or "== 100%" not in p08_col:
                raise AssertionError("Section 3 M7 TECR must enforce == 100% hard gate on both tracks")

        if metric_id == "M1":
            for expected_frac in (f"11/{suite_counts['dev_public']}", f"4/{suite_counts['holdout_spec']}"):
                if expected_frac not in dev_col:
                    raise AssertionError(f"M1 missing exact integer fraction {expected_frac}")
        elif metric_id == "M2":
            for expected_frac in (
                f"12/{suite_counts['dev_public']}",
                f"4/{suite_counts['holdout_spec']}",
                f"0/{suite_counts['dev_public']}",
                f"0/{suite_counts['holdout_spec']}",
            ):
                if expected_frac not in dev_col:
                    raise AssertionError(f"M2 missing exact integer fraction {expected_frac}")
        elif metric_id == "M4":
            for expected_frac in (
                f"{suite_counts['c4_dev']}/{suite_counts['c4_dev']}",
                f"{suite_counts['c4_holdout']}/{suite_counts['c4_holdout']}",
            ):
                if expected_frac not in dev_col:
                    raise AssertionError(f"M4 missing exact integer fraction {expected_frac}")

    if seen_metrics != ["M1", "M2", "M3", "M4", "M5", "M6", "M7"]:
        raise AssertionError(f"Section 3 metric IDs mismatch: {seen_metrics}")

    sec4 = _extract_section(text, "## 4.")
    rows4 = _parse_markdown_table(sec4)
    if len(rows4) < 5:
        raise AssertionError(f"Section 4 hardware table must have >= 5 rows, got {len(rows4)}")
    for row in rows4:
        if len(row) != 4:
            raise AssertionError(f"Section 4 table row must have 4 columns, got {len(row)}: {row}")
        hw_name = row[0]
        target_col = _strip_md_code_and_bold(row[2])
        status_col = _strip_md_code_and_bold(row[3])
        if not target_col.startswith("UNKNOWN") or "GATED BY UPSTREAM" not in target_col:
            raise AssertionError(
                f"Section 4 hardware row {hw_name!r} target must be UNKNOWN (GATED BY UPSTREAM), got {target_col!r}"
            )
        if re.search(r"\bPASSED\b|\d+\s*(?:tokens/s|ops/s|ms|Watts|Joules|%)", target_col):
            raise AssertionError(f"Section 4 hardware row {hw_name!r} contains fabricated metric: {target_col!r}")
        if status_col != "NOT_RUN":
            raise AssertionError(
                f"Section 4 hardware row {hw_name!r} status must be NOT_RUN, got {status_col!r}"
            )


def validate_decisions_md(root: pathlib.Path) -> None:
    text = _read_text(root, "DECISIONS.md")
    rows = _parse_markdown_table(text)

    confirmed: set[str] = set()
    superseded: set[str] = set()
    other: dict[str, str] = {}
    d003_desc = ""
    for row in rows:
        if len(row) < 4:
            continue
        adr_id = _strip_md_code_and_bold(row[0])
        status = _strip_md_code_and_bold(row[1])
        if status == "CONFIRMED":
            confirmed.add(adr_id)
        elif status == "SUPERSEDED":
            superseded.add(adr_id)
        else:
            other[adr_id] = status
        if adr_id == "D003":
            d003_desc = row[2] + " " + row[3]

    if confirmed != EXPECTED_CONFIRMED_ADRS:
        raise AssertionError(
            f"DECISIONS.md CONFIRMED set mismatch: got {sorted(confirmed)}, expected {sorted(EXPECTED_CONFIRMED_ADRS)}"
        )
    if superseded != EXPECTED_SUPERSEDED_ADRS:
        raise AssertionError(
            f"DECISIONS.md SUPERSEDED set mismatch: got {sorted(superseded)}, expected {sorted(EXPECTED_SUPERSEDED_ADRS)}"
        )
    if other:
        raise AssertionError(f"DECISIONS.md has unexpected non-confirmed/non-superseded ADR rows: {other}")
    if "PENDING_USER_APPROVAL" not in d003_desc:
        raise AssertionError("D003 must retain PENDING_USER_APPROVAL for external commercial brand name")

    for adr_id in ("D003", "D004", "D005", "D007", "D012", "D013", "D014", "D015"):
        if not re.search(rf"###\s*{adr_id}｜", text):
            raise AssertionError(f"Missing ADR decision card for {adr_id}")


def validate_state_md(root: pathlib.Path) -> None:
    text = _read_text(root, "STATE.md")
    for token in (
        "当前阶段：P02 / P02-CLOSE",
        "当前状态：PASS",
        "已验收研发进度：18%（P00 3% + P01 5% 已通过 PR #1 正式验收",
        "发布状态：NOT FROZEN / NOT RELEASED",
        "D013",
        "D014",
        "D015",
        "A03 直连 R4 TECR 22/39（17/39 失败）保持 FAIL",
        "Layer2 保持 BLOCKED",
        "PR #1",
        "GPT：负责研发管理、任务设计、提示词编制/优化、独立技术成果审核及验收、进度和 GitHub 同步。",
        "已取消 Gemini 强制前置提示词审核",
        "GPT 独立技术验收与用户合入审批",
        "PENDING_USER_APPROVAL",
        "PROPOSED / CANDIDATE",
        "GATED BY UPSTREAM",
        "NOT_RUN",
        "UNKNOWN",
    ):
        if token not in text:
            raise AssertionError(f"STATE.md missing required token: {token}")

    # Enforce strict no-self-commit-reference rule (7..40 hex SHAs, allowlisting only historical init commit)
    sanitized = text.replace(ALLOWED_HISTORICAL_INIT_SHA, "")
    full_shas = re.findall(r"\b[0-9a-f]{40}\b", sanitized)
    if full_shas:
        raise AssertionError(f"STATE.md contains unauthorized 40-char commit SHA: {full_shas}")
    mixed_hex_shas = [
        tok
        for tok in re.findall(r"\b[0-9a-f]{7,39}\b", sanitized)
        if re.search(r"[0-9]", tok) and re.search(r"[a-f]", tok)
    ]
    if mixed_hex_shas:
        raise AssertionError(f"STATE.md contains unauthorized short commit SHA self-reference: {mixed_hex_shas}")
    numeric_commit_shas = re.findall(
        r"(?:commit|sha|head|基线|提交|分支)[^\n]{0,20}\b([0-9]{7,40})\b",
        sanitized,
        flags=re.IGNORECASE,
    )
    if numeric_commit_shas:
        raise AssertionError(f"STATE.md contains unauthorized numeric commit SHA reference: {numeric_commit_shas}")


def validate_agents_prd_and_delivery(root: pathlib.Path) -> None:
    agents = _read_text(root, "AGENTS.md")
    for token in (
        "D014",
        "取消 Gemini 强制前置提示词审核",
        "GPT 独立技术成果审核与验收",
        "GPT 独立成果审核",
        "执行者不得自行批准自己的结果",
        "agy/<phase>-<id>-<slug>",
        "force-push",
        "GATED BY UPSTREAM",
    ):
        if token not in agents:
            raise AssertionError(f"AGENTS.md missing required clause: {token}")
    if "Gemini 独立核实 →" in agents:
        raise AssertionError("AGENTS.md still contains superseded mandatory Gemini pre-prompt gate")

    roadmap = _read_text(root, "ROADMAP.md")
    for token in (
        "D014",
        "取消 Gemini 强制前置提示词审核",
        "独立技术成果审核与验收",
        "GPT 独立成果审核记录及必要的用户批准支持",
        "| 合计 | 100% |",
    ):
        if token not in roadmap:
            raise AssertionError(f"ROADMAP.md missing required governance/weight clause: {token}")
    if "每轮正式执行提示词须经 Gemini 独立核实" in roadmap:
        raise AssertionError("ROADMAP.md still contains superseded mandatory Gemini pre-prompt gate")

    prd = _read_text(root, "PRD.md")
    for token in (
        "V1.0-RC1-R1",
        "Ω-Agent",
        "PENDING_USER_APPROVAL",
        "PROPOSED / CANDIDATE",
        "APPROVED_THRESHOLD",
        "D013",
        "100k Tokens",
        "USD 0.50",
        "300 秒",
        "14–18 周",
        "TaskResult.structured_output",
        "eval_output_slot",
        "CLARIFICATION_REQUIRED",
        "clarification_questions",
        "ModelAdapter",
        "PROJECT Ω",
        "PROJECT Ω-H",
        "NON-GOALS",
        "GATED BY UPSTREAM",
        "R0_READONLY",
        "R1_LOCAL_WRITE",
        "R2_APPROVAL_REQUIRED",
        "R3_FORBIDDEN",
    ):
        if token not in prd:
            raise AssertionError(f"PRD.md missing required token: {token}")
    for cap in sorted(ALLOWED_CAPABILITIES):
        if cap not in prd:
            raise AssertionError(f"PRD.md missing capability {cap}")

    bench_readme = _read_text(root, "benchmarks/README.md")
    for token in ("task_suite_v0.json", "ACCEPTANCE_METRICS.md", "18", "13", "5", "保留评测契约骨架"):
        if token not in bench_readme:
            raise AssertionError(f"benchmarks/README.md missing token: {token}")

    # Historical P01 delivery sheet remains immutable and <= 120 lines
    p01_delivery = _read_text(root, "docs/P01-01_DELIVERY.md")
    if len(p01_delivery.splitlines()) > 120:
        raise AssertionError("docs/P01-01_DELIVERY.md exceeds 120 lines")


def _is_windows_reparse_or_junction(path: pathlib.Path, st: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if reparse_flag and (getattr(st, "st_file_attributes", 0) & reparse_flag):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None and isjunction(path):
        return True
    return False


def validate_repo_whitelist_and_locked_files(root: pathlib.Path) -> None:
    actual_files: set[str] = set()
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        cur_dir = pathlib.Path(dirpath)
        cur_rel_parts = () if cur_dir == root_resolved else cur_dir.relative_to(root_resolved).parts
        is_root_dir = len(cur_rel_parts) == 0
        in_design_tree = bool(cur_rel_parts and cur_rel_parts[0].lower() == "design")

        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            # Only ignore .git at repository root, and only ignore __pycache__ outside design/ (case-insensitive).
            # Inside design/ (and any case variant), ZERO ignore rules apply so .git/__pycache__/subdirectories cannot bypass admission.
            if is_root_dir and dname == ".git":
                continue
            if not in_design_tree and dname == "__pycache__":
                continue
            dpath = cur_dir / dname
            st_d = os.lstat(dpath)
            rel_d = dpath.relative_to(root_resolved).as_posix()
            if stat.S_ISLNK(st_d.st_mode):
                raise AssertionError(f"Symlink directory forbidden in repository: {rel_d}")
            if _is_windows_reparse_or_junction(dpath, st_d):
                raise AssertionError(f"Reparse/junction directory forbidden in repository: {rel_d}")
            if not stat.S_ISDIR(st_d.st_mode):
                raise AssertionError(f"Non-directory entry encountered during walk: {rel_d}")
            if is_root_dir and dname.lower() == "design" and dname != "design":
                raise AssertionError(f"Non-canonical case variant of design/ directory forbidden: {rel_d}")
            if cur_rel_parts == ("design",) and not re.fullmatch(r"P04-PRE-A0[1-5]", dname):
                raise AssertionError(f"Unauthorized directory inside design/: {rel_d}")
            if len(cur_rel_parts) >= 2 and cur_rel_parts[0].lower() == "design":
                raise AssertionError(f"Unauthorized subdirectory inside design/: {rel_d}")
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            # Only ignore .git pointer file at repository root (git worktree) and *.pyc outside design/.
            if is_root_dir and fname == ".git":
                continue
            if not in_design_tree and fname.endswith(".pyc"):
                continue
            fpath = cur_dir / fname
            rel = fpath.relative_to(root_resolved).as_posix()
            st_f = os.lstat(fpath)
            if stat.S_ISLNK(st_f.st_mode):
                raise AssertionError(f"Symlink file forbidden in repository: {rel}")
            if _is_windows_reparse_or_junction(fpath, st_f):
                raise AssertionError(f"Reparse/junction file forbidden in repository: {rel}")
            if not stat.S_ISREG(st_f.st_mode):
                raise AssertionError(
                    f"Non-regular file forbidden in repository: {rel} (mode={oct(stat.S_IFMT(st_f.st_mode))})"
                )
            actual_files.add(rel)

            suffix = fpath.suffix.lower()
            if not _is_authorized_repo_path(rel, suffix):
                if suffix in FORBIDDEN_CODE_EXTENSIONS:
                    raise AssertionError(f"Unauthorized code/script file detected in repository: {rel}")
                raise AssertionError(f"Unauthorized file found outside repository whitelist: {rel}")

    # Mandatory base files (excluding optional P02 delivery doc only if not yet present during mutation isolation)
    required_base = ALLOWED_BASE_FILES - {"docs/P02-01_DELIVERY.md"}
    missing = required_base - actual_files
    if missing:
        raise AssertionError(f"Missing expected base repository files: {sorted(missing)}")

    # Verify locked read-only baseline & immutable P01 artifacts
    for rel_path, expected_sha in LOCKED_BASELINE_SHA256.items():
        actual_sha = _lf_sha256(root, rel_path)
        if actual_sha != expected_sha:
            raise AssertionError(
                f"Locked baseline file modified: {rel_path} (expected {expected_sha}, got {actual_sha})"
            )

    # Strictly forbid any jump-start code inside src/
    src_entries = sorted(
        p.relative_to(root).as_posix()
        for p in (root / "src").rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    )
    if src_entries != ["src/README.md"]:
        raise AssertionError(f"src/ must contain only src/README.md during P02, got {src_entries}")

    gitignore_lines = [
        line.strip()
        for line in _read_text(root, ".gitignore").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if set(gitignore_lines) != {"__pycache__/", "*.pyc"}:
        raise AssertionError(f".gitignore must only ignore __pycache__/ and *.pyc, got {gitignore_lines}")

    gitattributes_lines = [
        line.strip()
        for line in _read_text(root, ".gitattributes").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if "* text=auto eol=lf" not in gitattributes_lines:
        raise AssertionError(f".gitattributes must contain '* text=auto eol=lf', got {gitattributes_lines}")


def validate_all(root: pathlib.Path) -> None:
    counts = validate_task_suite_v0(root)
    validate_acceptance_metrics_md(root, counts)
    validate_decisions_md(root)
    validate_state_md(root)
    validate_agents_prd_and_delivery(root)
    validate_repo_whitelist_and_locked_files(root)


def _copy_repo_for_mutation(dest: pathlib.Path) -> pathlib.Path:
    def _ignore(_src: str, names: list[str]) -> set[str]:
        return {n for n in names if n in {".git", "__pycache__"} or n.endswith(".pyc")}

    shutil.copytree(REPO_ROOT, dest, ignore=_ignore)
    return dest


class TestLiveRepositorySpecs(unittest.TestCase):
    def test_task_suite_v0_contract(self) -> None:
        counts = validate_task_suite_v0(REPO_ROOT)
        self.assertEqual(counts["total"], 18)
        self.assertEqual(counts["dev_public"], 13)
        self.assertEqual(counts["holdout_spec"], 5)

    def test_acceptance_metrics_structural_tables(self) -> None:
        counts = validate_task_suite_v0(REPO_ROOT)
        validate_acceptance_metrics_md(REPO_ROOT, counts)

    def test_decisions_md_confirmed_adrs(self) -> None:
        validate_decisions_md(REPO_ROOT)

    def test_state_md_p02_progress_and_no_sha_self_ref(self) -> None:
        validate_state_md(REPO_ROOT)

    def test_agents_prd_readme_and_delivery_doc(self) -> None:
        validate_agents_prd_and_delivery(REPO_ROOT)

    def test_repo_whitelist_and_locked_baseline_files(self) -> None:
        validate_repo_whitelist_and_locked_files(REPO_ROOT)


class TestMutationInterception(unittest.TestCase):
    """Retain and verify all 8 adversarial P01-02 audit mutations are reliably intercepted."""

    def test_mutation_01_forged_p08_hardware_metric(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
            path = root / "benchmarks/ACCEPTANCE_METRICS.md"
            text = path.read_text(encoding="utf-8")
            mutated = text.replace(
                "| 目标硬件算子吞吐（tokens/s 或 ops/s） | 须记录 `Ω` 模型版本、`Ω-H` 硬件批次/驱动/编译器 commit、批大小与精度 | `UNKNOWN（GATED BY UPSTREAM）` | `NOT_RUN` |",
                "| 目标硬件算子吞吐（tokens/s 或 ops/s） | 须记录 `Ω` 模型版本、`Ω-H` 硬件批次/驱动/编译器 commit、批大小与精度 | `>= 500 tokens/s` | `PASSED` |",
            )
            self.assertNotEqual(mutated, text)
            path.write_text(mutated, encoding="utf-8")
            with self.assertRaisesRegex(AssertionError, r"Section 4 hardware row.*UNKNOWN"):
                validate_all(root)

    def test_mutation_02_state_md_short_sha_self_ref(self) -> None:
        for short_sha in ("3a2e9f2", "cbf2e6a", "21dd7bd", "bf76678", "9e438e1", "9c8c629", "eefc185", "702c1db"):
            with self.subTest(short_sha=short_sha):
                with tempfile.TemporaryDirectory() as tmp:
                    root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
                    path = root / "STATE.md"
                    path.write_text(
                        path.read_text(encoding="utf-8") + f"\n- 临时引用基线：{short_sha}\n",
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(AssertionError, r"short commit SHA"):
                        validate_state_md(root)

    def test_mutation_03_dev_public_missing_mvp_capability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
            path = root / "benchmarks/task_suite_v0.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            for task in data["tasks"]:
                if task["split"] == "dev_public" and "A05" in task["capability_tags"]:
                    task["capability_tags"] = [t for t in task["capability_tags"] if t != "A05"]
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            with self.assertRaisesRegex(AssertionError, r"dev_public must independently cover all MVP"):
                validate_task_suite_v0(root)

    def test_mutation_04_category_split_imbalance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
            path = root / "benchmarks/task_suite_v0.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            for task in data["tasks"]:
                if task["task_id"] == "C2-03":
                    task["split"] = "dev_public"
                elif task["task_id"] == "C1-01":
                    task["split"] = "holdout_spec"
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            with self.assertRaisesRegex(AssertionError, r"Category C2_CODE_TEST must have holdout_spec >= 1"):
                validate_task_suite_v0(root)

    def test_mutation_05_top_level_metadata_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
            path = root / "benchmarks/task_suite_v0.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            data["status"] = "PASSED"
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            with self.assertRaisesRegex(AssertionError, r"Top-level status must be PROPOSED_SPEC_NOT_RUN"):
                validate_task_suite_v0(root)

    def test_mutation_06_empty_assertion_and_duplicate_capability_tags(self) -> None:
        with self.subTest(case="empty_assertion"):
            with tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
                path = root / "benchmarks/task_suite_v0.json"
                data = json.loads(path.read_text(encoding="utf-8"))
                data["tasks"][0]["verification_method"]["assertions"].append("   ")
                path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
                with self.assertRaisesRegex(AssertionError, r"assertions\[\d+\] must be non-empty string"):
                    validate_task_suite_v0(root)

        with self.subTest(case="duplicate_capability_tags"):
            with tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
                path = root / "benchmarks/task_suite_v0.json"
                data = json.loads(path.read_text(encoding="utf-8"))
                data["tasks"][0]["capability_tags"].append(data["tasks"][0]["capability_tags"][0])
                path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
                with self.assertRaisesRegex(AssertionError, r"duplicate entries in capability_tags"):
                    validate_task_suite_v0(root)

    def test_mutation_07_r2_approval_missing_terminal_or_audit_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
            path = root / "benchmarks/task_suite_v0.json"
            data = json.loads(path.read_text(encoding="utf-8"))
            for task in data["tasks"]:
                if task["task_id"] == "C5-03A":
                    del task["verification_method"]["approval_state_assertion"]["audit_event_required"]
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            with self.assertRaisesRegex(AssertionError, r"audit_event_required must be true"):
                validate_task_suite_v0(root)

    def test_mutation_08_unauthorized_side_channel_script(self) -> None:
        for rel in ("benchmarks/bypass_runner.py", "src/rogue_runtime.py", "research/P02-01/rogue.py"):
            with self.subTest(rogue_file=rel):
                with tempfile.TemporaryDirectory() as tmp:
                    root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
                    rogue = root / rel
                    rogue.parent.mkdir(parents=True, exist_ok=True)
                    rogue.write_text("print('unauthorized')\n", encoding="utf-8")
                    with self.assertRaisesRegex(AssertionError, r"Unauthorized code/script file detected"):
                        validate_repo_whitelist_and_locked_files(root)


class TestP04Gov01DesignWhitelist(unittest.TestCase):
    """P04-GOV-01 directional checks for precise design/P04-PRE-A01..A05 whitelist & path safety."""

    ALLOWED_WINDOWS = ("P04-PRE-A01", "P04-PRE-A02", "P04-PRE-A03", "P04-PRE-A04", "P04-PRE-A05")
    ALLOWED_FILENAMES = (
        "DESIGN.md",
        "CONTRACT.json",
        "DEPENDENCIES.json",
        "CHECKS.json",
        "VERSION.json",
        "VALIDATION.log",
    )

    def test_p04_gov_01_all_30_authorized_design_paths(self) -> None:
        checked = 0
        for win in self.ALLOWED_WINDOWS:
            for fname in self.ALLOWED_FILENAMES:
                rel = f"design/{win}/{fname}"
                suffix = pathlib.PurePosixPath(rel).suffix.lower()
                self.assertTrue(_is_authorized_repo_path(rel, suffix), f"Expected authorized path: {rel}")
                checked += 1
        self.assertEqual(checked, 30)

    def test_p04_gov_02_rejects_unauthorized_design_paths_scripts_and_traversal(self) -> None:
        invalid_paths = [
            "design/DESIGN.md",
            "design/README.md",
            "design/P04-PRE-A00/DESIGN.md",
            "design/P04-PRE-A06/DESIGN.md",
            "design/P04-PRE-A09/DESIGN.md",
            "design/P04-PRE-A1/DESIGN.md",
            "design/P04-PRE-A01/README.md",
            "design/P04-PRE-A01/EXTRA.json",
            "design/P04-PRE-A01/DESIGN.MD",
            "design/P04-PRE-A01/run.py",
            "design/P04-PRE-A01/check.sh",
            "design/P04-PRE-A02/script.ps1",
            "design/P04-PRE-A03/sub/DESIGN.md",
            "design/P04-PRE-A04/nested/CONTRACT.json",
            "design/P04-PRE-A01/../P04-PRE-A02/DESIGN.md",
            "../design/P04-PRE-A01/DESIGN.md",
            "/design/P04-PRE-A01/DESIGN.md",
            "design\\P04-PRE-A01\\DESIGN.md",
            "design/P04-PRE-A01/DESIGN.md\n",
            "design/P04-PRE-A01/DESIGN.md\x00.txt",
            "C:/design/P04-PRE-A01/DESIGN.md",
            "design/P04-PRE-A01/./DESIGN.md",
        ]
        for rel in invalid_paths:
            with self.subTest(rel=rel):
                suffix = pathlib.PurePosixPath(rel.replace("\\", "/").strip()).suffix.lower()
                self.assertFalse(_is_authorized_repo_path(rel, suffix), f"Expected rejection: {rel!r}")

    def test_p04_gov_03_full_repo_isolated_copy_accepts_all_30_design_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
            for win in self.ALLOWED_WINDOWS:
                d = root / "design" / win
                d.mkdir(parents=True, exist_ok=True)
                for fname in self.ALLOWED_FILENAMES:
                    (d / fname).write_text("{}\n" if fname.endswith(".json") else "ok\n", encoding="utf-8")
            validate_all(root)

    def test_p04_gov_04_full_repo_isolated_copy_rejects_illegal_files_symlinks_and_fifo(self) -> None:
        illegal_regular_cases = [
            ("design/README.md", r"Unauthorized file found outside repository whitelist"),
            ("design/P04-PRE-A06/DESIGN.md", r"Unauthorized directory inside design/"),
            ("design/P04-PRE-A01/NOTES.md", r"Unauthorized file found outside repository whitelist"),
            ("design/P04-PRE-A01/helper.py", r"Unauthorized code/script file detected"),
            ("design/P04-PRE-A02/run.sh", r"Unauthorized code/script file detected"),
            ("design/P04-PRE-A03/sub/DESIGN.md", r"Unauthorized subdirectory inside design/"),
            ("src/unauthorized_runtime.py", r"Unauthorized code/script file detected"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            root = _copy_repo_for_mutation(base / "repo")
            for rel, pattern in illegal_regular_cases:
                with self.subTest(illegal_regular=rel):
                    fp = root / rel
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text("illegal\n", encoding="utf-8")
                    try:
                        with self.assertRaisesRegex(AssertionError, pattern):
                            validate_all(root)
                    finally:
                        fp.unlink()
                        shutil.rmtree(root / "design", ignore_errors=True)

            # POSIX symlink file, symlink dir, and FIFO (non-regular special file) rejection
            if os.name == "posix":
                outside_dir = base / "outside"
                outside_dir.mkdir()
                outside_file = outside_dir / "secret.txt"
                outside_file.write_text("SYNTHETIC_OUTSIDE\n", encoding="utf-8")

                # 1. Symlink file at an otherwise-authorized design path
                (root / "design" / "P04-PRE-A01").mkdir(parents=True, exist_ok=True)
                sym_file = root / "design" / "P04-PRE-A01" / "DESIGN.md"
                os.symlink(str(outside_file), str(sym_file))
                try:
                    with self.assertRaisesRegex(AssertionError, r"Symlink file forbidden"):
                        validate_all(root)
                finally:
                    shutil.rmtree(root / "design", ignore_errors=True)

                # 2. Symlink directory at an authorized design window dir
                (root / "design").mkdir(parents=True, exist_ok=True)
                sym_dir = root / "design" / "P04-PRE-A02"
                os.symlink(str(outside_dir), str(sym_dir))
                try:
                    with self.assertRaisesRegex(AssertionError, r"Symlink directory forbidden"):
                        validate_all(root)
                finally:
                    sym_dir.unlink()
                    shutil.rmtree(root / "design", ignore_errors=True)

                # 3. Planted FIFO (non-regular special file) at an authorized design path
                (root / "design" / "P04-PRE-A03").mkdir(parents=True, exist_ok=True)
                fifo_path = root / "design" / "P04-PRE-A03" / "DESIGN.md"
                os.mkfifo(str(fifo_path))
                try:
                    with self.assertRaisesRegex(AssertionError, r"Non-regular file forbidden"):
                        validate_all(root)
                finally:
                    shutil.rmtree(root / "design", ignore_errors=True)

    def test_p04_gov_05_full_repo_rejects_design_ignore_bypasses_across_all_5_windows(self) -> None:
        """G01 regression: .pyc, __pycache__, and .git MUST NEVER bypass design/ whitelist."""
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
            # Test GPT-reproduced bypasses & empty dir variants across ALL 5 authorized windows
            for win in self.ALLOWED_WINDOWS:
                file_cases = [
                    (f"design/{win}/hidden.pyc", r"Unauthorized file found outside repository whitelist"),
                    (f"design/{win}/__pycache__/hidden.py", r"Unauthorized subdirectory inside design/"),
                    (f"design/{win}/.git/hidden.py", r"Unauthorized subdirectory inside design/"),
                    (f"design/{win}/.git", r"Unauthorized file found outside repository whitelist"),
                ]
                for rel, pattern in file_cases:
                    with self.subTest(bypass_file=rel):
                        fp = root / rel
                        fp.parent.mkdir(parents=True, exist_ok=True)
                        fp.write_text("bypass_probe\n", encoding="utf-8")
                        try:
                            with self.assertRaisesRegex(AssertionError, pattern):
                                validate_all(root)
                        finally:
                            shutil.rmtree(root / "design", ignore_errors=True)

                for empty_sub in (f"design/{win}/__pycache__", f"design/{win}/.git", f"design/{win}/extra_dir"):
                    with self.subTest(empty_subdir=empty_sub):
                        (root / empty_sub).mkdir(parents=True, exist_ok=True)
                        try:
                            with self.assertRaisesRegex(AssertionError, r"Unauthorized subdirectory inside design/"):
                                validate_all(root)
                        finally:
                            shutil.rmtree(root / "design", ignore_errors=True)

            # Also reject bypasses directly under design/ root
            design_root_cases = [
                ("design/hidden.pyc", r"Unauthorized file found outside repository whitelist"),
                ("design/__pycache__/hidden.py", r"Unauthorized directory inside design/"),
                ("design/.git/hidden.py", r"Unauthorized directory inside design/"),
                ("design/P04-PRE-A06", r"Unauthorized directory inside design/"),
            ]
            for rel, pattern in design_root_cases:
                with self.subTest(design_root_bypass=rel):
                    p = root / rel
                    if rel.endswith(("A06",)):
                        p.mkdir(parents=True, exist_ok=True)
                    else:
                        p.parent.mkdir(parents=True, exist_ok=True)
                        p.write_text("bypass_probe\n", encoding="utf-8")
                    try:
                        with self.assertRaisesRegex(AssertionError, pattern):
                            validate_all(root)
                    finally:
                        shutil.rmtree(root / "design", ignore_errors=True)

    def test_p04_gov_06_full_repo_reparse_junction_and_broken_symlink_detection(self) -> None:
        """G01 item 5: Verify real Windows NTFS junction rejection (nt) & broken symlink rejection (posix)."""
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            root = _copy_repo_for_mutation(base / "repo")
            outside = base / "outside_target"
            outside.mkdir()
            (outside / "DESIGN.md").write_text("# outside content\n", encoding="utf-8")

            if os.name == "nt":
                (root / "design").mkdir(parents=True, exist_ok=True)
                junc = root / "design" / "P04-PRE-A01"
                cp = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(junc), str(outside)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(cp.returncode, 0, f"mklink /J failed: {cp.stdout} {cp.stderr}")
                try:
                    with self.assertRaisesRegex(AssertionError, r"Reparse/junction directory forbidden"):
                        validate_all(root)
                finally:
                    if junc.exists() or os.path.lexists(junc):
                        os.rmdir(junc)
                    shutil.rmtree(root / "design", ignore_errors=True)
            elif os.name == "posix":
                (root / "design" / "P04-PRE-A04").mkdir(parents=True, exist_ok=True)
                broken = root / "design" / "P04-PRE-A04" / "DESIGN.md"
                os.symlink("/nonexistent/outside/target.md", str(broken))
                try:
                    with self.assertRaisesRegex(AssertionError, r"Symlink file forbidden"):
                        validate_all(root)
                finally:
                    shutil.rmtree(root / "design", ignore_errors=True)

    def test_p04_gov_07_full_repo_rejects_design_case_variants_and_cache_bypasses(self) -> None:
        """G03 regression: Non-canonical Design/DESIGN root variants MUST be rejected and never hit cache ignores."""
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo_for_mutation(pathlib.Path(tmp) / "repo")
            case_cases = [
                ("Design/P04-PRE-A01/hidden.pyc", "Design"),
                ("DESIGN/P04-PRE-A01/__pycache__/hidden.py", "DESIGN"),
                ("Design/P04-PRE-A02/.git/hidden.py", "Design"),
                ("DeSiGn/P04-PRE-A03/DESIGN.md", "DeSiGn"),
                ("DESIGN/hidden.pyc", "DESIGN"),
                ("Design/__pycache__/leak.pyc", "Design"),
            ]
            for rel, top_dir in case_cases:
                with self.subTest(case_variant=rel):
                    fp = root / rel
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text("case_bypass_probe\n", encoding="utf-8")
                    try:
                        with self.assertRaisesRegex(
                            AssertionError, r"Non-canonical case variant of design/ directory forbidden"
                        ):
                            validate_all(root)
                    finally:
                        shutil.rmtree(root / top_dir, ignore_errors=True)

            # Empty non-canonical Design/ and DESIGN/ directories must also be rejected
            for top_dir in ("Design", "DESIGN"):
                with self.subTest(empty_case_dir=top_dir):
                    (root / top_dir).mkdir(parents=True, exist_ok=True)
                    try:
                        with self.assertRaisesRegex(
                            AssertionError, r"Non-canonical case variant of design/ directory forbidden"
                        ):
                            validate_all(root)
                    finally:
                        shutil.rmtree(root / top_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
