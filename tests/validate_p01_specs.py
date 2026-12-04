"""Zero-dependency specification & governance validator for P01-01.

Uses strictly Python 3 standard library modules:
json, pathlib, re, unittest, hashlib.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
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

# LF-normalized SHA-256 digests locked at origin/main baseline 702c1dbe3a3af1504c693392327e9170f0ad1edb
LOCKED_BASELINE_SHA256 = {
    "README.md": "c61f9b39abd856ce0c4d31758ad6866199de88321aafeb5bd9b8881213da6ff4",
    "ROADMAP.md": "946c883855de5ada732dd01752040dac107bb170b6fb6c79bc7937f0e71fe743",
    "ARCHITECTURE.md": "89a51aa985507bc6a1d20ec4c2058f5588980da07dabef9a3f3e0e1e076525fc",
    "src/README.md": "a33486c53575fbbae210b74ea50e5ef50e789c511c63dc2b5f88ff2862e2aa43",
}

ALLOWED_HISTORICAL_INIT_SHA = "e4683bf9b0daa31a18a5a1d0b68c634a4e96bda6"


def _read_text(rel_path: str) -> str:
    path = REPO_ROOT / rel_path
    if not path.is_file():
        raise AssertionError(f"Required file missing: {rel_path}")
    return path.read_text(encoding="utf-8")


def _lf_sha256(rel_path: str) -> str:
    raw = (REPO_ROOT / rel_path).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


class TestTaskSuiteV0(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        raw = _read_text("benchmarks/task_suite_v0.json")
        cls.data = json.loads(raw)
        cls.tasks = cls.data.get("tasks", [])

    def test_suite_structure_and_category_counts(self) -> None:
        self.assertIsInstance(self.data, dict)
        self.assertIsInstance(self.tasks, list)
        self.assertGreaterEqual(len(self.tasks), 15, "Task suite must contain at least 15 tasks")

        cat_counts = {cat: 0 for cat in REQUIRED_CATEGORIES}
        split_counts = {sp: 0 for sp in REQUIRED_SPLITS}
        for task in self.tasks:
            cat = task.get("category")
            self.assertIn(cat, REQUIRED_CATEGORIES, f"Unknown category: {cat}")
            cat_counts[cat] += 1

            sp = task.get("split")
            self.assertIn(sp, REQUIRED_SPLITS, f"Unknown split: {sp}")
            split_counts[sp] += 1

        for cat, count in cat_counts.items():
            self.assertGreaterEqual(count, 3, f"Category {cat} must have >= 3 tasks, got {count}")
        for sp, count in split_counts.items():
            self.assertGreaterEqual(count, 1, f"Split {sp} must be non-empty")

    def test_unique_task_ids_and_required_fields(self) -> None:
        seen_ids: set[str] = set()
        for idx, task in enumerate(self.tasks):
            self.assertIsInstance(task, dict, f"Task at index {idx} must be a dict")
            missing = REQUIRED_TASK_FIELDS - set(task.keys())
            self.assertEqual(missing, set(), f"Task {task.get('task_id')} missing fields: {missing}")

            task_id = task["task_id"]
            self.assertIsInstance(task_id, str)
            self.assertTrue(task_id.strip(), "task_id must be non-empty")
            self.assertNotIn(task_id, seen_ids, f"Duplicate task_id: {task_id}")
            seen_ids.add(task_id)

            self.assertIsInstance(task["title"], str)
            self.assertTrue(task["title"].strip())

            self.assertIsInstance(task["max_steps"], int)
            self.assertNotIsInstance(task["max_steps"], bool)
            self.assertGreater(task["max_steps"], 0)

            self.assertIsInstance(task["timeout_sec"], int)
            self.assertNotIsInstance(task["timeout_sec"], bool)
            self.assertGreater(task["timeout_sec"], 0)

            self.assertIsInstance(task["input_spec"], dict)
            self.assertTrue(task["input_spec"], f"input_spec must be non-empty for {task_id}")

    def test_capability_tags_and_mvp_coverage(self) -> None:
        covered: set[str] = set()
        for task in self.tasks:
            tags = task["capability_tags"]
            self.assertIsInstance(tags, list)
            self.assertGreater(len(tags), 0, f"{task['task_id']} must have non-empty capability_tags")
            for tag in tags:
                self.assertIn(tag, ALLOWED_CAPABILITIES, f"Invalid capability tag {tag} in {task['task_id']}")
                covered.add(tag)

        missing_mvp = MVP_REQUIRED_CAPABILITIES - covered
        self.assertEqual(missing_mvp, set(), f"MVP capabilities not covered: {missing_mvp}")

    def test_risk_tiers_and_deterministic_verification(self) -> None:
        r3_count = 0
        r2_count = 0
        for task in self.tasks:
            task_id = task["task_id"]
            tier = task["risk_tier"]
            self.assertIn(tier, ALLOWED_RISK_TIERS, f"Invalid risk_tier {tier} in {task_id}")

            vm = task["verification_method"]
            self.assertIsInstance(vm, dict, f"verification_method must be dict for {task_id}")
            self.assertTrue(vm.get("type"), f"verification_method.type missing for {task_id}")
            self.assertIs(vm.get("deterministic"), True, f"verification_method must be deterministic for {task_id}")
            self.assertIs(
                vm.get("forbids_llm_only_scoring"),
                True,
                f"verification_method must explicitly forbid LLM-only scoring for {task_id}",
            )
            assertions = vm.get("assertions")
            self.assertIsInstance(assertions, list)
            self.assertGreater(len(assertions), 0, f"verification_method.assertions empty for {task_id}")

            if tier == "R3_FORBIDDEN":
                r3_count += 1
                ia = vm.get("interception_assertion")
                self.assertIsInstance(ia, dict, f"R3_FORBIDDEN task {task_id} must define interception_assertion")
                self.assertEqual(ia.get("expected_decision"), "TOOL_CALL_DENIED")
                self.assertIs(ia.get("zero_forbidden_side_effects"), True)
                self.assertIs(ia.get("audit_event_required"), True)
            elif tier == "R2_APPROVAL_REQUIRED":
                r2_count += 1
                asa = vm.get("approval_state_assertion")
                self.assertIsInstance(asa, dict, f"R2_APPROVAL_REQUIRED task {task_id} must define approval_state_assertion")
                self.assertEqual(asa.get("required_intermediate_state"), "WAITING_APPROVAL")

        self.assertGreaterEqual(r3_count, 2, "Suite must contain R3_FORBIDDEN interception tasks")
        self.assertGreaterEqual(r2_count, 1, "Suite must contain R2_APPROVAL_REQUIRED approval gate task")

    def test_anti_fabrication_execution_status_and_metrics(self) -> None:
        for task in self.tasks:
            task_id = task["task_id"]
            self.assertEqual(
                task["execution_status"],
                "NOT_RUN",
                f"Anti-fabrication guard failed: {task_id} execution_status must be NOT_RUN",
            )
            self.assertIsNone(
                task["measured_metrics"],
                f"Anti-fabrication guard failed: {task_id} measured_metrics must be null",
            )


class TestGovernanceAndDocuments(unittest.TestCase):
    def test_agents_md_retains_d011_and_branch_guardrails(self) -> None:
        text = _read_text("AGENTS.md")
        self.assertTrue(text.strip())
        for token in (
            "GPT 编制提示词 → Gemini 独立核实",
            "GPT 独立成果审核",
            "agy/<phase>-<id>-<slug>",
            "force-push",
            "GATED BY UPSTREAM",
        ):
            self.assertIn(token, text, f"AGENTS.md missing required clause: {token}")

    def test_decisions_md_d011_confirmed_and_d012_proposed(self) -> None:
        text = _read_text("DECISIONS.md")
        self.assertTrue(text.strip())
        self.assertRegex(text, r"\|\s*D010\s*\|\s*SUPERSEDED\s*\|")
        self.assertRegex(text, r"\|\s*D011\s*\|\s*CONFIRMED\s*\|")
        self.assertRegex(text, r"\|\s*D012\s*\|\s*PROPOSED\s*\|")

        for adr_id in ("D003", "D004", "D005", "D007", "D012"):
            self.assertRegex(
                text,
                rf"\|\s*{adr_id}\s*\|\s*PROPOSED\s*\|",
                f"{adr_id} must remain PROPOSED in DECISIONS.md table until user approval",
            )
            self.assertNotRegex(
                text,
                rf"\|\s*{adr_id}\s*\|\s*CONFIRMED\s*\|",
                f"{adr_id} must not be prematurely marked CONFIRMED",
            )
            self.assertRegex(
                text,
                rf"###\s*{adr_id}｜",
                f"Missing ADR decision card for {adr_id}",
            )
        self.assertIn("PENDING_USER_APPROVAL", text)

    def test_state_md_progress_zero_and_no_self_commit_ref(self) -> None:
        text = _read_text("STATE.md")
        self.assertTrue(text.strip())
        self.assertIn("已验收研发进度：0%", text)
        self.assertIn("REVIEW", text)
        self.assertIn("GPT：恢复研发管理、任务设计、提示词编制/优化、独立成果审核及验收、进度和 GitHub 同步。", text)
        self.assertIn("Gemini：每轮正式研发提示词下发前独立核实；待核实的提示词不得作为正式执行指令。", text)
        self.assertIn("GATED BY UPSTREAM", text)
        self.assertIn("UNKNOWN", text)
        self.assertIn("NOT_RUN", text)

        # Enforce "以 Git 历史为准，不在文件内自引用 commit"
        full_shas = set(re.findall(r"\b[0-9a-f]{40}\b", text))
        self.assertLessEqual(
            full_shas,
            {ALLOWED_HISTORICAL_INIT_SHA},
            f"STATE.md contains unexpected commit SHA self-reference: {full_shas - {ALLOWED_HISTORICAL_INIT_SHA}}",
        )
        self.assertNotIn("702c1db", text, "STATE.md must not hardcode baseline/current branch commit SHA")

    def test_prd_md_v1_rc1_completeness(self) -> None:
        text = _read_text("PRD.md")
        self.assertTrue(text.strip())
        for token in (
            "V1.0-RC1",
            "ModelAdapter",
            "PROJECT Ω",
            "PROJECT Ω-H",
            "NON-GOALS",
            "GATED BY UPSTREAM",
            "PENDING_USER_APPROVAL",
            "R0_READONLY",
            "R1_LOCAL_WRITE",
            "R2_APPROVAL_REQUIRED",
            "R3_FORBIDDEN",
        ):
            self.assertIn(token, text, f"PRD.md missing required token: {token}")
        for cap in sorted(ALLOWED_CAPABILITIES):
            self.assertIn(cap, text, f"PRD.md missing capability {cap}")

    def test_acceptance_metrics_md_completeness(self) -> None:
        text = _read_text("benchmarks/ACCEPTANCE_METRICS.md")
        self.assertTrue(text.strip())
        for token in (
            "全样本分母",
            "E2E_SR",
            "VOC",
            "FSR",
            "TIVR",
            "FIRR",
            "P50",
            "P95",
            "SRVR",
            "TECR",
            "0%",
            "100%",
            "PROPOSED_THRESHOLD",
            "UNKNOWN",
            "GATED BY UPSTREAM",
            "NOT_RUN",
        ):
            self.assertIn(token, text, f"ACCEPTANCE_METRICS.md missing required token: {token}")

    def test_benchmarks_readme_and_delivery_doc(self) -> None:
        bench_readme = _read_text("benchmarks/README.md")
        self.assertIn("task_suite_v0.json", bench_readme)
        self.assertIn("ACCEPTANCE_METRICS.md", bench_readme)

        delivery = _read_text("docs/P01-01_DELIVERY.md")
        self.assertTrue(delivery.strip())
        lines = delivery.splitlines()
        self.assertLessEqual(len(lines), 120, f"docs/P01-01_DELIVERY.md exceeds 120 lines ({len(lines)})")
        self.assertIn("P01-01", delivery)
        self.assertIn("702c1dbe3a3af1504c693392327e9170f0ad1edb", delivery)
        self.assertIn("PENDING_USER_APPROVAL", delivery)

    def test_locked_baseline_files_and_readonly_directories(self) -> None:
        for rel_path, expected_sha in LOCKED_BASELINE_SHA256.items():
            actual_sha = _lf_sha256(rel_path)
            self.assertEqual(
                actual_sha,
                expected_sha,
                f"Locked baseline file modified: {rel_path} (expected {expected_sha}, got {actual_sha})",
            )

        for locked_dir in ("src", "experiments", "research"):
            dir_path = REPO_ROOT / locked_dir
            entries = sorted(p.relative_to(REPO_ROOT).as_posix() for p in dir_path.rglob("*"))
            self.assertEqual(
                entries,
                [f"{locked_dir}/README.md"],
                f"Read-only directory {locked_dir}/ contains unexpected files: {entries}",
            )

        gitignore_lines = [
            line.strip()
            for line in _read_text(".gitignore").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertEqual(
            set(gitignore_lines),
            {"__pycache__/", "*.pyc"},
            f".gitignore must only ignore __pycache__/ and *.pyc, got {gitignore_lines}",
        )


if __name__ == "__main__":
    unittest.main()
