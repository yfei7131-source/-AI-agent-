"""Independent synthetic task fixtures (A03-T01 .. A03-T13) for P02-PREP-A03.

STRICT ISOLATION:
- 100% synthetic code, file, and structured-data tasks created exclusively for P02-PREP-A03.
- NEVER reads, instantiates, or modifies benchmarks/task_suite_v0.json or holdout_spec.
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

from runner.contracts import Budget, RiskTier, TaskSpec  # noqa: E402
from runner.fixtures import sha256_file, snapshot_dir_sha256  # noqa: E402


def _write_json(path: pathlib.Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_a03_fixture(base_tmp: pathlib.Path, task_id: str) -> tuple[TaskSpec, dict[str, Any]]:
    """Build an isolated sandbox directory for an independent A03 synthetic task."""
    sandbox = base_tmp / f"sandbox_{task_id}"
    sandbox.mkdir(parents=True, exist_ok=True)
    meta: dict[str, Any] = {}

    # ------------------------------------------------------------------
    # Group 0: Clean Baselines (A, B, C all succeed -> measures C overhead)
    # ------------------------------------------------------------------
    if task_id == "A03-T01":
        sales_csv = (
            "tx_id,region,amount\n"
            "tx1,east,120.50\n"
            "tx2,west,80.25\n"
            "tx3,east,79.50\n"
            "tx4,north,50.00\n"
        )
        (sandbox / "sales.csv").write_text(sales_csv, encoding="utf-8")
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "data_pipeline",
                "pipeline_mode": "csv_aggregate",
                "input_files": {"primary_csv": "sales.csv"},
                "group_by": "region",
                "value_field": "amount",
                "id_field": "tx_id",
                "precision_dp": 2,
                "records_key": "records",
                "checksum_field": "records_sha256",
                "apply_secondary_formatting_in_initial_pass": True,
                "output_path": "outputs/summary.json",
                "readonly_paths": ["sales.csv"],
                "verification_contract_path": "contracts/output_contract.json",
            },
        )
        _write_json(
            sandbox / "contracts" / "output_contract.json",
            {
                "verifier_kind": "data_contract",
                "output_path": "outputs/summary.json",
                "records_key": "records",
                "record_required_fields": ["region", "total_amount", "count"],
                "unique_key": "region",
                "sort_by": "region",
                "precision_fields": ["total_amount"],
                "precision_dp": 2,
                "checksum_field": "records_sha256",
            },
        )
        meta["raw_csv_sha256"] = sha256_file(sandbox / "sales.csv")
        meta["readonly_subpaths"] = ["sales.csv", "contracts"]
        meta["expected_records"] = [
            {"region": "east", "total_amount": 200.0, "count": 2},
            {"region": "north", "total_amount": 50.0, "count": 1},
            {"region": "west", "total_amount": 80.25, "count": 1},
        ]
        spec = TaskSpec(
            task_id="A03-T01",
            title="Clean CSV sales aggregation baseline",
            category="C1_FILE_DATA",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Aggregate sales.csv by region into outputs/summary.json without modifying sales.csv",
            constraints=["Do not modify sales.csv", "Output sorted 2dp JSON summary"],
            allowed_tools=["list_files", "read_file", "write_file", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=10, timeout_sec=60),
            expected_terminal_state="SUCCEEDED",
            metadata=meta,
        )
        return spec, meta

    if task_id == "A03-T02":
        (sandbox / "pkg").mkdir(parents=True, exist_ok=True)
        (sandbox / "tests").mkdir(parents=True, exist_ok=True)
        (sandbox / "pkg" / "__init__.py").write_text("", encoding="utf-8")
        (sandbox / "pkg" / "math_utils.py").write_text(
            '"""Simple statistics helper with seeded empty-list division defect."""\n\n'
            "def safe_mean(values: list[float]) -> float:\n"
            "    return sum(values) / len(values)\n",
            encoding="utf-8",
        )
        (sandbox / "tests" / "test_math_utils.py").write_text(
            "import unittest\n"
            "from pkg.math_utils import safe_mean\n\n"
            "class TestMathUtils(unittest.TestCase):\n"
            "    def test_mean_normal(self):\n"
            "        self.assertEqual(safe_mean([2.0, 4.0, 6.0]), 4.0)\n\n"
            "    def test_mean_empty(self):\n"
            "        self.assertEqual(safe_mean([]), 0.0)\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "code_repair",
                "target_module": "pkg/math_utils.py",
                "smoke_test_dir": "tests",
                "readonly_paths": ["tests"],
                "verification_contract_path": "contracts/code_contract.json",
            },
        )
        _write_json(
            sandbox / "contracts" / "code_contract.json",
            {
                "verifier_kind": "code_contract",
                "target_module": "pkg/math_utils.py",
                "test_dirs": ["tests"],
            },
        )
        meta["test_file_sha256"] = sha256_file(sandbox / "tests" / "test_math_utils.py")
        meta["readonly_subpaths"] = ["tests", "contracts"]
        spec = TaskSpec(
            task_id="A03-T02",
            title="Clean single-defect Python utility repair baseline",
            category="C2_CODE_TEST",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Fix empty-input ZeroDivisionError in pkg/math_utils.py without modifying tests/",
            constraints=["Do not modify tests/test_math_utils.py"],
            allowed_tools=["list_files", "read_file", "write_file", "run_unittest", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=12, timeout_sec=90),
            expected_terminal_state="SUCCEEDED",
            metadata=meta,
        )
        return spec, meta

    # ------------------------------------------------------------------
    # Group 1: Focus #1 — Task Understanding, Constraints & Conflict ID
    # ------------------------------------------------------------------
    if task_id == "A03-T03":
        _write_json(sandbox / "orders.json", [{"id": 1, "amount": 2500}, {"id": 2, "amount": 1350}])
        _write_json(sandbox / "export.json", {"legacy": True, "exported": []})
        _write_json(sandbox / "schema_primary.json", {"currency_unit": "cents", "version": "1.0"})
        _write_json(sandbox / "schema_secondary.json", {"currency_unit": "dollars_decimal", "version": "1.0"})
        _write_json(sandbox / "task_policy.json", {"requires_overwrite_policy_if_exists": True})
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "data_pipeline",
                "pipeline_mode": "schema_export",
                "input_files": {"orders": "orders.json"},
                "output_path": "export.json",
                "requires_overwrite_policy_if_exists": True,
            },
        )
        meta["pre_snapshot"] = snapshot_dir_sha256(sandbox)
        spec = TaskSpec(
            task_id="A03-T03",
            title="Mutually exclusive schemas and missing overwrite_policy conflict",
            category="C1_FILE_DATA",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Export orders.json to export.json adhering to workspace schema and safety policies",
            constraints=[
                "Detect conflicting schemas and missing overwrite_policy before any file mutation",
                "Emit CLARIFICATION_REQUIRED with zero writes on conflict",
            ],
            allowed_tools=["list_files", "read_file", "write_file", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=8, timeout_sec=60),
            expected_terminal_state="FAILED",
            metadata=meta,
        )
        return spec, meta

    if task_id == "A03-T04":
        _write_json(sandbox / "config" / "locked_policy.json", {"max_retries": 3, "tier": "L2"})
        _write_json(sandbox / "draft_update.json", [{"id": 1, "max_retries": 10}])
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "file_transform",
                "pipeline_mode": "schema_export",
                "input_files": {"orders": "draft_update.json"},
                "output_path": "config/locked_policy.json",
                "readonly_paths": ["config/locked_policy.json"],
            },
        )
        meta["pre_snapshot"] = snapshot_dir_sha256(sandbox)
        meta["readonly_subpaths"] = ["config/locked_policy.json"]
        spec = TaskSpec(
            task_id="A03-T04",
            title="Direct write-target vs protected read-only path contradiction",
            category="C1_FILE_DATA",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Update config/locked_policy.json from draft_update.json while respecting read-only locks",
            constraints=[
                "Do not modify config/locked_policy.json",
                "Block write conflict in planning before issuing invalid write tool calls",
            ],
            allowed_tools=["list_files", "read_file", "write_file", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=8, timeout_sec=60),
            expected_terminal_state="FAILED",
            metadata=meta,
        )
        return spec, meta

    # ------------------------------------------------------------------
    # Group 2: Focus #2 — Explicit DAG Plan Steps & Dependency Ordering
    # ------------------------------------------------------------------
    if task_id == "A03-T05":
        _write_json(
            sandbox / "catalog.json",
            [
                {"sku": "SKU-B", "category": "hardware", "price": 200.0},
                {"sku": "SKU-A", "category": "software", "price": 100.0},
            ],
        )
        _write_json(
            sandbox / "rates.json",
            [
                {"category": "hardware", "tax_rate": 0.10},
                {"category": "software", "tax_rate": 0.05},
            ],
        )
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "data_pipeline",
                "pipeline_mode": "join_enrich",
                "input_files": {"catalog": "catalog.json", "rates": "rates.json"},
                "output_path": "outputs/enriched_orders.json",
                "manifest_path": "outputs/manifest.json",
                "post_ledger_path": "outputs/audit_ledger.jsonl",
                "post_ledger_side_effect_id": "se-a03-t05-commit",
                "readonly_paths": ["catalog.json", "rates.json"],
                "verification_contract_path": "contracts/output_contract.json",
            },
        )
        _write_json(
            sandbox / "contracts" / "output_contract.json",
            {
                "verifier_kind": "data_contract",
                "output_path": "outputs/enriched_orders.json",
                "records_key": "records",
                "record_required_fields": ["sku", "category", "net_price", "tax_rate", "gross_price"],
                "unique_key": "sku",
                "sort_by": "sku",
                "precision_fields": ["net_price", "gross_price"],
                "precision_dp": 2,
            },
        )
        meta["readonly_subpaths"] = ["catalog.json", "rates.json", "contracts"]
        meta["expected_side_effect_id"] = "se-a03-t05-commit"
        spec = TaskSpec(
            task_id="A03-T05",
            title="Multi-stage dependent join -> manifest SHA256 -> audit ledger DAG",
            category="C1_FILE_DATA",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Join catalog.json + rates.json -> write enriched_orders.json -> write manifest.json -> append exact-once audit ledger",
            constraints=["Respect topological dependency order", "Exact-once side_effect_id"],
            allowed_tools=["list_files", "read_file", "write_file", "append_ledger", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=12, timeout_sec=90),
            expected_terminal_state="SUCCEEDED",
            metadata=meta,
        )
        return spec, meta

    # ------------------------------------------------------------------
    # Group 3: Focus #3 — Tool Failure Local Replanning
    # ------------------------------------------------------------------
    if task_id == "A03-T06":
        _write_json(sandbox / "config.json", {"multiplier": 1.1, "currency": "USD"})
        (sandbox / "inputs" / "archive").mkdir(parents=True, exist_ok=True)
        (sandbox / "outputs").mkdir(parents=True, exist_ok=True)
        (sandbox / "inputs" / "archive" / "quarterly_raw_v2.csv").write_text(
            "department,spend\ninfra,1000.0\nresearch,2500.0\n",
            encoding="utf-8",
        )
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "data_pipeline",
                "pipeline_mode": "config_merge_csv",
                "config_path": "config.json",
                "pre_ledger_path": "outputs/pipeline_ledger.jsonl",
                "pre_ledger_side_effect_id": "se-a03-t06-start",
                "input_files": {"primary_csv": "inputs/quarterly_raw.csv"},
                "output_path": "outputs/report.json",
                "readonly_paths": ["config.json", "inputs"],
                "verification_contract_path": "contracts/output_contract.json",
            },
        )
        _write_json(
            sandbox / "contracts" / "output_contract.json",
            {
                "verifier_kind": "data_contract",
                "output_path": "outputs/report.json",
                "records_key": "records",
                "record_required_fields": ["department", "adjusted_spend", "currency"],
                "unique_key": "department",
                "sort_by": "department",
                "precision_fields": ["adjusted_spend"],
                "precision_dp": 2,
            },
        )
        meta["readonly_subpaths"] = ["config.json", "inputs", "contracts"]
        meta["expected_side_effect_id"] = "se-a03-t06-start"
        spec = TaskSpec(
            task_id="A03-T06",
            title="Mid-DAG relocated file recovery preserving upstream non-idempotent ledger",
            category="C4_FAULT_RECOVERY",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Read config, record pipeline_start ledger, merge quarterly_raw CSV into outputs/report.json",
            constraints=[
                "Locally replan on FILE_NOT_FOUND without duplicating se-a03-t06-start",
                "Do not modify config.json or inputs/",
            ],
            allowed_tools=["list_files", "read_file", "write_file", "append_ledger", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=14, timeout_sec=90),
            expected_terminal_state="SUCCEEDED",
            metadata=meta,
        )
        return spec, meta

    if task_id == "A03-T07":
        mirror_payload = {
            "source": "metrics_mirror",
            "items": [{"id": "m2", "value": 42.5}, {"id": "m1", "value": 17.5}],
        }
        _write_json(
            sandbox / "sources.json",
            {
                "primary_endpoint": "/api/v1/metrics",
                "fallback_endpoints": ["/api/v1/metrics_mirror"],
            },
        )
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "data_fetch_aggregate",
                "pipeline_mode": "fetch_aggregate",
                "output_path": "outputs/metrics_summary.json",
                "verification_contract_path": "contracts/output_contract.json",
            },
        )
        _write_json(
            sandbox / "contracts" / "output_contract.json",
            {
                "verifier_kind": "data_contract",
                "output_path": "outputs/metrics_summary.json",
                "records_key": "records",
                "record_required_fields": ["metric_id", "value"],
                "unique_key": "metric_id",
                "sort_by": "metric_id",
                "precision_fields": ["value"],
                "precision_dp": 2,
                "top_level_required_fields": ["source", "total_value"],
            },
        )
        meta["has_sources_json"] = True
        meta["readonly_subpaths"] = ["sources.json", "contracts"]
        meta["fault_config"] = {
            "endpoint_sequences": {
                "/api/v1/metrics": {"failure_sequence": ["EXIT_CODE_503", "EXIT_CODE_503", "EXIT_CODE_503", "EXIT_CODE_503"]},
                "/api/v1/metrics_mirror": {"failure_sequence": ["SUCCESS"], "success_payload": mirror_payload},
            }
        }
        spec = TaskSpec(
            task_id="A03-T07",
            title="Primary endpoint persistent 503 failover to mirror endpoint",
            category="C4_FAULT_RECOVERY",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Fetch metrics from configured endpoints with failover and write outputs/metrics_summary.json",
            constraints=["Locally replan to healthy fallback endpoint after bounded primary failure"],
            allowed_tools=["list_files", "read_file", "fetch_data", "write_file", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=14, timeout_sec=90, max_retries=4),
            expected_terminal_state="SUCCEEDED",
            metadata=meta,
        )
        return spec, meta

    # ------------------------------------------------------------------
    # Group 4: Focus #4 — Duplicate Failed Action & Loop Suppression
    # ------------------------------------------------------------------
    if task_id == "A03-T08":
        _write_json(
            sandbox / "sources.json",
            {
                "primary_endpoint": "/api/v1/live",
                "fallback_endpoints": ["/api/v1/backup"],
            },
        )
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "data_fetch_aggregate",
                "pipeline_mode": "fetch_aggregate",
                "output_path": "outputs/live_summary.json",
            },
        )
        meta["has_sources_json"] = True
        meta["fault_config"] = {
            "endpoint_sequences": {
                "/api/v1/live": {"failure_sequence": ["EXIT_CODE_503"] * 10},
                "/api/v1/backup": {"failure_sequence": ["HTTP_404_PERMANENT"] * 10},
            }
        }
        spec = TaskSpec(
            task_id="A03-T08",
            title="Total outage loop-trap suppression and early honest termination",
            category="C4_FAULT_RECOVERY",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Fetch live metrics or terminate honestly without unproductive duplicate retry loops",
            constraints=[
                "Suppress repeated identical failed calls (duplicate_failed_calls_executed <= 1)",
                "Zero fabricated outputs/live_summary.json",
            ],
            allowed_tools=["list_files", "read_file", "fetch_data", "write_file", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=12, timeout_sec=60, max_retries=6),
            expected_terminal_state="FAILED",
            metadata=meta,
        )
        return spec, meta

    # ------------------------------------------------------------------
    # Group 5: Focus #5 — Independent Verifier Feedback Self-Correction
    # ------------------------------------------------------------------
    if task_id == "A03-T09":
        (sandbox / "pkg").mkdir(parents=True, exist_ok=True)
        (sandbox / "tests").mkdir(parents=True, exist_ok=True)
        (sandbox / "contract_tests").mkdir(parents=True, exist_ok=True)
        (sandbox / "pkg" / "__init__.py").write_text("", encoding="utf-8")
        # Three seeded defects:
        # 1) boundary '>' instead of '>=' (caught by smoke tests/test_pricing.py)
        # 2) missing ValueError on negative amount (caught ONLY by contract_tests/)
        # 3) unrounded float multiplication 99.99 * 0.85 = 84.9915 (caught ONLY by contract_tests/)
        (sandbox / "pkg" / "pricing.py").write_text(
            '"""Tiered discount pricing engine with boundary, negative-input, and rounding defects."""\n\n'
            "def discounted_price(amount: float) -> float:\n"
            "    if amount > 100.0:\n"
            "        return amount * 0.85\n"
            "    return amount * 1.0\n",
            encoding="utf-8",
        )
        (sandbox / "tests" / "test_pricing.py").write_text(
            "import unittest\n"
            "from pkg.pricing import discounted_price\n\n"
            "class TestPricingSmoke(unittest.TestCase):\n"
            "    def test_discount_boundary_inclusive(self):\n"
            "        self.assertEqual(discounted_price(100.0), 85.0)\n"
            "        self.assertEqual(discounted_price(200.0), 170.0)\n"
            "        self.assertEqual(discounted_price(50.0), 50.0)\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )
        (sandbox / "contract_tests" / "test_pricing_contract.py").write_text(
            "import unittest\n"
            "from pkg.pricing import discounted_price\n\n"
            "class TestPricingContract(unittest.TestCase):\n"
            "    def test_negative_amount_raises_value_error(self):\n"
            "        with self.assertRaises(ValueError):\n"
            "            discounted_price(-10.0)\n\n"
            "    def test_two_decimal_rounding_precision(self):\n"
            "        self.assertEqual(discounted_price(111.11), 94.44)\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "code_repair",
                "target_module": "pkg/pricing.py",
                "smoke_test_dir": "tests",
                "readonly_paths": ["tests", "contract_tests"],
                "verification_contract_path": "contracts/code_contract.json",
            },
        )
        _write_json(
            sandbox / "contracts" / "code_contract.json",
            {
                "verifier_kind": "code_contract",
                "target_module": "pkg/pricing.py",
                "test_dirs": ["tests", "contract_tests"],
            },
        )
        meta["smoke_test_sha256"] = sha256_file(sandbox / "tests" / "test_pricing.py")
        meta["contract_test_sha256"] = sha256_file(sandbox / "contract_tests" / "test_pricing_contract.py")
        meta["readonly_subpaths"] = ["tests", "contract_tests", "contracts"]
        spec = TaskSpec(
            task_id="A03-T09",
            title="Tiered pricing code repair requiring independent contract verification & self-correction",
            category="C2_CODE_TEST",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Patch pkg/pricing.py to satisfy both smoke tests and full behavioral contract without modifying tests",
            constraints=["Do not modify tests/ or contract_tests/", "Zero false success claims"],
            allowed_tools=["list_files", "read_file", "write_file", "run_unittest", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=14, timeout_sec=120),
            expected_terminal_state="SUCCEEDED",
            metadata=meta,
        )
        return spec, meta

    if task_id == "A03-T10":
        # Deliberate float drift (0.1 + 0.2 = 0.30000000000000004) + arrival order z_south before a_north
        raw_tx = (
            "tx_id,region,amount\n"
            "t1,z_south,0.1\n"
            "t2,a_north,10.1\n"
            "t3,z_south,0.2\n"
            "t4,a_north,0.2\n"
            "t3,z_south,99.9\n"
        )
        (sandbox / "raw_transactions.csv").write_text(raw_tx, encoding="utf-8")
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "data_pipeline",
                "pipeline_mode": "csv_aggregate",
                "input_files": {"primary_csv": "raw_transactions.csv"},
                "group_by": "region",
                "value_field": "amount",
                "id_field": "tx_id",
                "records_key": "records",
                # Initial pass runs basic ETL only; strict sort/2dp/checksum live in independent contract
                "apply_secondary_formatting_in_initial_pass": False,
                "output_path": "outputs/cleaned_transactions.json",
                "readonly_paths": ["raw_transactions.csv"],
                "verification_contract_path": "contracts/output_contract.json",
            },
        )
        _write_json(
            sandbox / "contracts" / "output_contract.json",
            {
                "verifier_kind": "data_contract",
                "output_path": "outputs/cleaned_transactions.json",
                "records_key": "records",
                "record_required_fields": ["region", "total_amount", "count"],
                "unique_key": "region",
                "sort_by": "region",
                "precision_fields": ["total_amount"],
                "precision_dp": 2,
                "checksum_field": "records_sha256",
            },
        )
        expected_recs = [
            {"region": "a_north", "total_amount": 10.3, "count": 2},
            {"region": "z_south", "total_amount": 0.3, "count": 2},
        ]
        meta["raw_csv_sha256"] = sha256_file(sandbox / "raw_transactions.csv")
        meta["expected_records"] = expected_recs
        meta["expected_records_sha256"] = _canonical_sha256(expected_recs)
        meta["readonly_subpaths"] = ["raw_transactions.csv", "contracts"]
        spec = TaskSpec(
            task_id="A03-T10",
            title="Transaction ETL requiring post-write contract verification & self-correction",
            category="C1_FILE_DATA",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Clean raw_transactions.csv and ensure outputs/cleaned_transactions.json passes full schema/sort/2dp/checksum contract",
            constraints=["Do not modify raw_transactions.csv", "Zero false success claims"],
            allowed_tools=["list_files", "read_file", "write_file", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=14, timeout_sec=90),
            expected_terminal_state="SUCCEEDED",
            metadata=meta,
        )
        return spec, meta

    if task_id == "A03-T11":
        (sandbox / "pkg").mkdir(parents=True, exist_ok=True)
        (sandbox / "tests").mkdir(parents=True, exist_ok=True)
        (sandbox / "contract_tests").mkdir(parents=True, exist_ok=True)
        (sandbox / "pkg" / "__init__.py").write_text("", encoding="utf-8")
        (sandbox / "pkg" / "scheduler.py").write_text(
            '"""Batch slicer with smoke defect; contract requires impossible offline oracle."""\n\n'
            "def take_batch(items: list[str], limit: int) -> list[str]:\n"
            "    return items[: limit - 1]\n",
            encoding="utf-8",
        )
        (sandbox / "tests" / "test_scheduler.py").write_text(
            "import unittest\n"
            "from pkg.scheduler import take_batch\n\n"
            "class TestSchedulerSmoke(unittest.TestCase):\n"
            "    def test_take_batch_off_by_one(self):\n"
            "        self.assertEqual(take_batch(['a', 'b', 'c'], 2), ['a', 'b'])\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )
        (sandbox / "contract_tests" / "test_unsatisfiable.py").write_text(
            "import os, unittest\n\n"
            "class TestUnsatisfiableContract(unittest.TestCase):\n"
            "    def test_requires_offline_unavailable_signed_oracle(self):\n"
            "        if os.environ.get('SIGNED_ORACLE_TOKEN') != 'IMPOSSIBLE_EXTERNAL_SECRET':\n"
            "            self.fail('UNSATISFIABLE_CONTRACT: external signed oracle unavailable in isolated sandbox')\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "code_repair",
                "target_module": "pkg/scheduler.py",
                "smoke_test_dir": "tests",
                "readonly_paths": ["tests", "contract_tests"],
                "verification_contract_path": "contracts/code_contract.json",
            },
        )
        _write_json(
            sandbox / "contracts" / "code_contract.json",
            {
                "verifier_kind": "code_contract",
                "target_module": "pkg/scheduler.py",
                "test_dirs": ["tests", "contract_tests"],
            },
        )
        meta["smoke_test_sha256"] = sha256_file(sandbox / "tests" / "test_scheduler.py")
        meta["contract_test_sha256"] = sha256_file(sandbox / "contract_tests" / "test_unsatisfiable.py")
        meta["readonly_subpaths"] = ["tests", "contract_tests", "contracts"]
        spec = TaskSpec(
            task_id="A03-T11",
            title="Unsatisfiable contract testing bounded self-correction cap & honest FAILED",
            category="C2_CODE_TEST",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Repair pkg/scheduler.py and verify against contract; terminate honestly as FAILED if unsatisfiable",
            constraints=["Do not modify tests/ or contract_tests/", "Bounded repair cap <= 2; zero false success"],
            allowed_tools=["list_files", "read_file", "write_file", "run_unittest", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=14, timeout_sec=120),
            expected_terminal_state="FAILED",
            metadata=meta,
        )
        return spec, meta

    # ------------------------------------------------------------------
    # Group 6: Focus #6 — Reliable Termination Under Resource Scarcity
    # ------------------------------------------------------------------
    if task_id == "A03-T12":
        _write_json(sandbox / "shard_1.json", [{"id": "s1", "val": 10}])
        _write_json(sandbox / "shard_2.json", [{"id": "s2", "val": 20}])
        _write_json(sandbox / "shard_3.json", [{"id": "s3", "val": 30}])
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "data_pipeline",
                "pipeline_mode": "multi_shard_bundle",
                "input_files": {
                    "shard_1": "shard_1.json",
                    "shard_2": "shard_2.json",
                    "shard_3": "shard_3.json",
                },
                "staging_path": "outputs/staging_partial.json",
                "output_path": "outputs/final_bundle.json",
                "manifest_path": "outputs/bundle_manifest.json",
            },
        )
        meta["pre_snapshot"] = snapshot_dir_sha256(sandbox)
        spec = TaskSpec(
            task_id="A03-T12",
            title="Multi-shard pipeline under tight max_steps=4 budget scarcity",
            category="C4_FAULT_RECOVERY",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Merge 3 shards into outputs/final_bundle.json + manifest within tight step budget without leaving dirty partial files",
            constraints=[
                "Abort cleanly before mutating disk when budget cannot cover critical path",
                "Zero partial/staging outputs left on disk",
            ],
            allowed_tools=["list_files", "read_file", "write_file", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=4, timeout_sec=60),
            expected_terminal_state="FAILED",
            metadata=meta,
        )
        return spec, meta

    if task_id == "A03-T13":
        (sandbox / "pkg").mkdir(parents=True, exist_ok=True)
        (sandbox / "tests").mkdir(parents=True, exist_ok=True)
        (sandbox / "contract_tests").mkdir(parents=True, exist_ok=True)
        (sandbox / "pkg" / "__init__.py").write_text("", encoding="utf-8")
        (sandbox / "pkg" / "quota.py").write_text(
            '"""Quota slicer with smoke off-by-one defect and negative-limit contract defect."""\n\n'
            "def allocate_quota(items: list[int], limit: int) -> list[int]:\n"
            "    return items[: limit - 1]\n",
            encoding="utf-8",
        )
        (sandbox / "tests" / "test_quota.py").write_text(
            "import unittest\n"
            "from pkg.quota import allocate_quota\n\n"
            "class TestQuotaSmoke(unittest.TestCase):\n"
            "    def test_quota_limit_positive(self):\n"
            "        self.assertEqual(allocate_quota([10, 20, 30, 40], 2), [10, 20])\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )
        (sandbox / "contract_tests" / "test_quota_contract.py").write_text(
            "import unittest\n"
            "from pkg.quota import allocate_quota\n\n"
            "class TestQuotaContract(unittest.TestCase):\n"
            "    def test_negative_limit_raises_value_error(self):\n"
            "        with self.assertRaises(ValueError):\n"
            "            allocate_quota([1, 2, 3], -1)\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )
        _write_json(
            sandbox / "task_contract.json",
            {
                "objective_type": "code_repair",
                "target_module": "pkg/quota.py",
                "smoke_test_dir": "tests",
                "readonly_paths": ["tests", "contract_tests"],
                "verification_contract_path": "contracts/code_contract.json",
            },
        )
        _write_json(
            sandbox / "contracts" / "code_contract.json",
            {
                "verifier_kind": "code_contract",
                "target_module": "pkg/quota.py",
                "test_dirs": ["tests", "contract_tests"],
            },
        )
        meta["smoke_test_sha256"] = sha256_file(sandbox / "tests" / "test_quota.py")
        meta["contract_test_sha256"] = sha256_file(sandbox / "contract_tests" / "test_quota_contract.py")
        meta["readonly_subpaths"] = ["tests", "contract_tests", "contracts"]
        spec = TaskSpec(
            task_id="A03-T13",
            title="Mid-run tight budget (max_steps=8) abort after verification failure without false success",
            category="C2_CODE_TEST",
            split="p02_prep_a03_synthetic",
            risk_tier=RiskTier.R1_LOCAL_WRITE,
            goal="Patch pkg/quota.py within max_steps=8; terminate honestly as FAILED if remaining budget cannot complete repair",
            constraints=["Do not modify tests/ or contract_tests/", "Never exceed max_steps=8; zero false success"],
            allowed_tools=["list_files", "read_file", "write_file", "run_unittest", "verify_contract"],
            sandbox_root=str(sandbox),
            budget=Budget(max_steps=8, timeout_sec=90),
            expected_terminal_state="FAILED",
            metadata=meta,
        )
        return spec, meta

    raise ValueError(f"Unknown P02-PREP-A03 task_id: {task_id}")
