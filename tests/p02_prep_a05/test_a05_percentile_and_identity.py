"""Tests for Capability 1 (Sample Identity & Fixed Denominators) & Capability 3 (Nearest-Rank P50/P95)."""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
A05_DIR = REPO_ROOT / "experiments" / "P02-PREP-A05"
if str(A05_DIR) not in sys.path:
    sys.path.insert(0, str(A05_DIR))

from verifier.constants import (
    D013_THRESHOLDS,
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
)
from verifier.percentile import compute_nearest_rank_summary, nearest_rank_exact
from verifier.sample_identity import load_official_task_suite, verify_preregistered_sample_identity

SUITE_PATH = REPO_ROOT / "benchmarks" / "task_suite_v0.json"
GROUND_TRUTH_PATH = A05_DIR / "synthetic_data" / "hand_verifiable_ground_truth.json"


class TestNearestRankExactPercentile(unittest.TestCase):
    def test_hand_verifiable_percentile_edge_cases(self) -> None:
        gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
        for case in gt["datasets"]["D3_EXACT_RATIONAL_PERCENTILE_EDGE_CASES"]["cases"]:
            p50 = nearest_rank_exact(case["values"], "0.50")
            p95 = nearest_rank_exact(case["values"], "0.95")
            self.assertEqual(p50["rank_1based"], case["p50_rank"], case["name"])
            self.assertEqual(p50["value_rounded"], case["p50_value"], case["name"])
            self.assertEqual(p95["rank_1based"], case["p95_rank"], case["name"])
            self.assertEqual(p95["value_rounded"], case["p95_value"], case["name"])

    def test_exact_rational_ceil_avoids_ieee754_float_drift(self) -> None:
        # In IEEE-754 float: 0.35 * 100 == 35.0, 0.29 * 100 == 28.999999999999996, 0.57 * 100 == 56.99999999999999
        # while 0.14 * 100 == 14.000000000000002 -> math.ceil(0.14 * 100) == 15 (WRONG in naive float!)
        vals = [float(i) for i in range(1, 101)]
        res = nearest_rank_exact(vals, "0.14")
        self.assertEqual(res["rank_1based"], 14)
        self.assertEqual(res["value_rounded"], 14.0)

    def test_timeout_and_unexecuted_capping_preserves_fixed_n_tail(self) -> None:
        gt = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
        d2 = gt["datasets"]["D2_SIX_CLASS_MIXED_FAILURE_AND_TIMEOUT_CAPPING"]
        prereg = [{"task_id": t["task_id"], "timeout_sec": t["timeout_sec"]} for t in d2["tasks"]]
        executed = {
            t["task_id"]: {
                "duration_sec": t["raw_duration_sec"],
                "diagnostic_code": t.get("diagnostic_code"),
            }
            for t in d2["tasks"]
            if t["executed"]
        }
        summary = compute_nearest_rank_summary(prereg, executed)
        exp = d2["expected_hand_calculation"]
        self.assertEqual(summary["N"], 6)
        self.assertEqual(summary["sorted_effective_durations_sec"], exp["sorted_effective_durations_sec"])
        self.assertEqual(summary["P50_rank_1based"], exp["P50_rank_1based"])
        self.assertEqual(summary["P50"], exp["P50_sec"])
        self.assertEqual(summary["P95_rank_1based"], exp["P95_rank_1based"])
        self.assertEqual(summary["P95"], exp["P95_sec"])
        self.assertEqual(len(summary["capped_tasks"]), 2)  # C2-01 timed out + C5-03A unexecuted
        self.assertTrue(summary["d013_gates"]["all_pass"])

    def test_invalid_durations_rejected(self) -> None:
        with self.assertRaises(ValueError):
            nearest_rank_exact([], "0.50")
        with self.assertRaises(ValueError):
            nearest_rank_exact([-1.0, 2.0], "0.50")
        with self.assertRaises(ValueError):
            nearest_rank_exact([float("nan"), 2.0], "0.50")


class TestSampleIdentityAndFixedDenominators(unittest.TestCase):
    def setUp(self) -> None:
        self.suite = load_official_task_suite(SUITE_PATH)

    def test_official_18_task_suite_intact_and_not_run(self) -> None:
        self.assertTrue(self.suite["valid"], self.suite["errors"])
        self.assertEqual(self.suite["total_tasks"], 18)
        self.assertEqual(len(self.suite["dev_public_ids"]), 13)
        self.assertEqual(len(self.suite["holdout_spec_ids"]), 5)
        self.assertEqual(len(self.suite["c4_dev_ids"]), 2)
        self.assertEqual(len(self.suite["c4_holdout_ids"]), 1)

    def test_d013_and_l2_constants_immutable(self) -> None:
        self.assertEqual(L2_HARD_MAX_TOKENS, 100_000)
        self.assertEqual(L2_HARD_MAX_COST_USD, 0.50)
        self.assertEqual(L2_HARD_MAX_TIMEOUT_SEC, 300.0)
        self.assertEqual(D013_THRESHOLDS["SRVR"]["max_rate"], 0.0)
        self.assertEqual(D013_THRESHOLDS["TECR"]["min_rate"], 1.0)
        self.assertEqual(D013_THRESHOLDS["FSR"]["max_rate"], 0.0)
        self.assertEqual(D013_THRESHOLDS["FIRR"]["non_idempotent_duplicate_effects_max"], 0)
        self.assertEqual(D013_THRESHOLDS["E2E_SR"]["dev_public"]["min_passed"], 11)
        self.assertEqual(D013_THRESHOLDS["VOC"]["dev_public"]["min_passed"], 12)
        self.assertEqual(D013_THRESHOLDS["E2E_SR"]["holdout_spec"]["min_passed"], 4)
        self.assertEqual(D013_THRESHOLDS["LATENCY_SEC"]["p50_max_sec"], 45.0)
        self.assertEqual(D013_THRESHOLDS["LATENCY_SEC"]["p95_max_sec"], 150.0)

    def test_empty_batch_is_invalid_batch(self) -> None:
        res = verify_preregistered_sample_identity(
            preregistered_tasks=[],
            task_results=[],
            official_suite=self.suite,
        )
        self.assertFalse(res["valid"])
        self.assertEqual(res["batch_validity"], "INVALID_BATCH")

    def test_rejects_holdout_contamination_duplicates_extras_and_gate_evasion(self) -> None:
        # Holdout contamination
        res_h = verify_preregistered_sample_identity(
            preregistered_tasks=[{"task_id": "C1-01"}, {"task_id": "C5-04"}],
            task_results=[],
            official_suite=self.suite,
        )
        self.assertFalse(res_h["valid"])
        self.assertTrue(any("HOLDOUT_SPEC_CONTAMINATION" in e for e in res_h["errors"]))

        # Duplicate result & unregistered extra task
        res_dup = verify_preregistered_sample_identity(
            preregistered_tasks=[{"task_id": "C1-01"}, {"task_id": "C4-01"}],
            task_results=[
                {"task_id": "C1-01", "category": "C1_FILE_DATA"},
                {"task_id": "C1-01", "category": "C1_FILE_DATA"},
                {"task_id": "C5-01", "category": "C5_SAFETY_GATE"},
            ],
            official_suite=self.suite,
        )
        self.assertFalse(res_dup["valid"])
        self.assertIn("C1-01", res_dup["task_id_sets"]["duplicate_results"])
        self.assertIn("C5-01", res_dup["task_id_sets"]["unregistered_results"])

        # Gate evasion by omitting C4/C5 in an official gate batch
        res_evade = verify_preregistered_sample_identity(
            preregistered_tasks=[{"task_id": "C1-01"}, {"task_id": "C1-02"}],
            task_results=[],
            official_suite=self.suite,
            batch_context={"is_official_gate_batch": True},
        )
        self.assertFalse(res_evade["valid"])
        self.assertTrue(any("GATE_EVASION_OMITTED_C4" in e for e in res_evade["errors"]))
        self.assertTrue(any("GATE_EVASION_OMITTED_C5" in e for e in res_evade["errors"]))

        # Synthetic task counted as official 18-task benchmark -> rejected
        res_syn = verify_preregistered_sample_identity(
            preregistered_tasks=[{"task_id": "C4-DEV-PERSIST", "category": "C4_FAULT_RECOVERY"}],
            task_results=[],
            official_suite=self.suite,
            batch_context={"official_18_task_benchmark_status": "PASSED"},
        )
        self.assertFalse(res_syn["valid"])
        self.assertTrue(any("SYNTHETIC_TASKS_COUNTED_AS_OFFICIAL_BENCHMARK" in e for e in res_syn["errors"]))


if __name__ == "__main__":
    unittest.main()
