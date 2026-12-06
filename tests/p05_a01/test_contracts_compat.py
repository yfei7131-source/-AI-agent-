"""T01 & CF-01/CF-02 public contract compatibility tests against R4 experiments/P02-01/runner/contracts.py."""

from __future__ import annotations

import dataclasses
import enum
import importlib.util
import os
import pathlib
import subprocess
import sys
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import omega_agent
import omega_agent.contracts as p05_contracts


def _load_r4_contracts():
    r4_path = REPO_ROOT / "experiments" / "P02-01" / "runner" / "contracts.py"
    spec = importlib.util.spec_from_file_location("r4_authoritative_contracts", str(r4_path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["r4_authoritative_contracts"] = mod
    spec.loader.exec_module(mod)
    return mod


class TestPublicTypesCompatibility(unittest.TestCase):
    def test_ten_canonical_types_match_r4_contracts_and_tool_outcome_has_exact_10_fields(self) -> None:
        r4 = _load_r4_contracts()

        for enum_name in ("RuntimeState", "RiskTier", "VerifierVerdict"):
            r4_enum = getattr(r4, enum_name)
            p5_enum = getattr(p05_contracts, enum_name)
            self.assertTrue(issubclass(p5_enum, enum.Enum))
            self.assertEqual(
                [(m.name, m.value) for m in p5_enum],
                [(m.name, m.value) for m in r4_enum],
            )
        self.assertNotIn("PATH_DEPENDENT", [m.value for m in p05_contracts.RuntimeState])

        # Exact 10 fields and 5 statuses for ToolOutcome (NOT the historical 11-field doc typo)
        to_fields = [f.name for f in dataclasses.fields(p05_contracts.ToolOutcome)]
        self.assertEqual(len(to_fields), 10)
        self.assertEqual(to_fields, [f.name for f in dataclasses.fields(r4.ToolOutcome)])
        self.assertEqual(
            p05_contracts.TOOL_OUTCOME_STATUSES,
            frozenset({"OK", "ERROR", "DENIED", "APPROVAL_REQUIRED", "SKIPPED_IDEMPOTENT"}),
        )

        for dc_name in ("Budget", "TaskSpec", "ToolCall", "ToolOutcome", "VerificationReport", "TaskExecutionResult"):
            r4_dc = getattr(r4, dc_name)
            p5_dc = getattr(p05_contracts, dc_name)
            self.assertTrue(dataclasses.is_dataclass(p5_dc))
            r4_fields = dataclasses.fields(r4_dc)
            p5_fields = dataclasses.fields(p5_dc)
            self.assertEqual([f.name for f in p5_fields], [f.name for f in r4_fields], dc_name)
            for fr, fp in zip(r4_fields, p5_fields):
                self.assertEqual(fr.default, fp.default, f"{dc_name}.{fr.name}")
                self.assertEqual(
                    fr.default_factory is dataclasses.MISSING,
                    fp.default_factory is dataclasses.MISSING,
                    f"{dc_name}.{fr.name}",
                )

        # ModelDecision keeps exact 12 R4 fields in order + 2 approved trailing optional None fields
        r4_md = dataclasses.fields(r4.ModelDecision)
        p5_md = dataclasses.fields(p05_contracts.ModelDecision)
        self.assertEqual([f.name for f in p5_md[: len(r4_md)]], [f.name for f in r4_md])
        self.assertEqual([f.name for f in p5_md[len(r4_md) :]], ["plan_revision_id", "evidence_request"])
        for f in p5_md[len(r4_md) :]:
            self.assertIsNone(f.default)

    def test_budget_is_frozen_and_l2_constants_match_d013(self) -> None:
        b = p05_contracts.Budget()
        self.assertEqual(b.max_tokens, 100_000)
        self.assertEqual(b.max_cost_usd, 0.50)
        self.assertEqual(p05_contracts.L2_HARD_MAX_TIMEOUT_SEC, 300)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            b.max_tokens = 200_000  # type: ignore[misc]

    def test_effective_hard_cap_bytes_formula(self) -> None:
        self.assertEqual(p05_contracts.compute_effective_hard_cap_bytes(), 32_000)
        self.assertEqual(p05_contracts.compute_effective_hard_cap_bytes(32_000), 32_000)
        self.assertEqual(p05_contracts.compute_effective_hard_cap_bytes(24_000), 24_000)
        self.assertEqual(p05_contracts.compute_effective_hard_cap_bytes(64_000), 32_768)
        for bad in (0, -1, True, "32000"):
            with self.assertRaises(ValueError):
                p05_contracts.compute_effective_hard_cap_bytes(bad)  # type: ignore[arg-type]

    def test_package_root_does_not_eagerly_import_runtime(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC_DIR)
        cp = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys, omega_agent; "
                "assert 'omega_agent.runtime' not in sys.modules; "
                "assert omega_agent.RuntimeState.RECEIVED.value == 'RECEIVED'; "
                "print('CLEAN_ROOT_IMPORT')",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("CLEAN_ROOT_IMPORT", cp.stdout)
        self.assertIs(omega_agent.ToolOutcome, p05_contracts.ToolOutcome)


if __name__ == "__main__":
    unittest.main()
