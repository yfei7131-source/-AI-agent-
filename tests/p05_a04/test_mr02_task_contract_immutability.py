"""P05-IC03-MR02-A04 (UC03-REQ-02): Deep immutability & serialization tests for TaskContract.

Verifies:
  1. Valid TaskContract construction (default, explicit, from_task_spec, from_dict, replace, copy/deepcopy, pickle).
  2. Deep immutability of budget_limits (top-level & nested mappings/sequences) and constraints/allowed_tools.
  3. Input and output alias isolation (mutating caller inputs or to_dict()/copy() outputs never mutates contract).
  4. Full nested JSON value integrity and ordinary dict/list JSON round-trip compatibility.
  5. Exact canonical SHA-256 parity with historical pre-MR02 TaskContract projections.
  6. Fail-closed rejection of unsupported types, non-str keys, non-finite floats, and cyclic inputs (zero silent coercion).
  7. Distinct hash identity between full TaskSpec and TaskContract projection (dual-hash boundary).
"""

from __future__ import annotations

from collections.abc import Mapping
import copy
from dataclasses import FrozenInstanceError, asdict, replace
from decimal import Decimal
import json
import pathlib
import pickle
import tempfile
import unittest

from omega_agent.context.manager import ContextManager
from omega_agent.context.models import TaskContract
from omega_agent.contracts import (
    Budget,
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    RiskTier,
    TaskSpec,
)
from omega_agent.storage.redaction import canonical_json, canonical_sha256

try:
    from omega_agent.verification.budget_observer import (
        _extract_contract_effective_budget,
        _snapshot_task_contract,
    )

    HAS_A05_BUDGET_OBSERVER = True
except ImportError:
    HAS_A05_BUDGET_OBSERVER = False


class _MutableStrSubclass(str):
    pass


class _MutableIntSubclass(int):
    pass


class TestMR02TaskContractImmutability(unittest.TestCase):
    """Cross-OS tests (run identically on both WSL2 Linux and native Windows)."""

    def _make_sample_spec(self, task_id: str = "MR02_T01") -> TaskSpec:
        return TaskSpec(
            task_id=task_id,
            title="MR02 TaskContract Deep Immutability",
            category="C1_FILE_DATA",
            split="dev_public",
            risk_tier=RiskTier.R0_READONLY,
            goal="Verify deeply immutable TaskContract budget projection",
            constraints=["NO_SECRET_LEAK", "READ_ONLY"],
            allowed_tools=["read_file", "list_files"],
            sandbox_root="/tmp/mr02_sandbox",
            sandbox_mount_mode="READ_ONLY",
            budget=Budget(
                max_steps=8,
                timeout_sec=90,
                max_tokens=50_000,
                max_cost_usd=0.25,
                max_retries=2,
            ),
        )

    def test_valid_construction_readonly_mapping_ops_copy_pickle_and_hash(self) -> None:
        """Default, from_task_spec, from_dict, replace, copy/deepcopy, pickle, and read-only ops all work."""
        c_default = TaskContract(
            task_id="MR02_DEF",
            title="Default",
            goal="Goal",
            risk_tier="R0_READONLY",
            sandbox_mount_mode="READ_ONLY",
            constraints=("C1",),
            allowed_tools=("read_file",),
        )
        self.assertIsInstance(c_default.budget_limits, Mapping)
        self.assertEqual(c_default.budget_limits["max_steps"], 12)
        self.assertEqual(c_default.budget_limits.get("timeout_sec"), 120)
        self.assertEqual(c_default.budget_limits.get("missing", "fallback"), "fallback")
        self.assertIn("l2_max_tokens", c_default.budget_limits)
        self.assertEqual(len(c_default.budget_limits), 6)
        self.assertEqual(
            set(c_default.budget_limits.keys()),
            {"max_steps", "timeout_sec", "max_retries", "l2_max_tokens", "l2_max_cost_usd", "l2_max_timeout_sec"},
        )
        self.assertEqual(
            c_default.budget_limits,
            {
                "max_steps": 12,
                "timeout_sec": 120,
                "max_retries": 3,
                "l2_max_tokens": L2_HARD_MAX_TOKENS,
                "l2_max_cost_usd": L2_HARD_MAX_COST_USD,
                "l2_max_timeout_sec": L2_HARD_MAX_TIMEOUT_SEC,
            },
        )
        # Union read-only operators return detached dict without mutating contract
        merged = c_default.budget_limits | {"extra": 1}
        self.assertIs(type(merged), dict)
        self.assertEqual(merged["extra"], 1)
        self.assertNotIn("extra", c_default.budget_limits)
        merged_r = {"prefix": 0} | c_default.budget_limits
        self.assertIs(type(merged_r), dict)
        self.assertEqual(merged_r["prefix"], 0)
        self.assertNotIn("prefix", c_default.budget_limits)

        # RiskTier str-Enum accepted and normalized to plain str
        c_enum = TaskContract(
            task_id="MR02_ENUM",
            title="Enum",
            goal="Goal",
            risk_tier=RiskTier.R2_APPROVAL_REQUIRED,
            sandbox_mount_mode="READ_WRITE",
            constraints=["C1"],
            allowed_tools=["read_file"],
        )
        self.assertIs(type(c_enum.risk_tier), str)
        self.assertEqual(c_enum.risk_tier, "R2_APPROVAL_REQUIRED")
        self.assertIs(type(c_enum.constraints), tuple)
        self.assertIs(type(c_enum.allowed_tools), tuple)

        # copy, deepcopy, dataclasses.replace, pickle, and hash all succeed
        self.assertEqual(copy.copy(c_default), c_default)
        self.assertEqual(copy.deepcopy(c_default), c_default)
        self.assertEqual(pickle.loads(pickle.dumps(c_default)), c_default)
        self.assertEqual(hash(c_default), hash(copy.deepcopy(c_default)))
        replaced = replace(c_default, title="Updated")
        self.assertEqual(replaced.title, "Updated")
        self.assertEqual(replaced.budget_limits, c_default.budget_limits)

    def test_budget_limits_and_nested_structures_are_deeply_immutable(self) -> None:
        """Top-level, nested mapping, nested sequence, and internal proxy mutations all fail."""
        nested_budget = {
            "max_steps": 10,
            "timeout_sec": 60,
            "nested": {
                "cap": 1024,
                "flags": [True, False, None],
            },
            "tiers": [
                {"name": "R0", "limits": {"bytes": 32000, "tags": ["ro", "safe"]}},
                [1, 2, {"deep": "value"}],
            ],
        }
        contract = TaskContract(
            task_id="MR02_IMMUT",
            title="Immutability",
            goal="Verify deep freeze",
            risk_tier="R0_READONLY",
            sandbox_mount_mode="READ_ONLY",
            constraints=["C1"],
            allowed_tools=["read_file"],
            budget_limits=nested_budget,
        )
        orig_sha = contract.contract_sha256()

        # Dataclass attribute reassignment blocked
        with self.assertRaises(FrozenInstanceError):
            contract.budget_limits = {}  # type: ignore[misc]

        # Top-level item assignment/deletion/mutator methods blocked
        with self.assertRaises(TypeError):
            contract.budget_limits["max_steps"] = 999  # type: ignore[index]
        with self.assertRaises(TypeError):
            del contract.budget_limits["max_steps"]  # type: ignore[attr-defined]
        for mut_method in ("clear", "pop", "popitem", "setdefault", "update"):
            self.assertFalse(hasattr(contract.budget_limits, mut_method))

        # Attribute assignment & underlying MappingProxyType mutation blocked
        with self.assertRaises(TypeError):
            setattr(contract.budget_limits, "_proxy", {})
        with self.assertRaises(TypeError):
            contract.budget_limits._proxy["max_steps"] = 999  # type: ignore[attr-defined]

        # Nested mapping mutation blocked
        with self.assertRaises(TypeError):
            contract.budget_limits["nested"]["cap"] = 999999
        with self.assertRaises(TypeError):
            del contract.budget_limits["nested"]["cap"]

        # Nested sequence frozen as tuple -> item assignment & append blocked
        self.assertIs(type(contract.budget_limits["nested"]["flags"]), tuple)
        with self.assertRaises(TypeError):
            contract.budget_limits["nested"]["flags"][0] = False
        self.assertFalse(hasattr(contract.budget_limits["nested"]["flags"], "append"))

        # Deeply nested dict-in-list-in-dict & list-in-list mutation blocked
        self.assertIs(type(contract.budget_limits["tiers"]), tuple)
        with self.assertRaises(TypeError):
            contract.budget_limits["tiers"][0]["limits"]["bytes"] = 1
        with self.assertRaises(TypeError):
            contract.budget_limits["tiers"][0]["limits"]["tags"][0] = "rw"
        with self.assertRaises(TypeError):
            contract.budget_limits["tiers"][1][2]["deep"] = "tampered"

        # Hash unchanged after all attempted mutations
        self.assertEqual(contract.contract_sha256(), orig_sha)

    def test_input_and_output_alias_isolation_including_shared_dag_subdict(self) -> None:
        """Mutating caller input objects or to_dict()/copy() outputs has zero effect on TaskContract."""
        shared_leaf = {"limit": 5, "modes": ["strict"]}
        input_constraints = ["C1"]
        input_tools = ["read_file"]
        input_budget = {
            "max_steps": 6,
            "timeout_sec": 45,
            "primary": shared_leaf,
            "secondary": shared_leaf,  # non-cyclic shared reference (DAG) must succeed
            "items": [{"k": [1, 2]}],
        }
        contract = TaskContract(
            task_id="MR02_ALIAS",
            title="Alias isolation",
            goal="Detach input and output",
            risk_tier="R0_READONLY",
            sandbox_mount_mode="READ_ONLY",
            constraints=input_constraints,
            allowed_tools=input_tools,
            budget_limits=input_budget,
        )
        expected_sha = contract.contract_sha256()

        # Mutate caller inputs aggressively after construction
        input_constraints.append("INJECTED")
        input_tools.append("shell_exec")
        input_budget["max_steps"] = 999
        input_budget["injected"] = True
        shared_leaf["limit"] = 999
        shared_leaf["modes"].append("bypass")
        input_budget["items"][0]["k"].append(999)
        input_budget["items"].append({"extra": 1})

        self.assertEqual(contract.constraints, ("C1",))
        self.assertEqual(contract.allowed_tools, ("read_file",))
        self.assertEqual(contract.budget_limits["max_steps"], 6)
        self.assertNotIn("injected", contract.budget_limits)
        self.assertEqual(contract.budget_limits["primary"]["limit"], 5)
        self.assertEqual(contract.budget_limits["secondary"]["modes"], ("strict",))
        self.assertEqual(contract.budget_limits["items"][0]["k"], (1, 2))
        self.assertEqual(contract.contract_sha256(), expected_sha)

        # Mutate to_dict() output aggressively
        d1 = contract.to_dict()
        d2 = contract.to_dict()
        self.assertIsNot(d1, d2)
        self.assertIsNot(d1["budget_limits"], d2["budget_limits"])
        self.assertIsNot(d1["budget_limits"]["primary"], d2["budget_limits"]["primary"])
        self.assertIsNot(d1["budget_limits"]["primary"]["modes"], d2["budget_limits"]["primary"]["modes"])
        self.assertIsNot(d1["budget_limits"]["items"][0]["k"], d2["budget_limits"]["items"][0]["k"])

        d1["constraints"].append("TAMPER")
        d1["allowed_tools"].append("TAMPER")
        d1["budget_limits"]["max_steps"] = 777
        d1["budget_limits"]["primary"]["limit"] = 777
        d1["budget_limits"]["primary"]["modes"].append("TAMPER")
        d1["budget_limits"]["items"][0]["k"].append(777)

        # Mutate budget_limits.copy() output aggressively
        bl_copy = contract.budget_limits.copy()
        self.assertIs(type(bl_copy), dict)
        bl_copy["max_steps"] = 888
        bl_copy["primary"]["limit"] = 888
        bl_copy["primary"]["modes"].append("COPY_TAMPER")

        # Internal contract and subsequent to_dict() / hash are 100% unaffected
        self.assertEqual(contract.to_dict(), d2)
        self.assertEqual(contract.contract_sha256(), expected_sha)

    def test_nested_json_serialization_and_from_dict_to_dict_roundtrip(self) -> None:
        """to_dict emits ordinary dict/list JSON structures and round-trips losslessly with from_dict."""
        raw_dict = {
            "task_id": "MR02_ROUNDTRIP",
            "title": "Roundtrip 中文",
            "goal": "Preserve JSON types & nested structures",
            "risk_tier": "R0_READONLY",
            "sandbox_mount_mode": "READ_ONLY",
            "constraints": ["C1", "C2"],
            "allowed_tools": ["read_file"],
            "budget_limits": {
                "max_steps": 12,
                "timeout_sec": 120.0,
                "enabled": True,
                "disabled": False,
                "optional": None,
                "empty_obj": {},
                "empty_arr": [],
                "unicode_note": "预算约束",
                "nested": {
                    "int_one": 1,
                    "float_one": 1.0,
                    "bool_true": True,
                    "matrix": [[0, -1, 3.5], {"k": [None, "v"]}],
                },
            },
        }
        c1 = TaskContract.from_dict(raw_dict)
        # Mutate source dict after from_dict
        raw_dict["budget_limits"]["nested"]["matrix"][0].append(99)

        exported = c1.to_dict()
        self.assertIs(type(exported), dict)
        self.assertIs(type(exported["constraints"]), list)
        self.assertIs(type(exported["allowed_tools"]), list)
        self.assertIs(type(exported["budget_limits"]), dict)
        self.assertIs(type(exported["budget_limits"]["nested"]), dict)
        self.assertIs(type(exported["budget_limits"]["nested"]["matrix"]), list)
        self.assertIs(type(exported["budget_limits"]["nested"]["matrix"][0]), list)
        self.assertIs(type(exported["budget_limits"]["nested"]["matrix"][1]), dict)
        # Exact scalar type preservation (int vs float vs bool)
        self.assertIs(type(exported["budget_limits"]["nested"]["int_one"]), int)
        self.assertIs(type(exported["budget_limits"]["nested"]["float_one"]), float)
        self.assertIs(type(exported["budget_limits"]["nested"]["bool_true"]), bool)
        self.assertEqual(exported["budget_limits"]["nested"]["matrix"][0], [0, -1, 3.5])

        # JSON wire roundtrip -> from_dict -> identical object & identical canonical SHA-256
        wire = json.dumps(exported, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        parsed = json.loads(wire)
        c2 = TaskContract.from_dict(parsed)
        self.assertEqual(c1, c2)
        self.assertEqual(c1.to_dict(), c2.to_dict())
        self.assertEqual(c1.contract_sha256(), c2.contract_sha256())

        # Omitted budget_limits in from_dict preserves historical empty-dict default
        minimal_dict = {
            "task_id": "MR02_NO_BUDGET",
            "title": "Minimal",
            "goal": "Goal",
            "risk_tier": "R0_READONLY",
            "sandbox_mount_mode": "READ_ONLY",
            "constraints": [],
            "allowed_tools": [],
        }
        c_min = TaskContract.from_dict(minimal_dict)
        self.assertEqual(c_min.to_dict()["budget_limits"], {})

    def test_historical_canonical_sha256_parity_and_existing_consumer_compatibility(self) -> None:
        """Valid historical TaskContracts keep exact bit-for-bit canonical SHA-256 and work with ContextManager & A05."""
        spec = self._make_sample_spec("MR02_HIST_PARITY")
        contract = TaskContract.from_task_spec(spec)

        # Exact historical pre-MR02 to_dict layout from models.py@6d469077
        historical_dict = {
            "task_id": spec.task_id,
            "title": spec.title,
            "goal": spec.goal,
            "risk_tier": "R0_READONLY",
            "sandbox_mount_mode": spec.sandbox_mount_mode,
            "constraints": ["NO_SECRET_LEAK", "READ_ONLY"],
            "allowed_tools": ["read_file", "list_files"],
            "budget_limits": {
                "max_steps": 8,
                "timeout_sec": 90,
                "max_tokens": 50_000,
                "max_cost_usd": 0.25,
                "max_retries": 2,
                "l2_max_tokens": L2_HARD_MAX_TOKENS,
                "l2_max_cost_usd": L2_HARD_MAX_COST_USD,
                "l2_max_timeout_sec": L2_HARD_MAX_TIMEOUT_SEC,
            },
        }
        self.assertEqual(contract.to_dict(), historical_dict)
        self.assertEqual(canonical_json(contract.to_dict()), canonical_json(historical_dict))
        self.assertEqual(contract.contract_sha256(), canonical_sha256(historical_dict))

        # Historical default TaskContract parity (6 default budget keys)
        c_def = TaskContract(
            task_id="MR02_HIST_DEF",
            title="Default",
            goal="Goal",
            risk_tier="R0_READONLY",
            sandbox_mount_mode="READ_ONLY",
            constraints=("C1",),
            allowed_tools=("read_file",),
        )
        historical_default_dict = {
            "task_id": "MR02_HIST_DEF",
            "title": "Default",
            "goal": "Goal",
            "risk_tier": "R0_READONLY",
            "sandbox_mount_mode": "READ_ONLY",
            "constraints": ["C1"],
            "allowed_tools": ["read_file"],
            "budget_limits": {
                "max_steps": 12,
                "timeout_sec": 120,
                "max_retries": 3,
                "l2_max_tokens": L2_HARD_MAX_TOKENS,
                "l2_max_cost_usd": L2_HARD_MAX_COST_USD,
                "l2_max_timeout_sec": L2_HARD_MAX_TIMEOUT_SEC,
            },
        }
        self.assertEqual(c_def.contract_sha256(), canonical_sha256(historical_default_dict))

        # Real ContextManager & read-only A05 budget_observer consumers remain 100% compatible
        with tempfile.TemporaryDirectory() as td:
            mgr = ContextManager(contract, pathlib.Path(td) / "ev")
            pkt = mgr.build_context_packet()
            self.assertEqual(pkt["control_plane"]["contract_sha256"], contract.contract_sha256())
            self.assertEqual(pkt["control_plane"]["task_contract"], historical_dict)
            snap = mgr.export_context_snapshot()
            self.assertEqual(snap["contract_sha256"], contract.contract_sha256())
            if HAS_A05_BUDGET_OBSERVER:
                snap_res = _snapshot_task_contract(mgr)
                self.assertIsNotNone(snap_res)
                assert snap_res is not None
                self.assertEqual(snap_res[1], contract.contract_sha256())
                eff, err = _extract_contract_effective_budget(mgr)
                self.assertIsNone(err)
                self.assertIsNotNone(eff)
                assert eff is not None
                self.assertEqual(eff["max_steps"], 8)
                self.assertEqual(eff["max_retries"], 2)

    def test_fail_closed_rejects_unsupported_types_non_str_keys_non_finite_floats_and_cycles(self) -> None:
        """No silent coercion of unknown types; fail closed on non-JSON values, non-finite floats, and cycles."""
        base_kwargs = dict(
            task_id="MR02_NEG",
            title="Neg",
            goal="Goal",
            risk_tier="R0_READONLY",
            sandbox_mount_mode="READ_ONLY",
            constraints=("C1",),
            allowed_tools=("read_file",),
        )

        # 1. Non-mapping budget_limits rejected
        for bad_budget in (None, [1, 2], "not_a_dict", 42, {1, 2}):
            with self.subTest(bad_budget=bad_budget):
                with self.assertRaises(TypeError):
                    TaskContract(**base_kwargs, budget_limits=bad_budget)  # type: ignore[arg-type]

        # Explicit None for budget_limits in from_dict rejected (not silently coerced to {})
        with self.assertRaises(TypeError):
            TaskContract.from_dict(
                {
                    "task_id": "MR02_NEG",
                    "title": "Neg",
                    "goal": "Goal",
                    "risk_tier": "R0_READONLY",
                    "sandbox_mount_mode": "READ_ONLY",
                    "constraints": [],
                    "allowed_tools": [],
                    "budget_limits": None,
                }
            )
        with self.assertRaises(TypeError):
            TaskContract.from_dict("not_a_mapping")  # type: ignore[arg-type]

        # 2. Non-str keys (top-level & nested) rejected without silent str(k) coercion
        for bad_map in (
            {1: "int_key"},
            {None: "none_key"},
            {(1, 2): "tuple_key"},
            {"nested": {True: "bool_key"}},
            {_MutableStrSubclass("k"): 1},
        ):
            with self.subTest(bad_map=bad_map):
                with self.assertRaises(TypeError):
                    TaskContract(**base_kwargs, budget_limits=bad_map)  # type: ignore[arg-type]

        # 3. Unsupported value types rejected without silent coercion
        for bad_val in (
            {1, 2},
            frozenset({1}),
            b"bytes",
            bytearray(b"ba"),
            Decimal("0.50"),
            pathlib.Path("/tmp/x"),
            object(),
            lambda x: x,
            _MutableStrSubclass("sub"),
            _MutableIntSubclass(5),
        ):
            with self.subTest(bad_val=type(bad_val).__name__):
                with self.assertRaises(TypeError):
                    TaskContract(**base_kwargs, budget_limits={"bad": bad_val})
                with self.assertRaises(TypeError):
                    TaskContract(**base_kwargs, budget_limits={"nested": [bad_val]})

        # 4. Non-finite floats rejected fail-closed
        for non_finite in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(non_finite=non_finite):
                with self.assertRaises(ValueError):
                    TaskContract(**base_kwargs, budget_limits={"x": non_finite})
                with self.assertRaises(ValueError):
                    TaskContract(**base_kwargs, budget_limits={"nested": {"x": [non_finite]}})

        # 5. Cyclic dict and cyclic list rejected cleanly with ValueError (no RecursionError)
        cyc_dict: dict = {}
        cyc_dict["self"] = cyc_dict
        with self.assertRaises(ValueError):
            TaskContract(**base_kwargs, budget_limits=cyc_dict)

        cyc_list: list = []
        cyc_list.append(cyc_list)
        with self.assertRaises(ValueError):
            TaskContract(**base_kwargs, budget_limits={"arr": cyc_list})

        # 6. Non-str scalar fields & non-sequence/string constraints/allowed_tools rejected
        with self.assertRaises(TypeError):
            TaskContract(**{**base_kwargs, "task_id": 123})  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            TaskContract(**{**base_kwargs, "constraints": "NO_ESCAPE"})  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            TaskContract(**{**base_kwargs, "allowed_tools": [123]})  # type: ignore[arg-type]

    def test_dual_hash_identity_task_spec_sha256_distinct_from_task_contract_sha256(self) -> None:
        """DEC-CAND-03 boundary: full TaskSpec SHA-256 and TaskContract.contract_sha256() are distinct identities."""
        spec = self._make_sample_spec("MR02_DUAL_HASH")
        contract = TaskContract.from_task_spec(spec)
        spec_payload = asdict(spec)
        spec_payload["risk_tier"] = spec.risk_tier.value
        task_spec_sha256 = canonical_sha256(spec_payload)
        task_contract_sha256 = contract.contract_sha256()

        self.assertEqual(len(task_spec_sha256), 64)
        self.assertEqual(len(task_contract_sha256), 64)
        self.assertNotEqual(task_spec_sha256, task_contract_sha256)


if __name__ == "__main__":
    unittest.main()
