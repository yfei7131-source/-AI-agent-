"""P05-01-R1-A05 Falsifiable Regression Suite: N01-N10 Negative Controls, T04 Probe Fixes & Real Positive Controls.

Covers:
- N01: All 18 required interface attributes set to None (exact D01 counterexample)
- N02: Missing real fixed Git source / unverified commit string
- N03: Forged Commit SHA or forged Git Blob SHA-1 declaration
- N04: Required method exists (non-None) but is NOT callable
- N05: Invalid static member type or incompatible method signature
- N06: All 18 CF-03 constructors return None (exact D02 counterexample)
- N07: Single CF-03 constructor returns invalid / wrong object (with upstream failure cascade)
- N08: CF-03 constructor raises exception OR fails to consume declared dependencies
- N09: Synthetic test fixture / SimpleNamespace posing as real Runtime
- N10: Upstream check fails while summary must NOT claim PASS or hide failure
- T04: Corrected probes for A04.StateStoreWALContract (record_wal_intent/record_wal_committed),
       A02.ConfinedPathGuardContract (module functions vs instance methods + traversal behavioral probe),
       A01.InterfaceCompatibilityRules (strict static registry semantics; absent stays BLOCKED)
- Positive Controls: Real Git Commit + Tree + Blob provenance verification passes on genuine committed modules!
"""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from typing import Any

try:
    from ._helpers import REPO_ROOT
except ImportError:
    from _helpers import REPO_ROOT

from omega_agent.verification import (
    CANONICAL_18_INTERFACES,
    CrossWindowRuntimeAcceptanceSuite,
    IndependentAuditor,
    IndependentEvaluator,
    PeerCandidateBundle,
    verify_18_interface_bindings,
    verify_cf01_public_types_binding,
    verify_cf03_cold_start_bootstrap_order,
)
from omega_agent.verification.cross_window_harness import (
    INTERFACE_RUNTIME_PROBES,
    compute_git_blob_sha1,
    verify_single_interface_binding,
)
from omega_agent.verification import public_types as local_pt


def _make_valid_synth_factories() -> tuple[dict[str, Any], dict[str, Any]]:
    from omega_agent.verification.cross_window_harness import CANONICAL_25_EDGE_INIT_DEPS

    entries = [
        {"interface_id": iid, "owner_window": owner, "version": ver}
        for iid, owner, ver in CANONICAL_18_INTERFACES
    ]
    iface_objs: dict[str, Any] = {}
    for iid, _, _ in CANONICAL_18_INTERFACES:
        if iid == "A01.PublicTypesRegistry":
            iface_objs[iid] = local_pt
        elif iid == "A01.InterfaceCompatibilityRules":
            iface_objs[iid] = types.SimpleNamespace(registered_interfaces=lambda: list(entries))
        elif iid == "A05.EvaluatorContract":
            iface_objs[iid] = IndependentEvaluator()
        elif iid == "A05.IndependentAuditContract":
            iface_objs[iid] = IndependentAuditor()
        elif iid == "A05.CrossWindowContractTests":
            iface_objs[iid] = CrossWindowRuntimeAcceptanceSuite()
        else:
            ns = types.SimpleNamespace()
            for m in INTERFACE_RUNTIME_PROBES[iid]:
                setattr(ns, m, lambda *args, **kwargs: None)
            iface_objs[iid] = ns

    deps_by_cons: dict[str, list[str]] = {iid: [] for iid, _, _ in CANONICAL_18_INTERFACES}
    for cons, prov in CANONICAL_25_EDGE_INIT_DEPS:
        deps_by_cons[cons].append(prov)

    factories: dict[str, Any] = {}
    for iid, _, _ in CANONICAL_18_INTERFACES:
        req_deps = sorted(deps_by_cons[iid])
        target = iface_objs[iid]

        def _build(expected_deps: list[str], obj_ref: Any, consumer_id: str):
            def _ctor(deps: dict[str, Any]) -> Any:
                bound: dict[str, Any] = {}
                for p in expected_deps:
                    bound[p] = deps[p]
                if consumer_id == "A05.EvaluatorContract":
                    return IndependentEvaluator(
                        path_guard=bound["A02.ConfinedPathGuardContract"],
                        sandbox_runner=bound["A02.SandboxIsolationContract"],
                    )
                if bound and hasattr(obj_ref, "__dict__"):
                    setattr(obj_ref, "_injected_deps", bound)
                return obj_ref
            return _ctor

        factories[iid] = _build(req_deps, target, iid)
    return iface_objs, factories


def _load_py_module_from_file(mod_name: str, file_path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(mod_name, str(file_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class _TestFixtureFakeEvaluator:
    """Deliberately lives inside tests/ to verify N09 test-fixture rejection."""

    def evaluate_task(self, task: Any, evaluation_context: dict[str, Any]) -> Any:
        return IndependentEvaluator().evaluate_task(task, evaluation_context)

    def aggregate_batch_metrics(self, preregistered_tasks: Any, task_results: Any) -> Any:
        return {}


class TestR1D01D02HardeningAndControls(unittest.TestCase):
    def test_n01_all_required_attributes_none_rejected_exact_d01_repro(self) -> None:
        """N01 (D01 exact counterexample): 18 objects with every required member=None, empty pinned_commits, real mode -> 0/18 PASS, 18/18 FAIL."""
        d01_objs = {
            iid: types.SimpleNamespace(**{m: None for m in INTERFACE_RUNTIME_PROBES[iid]})
            for iid, _, _ in CANONICAL_18_INTERFACES
        }
        bundle = PeerCandidateBundle(
            pinned_commits={},
            interface_objects=d01_objs,
            is_synthetic_harness_self_test=False,
        )
        rep = verify_18_interface_bindings(bundle)
        self.assertEqual(rep["real_executed_pass_count"], 0)
        self.assertEqual(rep["executed_pass_count"], 0)
        self.assertEqual(rep["executed_fail_count"], 18)
        self.assertEqual(rep["not_run_blocked_count"], 0)
        for iid, _, _ in CANONICAL_18_INTERFACES:
            self.assertEqual(rep["interfaces"][iid]["execution_status"], "EXECUTED_FAIL")
            self.assertFalse(rep["interfaces"][iid]["real_runtime_pass"])
            self.assertTrue(len(rep["interfaces"][iid]["errors"]) >= 1)

        # Full acceptance matrix must also report EXECUTED_FAIL (never PASS and never crash!)
        matrix = CrossWindowRuntimeAcceptanceSuite().run_full_acceptance_matrix(bundle=bundle)
        self.assertEqual(matrix["joint_runtime_verification_status"], "EXECUTED_FAIL")
        self.assertTrue(matrix["any_upstream_failure_detected"])

    def test_n02_missing_real_fixed_source_rejected(self) -> None:
        """N02: Real A05 object bound without valid 40-hex Git commit provenance MUST FAIL in real mode."""
        bundle = PeerCandidateBundle(
            pinned_commits={},
            interface_objects={"A05.EvaluatorContract": IndependentEvaluator()},
            is_synthetic_harness_self_test=False,
        )
        rep = verify_18_interface_bindings(bundle)
        ev = rep["interfaces"]["A05.EvaluatorContract"]
        self.assertEqual(ev["execution_status"], "EXECUTED_FAIL")
        self.assertTrue(any("PROVENANCE_MISSING_OR_INVALID_PINNED_COMMIT" in e for e in ev["errors"]))
        self.assertEqual(rep["real_executed_pass_count"], 0)

    def test_n03_forged_commit_or_blob_declaration_rejected(self) -> None:
        """N03: Forged 40-hex commit SHA or forged expected_blob_sha1 MUST be rejected via real Git lookup."""
        with tempfile.TemporaryDirectory() as td:
            # Create a tiny self-contained git repo so N03 runs identically in worktree AND extracted ZIP
            repo = pathlib.Path(td)
            src_file = repo / "src" / "omega_agent" / "verification" / "evaluator.py"
            src_file.parent.mkdir(parents=True)
            src_file.write_text((pathlib.Path(IndependentEvaluator.__module__ and __import__("inspect").getsourcefile(IndependentEvaluator))).read_text(encoding="utf-8"), encoding="utf-8")
            subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "test@omega.local"], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Omega Test"], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "add", "."], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), capture_output=True, check=True)
            real_commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo), capture_output=True, text=True, check=True).stdout.strip()

            # 3a. Forged non-existent commit SHA
            b_bad_commit = PeerCandidateBundle(
                pinned_commits={"A05": "deadbeef" * 5},
                git_repo_root=repo,
                source_provenance={"A05.EvaluatorContract": {"commit": "deadbeef" * 5, "rel_path": "src/omega_agent/verification/evaluator.py"}},
                interface_objects={"A05.EvaluatorContract": IndependentEvaluator()},
            )
            r_bad_c = verify_18_interface_bindings(b_bad_commit)["interfaces"]["A05.EvaluatorContract"]
            self.assertEqual(r_bad_c["execution_status"], "EXECUTED_FAIL")
            self.assertTrue(any("PROVENANCE_COMMIT_NOT_FOUND_IN_GIT" in e for e in r_bad_c["errors"]))

            # 3b. Real commit SHA but forged expected_blob_sha1
            b_bad_blob = PeerCandidateBundle(
                pinned_commits={"A05": real_commit},
                git_repo_root=repo,
                source_provenance={
                    "A05.EvaluatorContract": {
                        "commit": real_commit,
                        "rel_path": "src/omega_agent/verification/evaluator.py",
                        "expected_blob_sha1": "f" * 40,
                    }
                },
                interface_objects={"A05.EvaluatorContract": IndependentEvaluator()},
            )
            r_bad_b = verify_18_interface_bindings(b_bad_blob)["interfaces"]["A05.EvaluatorContract"]
            self.assertEqual(r_bad_b["execution_status"], "EXECUTED_FAIL")
            self.assertTrue(any("PROVENANCE_DECLARED_BLOB_MISMATCH" in e for e in r_bad_b["errors"]))

    def test_n04_method_present_but_not_callable_rejected(self) -> None:
        """N04: Required method exists (non-None) but is NOT callable -> EXECUTED_FAIL even in synthetic mode."""
        bad_runtime = types.SimpleNamespace(run="not_a_function")
        bad_wal = types.SimpleNamespace(
            claim_approval_atomic=123,
            record_wal_intent=True,
            record_wal_committed={},
        )
        bundle = PeerCandidateBundle(
            interface_objects={
                "A01.AgentRuntime": bad_runtime,
                "A04.StateStoreWALContract": bad_wal,
            },
            is_synthetic_harness_self_test=True,
        )
        rep = verify_18_interface_bindings(bundle)
        self.assertEqual(rep["executed_fail_count"], 2)
        self.assertTrue(any("MEMBER_NOT_CALLABLE:run" in e for e in rep["interfaces"]["A01.AgentRuntime"]["errors"]))
        self.assertTrue(any("MEMBER_NOT_CALLABLE:record_wal_intent" in e for e in rep["interfaces"]["A04.StateStoreWALContract"]["errors"]))

    def test_n05_wrong_static_member_type_or_signature_rejected(self) -> None:
        """N05: Wrong static member type (supports_context_packet='yes') or wrong method signature MUST FAIL."""
        # Wrong static member type + wrong signature on decide (0 args instead of 4!)
        bad_adapter = types.SimpleNamespace(
            supports_context_packet="yes_not_bool",
            decide=lambda: None,
        )
        # Missing required parameter names on StateStoreWAL record_wal_intent
        bad_wal = types.SimpleNamespace(
            claim_approval_atomic=lambda grant_id, view: True,
            record_wal_intent=lambda wrong_param: None,
            record_wal_committed=lambda *, side_effect_id, payload_sha256: None,
        )
        # Bad static registry (not a container/callable of 18 canonical entries)
        bad_registry = types.SimpleNamespace(registered_interfaces=42)

        bundle = PeerCandidateBundle(
            interface_objects={
                "A01.ModelAdapterBoundary": bad_adapter,
                "A04.StateStoreWALContract": bad_wal,
                "A01.InterfaceCompatibilityRules": bad_registry,
            },
            is_synthetic_harness_self_test=True,
        )
        rep = verify_18_interface_bindings(bundle)
        self.assertEqual(rep["executed_fail_count"], 3)
        self.assertTrue(any("INVALID_STATIC_MEMBER_TYPE" in e for e in rep["interfaces"]["A01.ModelAdapterBoundary"]["errors"]))
        self.assertTrue(any("SIGNATURE_TOO_FEW_POSITIONAL_PARAMS" in e for e in rep["interfaces"]["A01.ModelAdapterBoundary"]["errors"]))
        self.assertTrue(any("SIGNATURE_MISSING_REQUIRED_PARAMS:record_wal_intent" in e for e in rep["interfaces"]["A04.StateStoreWALContract"]["errors"]))
        self.assertTrue(any("REGISTERED_INTERFACES_INVALID_CONTAINER_TYPE" in e for e in rep["interfaces"]["A01.InterfaceCompatibilityRules"]["errors"]))

    def test_n06_all_constructors_return_none_rejected_exact_d02_repro(self) -> None:
        """N06 (D02 exact counterexample): All 18 CF-03 constructor factories return None -> EXECUTED_FAIL, initialized_count=0."""
        # 6a. Real mode with non-test-file lambdas returning None (matches central python -c D02 repro) -> COLD_START_RETURNED_NONE
        none_factory = eval("lambda deps: None")  # noqa: S307
        d02_real = {iid: none_factory for iid, _, _ in CANONICAL_18_INTERFACES}
        res_real = verify_cf03_cold_start_bootstrap_order(d02_real)
        self.assertFalse(res_real["passed"])
        self.assertFalse(res_real["real_runtime_pass"])
        self.assertEqual(res_real["execution_status"], "EXECUTED_FAIL")
        self.assertEqual(res_real["initialized_count"], 0)
        self.assertEqual(res_real["actual_cold_start_order"], [])
        self.assertTrue(len(res_real["failed_components"]) >= 1)
        self.assertTrue(len(res_real["blocked_components"]) >= 1)
        self.assertTrue(any("COLD_START_RETURNED_NONE" in e for e in res_real["errors"]))
        self.assertTrue(any("COLD_START_BLOCKED_UPSTREAM_FAILED" in e for e in res_real["errors"]))

        # 6b. Real mode with test-file lambdas returning None -> rejected even earlier as COLD_START_SYNTHETIC_TEST_FACTORY_FORBIDDEN
        d02_test_file = {iid: (lambda deps: None) for iid, _, _ in CANONICAL_18_INTERFACES}
        res_tf = verify_cf03_cold_start_bootstrap_order(d02_test_file)
        self.assertFalse(res_tf["passed"])
        self.assertEqual(res_tf["initialized_count"], 0)
        self.assertTrue(any("COLD_START_SYNTHETIC_TEST_FACTORY_FORBIDDEN" in e for e in res_tf["errors"]))

        # 6c. Synthetic mode returning None -> STILL fails with COLD_START_RETURNED_NONE!
        res_synth = verify_cf03_cold_start_bootstrap_order(d02_test_file, is_synthetic_harness_self_test=True)
        self.assertFalse(res_synth["passed"])
        self.assertEqual(res_synth["initialized_count"], 0)
        self.assertTrue(any("COLD_START_RETURNED_NONE" in e for e in res_synth["errors"]))

    def test_n07_single_constructor_returns_wrong_object_and_blocks_dependents(self) -> None:
        """N07: Single constructor returns wrong/broken object -> fails itself AND cascades to block transitive dependents."""
        _, factories = _make_valid_synth_factories()
        # Corrupt A04.StateStoreWALContract to return an object with missing record_wal_committed
        factories["A04.StateStoreWALContract"] = lambda deps: types.SimpleNamespace(
            claim_approval_atomic=lambda g, v: True,
            record_wal_intent=lambda *, side_effect_id, payload_sha256: None,
            record_wal_committed=None,
        )
        res = verify_cf03_cold_start_bootstrap_order(factories, is_synthetic_harness_self_test=True)
        self.assertFalse(res["passed"])
        self.assertEqual(res["execution_status"], "EXECUTED_FAIL")
        self.assertIn("A04.StateStoreWALContract", res["failed_components"])
        # Downstream dependents A04.ToolGatewayContract & A01.AgentRuntime MUST be blocked, NOT initialized!
        self.assertIn("A04.ToolGatewayContract", res["blocked_components"])
        self.assertIn("A01.AgentRuntime", res["blocked_components"])
        self.assertNotIn("A04.StateStoreWALContract", res["actual_cold_start_order"])
        self.assertNotIn("A04.ToolGatewayContract", res["actual_cold_start_order"])
        self.assertNotIn("A01.AgentRuntime", res["actual_cold_start_order"])

    def test_n08_constructor_exception_and_uninjected_declared_deps_rejected(self) -> None:
        """N08: Constructor exception records raw exception info; ignoring declared init deps fails with COLD_START_DECLARED_DEPS_NOT_INJECTED."""
        # 8a. Constructor raises RuntimeError
        _, factories_exc = _make_valid_synth_factories()

        def _exploding(deps: dict[str, Any]) -> Any:
            raise RuntimeError("wal_corrupted_on_boot")

        factories_exc["A04.StateStoreWALContract"] = _exploding
        res_exc = verify_cf03_cold_start_bootstrap_order(factories_exc, is_synthetic_harness_self_test=True)
        self.assertFalse(res_exc["passed"])
        self.assertEqual(res_exc["execution_status"], "EXECUTED_FAIL")
        fc = res_exc["failed_components"]["A04.StateStoreWALContract"]
        self.assertEqual(fc["exception_type"], "RuntimeError")
        self.assertIn("wal_corrupted_on_boot", fc["exception_message"])
        self.assertIn("A04.ToolGatewayContract", res_exc["blocked_components"])

        # 8b. Constructor ignores its declared dependencies (never accesses deps['A01.PublicTypesRegistry'] etc.)
        objs_noinj, factories_noinj = _make_valid_synth_factories()
        factories_noinj["A04.ToolGatewayContract"] = lambda deps: objs_noinj["A04.ToolGatewayContract"]
        res_noinj = verify_cf03_cold_start_bootstrap_order(factories_noinj, is_synthetic_harness_self_test=True)
        self.assertFalse(res_noinj["passed"])
        self.assertIn("A04.ToolGatewayContract", res_noinj["failed_components"])
        self.assertTrue(
            any("COLD_START_DECLARED_DEPS_NOT_INJECTED" in e for e in res_noinj["failed_components"]["A04.ToolGatewayContract"]["errors"])
        )
        self.assertIn("A01.AgentRuntime", res_noinj["blocked_components"])

    def test_n09_synthetic_fixture_posing_as_real_runtime_rejected(self) -> None:
        """N09: Test fixture class living in tests/ posing as real A05 Evaluator in real mode MUST FAIL."""
        bundle = PeerCandidateBundle(
            pinned_commits={"A05": "5f4a089938c34069292165785caf41638afa0d76"},
            interface_objects={"A05.EvaluatorContract": _TestFixtureFakeEvaluator()},
            is_synthetic_harness_self_test=False,
        )
        rep = verify_18_interface_bindings(bundle)
        ev = rep["interfaces"]["A05.EvaluatorContract"]
        self.assertEqual(ev["execution_status"], "EXECUTED_FAIL")
        self.assertEqual(rep["real_executed_pass_count"], 0)
        self.assertTrue(any("PROVENANCE_TEST_FIXTURE_FORBIDDEN" in e for e in ev["errors"]))

    def test_n10_upstream_failure_cannot_be_summarized_as_pass(self) -> None:
        """N10: Any upstream failure in interfaces or CF gates MUST force matrix status to EXECUTED_FAIL / HARNESS_SELF_TEST_FAIL."""
        # Real mode: 1 failed interface + 17 unexecuted -> MUST be EXECUTED_FAIL (never PASS, never hidden as NOT_RUN)
        b_real = PeerCandidateBundle(
            interface_objects={"A01.AgentRuntime": types.SimpleNamespace(run=None)},
            is_synthetic_harness_self_test=False,
        )
        m_real = CrossWindowRuntimeAcceptanceSuite().run_full_acceptance_matrix(bundle=b_real)
        self.assertTrue(m_real["any_upstream_failure_detected"])
        self.assertEqual(m_real["joint_runtime_verification_status"], "EXECUTED_FAIL")

        # Synthetic mode: 17 valid + 1 broken -> MUST be HARNESS_SELF_TEST_FAIL
        objs, factories = _make_valid_synth_factories()
        objs["A03.PlannerContract"] = types.SimpleNamespace(analyze_spec=None)
        b_synth = PeerCandidateBundle(
            interface_objects=objs,
            component_factories=factories,
            is_synthetic_harness_self_test=True,
        )
        m_synth = CrossWindowRuntimeAcceptanceSuite().run_full_acceptance_matrix(bundle=b_synth)
        self.assertTrue(m_synth["any_upstream_failure_detected"])
        self.assertEqual(m_synth["joint_runtime_verification_status"], "HARNESS_SELF_TEST_FAIL")

    def test_t04_corrected_probes_state_store_wal_path_guard_and_registry(self) -> None:
        """T04: Verify corrected probes for A04.StateStoreWALContract, A02.ConfinedPathGuardContract, and A01.InterfaceCompatibilityRules."""
        # 1. A04.StateStoreWALContract: old wrong names record_side_effect_* MUST FAIL; authoritative record_wal_* PASS!
        old_wrong_wal = types.SimpleNamespace(
            claim_approval_atomic=lambda grant_id, view: True,
            record_side_effect_intent=lambda **kw: None,
            record_side_effect_committed=lambda **kw: None,
        )
        good_wal = types.SimpleNamespace(
            claim_approval_atomic=lambda grant_id, view: True,
            record_wal_intent=lambda *, side_effect_id, payload_sha256: None,
            record_wal_committed=lambda *, side_effect_id, payload_sha256: None,
        )
        b_wal_bad = PeerCandidateBundle(interface_objects={"A04.StateStoreWALContract": old_wrong_wal}, is_synthetic_harness_self_test=True)
        b_wal_ok = PeerCandidateBundle(interface_objects={"A04.StateStoreWALContract": good_wal}, is_synthetic_harness_self_test=True)
        self.assertEqual(verify_18_interface_bindings(b_wal_bad)["interfaces"]["A04.StateStoreWALContract"]["execution_status"], "EXECUTED_FAIL")
        self.assertEqual(verify_18_interface_bindings(b_wal_ok)["interfaces"]["A04.StateStoreWALContract"]["execution_status"], "SYNTHETIC_SELF_TEST_PASS")

        # 2. A02.ConfinedPathGuardContract: BOTH module functions AND ConfinedPathGuard instance methods PASS!
        mod_pg = types.SimpleNamespace(
            read_confined_bytes=lambda sandbox_root, rel_path: b"",
            write_confined_text=lambda sandbox_root, rel_path, content: None,
            snapshot_confined_dir_sha256=lambda sandbox_root: {},
        )
        inst_pg = types.SimpleNamespace(
            read_bytes=lambda rel_path: b"",
            write_text=lambda rel_path, content: None,
            snapshot_dir_sha256=lambda rel_subdir=".": {},
        )
        r_mod = verify_18_interface_bindings(
            PeerCandidateBundle(interface_objects={"A02.ConfinedPathGuardContract": mod_pg}, is_synthetic_harness_self_test=True)
        )["interfaces"]["A02.ConfinedPathGuardContract"]
        r_inst = verify_18_interface_bindings(
            PeerCandidateBundle(interface_objects={"A02.ConfinedPathGuardContract": inst_pg}, is_synthetic_harness_self_test=True)
        )["interfaces"]["A02.ConfinedPathGuardContract"]
        self.assertEqual(r_mod["execution_status"], "SYNTHETIC_SELF_TEST_PASS")
        self.assertEqual(r_mod["resolved_binding_variant"], "module_functions")
        self.assertEqual(r_inst["execution_status"], "SYNTHETIC_SELF_TEST_PASS")
        self.assertEqual(r_inst["resolved_binding_variant"], "instance_methods")

        # 3. A01.InterfaceCompatibilityRules: P03 contamination or missing canonical IDs MUST FAIL
        bad_reg_p03 = types.SimpleNamespace(
            registered_interfaces=lambda: [
                *[{"interface_id": iid, "owner_window": o, "version": v} for iid, o, v in CANONICAL_18_INTERFACES],
                {"interface_id": "P03.OmegaEngineBoundary", "owner_window": "P03", "version": "0.1.0"},
            ]
        )
        r_reg = verify_18_interface_bindings(
            PeerCandidateBundle(interface_objects={"A01.InterfaceCompatibilityRules": bad_reg_p03}, is_synthetic_harness_self_test=True)
        )["interfaces"]["A01.InterfaceCompatibilityRules"]
        self.assertEqual(r_reg["execution_status"], "EXECUTED_FAIL")
        self.assertTrue(any("REGISTRY_CONTAMINATED_WITH_P03_PLACEHOLDERS" in e for e in r_reg["errors"]))

    def test_positive_control_real_git_provenance_verified_objects_pass(self) -> None:
        """Positive Control: Real objects with genuine Git Commit + Tree + Blob provenance PASS (proving verifier does NOT blindly reject all inputs!)."""
        # Part A: Portable isolated Git repo positive control (works in worktree, WSL2, AND extracted delivery ZIP!)
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            # Commit a genuine A02 path_guard module inside isolated temp git repo
            pg_rel = "src/omega_agent/security/path_guard.py"
            pg_file = repo / pg_rel
            pg_file.parent.mkdir(parents=True)
            pg_src = (
                "class PathEscapeError(ValueError):\n"
                "    pass\n\n"
                "def validate_relative_parts(rel_path: str):\n"
                "    if '..' in rel_path.replace('\\\\', '/').split('/'):\n"
                "        raise PathEscapeError(f'ESCAPE:{rel_path}')\n"
                "    return [rel_path]\n\n"
                "def read_confined_bytes(sandbox_root, rel_path, max_bytes=1024):\n"
                "    validate_relative_parts(rel_path)\n"
                "    return b''\n\n"
                "def write_confined_text(sandbox_root, rel_path, content, append=False):\n"
                "    validate_relative_parts(rel_path)\n\n"
                "def snapshot_confined_dir_sha256(sandbox_root, rel_subdir='.'):\n"
                "    return {}\n\n"
                "class ConfinedPathGuard:\n"
                "    def __init__(self, sandbox_root):\n"
                "        self.sandbox_root = sandbox_root\n"
                "    def read_bytes(self, rel_path, max_bytes=1024):\n"
                "        return read_confined_bytes(self.sandbox_root, rel_path, max_bytes)\n"
                "    def write_text(self, rel_path, content, append=False):\n"
                "        return write_confined_text(self.sandbox_root, rel_path, content, append)\n"
                "    def snapshot_dir_sha256(self, rel_subdir='.'):\n"
                "        return snapshot_confined_dir_sha256(self.sandbox_root, rel_subdir)\n"
            )
            pg_file.write_bytes(pg_src.encode("utf-8"))
            subprocess.run(["git", "init"], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.email", "test@omega.local"], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "config", "user.name", "Omega Test"], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "add", "."], cwd=str(repo), capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "real-a02-path-guard"], cwd=str(repo), capture_output=True, check=True)
            c_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo), capture_output=True, text=True, check=True).stdout.strip()
            blob_sha = compute_git_blob_sha1(pg_file.read_bytes())

            pg_mod = _load_py_module_from_file("_omega_pos_pg_mod", pg_file)
            # Test BOTH module_functions AND ConfinedPathGuard instance_methods in REAL mode!
            for label, target_obj, exp_var in (
                ("module", pg_mod, "module_functions"),
                ("instance", pg_mod.ConfinedPathGuard(repo), "instance_methods"),
            ):
                b_pos = PeerCandidateBundle(
                    pinned_commits={"A02": c_sha},
                    git_repo_root=repo,
                    source_provenance={
                        "A02.ConfinedPathGuardContract": {
                            "commit": c_sha,
                            "rel_path": pg_rel,
                            "expected_blob_sha1": blob_sha,
                        }
                    },
                    interface_objects={"A02.ConfinedPathGuardContract": target_obj},
                    is_synthetic_harness_self_test=False,
                )
                r = verify_18_interface_bindings(b_pos)["interfaces"]["A02.ConfinedPathGuardContract"]
                self.assertEqual(r["execution_status"], "EXECUTED_PASS", msg=f"{label} errors: {r['errors']}")
                self.assertTrue(r["real_runtime_pass"])
                self.assertEqual(r["resolved_binding_variant"], exp_var)
                self.assertEqual(r["provenance"]["status"], "VERIFIED_GIT_BLOB")
                self.assertEqual(r["provenance"]["git_tree_blob_sha1"], blob_sha)

        # Part B: When running inside the real project Git worktree, verify REAL pinned commits from A01 & A05!
        if (REPO_ROOT / ".git").exists():
            # Verify A05 committed evaluator.py against parent commit f21b2e03... (with real bytecode & behavioral probe!)
            b_a05 = PeerCandidateBundle(
                pinned_commits={"A05": "f21b2e0358ae8d8525faf9911c32bcca46913cd2"},
                git_repo_root=REPO_ROOT,
                interface_objects={
                    "A05.EvaluatorContract": IndependentEvaluator(),
                },
                is_synthetic_harness_self_test=False,
            )
            rep_a05 = verify_18_interface_bindings(b_a05)
            self.assertEqual(rep_a05["real_executed_pass_count"], 1, msg=f"A05 errors: {rep_a05}")
            self.assertEqual(rep_a05["interfaces"]["A05.EvaluatorContract"]["provenance"]["status"], "VERIFIED_GIT_BLOB")
            self.assertTrue(rep_a05["interfaces"]["A05.EvaluatorContract"]["behavioral_probe_executed"])

            # Verify read-only exported A01 contracts.py (dc997c72, blob 58ef0d27...) if commit exists locally
            a01_check = subprocess.run(
                ["git", "cat-file", "-t", "dc997c7220a913447d84348622b87eb6fa318ffc"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
            )
            if a01_check.returncode == 0:
                with tempfile.TemporaryDirectory() as td_ro:
                    ro_contracts = pathlib.Path(td_ro) / "contracts.py"
                    raw_c = subprocess.run(
                        ["git", "show", "dc997c7220a913447d84348622b87eb6fa318ffc:src/omega_agent/contracts.py"],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        check=True,
                    ).stdout
                    ro_contracts.write_bytes(raw_c)
                    a01_mod = _load_py_module_from_file("_omega_ro_a01_contracts", ro_contracts)
                    b_a01 = PeerCandidateBundle(
                        pinned_commits={"A01": "dc997c7220a913447d84348622b87eb6fa318ffc"},
                        git_repo_root=REPO_ROOT,
                        source_provenance={
                            "A01.PublicTypesRegistry": {
                                "commit": "dc997c7220a913447d84348622b87eb6fa318ffc",
                                "rel_path": "src/omega_agent/contracts.py",
                                "expected_blob_sha1": "58ef0d27d83fb53384014cca8a13a634154e418a",
                            }
                        },
                        interface_objects={"A01.PublicTypesRegistry": a01_mod},
                        is_synthetic_harness_self_test=False,
                    )
                    rep_a01 = verify_18_interface_bindings(b_a01)
                    self.assertEqual(rep_a01["real_executed_pass_count"], 1, msg=f"A01 errors: {rep_a01['interfaces']['A01.PublicTypesRegistry']}")
                    self.assertEqual(rep_a01["interfaces"]["A01.PublicTypesRegistry"]["provenance"]["git_tree_blob_sha1"], "58ef0d27d83fb53384014cca8a13a634154e418a")
                    cf01 = verify_cf01_public_types_binding(a01_mod, bundle=b_a01)
                    self.assertEqual(cf01["execution_status"], "EXECUTED_PASS")


if __name__ == "__main__":
    unittest.main()
