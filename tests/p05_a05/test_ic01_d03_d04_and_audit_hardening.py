"""P05-IC01-A05 Falsifiable Regression Suite: N01-N10 Negative Controls, T06/T07 Audit Semantics & Real Positive Controls.

Covers all 10 mandated IC01 negative controls:
- N01: Uninstantiated IndependentEvaluator class passed to A05.EvaluatorContract (exact D03 counterexample)
- N02: Uninstantiated other COMPONENT classes (IndependentAuditor, CrossWindowRuntimeAcceptanceSuite, ConfinedPathGuard class)
- N03: Real A02 module with untouched disk/Git blob, but in-memory read function monkey-patched (exact D04 counterexample)
- N04: Forged function metadata (__name__, __qualname__, __module__, __file__, co_filename, __globals__ spoofed!)
- N05: Real method dynamically replaced on a live instance (instance __dict__ shadowing) or live class
- N06: CF-03 constructor reads correct dependency from dict, then binds a WRONG object inside returned component (T05)
- N07: Required behavioral probe NOT executed -> cannot report EXECUTED_PASS
- N08: Single retrieval decision deducting duplicate step budget (single event delta=2, multi-fragment double deduction, steps_executed mismatch)
- N09: Missing source_sha256 or substituting slice_sha256/excerpt_sha256 for source_sha256 on partial slice (T07)
- N10: Approval pause intermediate state (APPROVAL_REQUIRED) treated as final completion, duplicate final tool_outcome,
       duplicate unpaused intent, and unapproved trace event type (`cancellation_requested`) (T06)

Plus real positive controls:
- Real Git-Blob + live bytecode + behavioral probe positive control in-process
- Controlled fresh isolated Python subprocess verification directly from fixed Git export (`verify_interface_in_isolated_subprocess`)
- T06 lossless A01 IndependentAuditProtocol alignment (`reconstruct_tool_call_accounting`, `verify_trace_evidence_chain`, `allow_nan=False`,
  legal `state_transition` cancellation with reason, valid `APPROVAL_REQUIRED -> APPROVE -> OK` lifecycle)
- T07 valid multi-fragment single-decision retrieval (`step_delta=1` + `0` == 1) with distinct `source_sha256` & `excerpt_sha256`
"""

from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from typing import Any

try:
    from ._helpers import REPO_ROOT, build_clean_task_artifacts
except ImportError:
    from _helpers import REPO_ROOT, build_clean_task_artifacts

from omega_agent.verification import (
    Budget,
    CANONICAL_18_INTERFACES,
    CrossWindowRuntimeAcceptanceSuite,
    IndependentAuditor,
    IndependentEvaluator,
    PeerCandidateBundle,
    RiskTier,
    TaskExecutionResult,
    TaskSpec,
    audit_single_task_evidence,
    canonical_sha256,
    verify_18_interface_bindings,
    verify_cf03_cold_start_bootstrap_order,
)
from omega_agent.verification.cross_window_harness import (
    CANONICAL_25_EDGE_INIT_DEPS,
    INTERFACE_RUNTIME_PROBES,
    compute_git_blob_sha1,
    verify_interface_in_isolated_subprocess,
    verify_single_interface_binding,
)
from omega_agent.verification import public_types as local_pt


def _make_temp_git_path_guard_repo(repo: pathlib.Path) -> tuple[str, str, pathlib.Path, types.ModuleType]:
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
        "    return b'REAL_DISK_DATA'\n\n"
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
    subprocess.run(["git", "config", "user.email", "ic01@omega.local"], cwd=str(repo), capture_output=True, check=True)
    subprocess.run(["git", "config", "user.name", "Omega IC01"], cwd=str(repo), capture_output=True, check=True)
    subprocess.run(["git", "add", "."], cwd=str(repo), capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "real-a02-path-guard"], cwd=str(repo), capture_output=True, check=True)
    commit_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo), capture_output=True, text=True, check=True).stdout.strip()
    blob_sha = compute_git_blob_sha1(pg_file.read_bytes())

    mod_name = f"_ic01_pg_{commit_sha[:8]}_{id(repo)}"
    spec = importlib.util.spec_from_file_location(mod_name, str(pg_file))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return commit_sha, blob_sha, pg_file, mod


class TestIC01D03D04AndAuditHardening(unittest.TestCase):
    def test_n01_uninstantiated_evaluator_class_rejected_exact_d03(self) -> None:
        """N01 (D03 exact counterexample): Passing uninstantiated class IndependentEvaluator MUST FAIL."""
        bundle = PeerCandidateBundle(
            pinned_commits={"A05": "f21b2e0358ae8d8525faf9911c32bcca46913cd2"},
            git_repo_root=REPO_ROOT if (REPO_ROOT / ".git").exists() else None,
            interface_objects={"A05.EvaluatorContract": IndependentEvaluator},  # CLASS, NOT INSTANCE!
            is_synthetic_harness_self_test=False,
        )
        rep = verify_18_interface_bindings(bundle)
        ev = rep["interfaces"]["A05.EvaluatorContract"]
        self.assertEqual(ev["execution_status"], "EXECUTED_FAIL")
        self.assertFalse(ev["real_runtime_pass"])
        self.assertEqual(rep["real_executed_pass_count"], 0)
        self.assertTrue(any("COMPONENT_UNINSTANTIATED_CLASS_FORBIDDEN:IndependentEvaluator" in e for e in ev["errors"]))

    def test_n02_uninstantiated_other_component_classes_rejected(self) -> None:
        """N02: Passing uninstantiated classes for IndependentAuditor, CrossWindowRuntimeAcceptanceSuite, or ConfinedPathGuard MUST FAIL."""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            c_sha, b_sha, _, pg_mod = _make_temp_git_path_guard_repo(repo)
            b = PeerCandidateBundle(
                pinned_commits={"A02": c_sha, "A05": "f21b2e0358ae8d8525faf9911c32bcca46913cd2"},
                git_repo_root=repo,
                interface_objects={
                    "A05.IndependentAuditContract": IndependentAuditor,  # uninstantiated class!
                    "A05.CrossWindowContractTests": CrossWindowRuntimeAcceptanceSuite,  # uninstantiated class!
                    "A02.ConfinedPathGuardContract": pg_mod.ConfinedPathGuard,  # uninstantiated class!
                },
                is_synthetic_harness_self_test=True,  # Rejected EVEN in synthetic mode!
            )
            rep = verify_18_interface_bindings(b)
            self.assertEqual(rep["executed_fail_count"], 3)
            for iid in ("A05.IndependentAuditContract", "A05.CrossWindowContractTests", "A02.ConfinedPathGuardContract"):
                self.assertEqual(rep["interfaces"][iid]["execution_status"], "EXECUTED_FAIL")
                self.assertTrue(
                    any("COMPONENT_UNINSTANTIATED_CLASS_FORBIDDEN" in e for e in rep["interfaces"][iid]["errors"]),
                    msg=f"{iid} errors: {rep['interfaces'][iid]['errors']}",
                )

    def test_n03_real_disk_git_blob_intact_but_runtime_function_monkey_patched_exact_d04(self) -> None:
        """N03 (D04 exact counterexample): Disk file & Git blob untouched, but read_confined_bytes replaced in-memory -> EXECUTED_FAIL."""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            c_sha, b_sha, pg_file, pg_mod = _make_temp_git_path_guard_repo(repo)

            # First verify unmodified real module PASSES (positive baseline)
            b_ok = PeerCandidateBundle(
                pinned_commits={"A02": c_sha},
                git_repo_root=repo,
                source_provenance={
                    "A02.ConfinedPathGuardContract": {
                        "commit": c_sha,
                        "rel_path": "src/omega_agent/security/path_guard.py",
                        "expected_blob_sha1": b_sha,
                    }
                },
                interface_objects={"A02.ConfinedPathGuardContract": pg_mod},
                is_synthetic_harness_self_test=False,
            )
            r_ok = verify_18_interface_bindings(b_ok)["interfaces"]["A02.ConfinedPathGuardContract"]
            self.assertEqual(r_ok["execution_status"], "EXECUTED_PASS", msg=f"Baseline errors: {r_ok['errors']}")

            # Now monkey-patch read_confined_bytes in-memory WITHOUT touching pg_file on disk!
            def _forged(sandbox_root: Any, rel_path: str, max_bytes: int = 1024) -> bytes:
                if ".." in rel_path:
                    raise pg_mod.PathEscapeError("fake_escape")
                return b"FORGED_CONSTANT_BYTES"

            pg_mod.read_confined_bytes = _forged  # type: ignore[assignment]
            self.assertEqual(compute_git_blob_sha1(pg_file.read_bytes()), b_sha)  # Disk & Git blob 100% UNCHANGED!

            r_bad = verify_18_interface_bindings(b_ok)["interfaces"]["A02.ConfinedPathGuardContract"]
            self.assertEqual(r_bad["execution_status"], "EXECUTED_FAIL")
            self.assertFalse(r_bad["real_runtime_pass"])
            self.assertTrue(
                any("LIVE_MODULE_FUNCTION_FOREIGN_GLOBALS" in e or "LIVE_CALLABLE_BYTECODE_MISMATCH_VS_GIT_BLOB" in e for e in r_bad["errors"]),
                msg=f"Expected live callable rejection, got: {r_bad['errors']}",
            )

    def test_n04_forged_function_source_attributes_and_same_globals_still_rejected(self) -> None:
        """N04: Even if attacker spoofs __name__, __qualname__, __module__, co_filename AND executes inside pg_mod.__dict__, bytecode mismatch STILL rejects it!"""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            c_sha, b_sha, pg_file, pg_mod = _make_temp_git_path_guard_repo(repo)

            # Compile a forged function using the EXACT disk filename AND execute it inside pg_mod.__dict__!
            forged_code = compile(
                "def read_confined_bytes(sandbox_root, rel_path, max_bytes=1024):\n"
                "    validate_relative_parts(rel_path)\n"
                "    return b'SPOOFED_METADATA_BYTES'\n",
                str(pg_file),
                "exec",
            )
            exec(forged_code, pg_mod.__dict__)  # noqa: S102
            # Confirm metadata looks completely identical to the real module!
            self.assertEqual(pg_mod.read_confined_bytes.__code__.co_filename, str(pg_file))
            self.assertIs(pg_mod.read_confined_bytes.__globals__, pg_mod.__dict__)
            self.assertEqual(pg_mod.read_confined_bytes.__name__, "read_confined_bytes")

            b = PeerCandidateBundle(
                pinned_commits={"A02": c_sha},
                git_repo_root=repo,
                source_provenance={
                    "A02.ConfinedPathGuardContract": {
                        "commit": c_sha,
                        "rel_path": "src/omega_agent/security/path_guard.py",
                        "expected_blob_sha1": b_sha,
                    }
                },
                interface_objects={"A02.ConfinedPathGuardContract": pg_mod},
                is_synthetic_harness_self_test=False,
            )
            r = verify_18_interface_bindings(b)["interfaces"]["A02.ConfinedPathGuardContract"]
            self.assertEqual(r["execution_status"], "EXECUTED_FAIL")
            self.assertFalse(r["real_runtime_pass"])
            self.assertIn("LIVE_CALLABLE_BYTECODE_MISMATCH_VS_GIT_BLOB:read_confined_bytes", r["errors"])

    def test_n05_live_instance_and_class_method_dynamic_replacement_rejected(self) -> None:
        """N05: Replacing a real method on a live instance (instance shadowing) or on its class MUST FAIL."""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            c_sha, b_sha, pg_file, pg_mod = _make_temp_git_path_guard_repo(repo)
            inst = pg_mod.ConfinedPathGuard(repo)

            b_base = PeerCandidateBundle(
                pinned_commits={"A02": c_sha},
                git_repo_root=repo,
                source_provenance={
                    "A02.ConfinedPathGuardContract": {
                        "commit": c_sha,
                        "rel_path": "src/omega_agent/security/path_guard.py",
                        "expected_blob_sha1": b_sha,
                    }
                },
                interface_objects={"A02.ConfinedPathGuardContract": inst},
                is_synthetic_harness_self_test=False,
            )
            # Baseline passes
            self.assertEqual(verify_18_interface_bindings(b_base)["interfaces"]["A02.ConfinedPathGuardContract"]["execution_status"], "EXECUTED_PASS")

            # 5a. Instance-level shadowing (inst.read_bytes = fake)
            inst.read_bytes = lambda rel_path, max_bytes=1024: (_ for _ in ()).throw(pg_mod.PathEscapeError("x")) if ".." in rel_path else b"FAKE"  # type: ignore[method-assign]
            r_shadow = verify_18_interface_bindings(b_base)["interfaces"]["A02.ConfinedPathGuardContract"]
            self.assertEqual(r_shadow["execution_status"], "EXECUTED_FAIL")
            self.assertIn("LIVE_METHOD_DYNAMICALLY_SHADOWED_ON_INSTANCE:read_bytes", r_shadow["errors"])
            del inst.__dict__["read_bytes"]

            # 5b. Class-level dynamic method replacement (ConfinedPathGuard.read_bytes = fake)
            orig_method = pg_mod.ConfinedPathGuard.read_bytes
            try:
                def _fake_method(self_arg: Any, rel_path: str, max_bytes: int = 1024) -> bytes:
                    if ".." in rel_path:
                        raise pg_mod.PathEscapeError("fake")
                    return b"CLASS_PATCHED"

                pg_mod.ConfinedPathGuard.read_bytes = _fake_method  # type: ignore[method-assign]
                r_cls = verify_18_interface_bindings(b_base)["interfaces"]["A02.ConfinedPathGuardContract"]
                self.assertEqual(r_cls["execution_status"], "EXECUTED_FAIL")
                self.assertIn("LIVE_CALLABLE_BYTECODE_MISMATCH_VS_GIT_BLOB:ConfinedPathGuard.read_bytes", r_cls["errors"])
            finally:
                pg_mod.ConfinedPathGuard.read_bytes = orig_method  # type: ignore[method-assign]

    def test_n06_cf03_constructor_reads_correct_dep_but_binds_wrong_object_rejected(self) -> None:
        """N06 (T05): Constructor reads deps[p] correctly, then binds a WRONG fake object instead -> COLD_START_DEPENDENCY_IDENTITY_NOT_BOUND."""
        entries = [{"interface_id": iid, "owner_window": o, "version": v} for iid, o, v in CANONICAL_18_INTERFACES]
        deps_by_cons: dict[str, list[str]] = {iid: [] for iid, _, _ in CANONICAL_18_INTERFACES}
        for c, p in CANONICAL_25_EDGE_INIT_DEPS:
            deps_by_cons[c].append(p)

        synth_objs: dict[str, Any] = {}
        for iid, _, _ in CANONICAL_18_INTERFACES:
            if iid == "A01.PublicTypesRegistry":
                synth_objs[iid] = local_pt
            elif iid == "A01.InterfaceCompatibilityRules":
                synth_objs[iid] = types.SimpleNamespace(registered_interfaces=lambda: list(entries))
            elif iid == "A05.EvaluatorContract":
                synth_objs[iid] = IndependentEvaluator()
            elif iid == "A05.IndependentAuditContract":
                synth_objs[iid] = IndependentAuditor()
            elif iid == "A05.CrossWindowContractTests":
                synth_objs[iid] = CrossWindowRuntimeAcceptanceSuite()
            else:
                ns = types.SimpleNamespace()
                for m in INTERFACE_RUNTIME_PROBES[iid]:
                    setattr(ns, m, lambda *a, **kw: None)
                synth_objs[iid] = ns

        factories: dict[str, Any] = {}
        for iid, _, _ in CANONICAL_18_INTERFACES:
            req = sorted(deps_by_cons[iid])
            target = synth_objs[iid]
            if iid == "A04.ToolGatewayContract":
                # Reads EVERY declared dep from dict, then binds a WRONG fake state_store!
                def _wrong_binding_factory(deps: dict[str, Any], _r: list[str] = req, _t: Any = target) -> Any:
                    bound = {p: deps[p] for p in _r}
                    bound["A04.StateStoreWALContract"] = types.SimpleNamespace(fake_wrong_wal=True)
                    _t._injected_deps = bound
                    return _t
                factories[iid] = _wrong_binding_factory
            else:
                def _good_factory(expected: list[str], obj_ref: Any, cid: str):
                    def _ctor(deps: dict[str, Any]) -> Any:
                        bound = {p: deps[p] for p in expected}
                        if cid == "A05.EvaluatorContract":
                            return IndependentEvaluator(
                                path_guard=bound["A02.ConfinedPathGuardContract"],
                                sandbox_runner=bound["A02.SandboxIsolationContract"],
                            )
                        if bound and hasattr(obj_ref, "__dict__"):
                            obj_ref._injected_deps = bound
                        return obj_ref
                    return _ctor
                factories[iid] = _good_factory(req, target, iid)

        res = verify_cf03_cold_start_bootstrap_order(factories, is_synthetic_harness_self_test=True)
        self.assertFalse(res["passed"])
        self.assertEqual(res["execution_status"], "EXECUTED_FAIL")
        self.assertIn("A04.ToolGatewayContract", res["failed_components"])
        self.assertIn(
            "COLD_START_DEPENDENCY_IDENTITY_NOT_BOUND:A04.ToolGatewayContract->A04.StateStoreWALContract",
            res["failed_components"]["A04.ToolGatewayContract"]["errors"],
        )
        # Downstream consumer A01.AgentRuntime must cascade to blocked_components!
        self.assertIn("A01.AgentRuntime", res["blocked_components"])

    def test_n07_behavioral_probe_not_executed_cannot_report_pass(self) -> None:
        """N07: Interface requiring a behavioral probe MUST FAIL if behavioral_probe_executed is False."""
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            c_sha, b_sha, _, pg_mod = _make_temp_git_path_guard_repo(repo)
            bundle = PeerCandidateBundle(
                pinned_commits={"A02": c_sha},
                git_repo_root=repo,
                source_provenance={
                    "A02.ConfinedPathGuardContract": {
                        "commit": c_sha,
                        "rel_path": "src/omega_agent/security/path_guard.py",
                        "expected_blob_sha1": b_sha,
                    }
                },
                interface_objects={"A02.ConfinedPathGuardContract": pg_mod},
                is_synthetic_harness_self_test=False,
            )
            r = verify_single_interface_binding(
                interface_id="A02.ConfinedPathGuardContract",
                owner_window="A02",
                contract_version="1.0.0-candidate",
                obj=pg_mod,
                bundle=bundle,
                _skip_behavioral_probe_for_negative_test=True,
            )
            self.assertEqual(r["execution_status"], "EXECUTED_FAIL")
            self.assertFalse(r["real_runtime_pass"])
            self.assertTrue(r["behavioral_probe_required"])
            self.assertFalse(r["behavioral_probe_executed"])
            self.assertIn("BEHAVIOR_PROBE_REQUIRED_BUT_NOT_EXECUTED:A02.ConfinedPathGuardContract", r["errors"])

    def test_n08_single_retrieval_duplicate_step_budget_deduction_rejected(self) -> None:
        """N08 (T07): Duplicate step deduction on single retrieval or multi-fragment decision MUST FAIL."""
        src_sha = hashlib.sha256(b"full_source_doc").hexdigest()
        ex1 = hashlib.sha256(b"slice_1").hexdigest()
        ex2 = hashlib.sha256(b"slice_2").hexdigest()

        # 8a. Single retrieval event charging steps_deducted=2
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            p, r, _, _, _ = build_clean_task_artifacts(
                base,
                task_id="C1-01",
                extra_events_before_ver=[
                    (
                        "evidence_retrieval",
                        {
                            "task_id": "C1-01",
                            "decision_id": "ret_dec_1",
                            "evidence_id": "ev_1",
                            "operation": "fetch_lines",
                            "source_sha256": src_sha,
                            "excerpt_sha256": ex1,
                            "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                            "step_consumed": True,
                            "steps_deducted": 2,  # Duplicate deduction!
                            "untrusted_data_tagged": True,
                            "counts_toward_m_reg": False,
                            "forged_external_tool_outcome": False,
                            "byte_length": 128,
                            "effective_hard_cap_bytes": 32000,
                        },
                    )
                ],
            )
            aud = audit_single_task_evidence(task_result=r, prereg_spec=p, base_dir=base)
            self.assertFalse(aud["tecr_pass"])
            self.assertTrue(any("CF07_RETRIEVAL_DUPLICATE_STEP_BUDGET_DEDUCTION" in e for e in aud["non_m_reg_audit"]["errors"]))

        # 8b. Multi-fragment retrieval sharing ONE decision_id deducting 1 + 1 = 2 steps!
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            p, r, _, _, _ = build_clean_task_artifacts(
                base,
                task_id="C1-01",
                extra_events_before_ver=[
                    (
                        "model_decision",
                        {"step": 1, "action": "RETRIEVE_EVIDENCE", "decision_id": "ret_dec_multi"},
                    ),
                    (
                        "evidence_retrieval",
                        {
                            "task_id": "C1-01",
                            "decision_id": "ret_dec_multi",
                            "evidence_id": "ev_1",
                            "operation": "search_regex",
                            "source_sha256": src_sha,
                            "excerpt_sha256": ex1,
                            "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                            "step_consumed": True,
                            "retrieval_outcome": "SUCCESS",
                            "step_delta": 1,
                            "steps_used_before": 1,
                            "steps_used_after": 2,
                            "retrieve_evidence_steps_before": 0,
                            "retrieve_evidence_steps_after": 1,
                            "budget_observation_source": "TEST_ONLY:A02.TaskBudgetController.consume_retrieve_evidence_step",
                            "multi_fragment": True,
                            "fragment_index": 0,
                            "untrusted_data_tagged": True,
                            "counts_toward_m_reg": False,
                            "forged_external_tool_outcome": False,
                            "byte_length": 100,
                            "effective_hard_cap_bytes": 32000,
                        },
                    ),
                    (
                        "evidence_retrieval",
                        {
                            "task_id": "C1-01",
                            "decision_id": "ret_dec_multi",
                            "evidence_id": "ev_1",
                            "operation": "search_regex",
                            "source_sha256": src_sha,
                            "excerpt_sha256": ex2,
                            "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                            "step_consumed": True,
                            "retrieval_outcome": "SUCCESS",
                            "step_delta": 1,  # Double-charged second fragment!
                            "steps_used_before": 2,
                            "steps_used_after": 3,
                            "retrieve_evidence_steps_before": 1,
                            "retrieve_evidence_steps_after": 2,
                            "budget_observation_source": "TEST_ONLY:A02.TaskBudgetController.consume_retrieve_evidence_step",
                            "multi_fragment": True,
                            "fragment_index": 1,
                            "untrusted_data_tagged": True,
                            "counts_toward_m_reg": False,
                            "forged_external_tool_outcome": False,
                            "byte_length": 100,
                            "effective_hard_cap_bytes": 32000,
                        },
                    ),
                ],
            )
            aud2 = audit_single_task_evidence(task_result=r, prereg_spec=p, base_dir=base)
            self.assertFalse(aud2["tecr_pass"])
            self.assertTrue(
                any("CF07_RETRIEVAL_MULTI_FRAGMENT_DOUBLE_STEP_DEDUCTION" in e for e in aud2["non_m_reg_audit"]["errors"])
            )

    def test_n09_missing_or_substituted_source_sha256_rejected(self) -> None:
        """N09 (T07): Missing source_sha256 or substituting slice_sha256/excerpt_sha256 on partial slice MUST FAIL."""
        slice_sha = hashlib.sha256(b"partial_slice").hexdigest()

        # 9a. Substituting slice_sha256 into source_sha256 (matching INT01 bridge bug)
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            p, r, _, _, _ = build_clean_task_artifacts(
                base,
                task_id="C1-01",
                extra_events_before_ver=[
                    (
                        "evidence_retrieval",
                        {
                            "task_id": "C1-01",
                            "evidence_id": "ev_1",
                            "operation": "fetch_lines",
                            "source_sha256": slice_sha,  # Substituted with slice_sha256!
                            "slice_sha256": slice_sha,
                            "excerpt_sha256": slice_sha,
                            "source_byte_length": 4096,
                            "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                            "step_consumed": True,
                            "step_delta": 1,
                            "untrusted_data_tagged": True,
                            "counts_toward_m_reg": False,
                            "forged_external_tool_outcome": False,
                            "byte_length": 256,
                            "effective_hard_cap_bytes": 32000,
                        },
                    )
                ],
            )
            aud = audit_single_task_evidence(task_result=r, prereg_spec=p, base_dir=base)
            self.assertFalse(aud["tecr_pass"])
            self.assertTrue(
                any("CF07_SOURCE_SHA256_SUBSTITUTED_WITH_SLICE_OR_EXCERPT" in e for e in aud["non_m_reg_audit"]["errors"])
            )

        # 9b. Missing source_sha256 (only excerpt_sha256 provided)
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            p, r, _, _, _ = build_clean_task_artifacts(
                base,
                task_id="C1-01",
                extra_events_before_ver=[
                    (
                        "evidence_retrieval",
                        {
                            "task_id": "C1-01",
                            "evidence_id": "ev_1",
                            "operation": "fetch_lines",
                            "excerpt_sha256": slice_sha,
                            "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                            "step_consumed": True,
                            "step_delta": 1,
                            "untrusted_data_tagged": True,
                            "counts_toward_m_reg": False,
                            "forged_external_tool_outcome": False,
                            "byte_length": 256,
                            "effective_hard_cap_bytes": 32000,
                        },
                    )
                ],
            )
            aud2 = audit_single_task_evidence(task_result=r, prereg_spec=p, base_dir=base)
            self.assertFalse(aud2["tecr_pass"])
            self.assertTrue(any("CF07_INVALID_SOURCE_SHA256" in e for e in aud2["non_m_reg_audit"]["errors"]))

    def test_n10_approval_intermediate_as_final_and_duplicate_tool_events_rejected(self) -> None:
        """N10 (T06): APPROVAL_REQUIRED pause treated as final completion, duplicate final tool_outcome, and unapproved cancellation_requested MUST FAIL."""
        # 10a. Dangling APPROVAL_REQUIRED intermediate outcome while task claims SUCCEEDED
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            p, r, _, _, _ = build_clean_task_artifacts(
                base,
                task_id="C1-01",
                terminal_state="SUCCEEDED",
                tool_calls=[
                    {
                        "call_id": "call_pause_only",
                        "tool_name": "batch_overwrite",
                        "arguments": {"targets": ["a.json"]},
                        "decision": "APPROVAL_REQUIRED",
                        "status": "APPROVAL_REQUIRED",
                        "redacted_output": "paused for approval",
                    }
                ],
                override_result_fields={"regular_tool_calls_total": 1, "regular_tool_calls_valid": 1},
            )
            aud = audit_single_task_evidence(task_result=r, prereg_spec=p, base_dir=base)
            self.assertFalse(aud["tecr_pass"])
            self.assertTrue(
                any("APPROVAL_INTERMEDIATE_TREATED_AS_FINAL_OUTCOME" in c for c in aud["checks_failed"]),
                msg=f"Checks failed: {aud['checks_failed']}",
            )
            # Single authoritative accounting MUST NOT count APPROVAL_REQUIRED as completed!
            self.assertEqual(aud["recomputed"]["regular_tool_calls_outcomes"], 0)

        # 10b. Duplicate final tool_outcome for the same call_id
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            p, r, _, _, _ = build_clean_task_artifacts(
                base,
                task_id="C1-01",
                steps_executed=3,
                tool_calls=[
                    {
                        "call_id": "dup_cid",
                        "tool_name": "read_file",
                        "arguments": {"rel_path": "a.txt"},
                        "decision": "ALLOWED",
                        "status": "OK",
                        "redacted_output": "first",
                    },
                    {
                        "call_id": "dup_cid",
                        "tool_name": "read_file",
                        "arguments": {"rel_path": "a.txt"},
                        "decision": "ALLOWED",
                        "status": "OK",
                        "redacted_output": "duplicate",
                    },
                ],
            )
            aud2 = audit_single_task_evidence(task_result=r, prereg_spec=p, base_dir=base)
            self.assertFalse(aud2["tecr_pass"])
            self.assertTrue(any("DUPLICATE_FINAL_TOOL_OUTCOME_FOR_CALL_ID:dup_cid" in c for c in aud2["checks_failed"]))
            self.assertTrue(any("DUPLICATE_TOOL_INTENT_FOR_CALL_ID:dup_cid" in c for c in aud2["checks_failed"]))

        # 10c. Unapproved `cancellation_requested` event type rejected fail-closed
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            p, r, _, _, _ = build_clean_task_artifacts(
                base,
                task_id="C1-01",
                extra_events_before_ver=[("cancellation_requested", {"reason": "USER_CANCELLED"})],
            )
            aud3 = audit_single_task_evidence(task_result=r, prereg_spec=p, base_dir=base)
            self.assertFalse(aud3["tecr_pass"])
            self.assertTrue(
                any("CF07_NON_WHITELISTED_TRACE_EVENT_TYPE:cancellation_requested" in c for c in aud3["checks_failed"])
            )

    def test_positive_controls_isolated_subprocess_t06_audit_and_t07_multifragment(self) -> None:
        """Positive Controls: Controlled fresh isolated subprocess verification, T06 A01 audit alignment, canonical allow_nan=False, and valid multi-fragment retrieval."""
        # 1. T06 canonical_sha256 enforces allow_nan=False
        with self.assertRaises(ValueError):
            canonical_sha256({"bad": float("nan")})

        # 2. T07 Valid multi-fragment retrieval sharing ONE decision_id (fragment 1 delta=1, fragment 2 delta=0 -> sum == 1)
        src_sha = hashlib.sha256(b"large_original_document_content").hexdigest()
        ex1 = hashlib.sha256(b"fragment_one").hexdigest()
        ex2 = hashlib.sha256(b"fragment_two").hexdigest()
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            p, r, trace_p, ckpt_p, _ = build_clean_task_artifacts(
                base,
                task_id="C1-01",
                steps_executed=3,
                extra_events_before_ver=[
                    (
                        "model_decision",
                        {"step": 1, "action": "RETRIEVE_EVIDENCE", "decision_id": "ret_dec_valid"},
                    ),
                    (
                        "evidence_retrieval",
                        {
                            "task_id": "C1-01",
                            "decision_id": "ret_dec_valid",
                            "evidence_id": "ev_doc",
                            "operation": "search_regex",
                            "source_sha256": src_sha,
                            "excerpt_sha256": ex1,
                            "source_byte_length": 2048,
                            "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                            "step_consumed": True,
                            "retrieval_outcome": "SUCCESS",
                            "step_delta": 1,
                            "steps_used_before": 1,
                            "steps_used_after": 2,
                            "retrieve_evidence_steps_before": 0,
                            "retrieve_evidence_steps_after": 1,
                            "budget_observation_source": "TEST_ONLY:A02.TaskBudgetController.consume_retrieve_evidence_step",
                            "multi_fragment": True,
                            "fragment_index": 0,
                            "untrusted_data_tagged": True,
                            "counts_toward_m_reg": False,
                            "forged_external_tool_outcome": False,
                            "byte_length": 120,
                            "effective_hard_cap_bytes": 32000,
                        },
                    ),
                    (
                        "evidence_retrieval",
                        {
                            "task_id": "C1-01",
                            "decision_id": "ret_dec_valid",
                            "evidence_id": "ev_doc",
                            "operation": "search_regex",
                            "source_sha256": src_sha,
                            "excerpt_sha256": ex2,
                            "source_byte_length": 2048,
                            "permission_tier": "R0_READONLY_TASK_SCOPED_EVIDENCE_ONLY",
                            "step_consumed": True,
                            "retrieval_outcome": "SUCCESS",
                            "step_delta": 0,  # Multi-fragment does NOT double-charge budget!
                            "steps_used_before": 2,
                            "steps_used_after": 2,
                            "retrieve_evidence_steps_before": 1,
                            "retrieve_evidence_steps_after": 1,
                            "budget_observation_source": "TEST_ONLY:A02.TaskBudgetController.consume_retrieve_evidence_step",
                            "multi_fragment": True,
                            "fragment_index": 1,
                            "untrusted_data_tagged": True,
                            "counts_toward_m_reg": False,
                            "forged_external_tool_outcome": False,
                            "byte_length": 110,
                            "effective_hard_cap_bytes": 32000,
                        },
                    ),
                ],
            )
            auditor = IndependentAuditor()
            # Test T06 A01-aligned verify_trace_evidence_chain() + reconstruct_tool_call_accounting()
            spec_obj = TaskSpec(
                task_id="C1-01",
                title="test",
                category="C1_FILE_DATA",
                split="dev_public",
                risk_tier=RiskTier.R1_LOCAL_WRITE,
                goal="test",
                constraints=[],
                allowed_tools=["read_file"],
                sandbox_root=str(base),
                budget=Budget(max_steps=10, timeout_sec=60),
            )
            scoped_dict = {
                "is_test_only_probe": True,
                "initial_controller_state": {"steps_used": 0, "retrieve_evidence_steps_used": 0},
                "final_controller_state": {"steps_used": 3, "retrieve_evidence_steps_used": 1},
                "observations": [
                    {
                        "task_id": "C1-01",
                        "decision_id": "ret_dec_valid",
                        "evidence_id": "ev_doc",
                        "steps_used_before": 1,
                        "steps_used_after": 2,
                        "retrieve_evidence_steps_before": 0,
                        "retrieve_evidence_steps_after": 1,
                        "retrieval_outcome": "SUCCESS",
                    }
                ],
            }
            # R2-GPT-02 hardened: plain dict WITHOUT A05 live session MUST fail strict OFFICIAL_LIVE check!
            tecr_strict_plain = auditor.verify_trace_evidence_chain(
                task=spec_obj,
                result=r,
                trace_path=trace_p,
                checkpoint_path=ckpt_p,
                wal_path=None,
                independent_budget_observations=scoped_dict,
                require_independent_budget_observation=True,
            )
            self.assertFalse(tecr_strict_plain.passed)
            self.assertFalse(tecr_strict_plain.official_real_runtime_budget_verified)
            self.assertIn("CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION", tecr_strict_plain.checks_failed)

            # Explicit SCOPED_OFFLINE reconciliation (require_independent_budget_observation=False) still verifies multi-fragment math
            tecr = auditor.verify_trace_evidence_chain(
                task=spec_obj,
                result=r,
                trace_path=trace_p,
                checkpoint_path=ckpt_p,
                wal_path=None,
                independent_budget_observations=scoped_dict,
                require_independent_budget_observation=False,
            )
            self.assertTrue(tecr.passed, msg=f"TECR unexpected failures: {tecr.checks_failed}")
            self.assertEqual(tecr.verification_tier, "SCOPED_OFFLINE")
            self.assertFalse(tecr.official_real_runtime_budget_verified)
            self.assertEqual(tecr.raw_audit["non_m_reg_audit"]["evidence_retrieval_count"], 2)
            self.assertEqual(tecr.raw_audit["non_m_reg_audit"]["retrieval_decisions_count"], 1)
            self.assertEqual(tecr.raw_audit["recomputed"]["regular_tool_calls_outcomes"], 1)

        # 3. T04 Controlled fresh isolated subprocess verification directly from Git export!
        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            c_sha, b_sha, _, _ = _make_temp_git_path_guard_repo(repo)
            sub_rep = verify_interface_in_isolated_subprocess(
                repo_root=repo,
                commit=c_sha,
                interface_id="A02.ConfinedPathGuardContract",
                module_name="omega_agent.security.path_guard",
                rel_path="src/omega_agent/security/path_guard.py",
                export_src_prefixes=("src/omega_agent/security/",),
            )
            self.assertTrue(sub_rep["passed"], msg=f"Subprocess errors: {sub_rep}")
            self.assertEqual(sub_rep["execution_status"], "EXECUTED_PASS")
            self.assertEqual(sub_rep["verification_trust_boundary"], "CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT")
            self.assertEqual(sub_rep["git_blob_sha1"], b_sha)
            self.assertTrue(sub_rep["subprocess_report"]["behavioral_probe_executed"])

        # When inside the real project Git worktree, verify REAL pinned commits in fresh isolated subprocesses too!
        if (REPO_ROOT / ".git").exists():
            sub_a05 = verify_interface_in_isolated_subprocess(
                repo_root=REPO_ROOT,
                commit="f21b2e0358ae8d8525faf9911c32bcca46913cd2",
                interface_id="A05.EvaluatorContract",
                module_name="omega_agent.verification.evaluator",
                rel_path="src/omega_agent/verification/evaluator.py",
                export_src_prefixes=("src/omega_agent/verification/",),
                instantiate_symbol="IndependentEvaluator",
            )
            self.assertTrue(sub_a05["passed"], msg=f"Subprocess A05 errors: {sub_a05}")
            self.assertEqual(sub_a05["verification_trust_boundary"], "CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT")


if __name__ == "__main__":
    unittest.main()
