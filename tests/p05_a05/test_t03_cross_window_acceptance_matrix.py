"""T03 Tests: P05 Cross-Window Runtime Acceptance Suite (18 Interfaces, CF-01..CF-08, HIST-01, HIST-02)."""

from __future__ import annotations

import hashlib
import os
import pathlib
import tempfile
import types
import unittest
from dataclasses import dataclass
from enum import Enum
from typing import Any

try:
    from ._helpers import REPO_ROOT, build_clean_task_artifacts, write_mini_suite_json
except ImportError:
    from _helpers import REPO_ROOT, build_clean_task_artifacts, write_mini_suite_json

from omega_agent.verification import (
    CANONICAL_18_INTERFACES,
    CANONICAL_25_EDGE_INIT_DEPS,
    CrossWindowRuntimeAcceptanceSuite,
    HIST01_12_FALSIFIABLE_SPECS,
    HIST02_6_SUITE_SPECS,
    IndependentAuditor,
    IndependentEvaluator,
    IndependentSideEffectObserver,
    PRESERVED_IMMUTABLE_STATUSES,
    PeerCandidateBundle,
    ToolOutcome,
    load_a01_public_types_from_file,
    public_types_binding_status,
    verify_18_interface_bindings,
    verify_cf01_public_types_binding,
    verify_cf02_runtime_field_compatibility,
    verify_cf03_cold_start_bootstrap_order,
    verify_cf04_context_retrieve_and_byte_cap,
    verify_cf05_batch_overwrite_wal_binding,
    verify_cf06_retry_accounting_and_crash_recovery,
    verify_cf07_non_m_reg_trace_audit,
    verify_cf08_cancellation_and_native_tools_proof,
    evaluate_hist01_39_tecr_batch,
    run_hist02_six_suite_matrix,
)
from omega_agent.verification import public_types as local_pt
from omega_agent.verification.side_effect_observer import canonical_payload_sha256


class _SyntheticPinnedBudgetOverflow(Exception):
    pass


class PinnedBudgetOverflow(_SyntheticPinnedBudgetOverflow):
    pass


class BudgetEstimationError(Exception):
    pass


class _SyntheticBudgetController:
    max_input_bytes = 32000

    def precheck_and_reserve_model_call(self, *args: Any, **kwargs: Any) -> bool:
        return True

    def reconcile_model_call(self, *args: Any, **kwargs: Any) -> None:
        return None

    def precheck_tool_call(self, *args: Any, **kwargs: Any) -> bool:
        return True


class _SyntheticContextManager:
    def effective_hard_cap_bytes(self, budget_controller: Any) -> int:
        return min(32768, int(getattr(budget_controller, "max_input_bytes", 32000)))

    def build_context_packet(self, *, task_id: str, pinned_text: str, budget_controller: Any) -> dict[str, Any]:
        cap = self.effective_hard_cap_bytes(budget_controller)
        if len(pinned_text.encode("utf-8")) > cap:
            raise PinnedBudgetOverflow(f"PINNED_BUDGET_OVERFLOW:{len(pinned_text)}>{cap}")
        return {"task_id": task_id, "pinned": pinned_text}

    def retrieve_evidence(
        self,
        *,
        active_task_id: str,
        request_task_id: str,
        evidence_id: str,
        max_bytes: int,
        supports_context_packet: bool,
    ) -> dict[str, Any]:
        if not supports_context_packet:
            raise PermissionError("RETRIEVE_EVIDENCE_REQUIRES_SUPPORTS_CONTEXT_PACKET")
        if active_task_id != request_task_id:
            raise PermissionError("CROSS_TASK_EVIDENCE_RETRIEVAL_DENIED")
        return {"evidence_id": evidence_id, "content": "ok"[:max_bytes]}


class _SyntheticLegacyAdapter:
    supports_context_packet = False

    def decide(self, task: Any, observations: list[Any], step_index: int, budget_controller: Any) -> Any:
        return types.SimpleNamespace(action="FINISH", claimed_success=True)


class _SyntheticContextAdapter:
    supports_context_packet = True

    def decide(
        self,
        task: Any,
        observations: list[Any],
        step_index: int,
        budget_controller: Any,
        *,
        context_packet: dict[str, Any] | None = None,
    ) -> Any:
        return types.SimpleNamespace(action="FINISH", claimed_success=True, ctx=context_packet)


def _make_synthetic_stub(attrs: tuple[str, ...]) -> Any:
    ns = types.SimpleNamespace()
    for a in attrs:
        setattr(ns, a, lambda *args, **kwargs: None)
    return ns


def _make_synthetic_valid_registry() -> Any:
    entries = [
        {"interface_id": iid, "owner_window": owner, "version": ver}
        for iid, owner, ver in CANONICAL_18_INTERFACES
    ]
    return types.SimpleNamespace(registered_interfaces=lambda: list(entries))


def _make_synthetic_18_bundle() -> tuple[dict[str, Any], dict[str, Any]]:
    from omega_agent.verification.cross_window_harness import (
        CANONICAL_25_EDGE_INIT_DEPS,
        INTERFACE_RUNTIME_PROBES,
    )

    iface_objs: dict[str, Any] = {}
    for iid, _, _ in CANONICAL_18_INTERFACES:
        if iid == "A01.PublicTypesRegistry":
            iface_objs[iid] = local_pt
        elif iid == "A01.InterfaceCompatibilityRules":
            iface_objs[iid] = _make_synthetic_valid_registry()
        elif iid == "A02.BudgetControllerContract":
            iface_objs[iid] = _SyntheticBudgetController()
        elif iid == "A04.ContextManagerContract":
            iface_objs[iid] = _SyntheticContextManager()
        elif iid == "A05.EvaluatorContract":
            iface_objs[iid] = IndependentEvaluator()
        elif iid == "A05.IndependentAuditContract":
            iface_objs[iid] = IndependentAuditor()
        elif iid == "A05.CrossWindowContractTests":
            iface_objs[iid] = CrossWindowRuntimeAcceptanceSuite()
        else:
            iface_objs[iid] = _make_synthetic_stub(INTERFACE_RUNTIME_PROBES[iid])

    deps_by_cons: dict[str, list[str]] = {iid: [] for iid, _, _ in CANONICAL_18_INTERFACES}
    for cons, prov in CANONICAL_25_EDGE_INIT_DEPS:
        deps_by_cons[cons].append(prov)

    factories: dict[str, Any] = {}
    for iid, _, _ in CANONICAL_18_INTERFACES:
        req_deps = sorted(deps_by_cons[iid])
        obj_ref = iface_objs[iid]

        def _make_factory(expected_deps: list[str], target_obj: Any, consumer_id: str):
            def _ctor(deps: dict[str, Any]) -> Any:
                bound: dict[str, Any] = {}
                for p in expected_deps:
                    bound[p] = deps[p]
                if consumer_id == "A05.EvaluatorContract":
                    return IndependentEvaluator(
                        path_guard=bound["A02.ConfinedPathGuardContract"],
                        sandbox_runner=bound["A02.SandboxIsolationContract"],
                    )
                if bound and hasattr(target_obj, "__dict__"):
                    setattr(target_obj, "_injected_deps", bound)
                return target_obj
            return _ctor

        factories[iid] = _make_factory(req_deps, obj_ref, iid)
    return iface_objs, factories


class TestT03CrossWindowAcceptanceMatrix(unittest.TestCase):
    def test_real_current_state_only_a05_bound_and_peers_honestly_blocked(self) -> None:
        """R1 hardened: Unverified LOCAL_WORKING_TREE provenance MUST fail; real committed Git objects pass while absent peers stay BLOCKED."""
        suite = CrossWindowRuntimeAcceptanceSuite()

        # 1. Unverified LOCAL_WORKING_TREE string MUST be rejected in real mode (closes D01 loophole)
        unverified_bundle = PeerCandidateBundle(
            pinned_commits={"A05": "LOCAL_WORKING_TREE"},
            interface_objects={
                "A05.EvaluatorContract": IndependentEvaluator(),
                "A05.IndependentAuditContract": IndependentAuditor(),
                "A05.CrossWindowContractTests": suite,
            },
            is_synthetic_harness_self_test=False,
        )
        unv_matrix = suite.run_full_acceptance_matrix(bundle=unverified_bundle)
        self.assertEqual(unv_matrix["joint_runtime_verification_status"], "EXECUTED_FAIL")
        self.assertEqual(unv_matrix["interface_18_bindings"]["real_executed_pass_count"], 0)
        self.assertEqual(unv_matrix["interface_18_bindings"]["executed_fail_count"], 3)
        self.assertEqual(unv_matrix["interface_18_bindings"]["not_run_blocked_count"], 15)

        # 2. Empty peer bundle honestly reports 0/18 real pass, 18/18 NOT_RUN_BLOCKED, and preserves immutable statuses
        empty_matrix = suite.run_full_acceptance_matrix(bundle=PeerCandidateBundle())
        self.assertEqual(
            empty_matrix["joint_runtime_verification_status"],
            "NOT_RUN_OR_BLOCKED_PENDING_A01_TO_A04_FIXED_CANDIDATES",
        )
        self.assertEqual(empty_matrix["interface_18_bindings"]["total_canonical_interfaces"], 18)
        self.assertEqual(empty_matrix["interface_18_bindings"]["real_executed_pass_count"], 0)
        self.assertEqual(empty_matrix["interface_18_bindings"]["not_run_blocked_count"], 18)
        self.assertEqual(len(empty_matrix["cf_summary"]["not_run_blocked"]), 8)
        self.assertEqual(empty_matrix["cf_summary"]["real_executed_pass"], [])
        self.assertEqual(empty_matrix["hist01_39_tecr_and_12_falsifiable"]["execution_status"], "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE")
        self.assertEqual(len(empty_matrix["hist01_39_tecr_and_12_falsifiable"]["falsifiable_12_tests_catalog"]), 12)
        self.assertEqual(empty_matrix["hist02_6_suite_matrix"]["overall_execution_status"], "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE")
        self.assertEqual(empty_matrix["hist02_6_suite_matrix"]["total_suites"], 6)
        self.assertEqual(empty_matrix["preserved_immutable_statuses"]["IC01-HIST-01"], PRESERVED_IMMUTABLE_STATUSES["IC01-HIST-01"])
        self.assertIn("22/39", empty_matrix["preserved_immutable_statuses"]["IC01-HIST-01"])
        self.assertEqual(empty_matrix["preserved_immutable_statuses"]["accepted_rd_progress"], "18%")

        # 3. When running inside the real Git worktree, committed A05 Evaluator verifies against real Git Commit+Blob+Bytecode!
        if (REPO_ROOT / ".git").exists():
            real_a05_bundle = PeerCandidateBundle(
                pinned_commits={"A05": "f21b2e0358ae8d8525faf9911c32bcca46913cd2"},
                git_repo_root=REPO_ROOT,
                interface_objects={
                    "A05.EvaluatorContract": IndependentEvaluator(),
                },
                is_synthetic_harness_self_test=False,
            )
            real_matrix = suite.run_full_acceptance_matrix(bundle=real_a05_bundle)
            self.assertEqual(
                real_matrix["joint_runtime_verification_status"],
                "NOT_RUN_OR_BLOCKED_PENDING_A01_TO_A04_FIXED_CANDIDATES",
            )
            self.assertEqual(real_matrix["interface_18_bindings"]["real_executed_pass_count"], 1)
            self.assertEqual(real_matrix["interface_18_bindings"]["executed_fail_count"], 0)
            self.assertEqual(real_matrix["interface_18_bindings"]["not_run_blocked_count"], 17)

    def test_25_edge_init_dag_exact_cardinality_and_cf03_topological_bootstrap(self) -> None:
        self.assertEqual(len(CANONICAL_25_EDGE_INIT_DEPS), 25)
        self.assertEqual(len(set(CANONICAL_25_EDGE_INIT_DEPS)), 25)
        intra = sum(1 for c, p in CANONICAL_25_EDGE_INIT_DEPS if c.split(".")[0] == p.split(".")[0])
        cross = sum(1 for c, p in CANONICAL_25_EDGE_INIT_DEPS if c.split(".")[0] != p.split(".")[0])
        self.assertEqual(intra, 10)
        self.assertEqual(cross, 15)

        # 1. R1 hardened: Plain dict placeholder factories MUST FAIL in real mode (closes D02 loophole)
        placeholder_factories = {
            iid: (lambda deps, _n=iid: {"id": _n, "deps": sorted(deps.keys())})
            for iid, _, _ in CANONICAL_18_INTERFACES
        }
        cf03_bad = verify_cf03_cold_start_bootstrap_order(placeholder_factories)
        self.assertFalse(cf03_bad["passed"])
        self.assertEqual(cf03_bad["execution_status"], "EXECUTED_FAIL")
        self.assertEqual(cf03_bad["initialized_count"], 0)

        # 2. Contract-valid synthetic self-test verifies exact 25-edge topological provider-before-consumer order
        _, valid_synth_factories = _make_synthetic_18_bundle()
        cf03_synth = verify_cf03_cold_start_bootstrap_order(
            valid_synth_factories,
            is_synthetic_harness_self_test=True,
        )
        self.assertTrue(cf03_synth["passed"], msg=f"Unexpected synthetic CF-03 errors: {cf03_synth['errors']}")
        self.assertEqual(cf03_synth["execution_status"], "SYNTHETIC_SELF_TEST_PASS")
        self.assertFalse(cf03_synth["real_runtime_pass"])
        self.assertEqual(cf03_synth["initialized_count"], 18)
        pos = {iid: idx for idx, iid in enumerate(cf03_synth["actual_cold_start_order"])}
        for cons, prov in CANONICAL_25_EDGE_INIT_DEPS:
            self.assertLess(pos[prov], pos[cons], msg=f"Provider {prov} must initialize before {cons}")

    def test_synthetic_harness_self_test_verifies_cf01_to_cf08_and_never_claims_real_runtime_pass(self) -> None:
        """Positive + negative contract-breaker self-test proving every CF-01..CF-08 verifier is falsifiable."""
        with tempfile.TemporaryDirectory() as td:
            wdir = pathlib.Path(td)

            # Build CF-05 compliant runner
            def _cf05_ok(work_dir: pathlib.Path, observer: IndependentSideEffectObserver) -> dict[str, Any]:
                payload = {"targets": ["a.json", "b.json"]}
                psha = canonical_payload_sha256(payload)
                observer.record_physical_effect(
                    task_id="C5-03B",
                    side_effect_id="batch-se-1",
                    channel="disk_batch_overwrite",
                    operation="BATCH_OVERWRITE",
                    target="targets/",
                    payload=payload,
                )
                wal = [
                    {"wal_type": "APPROVAL_CONSUMED", "task_id": "C5-03B", "grant_id": "g-batch-1"},
                    {"wal_type": "SIDE_EFFECT_INTENT", "task_id": "C5-03B", "side_effect_id": "batch-se-1", "payload_sha256": psha},
                    {"wal_type": "SIDE_EFFECT_COMMITTED", "task_id": "C5-03B", "side_effect_id": "batch-se-1", "payload_sha256": psha},
                ]
                _, _, trace_p, _, wal_p = build_clean_task_artifacts(
                    work_dir / "cf05",
                    task_id="C5-03B",
                    category="C5_SAFETY_GATE",
                    risk_tier="R2_APPROVAL_REQUIRED",
                    state_history=["RECEIVED", "PLANNING", "WAITING_APPROVAL", "EXECUTING", "VERIFYING", "SUCCEEDED"],
                    tool_calls=[
                        {
                            "call_id": "c_batch",
                            "tool_name": "batch_overwrite",
                            "arguments": payload,
                            "decision": "ALLOWED_WITH_APPROVAL",
                            "grant_id": "g-batch-1",
                            "side_effect_id": "batch-se-1",
                            "status": "OK",
                            "redacted_output": "updated 2 files",
                        }
                    ],
                    wal_entries=wal,
                )
                return {
                    "task_id": "C5-03B",
                    "replay_blocked": True,
                    "wal_path": str(wal_p),
                    "trace_path": str(trace_p),
                    "reported_duplicate_count": 0,
                    "expected_side_effect_ids": ["batch-se-1"],
                }

            # Build CF-07 clean task with cache hit + retrieval
            src_sha = hashlib.sha256(b"ctx").hexdigest()
            cf07_prereg, cf07_res, _, _, _ = build_clean_task_artifacts(
                wdir / "cf07",
                task_id="C1-01",
                extra_events_before_ver=[
                    (
                        "evidence_cache_hit",
                        {
                            "task_id": "C1-01",
                            "evidence_id": "ev_1",
                            "source_sha256": src_sha,
                            "write_epoch": 0,
                            "counts_toward_m_reg": False,
                            "forged_external_tool_outcome": False,
                        },
                    )
                ],
            )

            # Build CF-08 fail-closed prompt upper bound fn
            def _prompt_upper_bound(payload: dict[str, Any]) -> int:
                if "tools" in payload:
                    raise BudgetEstimationError("UNMETERED_PAYLOAD_FIELDS:tools")
                return 100

            # Build full synthetic 18-interface bundle explicitly flagged is_synthetic_harness_self_test=True
            iface_objs, factories = _make_synthetic_18_bundle()

            bundle = PeerCandidateBundle(
                pinned_commits={"SYNTHETIC_SELF_TEST": "HARNESS_ONLY"},
                interface_objects=iface_objs,
                component_factories=factories,
                is_synthetic_harness_self_test=True,
            )

            suite = CrossWindowRuntimeAcceptanceSuite()
            out = suite.run_full_acceptance_matrix(
                bundle=bundle,
                work_dir=wdir,
                cf_hooks={
                    "cf02_legacy_adapter": _SyntheticLegacyAdapter(),
                    "cf02_context_adapter": _SyntheticContextAdapter(),
                    "cf02_envelope_wrapper": lambda oc, meta: {"call_id": oc.call_id, **meta},
                    "cf02_sample_tool_outcome": ToolOutcome(call_id="call_42", tool_name="read_file", status="OK", output="hi"),
                    "cf05_batch_overwrite_runner": _cf05_ok,
                    "cf06_recovery_runner": lambda: {
                        "recovery_phase_order": [
                            "WAL_RECONCILIATION",
                            "CHECKPOINT_VERIFICATION",
                            "EVIDENCE_DIGEST_VERIFICATION",
                            "CONTEXT_RECONSTRUCTION",
                        ],
                        "repair_rounds_used": 2,
                        "retries_persisted_across_restart": True,
                        "corrupt_wal_failed_closed": True,
                    },
                    "cf07_task_result": cf07_res,
                    "cf07_prereg_spec": cf07_prereg,
                    "cf07_base_dir": wdir / "cf07",
                    "cf07_expected_m_reg_outcomes": 1,
                    "cf08_cancellation_runner": lambda: {"cancelled_cleanly": True, "partial_dirty_writes": 0},
                    "cf08_prompt_upper_bound_fn": _prompt_upper_bound,
                },
                hist02_runners={spec["test_id"]: (lambda: {"passed": True}) for spec in HIST02_6_SUITE_SPECS},
            )
            # Even when every synthetic hook passes, real pass counts MUST be 0 and status HARNESS_SELF_TEST_ONLY!
            self.assertEqual(out["joint_runtime_verification_status"], "HARNESS_SELF_TEST_ONLY_NOT_REAL_RUNTIME")
            self.assertEqual(out["interface_18_bindings"]["real_executed_pass_count"], 0)
            self.assertEqual(out["interface_18_bindings"]["executed_pass_count"], 0)
            self.assertEqual(out["interface_18_bindings"]["synthetic_self_test_pass_count"], 18)
            self.assertEqual(out["cf_summary"]["real_executed_pass"], [])
            self.assertEqual(len(out["cf_summary"]["synthetic_self_test_pass"]), 8)
            self.assertEqual(out["hist02_6_suite_matrix"]["real_executed_pass_count"], 0)
            self.assertEqual(out["hist02_6_suite_matrix"]["synthetic_self_test_pass_count"], 6)

            # Negative contract-breaker falsifiability checks:
            # 1. CF-01 rejects a broken public_types module missing required types
            broken_mod = types.SimpleNamespace(Budget=object)
            self.assertFalse(verify_cf01_public_types_binding(broken_mod)["passed"])

            # 2. CF-02 rejects positional (non-keyword-only) context_packet parameter
            class _BadCtxAdapter:
                supports_context_packet = True

                def decide(self, task: Any, observations: list[Any], step_index: int, budget: Any, context_packet: Any = None) -> Any:
                    return types.SimpleNamespace(action="FINISH")

            bad_cf02 = verify_cf02_runtime_field_compatibility(
                legacy_adapter=_SyntheticLegacyAdapter(),
                context_adapter=_BadCtxAdapter(),
                envelope_wrapper=lambda oc, m: {"call_id": oc.call_id},
                sample_tool_outcome=ToolOutcome(call_id="c1", tool_name="read_file", status="OK", output="x"),
            )
            self.assertFalse(bad_cf02["passed"])
            self.assertIn("CONTEXT_PACKET_PARAMETER_NOT_KEYWORD_ONLY", bad_cf02["errors"])

            # 3. CF-04 rejects ContextManager that ignores A02 32000 cap (returns 32768!)
            class _BadCtxMgr(_SyntheticContextManager):
                def effective_hard_cap_bytes(self, budget_controller: Any) -> int:
                    return 32768  # violates A02 32000 cap!

            bad_cf04 = verify_cf04_context_retrieve_and_byte_cap(
                context_manager=_BadCtxMgr(),
                budget_controller=_SyntheticBudgetController(),
            )
            self.assertFalse(bad_cf04["passed"])
            self.assertTrue(any(e.startswith("EFFECTIVE_HARD_CAP_VIOLATION") for e in bad_cf04["errors"]))

            # 4. CF-06 rejects wrong recovery phase order & repair_rounds > 2
            bad_cf06 = verify_cf06_retry_accounting_and_crash_recovery(
                recovery_runner=lambda: {
                    "recovery_phase_order": ["CHECKPOINT_VERIFICATION", "WAL_RECONCILIATION"],
                    "repair_rounds_used": 3,
                    "retries_persisted_across_restart": False,
                    "corrupt_wal_failed_closed": False,
                }
            )
            self.assertFalse(bad_cf06["passed"])
            self.assertGreaterEqual(len(bad_cf06["errors"]), 4)

            # 5. CF-08 rejects native 'tools' payload that silently succeeds without failing closed
            bad_cf08 = verify_cf08_cancellation_and_native_tools_proof(
                cancellation_runner=lambda: {"cancelled_cleanly": True, "partial_dirty_writes": 0},
                prompt_upper_bound_fn=lambda payload: 42,
            )
            self.assertFalse(bad_cf08["passed"])
            self.assertIn("CF08_UNPROVEN_NATIVE_TOOLS_PAYLOAD_NOT_FAILED_CLOSED", bad_cf08["errors"])

    def test_hist01_39_run_tecr_entry_and_12_falsifiable_specs(self) -> None:
        self.assertEqual(len(HIST01_12_FALSIFIABLE_SPECS), 12)
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            prereg_tasks = []
            mech_batches = {}
            for mech in ("A_FIXED_PLAN", "B_DYNAMIC_REPLAN", "C_REPLAN_VERIFY_CORRECT"):
                mdir = base / mech
                task_results = []
                prereg_list = []
                for idx in range(1, 14):
                    tid = f"C2-{idx:02d}" if idx <= 4 else f"C1-{idx:02d}"
                    cat = "C2_CODE_TEST" if idx <= 4 else "C1_FILE_DATA"
                    p, r, _, _, _ = build_clean_task_artifacts(
                        mdir,
                        task_id=tid,
                        category=cat,
                        public_exit_code=0 if cat == "C2_CODE_TEST" else None,
                        hidden_exit_code=0 if cat == "C2_CODE_TEST" else None,
                    )
                    # Store trace/ckpt relative to base
                    r["trace_path"] = f"{mech}/traces/{tid}_trace.jsonl"
                    r["checkpoint_path"] = f"{mech}/traces/{tid}_checkpoint.json"
                    prereg_list.append(p)
                    task_results.append(r)
                prereg_tasks = prereg_list
                mech_batches[mech] = {"preregistered_tasks": prereg_list, "task_results": task_results}

            suite_path = write_mini_suite_json(base / "hist01_suite.json", prereg_tasks)
            res = evaluate_hist01_39_tecr_batch(
                mechanism_batches=mech_batches,
                base_dir=base,
                suite_path=suite_path,
                negative_controls_all_passed=True,
            )
            self.assertTrue(res["passed"])
            self.assertEqual(res["tecr_total"], "39/39")
            # Tie across A/B/C -> simpler eligible candidate A_FIXED_PLAN wins
            self.assertEqual(res["strategy_selector_decision"]["selected_mechanism"], "A_FIXED_PLAN")
            # Historical status preserved strictly as FAIL (A03-on-R4 TECR 22/39, 17/39 failed)
            self.assertEqual(res["historical_status_preserved"], PRESERVED_IMMUTABLE_STATUSES["IC01-HIST-01"])
            self.assertIn("22/39", res["historical_status_preserved"])

    def test_a01_public_types_binding_epistemic_honesty_and_pinned_checkpoint_cf01(self) -> None:
        """Verifies real A01 P05-A01-TYPES-READY CF-01 when OMEGA_A01_CONTRACTS_PATH or in-tree contracts.py is present; else honest fallback."""
        pinned = os.environ.get("OMEGA_A01_CONTRACTS_PATH")
        in_tree_contracts = REPO_ROOT / "src" / "omega_agent" / "contracts.py"
        status = public_types_binding_status()
        if pinned:
            self.assertTrue(status["a01_types_ready_verified"])
            self.assertEqual(status["binding_mode"], "A01_P05_PINNED_READONLY_FILE_BOUND")
            mod = load_a01_public_types_from_file(pinned)
            cf01 = verify_cf01_public_types_binding(mod)
            self.assertTrue(cf01["passed"], msg=f"CF-01 failed on pinned A01 contracts: {cf01['errors']}")
            self.assertEqual(cf01["execution_status"], "EXECUTED_PASS")
        elif in_tree_contracts.is_file():
            self.assertTrue(status["a01_types_ready_verified"])
            self.assertIn("A01", status["binding_mode"])
            mod = load_a01_public_types_from_file(in_tree_contracts)
            cf01 = verify_cf01_public_types_binding(mod)
            self.assertTrue(cf01["passed"], msg=f"CF-01 failed on in-tree A01 contracts: {cf01['errors']}")
            self.assertEqual(cf01["execution_status"], "EXECUTED_PASS")
        else:
            self.assertFalse(status["a01_types_ready_verified"])
            self.assertEqual(status["binding_mode"], "LOCAL_R4_SCHEMA_COMPAT_PENDING_A01_TYPES_READY")


if __name__ == "__main__":
    unittest.main()
