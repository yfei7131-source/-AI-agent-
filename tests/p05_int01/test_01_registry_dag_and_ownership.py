"""T01/T02/T04: Real 8-package import, 10 public types identity, 18-interface registry & 25-edge init DAG."""

from __future__ import annotations

import importlib
import pathlib
import unittest

from omega_agent import contracts as a01_contracts
from omega_agent.runtime.integration.adapters import ConfinedPathGuardBinding
from omega_agent.runtime.integration.dag import build_initialization_dag
from omega_agent.runtime.interface_registry import (
    FIXED_PUBLIC_TYPES_CHECKPOINT_COMMIT,
    build_runtime_interface_registry,
)
from omega_agent.security.path_guard import ConfinedPathGuard
from omega_agent.storage.state_store import StateStoreWAL
from omega_agent.tools.protocols import ConfinedPathGuardProtocol
from omega_agent.verification.auditor import verify_audit_isolation_ast

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


class TestRegistryDagAndTypeIdentity(unittest.TestCase):
    def test_all_eight_core_packages_import_cleanly(self) -> None:
        packages = (
            "omega_agent",
            "omega_agent.contracts",
            "omega_agent.runtime",
            "omega_agent.security",
            "omega_agent.planning",
            "omega_agent.tools",
            "omega_agent.context",
            "omega_agent.storage",
            "omega_agent.verification",
        )
        for pkg in packages:
            mod = importlib.import_module(pkg)
            self.assertIsNotNone(mod, f"Failed to import {pkg}")

    def test_ten_public_types_identity_across_windows(self) -> None:
        reg = build_runtime_interface_registry(REPO_ROOT)
        ident = reg.verify_public_types_identity()
        self.assertTrue(ident["all_10_types_identical_across_bound_windows"], ident)
        self.assertEqual(ident["contracts_blob_sha1"], "58ef0d27d83fb53384014cca8a13a634154e418a")
        self.assertEqual(ident["package_init_blob_sha1"], "07d5b52740e955238c216bfead6591b14a07d8ff")
        self.assertEqual(
            ident["a05_public_types_binding_status"]["binding_mode"],
            "A01_P05_RUNTIME_MODULE_BOUND",
        )
        self.assertTrue(ident["a05_public_types_binding_status"]["a01_types_ready_verified"])

    def test_18_canonical_interfaces_derived_from_authoritative_contract(self) -> None:
        reg = build_runtime_interface_registry(REPO_ROOT)
        report = reg.export_mapping_report()
        self.assertEqual(report["total_interfaces"], 18)
        self.assertEqual(report["verified_bound_count"], 18, report)
        self.assertEqual(report["failed_count"], 0)
        self.assertEqual(len(reg.registered_interfaces), 18)

        # Public types checkpoint commit recorded
        pub = reg.get("A01.PublicTypesRegistry")
        self.assertEqual(pub.fixed_source_commit, FIXED_PUBLIC_TYPES_CHECKPOINT_COMMIT)

        # A02.ConfinedPathGuardContract distinguishes module functions & instance methods
        pg_rec = reg.get("A02.ConfinedPathGuardContract")
        self.assertEqual(pg_rec.binding_category, "DUAL_SURFACE_MODULE_AND_CLASS")
        for mod_fn in ("read_confined_bytes", "write_confined_text", "snapshot_confined_dir_sha256"):
            self.assertIn(mod_fn, pg_rec.inspected_signatures)
        for cls_m in (
            "ConfinedPathGuard.read_bytes",
            "ConfinedPathGuard.write_text",
            "ConfinedPathGuard.snapshot_dir_sha256",
        ):
            self.assertIn(cls_m, pg_rec.inspected_signatures)

        # ConfinedPathGuardBinding exposes both surfaces & satisfies A04 ConfinedPathGuardProtocol
        binding = ConfinedPathGuardBinding(REPO_ROOT)
        self.assertIsInstance(binding.instance, ConfinedPathGuard)
        self.assertIsInstance(binding, ConfinedPathGuardProtocol)

        # A04.StateStoreWALContract exposes authoritative P04 methods (NOT old A05 misnamed probes)
        wal_rec = reg.get("A04.StateStoreWALContract")
        self.assertIn("StateStoreWAL.record_wal_intent", wal_rec.inspected_signatures)
        self.assertIn("StateStoreWAL.record_wal_committed", wal_rec.inspected_signatures)
        self.assertTrue(hasattr(StateStoreWAL, "record_wal_intent"))
        self.assertTrue(hasattr(StateStoreWAL, "record_wal_committed"))
        self.assertFalse(hasattr(StateStoreWAL, "record_side_effect_intent"))
        self.assertFalse(hasattr(StateStoreWAL, "record_side_effect_committed"))

    def test_dynamic_25_edge_initialization_dag_acyclic_and_complete(self) -> None:
        dag = build_initialization_dag(REPO_ROOT)
        self.assertTrue(dag.is_acyclic)
        self.assertEqual(len(dag.canonical_interfaces), 18)
        self.assertEqual(len(dag.edges), 25)
        self.assertEqual(dag.intra_window_edge_count, 10)
        self.assertEqual(dag.cross_window_edge_count, 15)
        self.assertEqual(len(dag.topological_order), 18)
        # C03-B edge MUST be present from real DEPENDENCIES.json
        self.assertIn("A02.ConfinedPathGuardContract", dag.providers_of("A04.ToolGatewayContract"))
        ok, violations = dag.verify_startup_sequence(list(dag.topological_order))
        self.assertTrue(ok, violations)

    def test_a05_verification_package_ast_isolation_intact(self) -> None:
        res = verify_audit_isolation_ast(REPO_ROOT / "src" / "omega_agent" / "verification")
        self.assertTrue(res["valid"])
        self.assertEqual(res["violations"], [])

    def test_tool_outcome_preserves_exact_10_r4_fields(self) -> None:
        import dataclasses

        fields = tuple(f.name for f in dataclasses.fields(a01_contracts.ToolOutcome))
        self.assertEqual(len(fields), 10)
        self.assertEqual(
            fields,
            (
                "call_id",
                "tool_name",
                "status",
                "output",
                "error_code",
                "error_message",
                "side_effect_id",
                "duration_ms",
                "audit_event",
                "approval_request",
            ),
        )


if __name__ == "__main__":
    unittest.main()
