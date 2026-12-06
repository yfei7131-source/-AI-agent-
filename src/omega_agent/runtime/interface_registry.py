"""Authoritative runtime view of A01.InterfaceCompatibilityRules (P05-INT01-A01 T02).

Strictly derives all 18 canonical P04 interfaces from `design/P04-PRE-A01/CONTRACT.json`
without maintaining a competing registry and without hardcoding PASS outcomes.
Inspects live imported Python modules, real classes/functions, real `inspect.signature`
strings, real disk Git Blob SHA-1s, fixed source commits, and declared dependencies.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib
import inspect
import json
import pathlib
from typing import Any

from omega_agent import contracts as a01_contracts
from omega_agent.runtime.integration.dag import (
    WINDOWS,
    InitializationDAGPlan,
    build_initialization_dag,
    default_repo_root,
    load_authoritative_registry_entries,
)

FIXED_MAIN_COMMIT: str = "9022974ca64fc44665825b83da9873fe45aa3fc3"
FIXED_PUBLIC_TYPES_CHECKPOINT_COMMIT: str = "dc997c7220a913447d84348622b87eb6fa318ffc"

P05_FIXED_WINDOW_COMMITS: dict[str, str] = {
    "A01": "e949e1c5509deb68ce834919e7c56c72d0be2bc6",
    "A02": "8b5849cad9e75212ecacda1282b0a1490de3d15a",
    "A03": "8e651110509e308160eb6607f54c96354bf93a61",
    "A04": "27e0be10f3bbf790ce1e1ad375ceec6cca7814e6",
    "A05": "5f4a089938c34069292165785caf41638afa0d76",
}


@dataclasses.dataclass(frozen=True)
class _BindingTargetSpec:
    """Internal locator describing where each authoritative interface is realized in P05 src/."""

    module_name: str
    binding_category: str  # MODULE_AND_TYPES | REAL_CLASS | DUAL_SURFACE_MODULE_AND_CLASS | STATIC_CONTRACT_AND_VIEW | MODULE_AND_CALLABLES
    primary_symbols: tuple[str, ...]
    required_members: tuple[tuple[str, str], ...]  # (owner_symbol_or_MODULE, attr_name)
    source_files: tuple[str, ...]
    source_commit_override: str | None = None
    compatibility_notes: str = ""


# Exact runtime realization descriptors for the 18 authoritative IDs declared in design/P04-PRE-A01/CONTRACT.json.
# The authoritative list of 18 interface_ids, owners, and declared versions is ALWAYS loaded from CONTRACT.json.
_INTERFACE_REALIZATION_TARGETS: dict[str, _BindingTargetSpec] = {
    "A01.PublicTypesRegistry": _BindingTargetSpec(
        module_name="omega_agent.contracts",
        binding_category="MODULE_AND_TYPES",
        primary_symbols=(
            "RuntimeState",
            "RiskTier",
            "VerifierVerdict",
            "Budget",
            "TaskSpec",
            "ToolCall",
            "ToolOutcome",
            "ModelDecision",
            "VerificationReport",
            "TaskExecutionResult",
            "compute_effective_hard_cap_bytes",
        ),
        required_members=tuple(
            ("MODULE", name)
            for name in (
                "RuntimeState",
                "RiskTier",
                "VerifierVerdict",
                "Budget",
                "TaskSpec",
                "ToolCall",
                "ToolOutcome",
                "ModelDecision",
                "VerificationReport",
                "TaskExecutionResult",
                "compute_effective_hard_cap_bytes",
            )
        ),
        source_files=("src/omega_agent/__init__.py", "src/omega_agent/contracts.py"),
        source_commit_override=FIXED_PUBLIC_TYPES_CHECKPOINT_COMMIT,
        compatibility_notes=(
            "Sole authoritative 10 canonical public types (ToolOutcome has exact 10 R4 fields and 5 statuses); "
            "shared by identity across A01, A03, A04, and A05."
        ),
    ),
    "A01.AgentRuntime": _BindingTargetSpec(
        module_name="omega_agent.runtime.engine",
        binding_category="REAL_CLASS",
        primary_symbols=("AgentRuntime",),
        required_members=(("AgentRuntime", "__init__"), ("AgentRuntime", "run")),
        source_files=(
            "src/omega_agent/runtime/engine.py",
            "src/omega_agent/runtime/fsm.py",
            "src/omega_agent/runtime/cancellation.py",
            "src/omega_agent/runtime/exceptions.py",
            "src/omega_agent/runtime/protocols.py",
        ),
        compatibility_notes=(
            "Closed 9-state / 22-transition FSM and 9-step deterministic loop; "
            "P05-IC01-A01 converged directly onto raw A04 StateStoreWAL & ContextManager "
            "(INT01-DEF-01/02/03/05/06/07 fixed at source)."
        ),
    ),
    "A01.ModelAdapterBoundary": _BindingTargetSpec(
        module_name="omega_agent.runtime.model_adapter",
        binding_category="REAL_CLASS",
        primary_symbols=(
            "ModelAdapter",
            "BlockedExternalModelAdapter",
            "BlockedUpstreamOmegaAdapter",
            "invoke_model_adapter",
            "resolve_effective_hard_cap_bytes",
            "validate_and_execute_retrieve_evidence",
        ),
        required_members=(
            ("ModelAdapter", "decide"),
            ("MODULE", "invoke_model_adapter"),
            ("MODULE", "resolve_effective_hard_cap_bytes"),
            ("MODULE", "validate_and_execute_retrieve_evidence"),
        ),
        source_files=("src/omega_agent/runtime/model_adapter.py",),
        compatibility_notes=(
            "Preserves legacy 4-arg decide(task, observations, step_index, budget_controller) and gates "
            "keyword-only context_packet & R0 RETRIEVE_EVIDENCE; Layer 2 & P03 fail closed."
        ),
    ),
    "A01.InterfaceCompatibilityRules": _BindingTargetSpec(
        module_name="omega_agent.runtime.interface_registry",
        binding_category="STATIC_CONTRACT_AND_VIEW",
        primary_symbols=("RuntimeInterfaceRegistry", "build_runtime_interface_registry"),
        required_members=(
            ("RuntimeInterfaceRegistry", "registered_interfaces"),
            ("RuntimeInterfaceRegistry", "verify_public_types_identity"),
            ("RuntimeInterfaceRegistry", "export_mapping_report"),
        ),
        source_files=(
            "design/P04-PRE-A01/CONTRACT.json",
            "src/omega_agent/runtime/interface_registry.py",
        ),
        source_commit_override="P05-INT01-A01_WORKING_INTEGRATION",
        compatibility_notes=(
            "Derived dynamically from design/P04-PRE-A01/CONTRACT.json; never duplicates a second static registry."
        ),
    ),
    "A02.SecurityPolicy": _BindingTargetSpec(
        module_name="omega_agent.security.policy",
        binding_category="REAL_CLASS",
        primary_symbols=("SecurityPolicy", "PolicyDecision", "redact_secrets"),
        required_members=(
            ("SecurityPolicy", "evaluate_tool_precheck"),
            ("SecurityPolicy", "evaluate_retrieve_evidence_admission"),
            ("SecurityPolicy", "classify_risk"),
            ("MODULE", "redact_secrets"),
        ),
        source_files=("src/omega_agent/security/policy.py",),
        compatibility_notes="Enforces R0..R3 tiers, R3>R0 precedence, 7 RETRIEVE_EVIDENCE gates, and secret redaction.",
    ),
    "A02.SandboxIsolationContract": _BindingTargetSpec(
        module_name="omega_agent.security.sandbox",
        binding_category="REAL_CLASS",
        primary_symbols=("LinuxNamespaceSandbox", "SandboxLimits", "SandboxResult", "SandboxUnavailableError"),
        required_members=(
            ("LinuxNamespaceSandbox", "probe"),
            ("LinuxNamespaceSandbox", "require_available"),
            ("LinuxNamespaceSandbox", "run_python"),
        ),
        source_files=("src/omega_agent/security/sandbox.py",),
        compatibility_notes=(
            "8-layer Linux unshare/pivot_root/uid65534/cap0/seccomp-BPF/net/pid/rlimit isolation; "
            "strictly fail-closed on Windows or restricted kernels (zero bare subprocess fallback)."
        ),
    ),
    "A02.ApprovalAuthorityContract": _BindingTargetSpec(
        module_name="omega_agent.security.approval",
        binding_category="REAL_CLASS",
        primary_symbols=("ApprovalAuthority", "ApprovalGrant", "canonical_sha256"),
        required_members=(
            ("ApprovalAuthority", "issue_grant"),
            ("ApprovalAuthority", "verify_and_consume"),
            ("ApprovalGrant", "public_audit_view"),
        ),
        source_files=("src/omega_agent/security/approval.py",),
        compatibility_notes=(
            "9-field constant-time HMAC-SHA256 binding; DEP-A02-02 preserved (state_store supplied at runtime "
            "verify_and_consume, never at __init__)."
        ),
    ),
    "A02.BudgetControllerContract": _BindingTargetSpec(
        module_name="omega_agent.security.budget",
        binding_category="REAL_CLASS",
        primary_symbols=(
            "TaskBudgetController",
            "BatchCircuitBreaker",
            "ModelPricing",
            "compute_proven_prompt_token_upper_bound",
            "effective_hard_cap_bytes",
        ),
        required_members=(
            ("TaskBudgetController", "check_time_and_steps"),
            ("TaskBudgetController", "precheck_tool_call"),
            ("TaskBudgetController", "precheck_and_reserve_model_call"),
            ("TaskBudgetController", "reconcile_model_call"),
            ("TaskBudgetController", "consume_retry_if_pending"),
            ("TaskBudgetController", "to_checkpoint"),
            ("MODULE", "compute_proven_prompt_token_upper_bound"),
        ),
        source_files=("src/omega_agent/security/budget.py",),
        compatibility_notes=(
            "Enforces immutable L2 ceilings (100k tokens / USD 0.50 / 300s), effective_hard_cap_bytes=32000 B default, "
            "and fail-closed rejection of provider-native 'tools' keys (IC01-CF-08)."
        ),
    ),
    "A02.ConfinedPathGuardContract": _BindingTargetSpec(
        module_name="omega_agent.security.path_guard",
        binding_category="DUAL_SURFACE_MODULE_AND_CLASS",
        primary_symbols=(
            "ConfinedPathGuard",
            "validate_relative_parts",
            "open_confined_dir_fd",
            "read_confined_bytes",
            "read_confined_text",
            "write_confined_text",
            "sha256_confined_file",
            "snapshot_confined_dir_sha256",
            "posix_confinement_supported",
        ),
        required_members=(
            ("MODULE", "validate_relative_parts"),
            ("MODULE", "open_confined_dir_fd"),
            ("MODULE", "read_confined_bytes"),
            ("MODULE", "read_confined_text"),
            ("MODULE", "write_confined_text"),
            ("MODULE", "sha256_confined_file"),
            ("MODULE", "snapshot_confined_dir_sha256"),
            ("ConfinedPathGuard", "open_dir_fd"),
            ("ConfinedPathGuard", "read_bytes"),
            ("ConfinedPathGuard", "read_text"),
            ("ConfinedPathGuard", "write_text"),
            ("ConfinedPathGuard", "sha256_file"),
            ("ConfinedPathGuard", "snapshot_dir_sha256"),
        ),
        source_files=("src/omega_agent/security/path_guard.py",),
        compatibility_notes=(
            "Explicitly distinguishes module-level *_confined_* functions (read_confined_bytes, write_confined_text, "
            "snapshot_confined_dir_sha256, ...) from root-bound ConfinedPathGuard instance methods "
            "(read_bytes, write_text, snapshot_dir_sha256, ...). ConfinedPathGuardBinding exposes both surfaces "
            "delegating 100% verbatim to A02 dir_fd+O_NOFOLLOW+O_NONBLOCK+fstat+timeout primitives (INT01-DEF-04)."
        ),
    ),
    "A03.PlannerContract": _BindingTargetSpec(
        module_name="omega_agent.planning.planner",
        binding_category="REAL_CLASS",
        primary_symbols=("PlanningEngine", "create_planning_engine"),
        required_members=(
            ("PlanningEngine", "analyze_spec"),
            ("PlanningEngine", "build_plan"),
            ("PlanningEngine", "check_preflight_feasibility"),
            ("PlanningEngine", "decide"),
        ),
        source_files=(
            "src/omega_agent/planning/planner.py",
            "src/omega_agent/planning/spec_analyzer.py",
            "src/omega_agent/planning/resource_guard.py",
            "src/omega_agent/planning/strategy_selector.py",
            "src/omega_agent/planning/models.py",
        ),
        compatibility_notes=(
            "Layer-1 deterministic PlanningEngine consuming omega_agent.contracts; "
            "IC01-HIST-01 (historical 22/39 FAIL) remains OPEN pending real 39-run independent A05 audit."
        ),
    ),
    "A03.ReplannerContract": _BindingTargetSpec(
        module_name="omega_agent.planning.replanner",
        binding_category="REAL_CLASS",
        primary_symbols=("Replanner", "match_relocated_file"),
        required_members=(
            ("Replanner", "classify_failure"),
            ("Replanner", "check_loop_guard"),
            ("Replanner", "replan_local"),
        ),
        source_files=(
            "src/omega_agent/planning/replanner.py",
            "src/omega_agent/planning/loop_guard.py",
        ),
        compatibility_notes="Preserves DONE steps and committed side_effect_ids; never retries R2/R3 security denials.",
    ),
    "A03.BoundedSelfCorrectionContract": _BindingTargetSpec(
        module_name="omega_agent.planning.self_correction",
        binding_category="REAL_CLASS",
        primary_symbols=("BoundedSelfCorrectionEngine",),
        required_members=(
            ("BoundedSelfCorrectionEngine", "request_contract_verification"),
            ("BoundedSelfCorrectionEngine", "consume_verifier_feedback"),
            ("BoundedSelfCorrectionEngine", "plan_bounded_repair"),
        ),
        source_files=(
            "src/omega_agent/planning/self_correction.py",
            "src/omega_agent/planning/synthesizers.py",
        ),
        compatibility_notes="Hard cap max_repair_rounds <= 2; routes verify_contract strictly via A04.ToolGatewayContract.",
    ),
    "A04.ToolGatewayContract": _BindingTargetSpec(
        module_name="omega_agent.tools.gateway",
        binding_category="REAL_CLASS",
        primary_symbols=("ToolGateway", "TOOL_SCHEMAS"),
        required_members=(
            ("ToolGateway", "execute"),
            ("ToolGateway", "execute_with_context"),
            ("ToolGateway", "submit_approval_grant"),
            ("ToolGateway", "get_tool_metadata"),
        ),
        source_files=(
            "src/omega_agent/tools/gateway.py",
            "src/omega_agent/tools/protocols.py",
            "src/omega_agent/tools/registry.py",
        ),
        compatibility_notes=(
            "Sole non-overridable execute() gateway enforcing C03-B ConfinedPathGuardContract init dependency "
            "and A02 security/budget/approval/sandbox fail-closed delegation."
        ),
    ),
    "A04.ContextManagerContract": _BindingTargetSpec(
        module_name="omega_agent.context.manager",
        binding_category="REAL_CLASS",
        primary_symbols=("ContextManager", "CONTEXT_PACKET_SCHEMA_VERSION"),
        required_members=(
            ("ContextManager", "build_context_packet"),
            ("ContextManager", "retrieve_evidence"),
            ("ContextManager", "ingest_tool_outcome"),
            ("ContextManager", "check_readonly_cache"),
            ("ContextManager", "to_legacy_observations"),
            ("ContextManager", "export_context_snapshot"),
            ("ContextManager", "verify_and_reconstruct_from_snapshot"),
        ),
        source_files=(
            "src/omega_agent/context/manager.py",
            "src/omega_agent/context/evidence_store.py",
            "src/omega_agent/context/isolation.py",
            "src/omega_agent/context/models.py",
            "src/omega_agent/context/exceptions.py",
        ),
        compatibility_notes=(
            "IC01-HIST-02 remains CANDIDATE; wired directly into AgentRuntime after P05-IC01-A01 "
            "source convergence (INT01-DEF-02)."
        ),
    ),
    "A04.StateStoreWALContract": _BindingTargetSpec(
        module_name="omega_agent.storage.state_store",
        binding_category="REAL_CLASS",
        primary_symbols=("StateStoreWAL", "OrderedRecoveryResult", "RECOVERY_PHASE_ORDER"),
        required_members=(
            ("StateStoreWAL", "save_checkpoint"),
            ("StateStoreWAL", "load_checkpoint"),
            ("StateStoreWAL", "load_wal"),
            ("StateStoreWAL", "record_wal_intent"),
            ("StateStoreWAL", "record_wal_committed"),
            ("StateStoreWAL", "claim_approval_atomic"),
            ("StateStoreWAL", "reconcile_side_effect"),
            ("StateStoreWAL", "reconcile_batch_overwrite"),
            ("StateStoreWAL", "append_trace"),
            ("StateStoreWAL", "read_trace"),
            ("StateStoreWAL", "execute_ordered_recovery"),
        ),
        source_files=(
            "src/omega_agent/storage/state_store.py",
            "src/omega_agent/storage/redaction.py",
            "src/omega_agent/storage/exceptions.py",
        ),
        compatibility_notes=(
            "Authoritative P04 contract requires record_wal_intent & record_wal_committed (verified present). "
            "Pre-remediation A05@5f4a0899 probe defect (probing record_side_effect_intent/committed) is NOT "
            "accommodated by renaming/duplicating WAL methods."
        ),
    ),
    "A05.EvaluatorContract": _BindingTargetSpec(
        module_name="omega_agent.verification.evaluator",
        binding_category="REAL_CLASS",
        primary_symbols=("IndependentEvaluator", "evaluate_task", "aggregate_batch_metrics"),
        required_members=(
            ("IndependentEvaluator", "evaluate_task"),
            ("IndependentEvaluator", "aggregate_batch_metrics"),
            ("MODULE", "evaluate_task"),
            ("MODULE", "aggregate_batch_metrics"),
        ),
        source_files=(
            "src/omega_agent/verification/evaluator.py",
            "src/omega_agent/verification/classification.py",
            "src/omega_agent/verification/percentile.py",
            "src/omega_agent/verification/sample_identity.py",
        ),
        compatibility_notes="Independent deterministic verifier (zero product runtime imports); accepts A02 path_guard & sandbox.",
    ),
    "A05.IndependentAuditContract": _BindingTargetSpec(
        module_name="omega_agent.verification.auditor",
        binding_category="MODULE_AND_CALLABLES",
        primary_symbols=(
            "recompute_batch_from_raw_evidence",
            "audit_artifact_consistency",
            "verify_audit_isolation_ast",
            "audit_single_task_evidence",
            "reconcile_side_effects",
        ),
        required_members=(
            ("MODULE", "recompute_batch_from_raw_evidence"),
            ("MODULE", "audit_artifact_consistency"),
            ("MODULE", "verify_audit_isolation_ast"),
            ("MODULE", "audit_single_task_evidence"),
            ("MODULE", "reconcile_side_effects"),
        ),
        source_files=(
            "src/omega_agent/verification/auditor.py",
            "src/omega_agent/verification/trace_audit.py",
            "src/omega_agent/verification/side_effect_observer.py",
        ),
        compatibility_notes=(
            "Raw disk trace/checkpoint/WAL/CF-07 auditor; connected to AgentRuntime via IndependentAuditAdapter (INT01-DEF-05)."
        ),
    ),
    "A05.CrossWindowContractTests": _BindingTargetSpec(
        module_name="omega_agent.verification.cross_window_harness",
        binding_category="REAL_CLASS",
        primary_symbols=(
            "CrossWindowRuntimeAcceptanceSuite",
            "PeerCandidateBundle",
            "verify_18_interface_bindings",
        ),
        required_members=(
            ("CrossWindowRuntimeAcceptanceSuite", "verify_18_interface_bindings"),
            ("CrossWindowRuntimeAcceptanceSuite", "run_full_acceptance_matrix"),
            ("MODULE", "PeerCandidateBundle"),
            ("MODULE", "verify_18_interface_bindings"),
        ),
        source_files=(
            "src/omega_agent/verification/cross_window_harness.py",
            "src/omega_agent/verification/constants.py",
            "src/omega_agent/verification/public_types.py",
        ),
        compatibility_notes=(
            "Pre-remediation A05@5f4a0899 version (D01/D02 under independent A05 R1 remediation); "
            "diagnostic use ONLY, NEVER used as formal joint runtime acceptance verdict (A05_R1_PENDING)."
        ),
    ),
}


def _git_blob_sha1(path: pathlib.Path) -> str | None:
    if not path.is_file():
        return None
    raw = path.read_bytes()
    header = f"blob {len(raw)}\0".encode("ascii")
    return hashlib.sha1(header + raw).hexdigest()


def _safe_signature(obj: Any) -> str:
    try:
        return str(inspect.signature(obj))
    except (TypeError, ValueError):
        return f"<{type(obj).__name__}>"


@dataclasses.dataclass(frozen=True)
class InterfaceBindingRecord:
    """Live introspected runtime binding record for one canonical P04 interface."""

    seq: int
    interface_id: str
    owner_window: str
    declared_version: str
    binding_category: str
    module_name: str
    primary_symbols: tuple[str, ...]
    source_files_blobs: dict[str, str | None]
    fixed_source_commit: str
    inspected_signatures: dict[str, str]
    declared_init_dependencies: tuple[str, ...]
    declared_all_dependencies: tuple[str, ...]
    missing_members: tuple[str, ...]
    verification_status: str  # VERIFIED_BOUND | FAILED_IMPORT | FAILED_MISSING_MEMBER
    compatibility_notes: str
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "interface_id": self.interface_id,
            "owner_window": self.owner_window,
            "declared_version": self.declared_version,
            "binding_category": self.binding_category,
            "module_name": self.module_name,
            "primary_symbols": list(self.primary_symbols),
            "source_files_blobs": dict(self.source_files_blobs),
            "fixed_source_commit": self.fixed_source_commit,
            "inspected_signatures": dict(self.inspected_signatures),
            "declared_init_dependencies": list(self.declared_init_dependencies),
            "declared_all_dependencies": list(self.declared_all_dependencies),
            "missing_members": list(self.missing_members),
            "verification_status": self.verification_status,
            "compatibility_notes": self.compatibility_notes,
            "error": self.error,
        }


class RuntimeInterfaceRegistry:
    """Authoritative runtime registry view implementing A01.InterfaceCompatibilityRules."""

    INTERFACE_ID: str = "A01.InterfaceCompatibilityRules"
    INTERFACE_VERSION: str = "1.0.0-candidate"

    def __init__(
        self,
        *,
        repo_root: pathlib.Path | None = None,
        init_dag: InitializationDAGPlan | None = None,
    ) -> None:
        self.repo_root = pathlib.Path(repo_root) if repo_root is not None else default_repo_root()
        self.authoritative_entries, self.contract_lf_sha256 = load_authoritative_registry_entries(
            self.repo_root
        )
        self.init_dag = init_dag or build_initialization_dag(self.repo_root)
        self._all_declared_deps_by_consumer = self._load_all_declared_dependencies()
        self._records: dict[str, InterfaceBindingRecord] = {}
        self._bind_all_18()

    def _load_all_declared_dependencies(self) -> dict[str, list[str]]:
        deps: dict[str, list[str]] = {}
        for win in WINDOWS:
            dep_path = self.repo_root / "design" / f"P04-PRE-{win}" / "DEPENDENCIES.json"
            if not dep_path.is_file():
                continue
            doc = json.loads(dep_path.read_text(encoding="utf-8"))
            for key in ("intra_window_initialization_edges", "dependencies"):
                for row in doc.get(key, []):
                    cid = str(row.get("consumer_interface_id", ""))
                    did = str(row.get("dependency_interface_id", ""))
                    rel = str(row.get("relation_type", ""))
                    if cid and did:
                        deps.setdefault(cid, []).append(f"{did} ({rel})")
        return {k: sorted(set(v)) for k, v in deps.items()}

    def _bind_all_18(self) -> None:
        for entry in self.authoritative_entries:
            seq = int(entry["seq"])
            iid = str(entry["interface_id"])
            owner = str(entry["owner_window"])
            declared_version = str(entry["declared_version"])
            spec = _INTERFACE_REALIZATION_TARGETS.get(iid)
            init_deps = self.init_dag.providers_of(iid)
            all_deps = tuple(self._all_declared_deps_by_consumer.get(iid, []))

            if spec is None:
                self._records[iid] = InterfaceBindingRecord(
                    seq=seq,
                    interface_id=iid,
                    owner_window=owner,
                    declared_version=declared_version,
                    binding_category="UNMAPPED",
                    module_name="",
                    primary_symbols=(),
                    source_files_blobs={},
                    fixed_source_commit=P05_FIXED_WINDOW_COMMITS.get(owner, "UNKNOWN"),
                    inspected_signatures={},
                    declared_init_dependencies=init_deps,
                    declared_all_dependencies=all_deps,
                    missing_members=("UNMAPPED_INTERFACE_TARGET",),
                    verification_status="FAILED_MISSING_MEMBER",
                    compatibility_notes="",
                    error=f"No realization target declared for authoritative interface {iid}",
                )
                continue

            blobs = {rel: _git_blob_sha1(self.repo_root / rel) for rel in spec.source_files}
            fixed_commit = spec.source_commit_override or P05_FIXED_WINDOW_COMMITS.get(owner, "UNKNOWN")

            try:
                mod = importlib.import_module(spec.module_name)
            except Exception as exc:
                self._records[iid] = InterfaceBindingRecord(
                    seq=seq,
                    interface_id=iid,
                    owner_window=owner,
                    declared_version=declared_version,
                    binding_category=spec.binding_category,
                    module_name=spec.module_name,
                    primary_symbols=spec.primary_symbols,
                    source_files_blobs=blobs,
                    fixed_source_commit=fixed_commit,
                    inspected_signatures={},
                    declared_init_dependencies=init_deps,
                    declared_all_dependencies=all_deps,
                    missing_members=tuple(f"{o}.{a}" for o, a in spec.required_members),
                    verification_status="FAILED_IMPORT",
                    compatibility_notes=spec.compatibility_notes,
                    error=f"{type(exc).__name__}: {exc}",
                )
                continue

            signatures: dict[str, str] = {}
            missing: list[str] = []
            for sym in spec.primary_symbols:
                if hasattr(mod, sym):
                    obj = getattr(mod, sym)
                    if inspect.isclass(obj):
                        signatures[f"{sym}.__init__"] = _safe_signature(obj.__init__)
                    elif callable(obj):
                        signatures[sym] = _safe_signature(obj)
                    else:
                        signatures[sym] = f"<{type(obj).__name__}>"
                else:
                    missing.append(f"MODULE.{sym}")

            for owner_sym, attr in spec.required_members:
                if owner_sym == "MODULE":
                    if not hasattr(mod, attr):
                        missing.append(f"MODULE.{attr}")
                    else:
                        target = getattr(mod, attr)
                        if attr not in signatures:
                            signatures[attr] = _safe_signature(target)
                else:
                    parent = getattr(mod, owner_sym, None)
                    if parent is None or not hasattr(parent, attr):
                        missing.append(f"{owner_sym}.{attr}")
                    else:
                        member = getattr(parent, attr)
                        signatures[f"{owner_sym}.{attr}"] = _safe_signature(member)

            missing_files = [rel for rel, sha in blobs.items() if sha is None]
            for mf in missing_files:
                missing.append(f"MISSING_FILE:{mf}")

            status = "VERIFIED_BOUND" if not missing else "FAILED_MISSING_MEMBER"
            self._records[iid] = InterfaceBindingRecord(
                seq=seq,
                interface_id=iid,
                owner_window=owner,
                declared_version=declared_version,
                binding_category=spec.binding_category,
                module_name=spec.module_name,
                primary_symbols=spec.primary_symbols,
                source_files_blobs=blobs,
                fixed_source_commit=fixed_commit,
                inspected_signatures=signatures,
                declared_init_dependencies=init_deps,
                declared_all_dependencies=all_deps,
                missing_members=tuple(sorted(set(missing))),
                verification_status=status,
                compatibility_notes=spec.compatibility_notes,
                error=None if not missing else f"Missing required members/files: {sorted(set(missing))}",
            )

    @property
    def registered_interfaces(self) -> dict[str, InterfaceBindingRecord]:
        """Return live mapping of all 18 authoritative interface IDs to introspected binding records."""
        return dict(self._records)

    def get(self, interface_id: str) -> InterfaceBindingRecord:
        return self._records[interface_id]

    def verify_public_types_identity(self) -> dict[str, Any]:
        """Verify that A01, A03, A04, and A05 share the EXACT same 10 Python class objects (`is`)."""
        import omega_agent as pkg_root
        import omega_agent.planning.models as a03_models
        import omega_agent.tools.gateway as a04_gateway
        import omega_agent.verification.public_types as a05_types

        per_type: dict[str, dict[str, bool | str]] = {}
        all_identical = True
        for name in a01_contracts.PUBLIC_CONTRACT_TYPE_NAMES:
            ref = getattr(a01_contracts, name)
            root_ok = getattr(pkg_root, name, None) is ref
            a03_ok = getattr(a03_models, name, None) is ref
            a05_ok = getattr(a05_types, name, None) is ref
            a04_obj = getattr(a04_gateway, name, None)
            a04_ok: bool | str = (a04_obj is ref) if a04_obj is not None else "NOT_IMPORTED_IN_GATEWAY_NS"
            if not (root_ok and a03_ok and a05_ok) or (a04_ok is False):
                all_identical = False
            per_type[name] = {
                "omega_agent_root_is_a01": root_ok,
                "a03_planning_is_a01": a03_ok,
                "a04_gateway_is_a01": a04_ok,
                "a05_verification_is_a01": a05_ok,
            }

        a05_status = a05_types.public_types_binding_status()
        return {
            "all_10_types_identical_across_bound_windows": all_identical
            and bool(a05_status.get("a01_types_ready_verified")),
            "a05_public_types_binding_status": a05_status,
            "contracts_blob_sha1": _git_blob_sha1(self.repo_root / "src" / "omega_agent" / "contracts.py"),
            "package_init_blob_sha1": _git_blob_sha1(self.repo_root / "src" / "omega_agent" / "__init__.py"),
            "per_type_identity": per_type,
        }

    def export_mapping_report(self) -> dict[str, Any]:
        """Export complete 18-interface live binding report for audit and delivery artifacts."""
        records = [self._records[e["interface_id"]] for e in self.authoritative_entries]
        verified_count = sum(1 for r in records if r.verification_status == "VERIFIED_BOUND")
        failed_count = len(records) - verified_count
        return {
            "schema_version": "p05-int01-a01-interface-binding-report/v1.0",
            "authoritative_contract_source": "design/P04-PRE-A01/CONTRACT.json",
            "authoritative_contract_lf_sha256": self.contract_lf_sha256,
            "fixed_main_commit": FIXED_MAIN_COMMIT,
            "p05_fixed_window_commits": dict(P05_FIXED_WINDOW_COMMITS),
            "total_interfaces": len(records),
            "verified_bound_count": verified_count,
            "failed_count": failed_count,
            "public_types_identity": self.verify_public_types_identity(),
            "interfaces": [r.to_dict() for r in records],
        }


def build_runtime_interface_registry(
    repo_root: pathlib.Path | None = None,
    *,
    init_dag: InitializationDAGPlan | None = None,
) -> RuntimeInterfaceRegistry:
    """Construct and execute live 18-interface introspection against authoritative P04 contract."""
    return RuntimeInterfaceRegistry(repo_root=repo_root, init_dag=init_dag)


__all__ = [
    "FIXED_MAIN_COMMIT",
    "FIXED_PUBLIC_TYPES_CHECKPOINT_COMMIT",
    "InterfaceBindingRecord",
    "P05_FIXED_WINDOW_COMMITS",
    "RuntimeInterfaceRegistry",
    "build_runtime_interface_registry",
]
