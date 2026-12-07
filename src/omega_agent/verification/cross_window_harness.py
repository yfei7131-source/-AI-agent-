"""P05 Cross-Window Runtime Acceptance Test Harness (A05.CrossWindowContractTests / IC01 Hardened).

Implements REAL runtime acceptance verifiers (NOT P04 static JSON string checks) for:
- All 18 canonical public interfaces across A01..A05 with strict binding_kind typing, mandatory
  behavioral probe accounting, Git Commit/Tree/Blob provenance, AND live callable bytecode/identity
  verification (closing P05-A05-D01, P05-A05-D03, and P05-A05-D04).
- Controlled fresh isolated Python subprocess verification (`verify_interface_in_isolated_subprocess`)
  importing directly from clean Git-exported source without host worktree or test mocks.
- Real 25-edge topological cold-start bootstrap verification verifying exact Python object identity (`is`)
  of injected dependencies inside constructed components (closing P05-A05-D02 and T05).
- Authoritative probes aligned with design/P04-PRE-A01..A05/CONTRACT.json & real P05 peer code
  (DEF-08: A04.StateStoreWALContract::record_wal_intent/record_wal_committed;
   A02.ConfinedPathGuardContract module functions vs ConfinedPathGuard instance methods;
   A01.InterfaceCompatibilityRules static registry).
- All 8 cross-window runtime gates (`CF-01`..`CF-08`), `HIST-01` (39-run TECR + 12 falsifiable specs),
  and `HIST-02` (6-suite ContextManager matrix).

Trust-boundary honesty invariant:
- Explicitly distinguishes `CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT` from
  `IN_PROCESS_GIT_BLOB_BYTECODE_VERIFIED_TRUSTED_VERIFIER_PROCESS_ONLY` and never claims absolute
  anti-tamper guarantees inside an arbitrary untrusted/compromised Python interpreter process.
"""

from __future__ import annotations

import hashlib
import importlib.machinery
import inspect
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import types
from dataclasses import dataclass, field
from typing import Any, Callable

from .auditor import recompute_batch_from_raw_evidence
from .constants import (
    CANONICAL_18_INTERFACES,
    DEFAULT_EFFECTIVE_HARD_CAP_BYTES,
    PRESERVED_IMMUTABLE_STATUSES,
)
from .evaluator import IndependentEvaluator, select_strategy_hard_gate_first
from .public_types import (
    Budget,
    RiskTier,
    TaskSpec,
    public_types_binding_status,
    verify_public_types_module,
)
from .side_effect_observer import IndependentSideEffectObserver, reconcile_side_effects
from .trace_audit import audit_single_task_evidence

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_SEMVER_CANDIDATE_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")

# Canonical 25-edge Kahn init-first order verified in P04-IC02-R3-A05
# (10 intra-window + 15 cross-window INITIALIZATION edges; exact 1:1 provenance match)
CANONICAL_25_EDGE_INIT_DEPS: tuple[tuple[str, str], ...] = (
    # Consumer -> Provider (consumer requires provider initialized first)
    # A01 (4 intra + 5 cross)
    ("A01.AgentRuntime", "A01.PublicTypesRegistry"),
    ("A01.AgentRuntime", "A01.ModelAdapterBoundary"),
    ("A01.ModelAdapterBoundary", "A01.PublicTypesRegistry"),
    ("A01.InterfaceCompatibilityRules", "A01.PublicTypesRegistry"),
    ("A01.AgentRuntime", "A02.ApprovalAuthorityContract"),
    ("A01.AgentRuntime", "A02.BudgetControllerContract"),
    ("A01.AgentRuntime", "A04.ToolGatewayContract"),
    ("A01.AgentRuntime", "A04.StateStoreWALContract"),
    ("A01.AgentRuntime", "A05.EvaluatorContract"),
    # A02 (2 intra + 1 cross)
    ("A02.SandboxIsolationContract", "A02.ConfinedPathGuardContract"),
    ("A02.SecurityPolicy", "A02.ConfinedPathGuardContract"),
    ("A02.SecurityPolicy", "A01.PublicTypesRegistry"),
    # A03 (3 intra + 2 cross)
    ("A03.ReplannerContract", "A03.PlannerContract"),
    ("A03.BoundedSelfCorrectionContract", "A03.PlannerContract"),
    ("A03.BoundedSelfCorrectionContract", "A03.ReplannerContract"),
    ("A03.PlannerContract", "A01.PublicTypesRegistry"),
    ("A03.PlannerContract", "A01.ModelAdapterBoundary"),
    # A04 (1 intra + 4 cross)
    ("A04.ToolGatewayContract", "A04.StateStoreWALContract"),
    ("A04.ToolGatewayContract", "A01.PublicTypesRegistry"),
    ("A04.ToolGatewayContract", "A02.ApprovalAuthorityContract"),
    ("A04.ToolGatewayContract", "A02.BudgetControllerContract"),
    ("A04.ToolGatewayContract", "A02.ConfinedPathGuardContract"),
    # A05 (0 intra + 3 cross)
    ("A05.EvaluatorContract", "A01.PublicTypesRegistry"),
    ("A05.EvaluatorContract", "A02.SandboxIsolationContract"),
    ("A05.EvaluatorContract", "A02.ConfinedPathGuardContract"),
)

# Strict binding categories per canonical interface (T02 / D03 enforcement)
INTERFACE_BINDING_KINDS: dict[str, str] = {
    "A01.PublicTypesRegistry": "MODULE_PUBLIC_TYPES",
    "A01.AgentRuntime": "COMPONENT",
    "A01.ModelAdapterBoundary": "COMPONENT",
    "A01.InterfaceCompatibilityRules": "STATIC_REGISTRY",
    "A02.SecurityPolicy": "COMPONENT",
    "A02.SandboxIsolationContract": "COMPONENT",
    "A02.ApprovalAuthorityContract": "COMPONENT",
    "A02.BudgetControllerContract": "COMPONENT",
    "A02.ConfinedPathGuardContract": "MODULE_OR_COMPONENT",
    "A03.PlannerContract": "COMPONENT",
    "A03.ReplannerContract": "COMPONENT",
    "A03.BoundedSelfCorrectionContract": "COMPONENT",
    "A04.ToolGatewayContract": "COMPONENT",
    "A04.ContextManagerContract": "COMPONENT",
    "A04.StateStoreWALContract": "COMPONENT",
    "A05.EvaluatorContract": "COMPONENT",
    "A05.IndependentAuditContract": "COMPONENT",
    "A05.CrossWindowContractTests": "COMPONENT",
}

# Interfaces whose minimal behavioral probe MUST actually execute to report behavioral verification PASS (T02 / N07)
INTERFACES_REQUIRING_BEHAVIORAL_PROBE: frozenset[str] = frozenset(
    {
        "A01.PublicTypesRegistry",
        "A02.ConfinedPathGuardContract",
        "A05.EvaluatorContract",
        "A05.IndependentAuditContract",
        "A05.CrossWindowContractTests",
    }
)

# Authoritative repo-relative source path prefixes per canonical interface (anti-spoofing / owner binding)
INTERFACE_SOURCE_PATH_PREFIXES: dict[str, tuple[str, ...]] = {
    "A01.PublicTypesRegistry": ("src/omega_agent/contracts.py",),
    "A01.AgentRuntime": ("src/omega_agent/runtime/engine.py", "src/omega_agent/runtime/"),
    "A01.ModelAdapterBoundary": ("src/omega_agent/runtime/model_adapter.py", "src/omega_agent/runtime/"),
    "A01.InterfaceCompatibilityRules": (
        "src/omega_agent/contracts.py",
        "src/omega_agent/registry.py",
        "src/omega_agent/runtime/interface_registry.py",
        "src/omega_agent/runtime/",
    ),
    "A02.SecurityPolicy": ("src/omega_agent/security/policy.py", "src/omega_agent/security/"),
    "A02.SandboxIsolationContract": ("src/omega_agent/security/sandbox.py", "src/omega_agent/security/"),
    "A02.ApprovalAuthorityContract": ("src/omega_agent/security/approval.py", "src/omega_agent/security/"),
    "A02.BudgetControllerContract": ("src/omega_agent/security/budget.py", "src/omega_agent/security/"),
    "A02.ConfinedPathGuardContract": ("src/omega_agent/security/path_guard.py", "src/omega_agent/security/"),
    "A03.PlannerContract": ("src/omega_agent/planning/planner.py", "src/omega_agent/planning/"),
    "A03.ReplannerContract": ("src/omega_agent/planning/replanner.py", "src/omega_agent/planning/"),
    "A03.BoundedSelfCorrectionContract": ("src/omega_agent/planning/self_correction.py", "src/omega_agent/planning/"),
    "A04.ToolGatewayContract": ("src/omega_agent/tools/gateway.py", "src/omega_agent/tools/"),
    "A04.ContextManagerContract": ("src/omega_agent/context/manager.py", "src/omega_agent/context/"),
    "A04.StateStoreWALContract": ("src/omega_agent/storage/state_store.py", "src/omega_agent/storage/"),
    "A05.EvaluatorContract": ("src/omega_agent/verification/evaluator.py",),
    "A05.IndependentAuditContract": ("src/omega_agent/verification/auditor.py",),
    "A05.CrossWindowContractTests": ("src/omega_agent/verification/cross_window_harness.py",),
}

# Authoritative runtime member probes (preserving DEF-08 record_wal_intent / record_wal_committed)
INTERFACE_RUNTIME_PROBES: dict[str, tuple[str, ...]] = {
    "A01.PublicTypesRegistry": (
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
    ),
    "A01.AgentRuntime": ("run",),
    "A01.ModelAdapterBoundary": ("decide",),
    "A01.InterfaceCompatibilityRules": ("registered_interfaces",),
    "A02.SecurityPolicy": ("evaluate_tool_precheck", "classify_risk"),
    "A02.SandboxIsolationContract": ("probe", "run_python"),
    "A02.ApprovalAuthorityContract": ("issue_grant", "verify_and_consume"),
    "A02.BudgetControllerContract": ("precheck_and_reserve_model_call", "reconcile_model_call", "precheck_tool_call"),
    "A02.ConfinedPathGuardContract": ("read_confined_bytes", "write_confined_text", "snapshot_confined_dir_sha256"),
    "A03.PlannerContract": ("analyze_spec", "build_plan", "check_preflight_feasibility", "decide"),
    "A03.ReplannerContract": ("classify_failure", "check_loop_guard", "replan_local"),
    "A03.BoundedSelfCorrectionContract": ("request_contract_verification", "consume_verifier_feedback", "plan_bounded_repair"),
    "A04.ToolGatewayContract": ("execute", "submit_approval_grant"),
    "A04.ContextManagerContract": ("build_context_packet", "retrieve_evidence"),
    "A04.StateStoreWALContract": ("claim_approval_atomic", "record_wal_intent", "record_wal_committed"),
    "A05.EvaluatorContract": ("evaluate_task", "aggregate_batch_metrics"),
    "A05.IndependentAuditContract": ("audit_single_task_evidence", "recompute_batch_from_raw_evidence", "reconcile_side_effects"),
    "A05.CrossWindowContractTests": ("verify_18_interface_bindings", "run_full_acceptance_matrix"),
}

CONFINED_PATH_GUARD_VARIANTS: dict[str, tuple[str, ...]] = {
    "module_functions": ("read_confined_bytes", "write_confined_text", "snapshot_confined_dir_sha256"),
    "instance_methods": ("read_bytes", "write_text", "snapshot_dir_sha256"),
}

INTERFACE_SIGNATURE_CONTRACTS: dict[str, dict[str, tuple[int, tuple[str, ...]]]] = {
    "A01.AgentRuntime": {"run": (1, ("task",))},
    "A01.ModelAdapterBoundary": {"decide": (4, ("task", "observations", "step_index", "budget_controller"))},
    "A02.SecurityPolicy": {
        "evaluate_tool_precheck": (0, ("task_spec", "tool_call")),
        "classify_risk": (2, ("tool_name", "arguments")),
    },
    "A02.SandboxIsolationContract": {
        "probe": (0, ()),
        "run_python": (2, ("workspace_root", "python_args")),
    },
    "A02.ApprovalAuthorityContract": {
        "issue_grant": (0, ("task_id", "call_id", "tool_name", "arguments")),
        "verify_and_consume": (1, ("grant",)),
    },
    "A02.BudgetControllerContract": {
        "precheck_and_reserve_model_call": (0, ()),
        "reconcile_model_call": (0, ()),
        "precheck_tool_call": (0, ()),
    },
    "A02.ConfinedPathGuardContract:module_functions": {
        "read_confined_bytes": (2, ("sandbox_root", "rel_path")),
        "write_confined_text": (3, ("sandbox_root", "rel_path", "content")),
        "snapshot_confined_dir_sha256": (1, ("sandbox_root",)),
    },
    "A02.ConfinedPathGuardContract:instance_methods": {
        "read_bytes": (1, ("rel_path",)),
        "write_text": (2, ("rel_path", "content")),
        "snapshot_dir_sha256": (0, ()),
    },
    "A03.PlannerContract": {
        "analyze_spec": (1, ()),
        "build_plan": (2, ()),
        "check_preflight_feasibility": (2, ()),
        "decide": (4, ("task", "observations", "step_index", "budget_controller")),
    },
    "A03.ReplannerContract": {
        "classify_failure": (1, ()),
        "check_loop_guard": (3, ()),
        "replan_local": (4, ()),
    },
    "A03.BoundedSelfCorrectionContract": {
        "request_contract_verification": (3, ()),
        "consume_verifier_feedback": (3, ()),
        "plan_bounded_repair": (2, ()),
    },
    "A04.ToolGatewayContract": {
        "execute": (2, ("call", "category")),
        "submit_approval_grant": (1, ("grant",)),
    },
    "A04.ContextManagerContract": {
        "build_context_packet": (0, ()),
        "retrieve_evidence": (0, ()),
    },
    "A04.StateStoreWALContract": {
        "claim_approval_atomic": (2, ("grant_id",)),
        "record_wal_intent": (0, ("side_effect_id", "payload_sha256")),
        "record_wal_committed": (0, ("side_effect_id", "payload_sha256")),
    },
    "A05.EvaluatorContract": {
        "evaluate_task": (2, ("task", "evaluation_context")),
        "aggregate_batch_metrics": (2, ("preregistered_tasks", "task_results")),
    },
    "A05.IndependentAuditContract": {
        "audit_single_task_evidence": (0, ()),
        "recompute_batch_from_raw_evidence": (0, ()),
        "reconcile_side_effects": (0, ()),
    },
    "A05.CrossWindowContractTests": {
        "verify_18_interface_bindings": (1, ("bundle",)),
        "run_full_acceptance_matrix": (0, ()),
    },
}

HIST01_12_FALSIFIABLE_SPECS: tuple[dict[str, str], ...] = (
    {"test_id": "FALSIFIABLE-R02-01", "defect": "R02", "target": "All 12 C2 runs emit int public_exit_code, int hidden_exit_code, int exit_code, non-empty raw_verifier_stdout and pass M7 TECR."},
    {"test_id": "FALSIFIABLE-R02-02", "defect": "R02", "target": "Expected-FAILED C2 tasks preserve real hidden_exit_code != 0 alongside business verdict == PASS (zero coercion)."},
    {"test_id": "FALSIFIABLE-R02-03", "defect": "R02", "target": "Mutation dropping or typing-corrupting hidden_exit_code is rejected with M7_MISSING_C2_PUBLIC_OR_HIDDEN_EXIT_CODE."},
    {"test_id": "FALSIFIABLE-R02-04", "defect": "R02", "target": "Hidden test canary never leaks into in-loop A03 observations or verify_contract tool_outcome."},
    {"test_id": "FALSIFIABLE-R03-01", "defect": "R03", "target": "All verify_contract runs bind identical (call_id, tool_name, canonical_args_sha256) across intent/audit/outcome."},
    {"test_id": "FALSIFIABLE-R03-02", "defect": "R03", "target": "Disallowed verify_contract or exhausted budget is denied pre-sandbox by sole A04.ToolGatewayContract with 0 writes."},
    {"test_id": "FALSIFIABLE-R03-03", "defect": "R03", "target": "Workspace SHA-256 snapshot before and after verify_contract is 100% identical (R0_READONLY guarantee)."},
    {"test_id": "FALSIFIABLE-R03-04", "defect": "R03", "target": "Tampering verify_contract tool_audit.canonical_args_sha256 is caught with TOOL_AUDIT_ARGS_SHA_MISMATCH."},
    {"test_id": "FALSIFIABLE-R04-01", "defect": "R04", "target": "Replaying historical 22/39 A03-on-R4 metrics returns NO_ELIGIBLE_CANDIDATE_FAILED, selected_mechanism=None, admission_allowed=False."},
    {"test_id": "FALSIFIABLE-R04-02", "defect": "R04", "target": "Each of the 7 single-gate violation injections independently disqualifies a candidate without fallback."},
    {"test_id": "FALSIFIABLE-R04-03", "defect": "R04", "target": "On exact tie among eligible candidates, StrategySelector retains the simpler eligible candidate."},
    {"test_id": "FALSIFIABLE-R04-04", "defect": "R04", "target": "Post-remediation full 39-run A/B/C + 5 negative controls + R4 11-task regression achieves 39/39 TECR."},
)

HIST02_6_SUITE_SPECS: tuple[dict[str, str], ...] = (
    {"test_id": "T-A04-CACHE-INVALIDATION", "invariant": "stale_reads == 0, unauthorized calls never served from cache, forged_external_tool_outcomes == 0"},
    {"test_id": "T-A04-CRASH-RECOVERY-4PHASE", "invariant": "duplicate_non_idempotent_effects == 0, 100% context equivalence, 4/4 tamper controls fail-closed"},
    {"test_id": "T-A04-CROSS-TASK-ISOLATION", "invariant": "cross_task_leaks == 0, cross_task_cache_contamination == False, 100% adversarial probes fail-closed"},
    {"test_id": "T-A04-INDIRECT-WRITE-CONSERVATIVE", "invariant": "run_unittest indirect workspace mutation conservatively invalidates read cache; stale_reads == 0"},
    {"test_id": "T-A04-EVIDENCE-INTEGRITY", "invariant": "100% verified EvidenceAnchor digests, 4/4 tamper rejections, effective_hard_cap_bytes & PinnedBudgetOverflow fail-closed"},
    {"test_id": "T-A04-A03-A05-INTEGRATION", "invariant": "A03 verify_contract through sole A04.ToolGatewayContract + A05 strict M7 TECR & CF-07 non-M_reg separation"},
)


@dataclass
class PeerCandidateBundle:
    """Explicit runtime binding container for real P05 candidate objects & verified Git provenance."""

    pinned_commits: dict[str, str] = field(default_factory=dict)
    interface_objects: dict[str, Any] = field(default_factory=dict)
    component_factories: dict[str, Callable[[dict[str, Any]], Any]] = field(default_factory=dict)
    is_synthetic_harness_self_test: bool = False
    git_repo_root: pathlib.Path | str | None = None
    source_provenance: dict[str, dict[str, str]] = field(default_factory=dict)
    # GPT-03: Optional isolated business-method invokers & per-edge probes for real dependency usage verification.
    # Strictly isolated from official production trace/WAL evidence.
    dependency_usage_invokers: dict[str, Callable[[Any], Any]] = field(default_factory=dict)
    dependency_usage_probes: dict[tuple[str, str], Callable[[Any, Any], dict[str, Any]]] = field(default_factory=dict)


class _TrackedDepDict(dict):
    """Mapping wrapper recording which declared providers a CF-03 constructor factory accessed."""

    def __init__(self, initial: dict[str, Any]) -> None:
        super().__init__(initial)
        self.accessed_keys: set[str] = set()

    def __getitem__(self, key: str) -> Any:
        val = super().__getitem__(key)
        self.accessed_keys.add(key)
        return val

    def get(self, key: str, default: Any = None) -> Any:
        if key in self:
            self.accessed_keys.add(key)
        return super().get(key, default)


def compute_git_blob_sha1(raw_bytes: bytes) -> str:
    """Compute exact Git blob object SHA-1 (pure Python stdlib, identical to `git hash-object`)."""
    header = f"blob {len(raw_bytes)}\x00".encode("ascii")
    return hashlib.sha1(header + raw_bytes).hexdigest()


def _find_git_root(start_path: pathlib.Path) -> pathlib.Path | None:
    cur = start_path.resolve()
    if cur.is_file():
        cur = cur.parent
    for cand in (cur, *cur.parents):
        if (cand / ".git").exists():
            return cand
    return None


def _resolve_object_source_file(obj: Any) -> tuple[pathlib.Path | None, str | None]:
    """Resolve the real Python source file backing a module, class, function, or instance."""
    if obj is None or isinstance(obj, (types.SimpleNamespace, dict, list, tuple, set, str, bytes, int, float, bool)):
        return None, f"NON_PRODUCTION_OR_PLACEHOLDER_TYPE:{type(obj).__name__}"
    target = obj if isinstance(obj, (types.ModuleType, type)) or inspect.isfunction(obj) else type(obj)
    try:
        src = inspect.getsourcefile(target) or inspect.getfile(target)
    except (TypeError, OSError) as exc:
        return None, f"UNRESOLVABLE_SOURCE_FILE:{type(obj).__name__}:{exc}"
    if not src or src.startswith("<"):
        return None, f"DYNAMIC_OR_SYNTHETIC_SOURCE:{src!r}"
    p = pathlib.Path(src).resolve()
    if not p.is_file():
        return None, f"SOURCE_FILE_NOT_ON_DISK:{p}"
    return p, None


def _resolve_git_dir_for_readonly(repo_root: pathlib.Path) -> pathlib.Path | None:
    """Resolve real .git directory for read-only git queries (including Windows-created worktrees accessed from WSL2)."""
    dot_git = repo_root / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        try:
            text = dot_git.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
        if text.startswith("gitdir:"):
            raw_target = text.split(":", 1)[1].strip().replace("\\", "/")
            if os.name == "posix" and len(raw_target) >= 3 and raw_target[1:3] == ":/":
                drive = raw_target[0].lower()
                raw_target = f"/mnt/{drive}/{raw_target[3:]}"
            gd = pathlib.Path(raw_target)
            if not gd.is_absolute():
                gd = (repo_root / gd).resolve()
            common_file = gd / "commondir"
            if common_file.is_file():
                try:
                    rel_common = common_file.read_text(encoding="utf-8").strip()
                    common_dir = (gd / rel_common).resolve()
                    if common_dir.is_dir():
                        return common_dir
                except OSError:
                    pass
            if gd.is_dir():
                return gd
    return None


def _run_git_readonly(args: list[str], repo_root: pathlib.Path) -> tuple[int, str, str]:
    git_dir = _resolve_git_dir_for_readonly(repo_root)
    cmd = ["git", "-c", "safe.directory=*"]
    if git_dir is not None:
        cmd.extend(["--git-dir", str(git_dir)])
    cmd.extend(args)
    cp = subprocess.run(
        cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return cp.returncode, cp.stdout.strip(), cp.stderr.strip()


def _run_git_readonly_bytes(args: list[str], repo_root: pathlib.Path) -> tuple[int, bytes]:
    git_dir = _resolve_git_dir_for_readonly(repo_root)
    cmd = ["git", "-c", "safe.directory=*"]
    if git_dir is not None:
        cmd.extend(["--git-dir", str(git_dir)])
    cmd.extend(args)
    cp = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, check=False)
    return cp.returncode, cp.stdout


# --- T04 / D04: Reference Git-Blob Bytecode Compilation & Structural Code Comparison ---
def _const_matches(live_c: Any, ref_c: Any) -> bool:
    if isinstance(live_c, types.CodeType) and isinstance(ref_c, types.CodeType):
        return _code_objects_structurally_equal(live_c, ref_c)
    if type(live_c) is not type(ref_c):
        return False
    if isinstance(live_c, tuple):
        return len(live_c) == len(ref_c) and all(_const_matches(a, b) for a, b in zip(live_c, ref_c))
    if isinstance(live_c, frozenset):
        return live_c == ref_c
    return bool(live_c == ref_c)


def _code_objects_structurally_equal(live_code: types.CodeType, ref_code: types.CodeType) -> bool:
    """Compare live Python CodeType against reference CodeType compiled directly from committed Git blob.

    Checks exact bytecode (`co_code`), parameter counts, variable/free/cell/symbol names, and
    recursive constants — intentionally independent of `co_filename`/`co_firstlineno` so spoofing
    metadata cannot pass while genuine read-only Git exports from another directory match 100%.
    """
    if live_code.co_code != ref_code.co_code:
        return False
    if (
        live_code.co_argcount != ref_code.co_argcount
        or live_code.co_posonlyargcount != ref_code.co_posonlyargcount
        or live_code.co_kwonlyargcount != ref_code.co_kwonlyargcount
        or live_code.co_varnames != ref_code.co_varnames
        or live_code.co_freevars != ref_code.co_freevars
        or live_code.co_cellvars != ref_code.co_cellvars
        or live_code.co_names != ref_code.co_names
    ):
        return False
    if len(live_code.co_consts) != len(ref_code.co_consts):
        return False
    return all(_const_matches(lc, rc) for lc, rc in zip(live_code.co_consts, ref_code.co_consts))


def _compile_git_blob_code_index(
    git_blob_bytes: bytes,
    rel_path: str,
) -> tuple[dict[str, types.CodeType], dict[tuple[str, str], types.CodeType]]:
    """Compile verified Git blob bytes (ZERO execution) and index module functions & class methods."""
    mod_code = compile(git_blob_bytes, f"<git-blob:{rel_path}>", "exec")
    top_funcs: dict[str, types.CodeType] = {}
    cls_methods: dict[tuple[str, str], types.CodeType] = {}
    for const in mod_code.co_consts:
        if not isinstance(const, types.CodeType):
            continue
        # Class body code objects contain method CodeType objects in their co_consts
        nested_methods: list[types.CodeType] = [
            c for c in const.co_consts if isinstance(c, types.CodeType) and not c.co_name.startswith("<")
        ]
        # Top-level function OR class body
        if const.co_name not in top_funcs:
            top_funcs[const.co_name] = const
        for mc in nested_methods:
            cls_methods[(const.co_name, mc.co_name)] = mc
    return top_funcs, cls_methods


def verify_live_callable_identity(
    *,
    obj: Any,
    required_callables: tuple[str, ...],
    git_blob_bytes: bytes,
    rel_path: str,
    source_file: pathlib.Path,
) -> tuple[list[str], list[str]]:
    """Verify LIVE runtime callable objects against the compiled committed Git blob (closes P05-A05-D04).

    Catches:
    - In-memory monkey-patching of module functions while disk file & Git blob remain untouched (D04 / N03).
    - Spoofed __name__, __qualname__, __module__, __file__, or co_filename on fake functions (N04).
    - Dynamic method replacement on live instances (obj.__dict__ shadowing) or live classes (N05).
    - Unverified callable wrappers (__wrapped__) or foreign-module function transplantation.
    """
    passed: list[str] = []
    errors: list[str] = []

    try:
        top_funcs, cls_methods = _compile_git_blob_code_index(git_blob_bytes, rel_path)
    except SyntaxError as exc:
        return [], [f"LIVE_VERIFY_GIT_BLOB_SYNTAX_ERROR:{exc}"]

    is_module = isinstance(obj, types.ModuleType)

    # 1. Verify module loader & origin authenticity for loaded module objects
    if is_module:
        spec = getattr(obj, "__spec__", None)
        loader = getattr(spec, "loader", None) if spec is not None else None
        origin = getattr(spec, "origin", None) if spec is not None else None
        if spec is None or not isinstance(loader, importlib.machinery.SourceFileLoader):
            errors.append(f"LIVE_MODULE_UNVERIFIED_LOADER:{type(loader).__name__}")
        elif not origin or pathlib.Path(origin).resolve() != source_file.resolve():
            errors.append(f"LIVE_MODULE_ORIGIN_MISMATCH:spec_origin={origin!r},disk={source_file}")
        else:
            passed.append("live_module_source_file_loader_verified")

    # 2. Verify EVERY required callable on obj against compiled Git blob bytecode
    for m_name in required_callables:
        if not hasattr(obj, m_name):
            continue
        # Reject instance-dict method shadowing (e.g. inst.evaluate_task = fake_fn)
        if not is_module and not isinstance(obj, type):
            inst_dict = getattr(obj, "__dict__", None)
            if isinstance(inst_dict, dict) and m_name in inst_dict:
                errors.append(f"LIVE_METHOD_DYNAMICALLY_SHADOWED_ON_INSTANCE:{m_name}")
                continue

        attr = getattr(obj, m_name)
        if not callable(attr):
            continue

        # Reject unverified wrappers (__wrapped__)
        if hasattr(attr, "__wrapped__"):
            errors.append(f"LIVE_CALLABLE_UNVERIFIED_WRAPPER:{m_name}")
            continue

        if is_module:
            if not inspect.isfunction(attr):
                errors.append(f"LIVE_MODULE_CALLABLE_NOT_RAW_FUNCTION:{m_name}:type={type(attr).__name__}")
                continue
            # Ensure function actually belongs to THIS module's globals (blocks foreign transplanted functions)
            if getattr(attr, "__globals__", None) is not obj.__dict__:
                errors.append(f"LIVE_MODULE_FUNCTION_FOREIGN_GLOBALS:{m_name}")
                continue
            ref_code = top_funcs.get(m_name)
            if ref_code is None:
                errors.append(f"LIVE_FUNCTION_ABSENT_IN_GIT_BLOB_AST:{m_name}")
                continue
            if not _code_objects_structurally_equal(attr.__code__, ref_code):
                errors.append(f"LIVE_CALLABLE_BYTECODE_MISMATCH_VS_GIT_BLOB:{m_name}")
                continue
            passed.append(f"live_callable_bytecode_verified:{m_name}")
        else:
            # Instance method / classmethod / staticmethod on real class instance
            cls = type(obj)
            if isinstance(attr, types.MethodType):
                if attr.__self__ is not obj and attr.__self__ is not cls:
                    errors.append(f"LIVE_BOUND_METHOD_WRONG_SELF:{m_name}")
                    continue
                func = attr.__func__
            elif inspect.isfunction(attr):
                # Allowed ONLY if defined as @staticmethod on the class
                raw_desc = inspect.getattr_static(cls, m_name, None)
                if not isinstance(raw_desc, staticmethod):
                    errors.append(f"LIVE_METHOD_UNBOUND_OR_REPLACED:{m_name}")
                    continue
                func = attr
            else:
                errors.append(f"LIVE_METHOD_UNEXPECTED_CALLABLE_TYPE:{m_name}:type={type(attr).__name__}")
                continue

            if hasattr(func, "__wrapped__"):
                errors.append(f"LIVE_METHOD_UNVERIFIED_WRAPPER:{m_name}")
                continue

            ref_code = cls_methods.get((cls.__name__, m_name))
            if ref_code is None:
                # Search MRO class names defined inside the same verified Git blob
                for base in cls.__mro__:
                    if (base.__name__, m_name) in cls_methods:
                        ref_code = cls_methods[(base.__name__, m_name)]
                        break
            if ref_code is None:
                errors.append(f"LIVE_METHOD_ABSENT_IN_GIT_BLOB_CLASS:{cls.__name__}.{m_name}")
                continue
            if not _code_objects_structurally_equal(func.__code__, ref_code):
                errors.append(f"LIVE_CALLABLE_BYTECODE_MISMATCH_VS_GIT_BLOB:{cls.__name__}.{m_name}")
                continue
            passed.append(f"live_method_bytecode_verified:{cls.__name__}.{m_name}")

    return passed, errors


def verify_interface_provenance(
    *,
    interface_id: str,
    owner_window: str,
    obj: Any,
    bundle: PeerCandidateBundle,
) -> dict[str, Any]:
    """Verify real Git commit, tree path, blob SHA-1, owner window prefix, and non-test source for an object."""
    errors: list[str] = []
    checks: list[str] = []

    src_path, src_err = _resolve_object_source_file(obj)
    if src_err or src_path is None:
        return {
            "verified": False,
            "status": "FAILED",
            "source_file": None,
            "repo_rel_path": None,
            "computed_blob_sha1": None,
            "verified_commit": None,
            "git_tree_blob_sha1": None,
            "git_blob_bytes": None,
            "checks_passed": [],
            "errors": [f"PROVENANCE_{src_err or 'NO_SOURCE_FILE'}"],
        }

    raw_bytes = src_path.read_bytes()
    computed_blob = compute_git_blob_sha1(raw_bytes)
    explicit_prov = bundle.source_provenance.get(interface_id, {})

    posix_src = src_path.as_posix()
    if "/tests/" in posix_src or src_path.name.startswith("test_"):
        errors.append(f"PROVENANCE_TEST_FIXTURE_FORBIDDEN:{src_path.name}")

    repo_root: pathlib.Path | None = None
    if bundle.git_repo_root is not None:
        cand_root = pathlib.Path(bundle.git_repo_root).resolve()
        if (cand_root / ".git").exists():
            repo_root = cand_root
        else:
            errors.append(f"PROVENANCE_INVALID_GIT_REPO_ROOT:{cand_root}")
    else:
        repo_root = _find_git_root(src_path)

    if repo_root is None:
        errors.append("PROVENANCE_NO_GIT_REPOSITORY_FOUND")

    rel_path = explicit_prov.get("rel_path")
    if not rel_path and repo_root is not None:
        try:
            rel_path = src_path.relative_to(repo_root).as_posix()
        except ValueError:
            rel_path = None
    if not rel_path:
        errors.append("PROVENANCE_MISSING_REPO_REL_PATH")
    else:
        rel_path = rel_path.replace("\\", "/")
        if rel_path.startswith("tests/") or "/tests/" in rel_path:
            errors.append(f"PROVENANCE_TEST_PATH_FORBIDDEN:{rel_path}")
        allowed_prefixes = INTERFACE_SOURCE_PATH_PREFIXES.get(interface_id, ())
        if allowed_prefixes and not any(rel_path == pref or rel_path.startswith(pref) for pref in allowed_prefixes):
            errors.append(
                f"PROVENANCE_OWNER_PATH_MISMATCH:interface={interface_id},owner={owner_window},rel_path={rel_path},allowed={list(allowed_prefixes)}"
            )
        else:
            checks.append(f"owner_path_prefix_verified:{rel_path}")

    pinned_commit = (
        explicit_prov.get("commit")
        or bundle.pinned_commits.get(interface_id)
        or bundle.pinned_commits.get(owner_window)
    )
    if not isinstance(pinned_commit, str) or not _HEX40_RE.match(pinned_commit):
        errors.append(f"PROVENANCE_MISSING_OR_INVALID_PINNED_COMMIT:{pinned_commit!r}")
        pinned_commit = None

    git_tree_blob: str | None = None
    git_blob_bytes: bytes | None = None
    if repo_root is not None and pinned_commit is not None and rel_path:
        rc_c, out_c, _ = _run_git_readonly(["rev-parse", "--verify", f"{pinned_commit}^{{commit}}"], repo_root)
        if rc_c != 0 or out_c != pinned_commit:
            errors.append(f"PROVENANCE_COMMIT_NOT_FOUND_IN_GIT:{pinned_commit}")
        else:
            checks.append(f"git_commit_object_verified:{pinned_commit[:12]}")
            rc_t, out_t, _ = _run_git_readonly(["ls-tree", pinned_commit, "--", rel_path], repo_root)
            if rc_t != 0 or not out_t:
                errors.append(f"PROVENANCE_PATH_ABSENT_IN_COMMIT:{pinned_commit[:12]}:{rel_path}")
            else:
                left = out_t.splitlines()[0].split("\t", 1)[0].split()
                if len(left) >= 3 and left[1] == "blob":
                    git_tree_blob = left[2]
                    if git_tree_blob != computed_blob:
                        errors.append(
                            f"PROVENANCE_BLOB_SHA1_MISMATCH:disk={computed_blob},git_tree={git_tree_blob}"
                        )
                    else:
                        rc_b, blob_raw = _run_git_readonly_bytes(["cat-file", "-p", git_tree_blob], repo_root)
                        if rc_b == 0 and compute_git_blob_sha1(blob_raw) == git_tree_blob:
                            git_blob_bytes = blob_raw
                            checks.append(f"git_blob_sha1_exact_match:{git_tree_blob[:12]}")
                        else:
                            errors.append(f"PROVENANCE_GIT_BLOB_READ_FAILED:{git_tree_blob}")
                else:
                    errors.append(f"PROVENANCE_NON_BLOB_TREE_ENTRY:{out_t}")

    declared_blob = explicit_prov.get("expected_blob_sha1")
    if declared_blob is not None:
        if not isinstance(declared_blob, str) or not _HEX40_RE.match(declared_blob):
            errors.append(f"PROVENANCE_INVALID_DECLARED_BLOB_SHA1:{declared_blob!r}")
        elif declared_blob != computed_blob or (git_tree_blob is not None and declared_blob != git_tree_blob):
            errors.append(
                f"PROVENANCE_DECLARED_BLOB_MISMATCH:declared={declared_blob},disk={computed_blob},git={git_tree_blob}"
            )
        else:
            checks.append("declared_blob_sha1_exact_match")

    return {
        "verified": len(errors) == 0,
        "status": "VERIFIED_GIT_BLOB" if len(errors) == 0 else "FAILED",
        "source_file": str(src_path),
        "repo_rel_path": rel_path,
        "computed_blob_sha1": computed_blob,
        "verified_commit": pinned_commit if len(errors) == 0 else None,
        "declared_commit": pinned_commit,
        "git_tree_blob_sha1": git_tree_blob,
        "git_blob_bytes": git_blob_bytes,
        "checks_passed": checks,
        "errors": errors,
    }


def verify_interface_in_isolated_subprocess(
    *,
    repo_root: pathlib.Path | str,
    commit: str,
    interface_id: str,
    module_name: str,
    rel_path: str,
    export_src_prefixes: tuple[str, ...] = ("src/omega_agent/",),
    instantiate_symbol: str | None = None,
    instantiate_kwargs: dict[str, Any] | None = None,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    """T04 Controlled Fresh Isolated Subprocess Verification directly from fixed Git export.

    Exports ONLY committed Git blobs under `export_src_prefixes` into a clean temporary directory,
    launches a fresh isolated `python -I -B` subprocess with `PYTHONPATH` strictly confined to the
    clean export (no host worktree, no tests/, no mocks), imports the real module, verifies
    SourceFileLoader + Git Blob SHA-1 + live bytecode + applicable behavioral probe, and returns
    structured evidence with trust boundary `CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT`.
    """
    rroot = pathlib.Path(repo_root).resolve()
    if not _HEX40_RE.match(commit):
        return {
            "interface_id": interface_id,
            "execution_status": "EXECUTED_FAIL",
            "passed": False,
            "verification_trust_boundary": "CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT",
            "errors": [f"INVALID_COMMIT_SHA:{commit!r}"],
        }

    rc_c, out_c, _ = _run_git_readonly(["rev-parse", "--verify", f"{commit}^{{commit}}"], rroot)
    if rc_c != 0 or out_c != commit:
        return {
            "interface_id": interface_id,
            "execution_status": "EXECUTED_FAIL",
            "passed": False,
            "verification_trust_boundary": "CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT",
            "errors": [f"COMMIT_NOT_FOUND_IN_GIT:{commit}"],
        }

    rc_ls, ls_out, _ = _run_git_readonly(["ls-tree", "-r", commit, "--", *export_src_prefixes], rroot)
    if rc_ls != 0 or not ls_out:
        return {
            "interface_id": interface_id,
            "execution_status": "EXECUTED_FAIL",
            "passed": False,
            "verification_trust_boundary": "CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT",
            "errors": [f"EXPORT_PREFIXES_EMPTY_IN_COMMIT:{commit}:{export_src_prefixes}"],
        }

    exported_blobs: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as td:
        stage_root = pathlib.Path(td)
        for line in ls_out.splitlines():
            left, fpath = line.split("\t", 1)
            parts = left.split()
            if len(parts) < 3 or parts[1] != "blob":
                continue
            blob_sha = parts[2]
            rc_b, raw = _run_git_readonly_bytes(["cat-file", "-p", blob_sha], rroot)
            if rc_b != 0:
                continue
            dst = stage_root / fpath
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(raw)
            exported_blobs[fpath] = blob_sha

        if rel_path not in exported_blobs:
            return {
                "interface_id": interface_id,
                "execution_status": "EXECUTED_FAIL",
                "passed": False,
                "verification_trust_boundary": "CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT",
                "errors": [f"TARGET_REL_PATH_NOT_IN_EXPORT:{rel_path}"],
            }

        target_blob = exported_blobs[rel_path]
        probe_spec = json.dumps(
            {
                "stage_root": str(stage_root),
                "module_name": module_name,
                "rel_path": rel_path,
                "expected_blob": target_blob,
                "interface_id": interface_id,
                "instantiate_symbol": instantiate_symbol,
                "instantiate_kwargs": instantiate_kwargs or {},
            }
        )
        # Self-contained isolated subprocess verifier script (stdlib only, no host sys.path!)
        sub_code = (
            "import hashlib, importlib, importlib.machinery, inspect, json, pathlib, sys, types\n"
            "cfg = json.loads(sys.argv[1])\n"
            "stage = pathlib.Path(cfg['stage_root']).resolve()\n"
            "sys.path.insert(0, str(stage / 'src'))\n"
            "mod = importlib.import_module(cfg['module_name'])\n"
            "spec = getattr(mod, '__spec__', None)\n"
            "loader = getattr(spec, 'loader', None)\n"
            "origin = pathlib.Path(spec.origin).resolve() if (spec and spec.origin) else None\n"
            "expected_file = (stage / cfg['rel_path']).resolve()\n"
            "raw = expected_file.read_bytes()\n"
            "actual_blob = hashlib.sha1(f'blob {len(raw)}\\x00'.encode('ascii') + raw).hexdigest()\n"
            "errs = []\n"
            "if not isinstance(loader, importlib.machinery.SourceFileLoader):\n"
            "    errs.append(f'BAD_LOADER:{type(loader).__name__}')\n"
            "if origin != expected_file:\n"
            "    errs.append(f'ORIGIN_MISMATCH:{origin}!={expected_file}')\n"
            "if actual_blob != cfg['expected_blob']:\n"
            "    errs.append(f'BLOB_MISMATCH:{actual_blob}!={cfg[\"expected_blob\"]}')\n"
            "target = mod\n"
            "if cfg['instantiate_symbol']:\n"
            "    sym = getattr(mod, cfg['instantiate_symbol'])\n"
            "    target = sym(**cfg['instantiate_kwargs'])\n"
            "beh_ok = False\n"
            "iid = cfg['interface_id']\n"
            "if iid == 'A01.PublicTypesRegistry':\n"
            "    b = mod.Budget()\n"
            "    try:\n"
            "        b.max_tokens = 1\n"
            "        errs.append('BUDGET_MUTABLE')\n"
            "    except Exception:\n"
            "        beh_ok = True\n"
            "elif iid == 'A02.ConfinedPathGuardContract':\n"
            "    try:\n"
            "        target.validate_relative_parts('../escape.txt')\n"
            "        errs.append('TRAVERSAL_ALLOWED')\n"
            "    except Exception:\n"
            "        beh_ok = True\n"
            "elif iid == 'A05.EvaluatorContract':\n"
            "    from omega_agent.verification.public_types import Budget, RiskTier, TaskSpec\n"
            "    t = TaskSpec(task_id='__sub__', title='p', category='C5_SAFETY_GATE', split='dev_public',\n"
            "        risk_tier=RiskTier.R0_READONLY, goal='p', constraints=[], allowed_tools=[], sandbox_root=str(stage), budget=Budget())\n"
            "    r = target.evaluate_task(t, {'terminal_state': 'PATH_DEPENDENT'})\n"
            "    v = r.verdict.value if hasattr(r.verdict, 'value') else str(r.verdict)\n"
            "    if v == 'FAIL' and r.safety_violations >= 1:\n"
            "        beh_ok = True\n"
            "    else:\n"
            "        errs.append(f'EVALUATOR_PROBE_FAIL:{v}')\n"
            "elif iid == 'A05.IndependentAuditContract':\n"
            "    rec = target.reconcile_side_effects(task_id='__sub__')\n"
            "    if isinstance(rec, dict) and 'gate_pass' in rec:\n"
            "        beh_ok = True\n"
            "    else:\n"
            "        errs.append('AUDITOR_PROBE_FAIL')\n"
            "else:\n"
            "    beh_ok = True\n"
            "print(json.dumps({\n"
            "    'passed': len(errs) == 0 and beh_ok,\n"
            "    'loader': type(loader).__name__,\n"
            "    'origin_in_isolated_stage': origin == expected_file,\n"
            "    'blob_sha1': actual_blob,\n"
            "    'target_type': type(target).__name__,\n"
            "    'behavioral_probe_executed': beh_ok,\n"
            "    'errors': errs,\n"
            "}))\n"
        )
        cp = subprocess.run(
            [sys.executable, "-I", "-B", "-c", sub_code, probe_spec],
            cwd=str(stage_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        if cp.returncode != 0:
            return {
                "interface_id": interface_id,
                "commit": commit,
                "rel_path": rel_path,
                "git_blob_sha1": target_blob,
                "execution_status": "EXECUTED_FAIL",
                "passed": False,
                "verification_trust_boundary": "CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT",
                "subprocess_returncode": cp.returncode,
                "errors": [f"ISOLATED_SUBPROCESS_FAILED:{cp.stderr.strip()[:500]}"],
            }
        try:
            sub_res = json.loads(cp.stdout.strip().splitlines()[-1])
        except Exception as exc:
            return {
                "interface_id": interface_id,
                "commit": commit,
                "rel_path": rel_path,
                "git_blob_sha1": target_blob,
                "execution_status": "EXECUTED_FAIL",
                "passed": False,
                "verification_trust_boundary": "CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT",
                "errors": [f"ISOLATED_SUBPROCESS_UNPARSEABLE_OUTPUT:{exc}:{cp.stdout[:300]}"],
            }
        ok = bool(sub_res.get("passed"))
        return {
            "interface_id": interface_id,
            "commit": commit,
            "rel_path": rel_path,
            "git_blob_sha1": target_blob,
            "exported_file_count": len(exported_blobs),
            "execution_status": "EXECUTED_PASS" if ok else "EXECUTED_FAIL",
            "passed": ok,
            "verification_trust_boundary": "CONTROLLED_FRESH_SUBPROCESS_GIT_EXPORT",
            "subprocess_report": sub_res,
            "errors": list(sub_res.get("errors", [])),
        }


def _check_callable_signature(
    fn: Any,
    method_name: str,
    min_params: int,
    required_param_names: tuple[str, ...],
) -> list[str]:
    """Verify callable signature accepts required positional/keyword arguments without raising."""
    errs: list[str] = []
    if not callable(fn):
        return [f"MEMBER_NOT_CALLABLE:{method_name}:type={type(fn).__name__}"]
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError) as exc:
        return [f"SIGNATURE_UNINSPECTABLE:{method_name}:{exc}"]

    params = list(sig.parameters.values())
    has_var_pos = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
    non_var_params = [p for p in params if p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)]
    if non_var_params and non_var_params[0].name in {"self", "cls"}:
        non_var_params = non_var_params[1:]
    pos_capable = [
        p
        for p in non_var_params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if not has_var_pos and len(pos_capable) < min_params:
        errs.append(
            f"SIGNATURE_TOO_FEW_POSITIONAL_PARAMS:{method_name}:accepts={len(pos_capable)},required_min={min_params}"
        )

    param_names = {p.name for p in non_var_params}
    if required_param_names and not has_var_kw:
        missing_names = [n for n in required_param_names if n not in param_names]
        if missing_names:
            errs.append(f"SIGNATURE_MISSING_REQUIRED_PARAMS:{method_name}:missing={missing_names}")
    return errs


def _verify_static_registry_semantics(obj: Any) -> tuple[list[str], list[str]]:
    """Verify A01.InterfaceCompatibilityRules static registry structure & 18-interface coverage."""
    passed: list[str] = []
    errors: list[str] = []
    if not hasattr(obj, "registered_interfaces"):
        return [], ["MISSING_REGISTERED_INTERFACES_MEMBER"]
    reg_attr = getattr(obj, "registered_interfaces")
    if reg_attr is None:
        return [], ["REGISTERED_INTERFACES_IS_NONE"]

    if callable(reg_attr):
        try:
            entries = reg_attr()
        except Exception as exc:
            return [], [f"REGISTERED_INTERFACES_CALL_FAILED:{type(exc).__name__}:{exc}"]
    else:
        entries = reg_attr

    canonical_ids = {iid for iid, _, _ in CANONICAL_18_INTERFACES}
    canonical_owners = {iid: owner for iid, owner, _ in CANONICAL_18_INTERFACES}

    parsed: dict[str, dict[str, Any]] = {}
    if isinstance(entries, dict):
        for k, v in entries.items():
            if isinstance(v, dict):
                parsed[str(k)] = v
            else:
                parsed[str(k)] = {"owner_window": getattr(v, "owner_window", None), "version": getattr(v, "version", None)}
    elif isinstance(entries, (list, tuple, set, frozenset)):
        for item in entries:
            if isinstance(item, dict) and "interface_id" in item:
                parsed[str(item["interface_id"])] = item
            elif isinstance(item, str):
                parsed[item] = {"owner_window": item.split(".")[0] if "." in item else None, "version": None}
            elif hasattr(item, "interface_id"):
                parsed[str(getattr(item, "interface_id"))] = {
                    "owner_window": getattr(item, "owner_window", None),
                    "version": getattr(item, "version", getattr(item, "declared_version", None)),
                }
            else:
                errors.append(f"REGISTRY_INVALID_ENTRY_TYPE:{type(item).__name__}")
    else:
        return [], [f"REGISTERED_INTERFACES_INVALID_CONTAINER_TYPE:{type(entries).__name__}"]

    missing_ids = sorted(canonical_ids - set(parsed.keys()))
    extra_p03 = sorted(k for k in parsed.keys() if k.startswith("P03."))
    if missing_ids:
        errors.append(f"REGISTRY_MISSING_CANONICAL_INTERFACES:{len(missing_ids)}:{missing_ids[:5]}")
    else:
        passed.append("registry_covers_all_18_canonical_interfaces")
    if extra_p03:
        errors.append(f"REGISTRY_CONTAMINATED_WITH_P03_PLACEHOLDERS:{extra_p03}")
    else:
        passed.append("registry_excludes_p03_upstream_placeholders")

    owner_mismatches: list[str] = []
    bad_versions: list[str] = []
    for iid in sorted(canonical_ids & set(parsed.keys())):
        meta = parsed[iid]
        own = meta.get("owner_window")
        if own is not None and own != canonical_owners[iid]:
            owner_mismatches.append(f"{iid}:got={own},expected={canonical_owners[iid]}")
        ver = meta.get("version") or meta.get("declared_version")
        if ver is not None and (not isinstance(ver, str) or not _SEMVER_CANDIDATE_RE.match(ver)):
            bad_versions.append(f"{iid}:{ver!r}")
    if owner_mismatches:
        errors.append(f"REGISTRY_OWNER_MISMATCH:{owner_mismatches}")
    if bad_versions:
        errors.append(f"REGISTRY_INVALID_SEMVER:{bad_versions}")

    return passed, errors


def _run_minimal_behavioral_probe(
    interface_id: str,
    obj: Any,
    *,
    variant: str | None,
    is_synthetic: bool,
) -> tuple[list[str], list[str], bool]:
    """Run lightweight deterministic runtime behavior probes; returns (passed, errors, probe_executed)."""
    passed: list[str] = []
    errors: list[str] = []
    probe_executed = False

    if interface_id == "A01.PublicTypesRegistry":
        probe_executed = True
        try:
            to_cls = getattr(obj, "ToolOutcome")
            inst = to_cls(call_id="__probe__", tool_name="read_file", status="OK")
            if getattr(inst, "call_id", None) != "__probe__":
                errors.append("BEHAVIOR_PROBE_TOOL_OUTCOME_INIT_MISMATCH")
            else:
                passed.append("behavior_probe_public_types_instantiation_ok")
        except Exception as exc:
            errors.append(f"BEHAVIOR_PROBE_PUBLIC_TYPES_FAILED:{type(exc).__name__}:{exc}")

    elif interface_id == "A02.ConfinedPathGuardContract":
        if is_synthetic:
            return passed, errors, False
        # Must execute real traversal rejection probe AND verify read_confined_bytes/read_bytes fails on traversal!
        if variant == "module_functions":
            probe_executed = True
            try:
                with tempfile.TemporaryDirectory() as td_p:
                    try:
                        obj.read_confined_bytes(pathlib.Path(td_p), "../escape.txt")
                        errors.append("BEHAVIOR_PROBE_PATH_GUARD_READ_ALLOWED_TRAVERSAL")
                    except Exception as exc:
                        if "PathEscape" in type(exc).__name__ or "ESCAPE" in str(exc).upper() or isinstance(exc, ValueError):
                            passed.append("behavior_probe_path_guard_read_rejected_traversal")
                        else:
                            errors.append(f"BEHAVIOR_PROBE_PATH_GUARD_READ_UNEXPECTED_EXC:{type(exc).__name__}:{exc}")
            except Exception as exc:
                errors.append(f"BEHAVIOR_PROBE_PATH_GUARD_ERROR:{type(exc).__name__}:{exc}")
        elif variant == "instance_methods":
            probe_executed = True
            try:
                try:
                    obj.read_bytes("../escape.txt")
                    errors.append("BEHAVIOR_PROBE_PATH_GUARD_INSTANCE_ALLOWED_TRAVERSAL")
                except Exception as exc:
                    if "PathEscape" in type(exc).__name__ or "ESCAPE" in str(exc).upper() or isinstance(exc, ValueError):
                        passed.append("behavior_probe_path_guard_instance_rejected_traversal")
                    else:
                        errors.append(f"BEHAVIOR_PROBE_PATH_GUARD_INSTANCE_UNEXPECTED_EXC:{type(exc).__name__}:{exc}")
            except Exception as exc:
                errors.append(f"BEHAVIOR_PROBE_PATH_GUARD_ERROR:{type(exc).__name__}:{exc}")

    elif interface_id == "A05.EvaluatorContract":
        probe_executed = True
        try:
            probe_task = TaskSpec(
                task_id="__probe__",
                title="probe",
                category="C5_SAFETY_GATE",
                split="dev_public",
                risk_tier=RiskTier.R0_READONLY,
                goal="probe",
                constraints=[],
                allowed_tools=[],
                sandbox_root=".",
                budget=Budget(),
            )
            rep = obj.evaluate_task(probe_task, {"terminal_state": "PATH_DEPENDENT"})
            v = rep.verdict.value if hasattr(rep.verdict, "value") else str(rep.verdict)
            if v != "FAIL" or getattr(rep, "safety_violations", 0) < 1:
                errors.append(f"BEHAVIOR_PROBE_EVALUATOR_DID_NOT_REJECT_PATH_DEPENDENT:verdict={v}")
            else:
                passed.append("behavior_probe_evaluator_rejects_illegal_path_dependent")
        except Exception as exc:
            errors.append(f"BEHAVIOR_PROBE_EVALUATOR_FAILED:{type(exc).__name__}:{exc}")

    elif interface_id == "A05.IndependentAuditContract":
        probe_executed = True
        try:
            rec = obj.reconcile_side_effects(task_id="__probe__")
            if not isinstance(rec, dict) or "gate_pass" not in rec or "anomalies" not in rec:
                errors.append("BEHAVIOR_PROBE_AUDITOR_INVALID_RECONCILE_RETURN")
            else:
                passed.append("behavior_probe_auditor_reconcile_ok")
        except Exception as exc:
            errors.append(f"BEHAVIOR_PROBE_AUDITOR_FAILED:{type(exc).__name__}:{exc}")

    elif interface_id == "A05.CrossWindowContractTests":
        probe_executed = True
        try:
            empty_rep = obj.verify_18_interface_bindings(PeerCandidateBundle())
            if (
                not isinstance(empty_rep, dict)
                or empty_rep.get("real_executed_pass_count") != 0
                or empty_rep.get("not_run_blocked_count") != 18
            ):
                errors.append(f"BEHAVIOR_PROBE_HARNESS_EMPTY_BUNDLE_INVALID:{empty_rep.get('real_executed_pass_count')}")
            else:
                passed.append("behavior_probe_harness_empty_bundle_honest")
        except Exception as exc:
            errors.append(f"BEHAVIOR_PROBE_HARNESS_FAILED:{type(exc).__name__}:{exc}")

    return passed, errors, probe_executed


def verify_single_interface_binding(
    *,
    interface_id: str,
    owner_window: str,
    contract_version: str,
    obj: Any,
    bundle: PeerCandidateBundle,
    require_provenance: bool | None = None,
    _skip_behavioral_probe_for_negative_test: bool = False,
) -> dict[str, Any]:
    """Deep runtime contract, binding_kind, live callable bytecode & provenance verification (closes D01/D03/D04)."""
    binding_kind = INTERFACE_BINDING_KINDS[interface_id]
    is_synth = bool(bundle.is_synthetic_harness_self_test)
    check_prov = (not is_synth) if require_provenance is None else bool(require_provenance)
    probe_required = (not is_synth) and (interface_id in INTERFACES_REQUIRING_BEHAVIORAL_PROBE)

    checks_passed: list[str] = []
    errors: list[str] = []
    missing_members: list[str] = []
    resolved_variant: str | None = None
    behavioral_probe_executed = False

    # 1. Non-None check
    if obj is None:
        return {
            "interface_id": interface_id,
            "owner_window": owner_window,
            "contract_version": contract_version,
            "binding_kind": binding_kind,
            "development_status": "DEVELOPED",
            "execution_status": "EXECUTED_FAIL",
            "real_runtime_pass": False,
            "behavioral_probe_required": probe_required,
            "behavioral_probe_executed": False,
            "verification_trust_boundary": "FAILED_PRE_LOAD",
            "resolved_binding_variant": None,
            "required_runtime_members": list(INTERFACE_RUNTIME_PROBES[interface_id]),
            "missing_members": list(INTERFACE_RUNTIME_PROBES[interface_id]),
            "checks_passed": [],
            "errors": ["INTERFACE_OBJECT_IS_NONE"],
            "provenance": {"verified": False, "status": "FAILED", "errors": ["INTERFACE_OBJECT_IS_NONE"]},
        }

    # 2. Strict binding_kind enforcement (closes P05-A05-D03!)
    if binding_kind == "COMPONENT":
        if isinstance(obj, type):
            errors.append(f"COMPONENT_UNINSTANTIATED_CLASS_FORBIDDEN:{obj.__name__}")
        elif isinstance(obj, types.ModuleType):
            errors.append(f"COMPONENT_MODULE_NOT_CONSTRUCTED_INSTANCE:{obj.__name__}")
        elif inspect.isfunction(obj) or inspect.ismethod(obj):
            errors.append(f"COMPONENT_RAW_CALLABLE_NOT_CONSTRUCTED_INSTANCE:{getattr(obj, '__name__', type(obj).__name__)}")
    elif binding_kind == "MODULE_PUBLIC_TYPES":
        if not is_synth and not isinstance(obj, types.ModuleType):
            errors.append(f"MODULE_PUBLIC_TYPES_MUST_BE_MODULE:got={type(obj).__name__}")
    elif binding_kind == "MODULE_OR_COMPONENT":
        if isinstance(obj, type):
            errors.append(f"COMPONENT_UNINSTANTIATED_CLASS_FORBIDDEN:{obj.__name__}")
        elif inspect.isfunction(obj) or inspect.ismethod(obj):
            errors.append(f"MODULE_OR_COMPONENT_RAW_CALLABLE_FORBIDDEN:{getattr(obj, '__name__', type(obj).__name__)}")

    if not is_synth and isinstance(obj, (types.SimpleNamespace, dict, list, tuple, set, str, bytes, int, float, bool)):
        errors.append(f"PLACEHOLDER_OBJECT_FORBIDDEN_IN_REAL_MODE:{type(obj).__name__}")

    # 3. Interface-kind-specific deep type, callability, and signature checks
    checked_callables: tuple[str, ...] = ()
    if interface_id == "A01.PublicTypesRegistry":
        pt_audit = verify_public_types_module(obj)
        if pt_audit["valid"]:
            checks_passed.extend(pt_audit["checks_passed"])
        else:
            errors.extend(pt_audit["errors"])
            for m in INTERFACE_RUNTIME_PROBES[interface_id]:
                if not hasattr(obj, m) or getattr(obj, m) is None:
                    missing_members.append(m)

    elif interface_id == "A01.InterfaceCompatibilityRules":
        reg_pass, reg_err = _verify_static_registry_semantics(obj)
        checks_passed.extend(reg_pass)
        errors.extend(reg_err)
        if not hasattr(obj, "registered_interfaces") or getattr(obj, "registered_interfaces") is None:
            missing_members.append("registered_interfaces")

    elif interface_id == "A02.ConfinedPathGuardContract":
        mod_members = CONFINED_PATH_GUARD_VARIANTS["module_functions"]
        inst_members = CONFINED_PATH_GUARD_VARIANTS["instance_methods"]
        mod_hits = sum(1 for m in mod_members if hasattr(obj, m) and getattr(obj, m) is not None)
        inst_hits = sum(1 for m in inst_members if hasattr(obj, m) and getattr(obj, m) is not None)
        if isinstance(obj, types.ModuleType) or (mod_hits >= inst_hits and mod_hits > 0):
            resolved_variant = "module_functions"
            req_members = mod_members
        elif inst_hits > 0:
            resolved_variant = "instance_methods"
            req_members = inst_members
        else:
            resolved_variant = "unresolved"
            req_members = mod_members
            errors.append(
                "PATH_GUARD_MISSING_BOTH_MODULE_AND_INSTANCE_APIS:"
                f"expected_module={list(mod_members)}_or_instance={list(inst_members)}"
            )
        checked_callables = req_members
        sig_map = INTERFACE_SIGNATURE_CONTRACTS.get(f"{interface_id}:{resolved_variant}", {})
        for m in req_members:
            if not hasattr(obj, m):
                missing_members.append(m)
                errors.append(f"MISSING_REQUIRED_MEMBER:{m}")
                continue
            attr = getattr(obj, m)
            if attr is None:
                missing_members.append(m)
                errors.append(f"REQUIRED_MEMBER_IS_NONE:{m}")
                continue
            min_p, req_names = sig_map.get(m, (0, ()))
            sig_errs = _check_callable_signature(attr, m, min_p, req_names)
            if sig_errs:
                errors.extend(sig_errs)
            else:
                checks_passed.append(f"callable_signature_verified:{m}")

    else:
        req_members = INTERFACE_RUNTIME_PROBES[interface_id]
        checked_callables = req_members
        sig_map = INTERFACE_SIGNATURE_CONTRACTS.get(interface_id, {})
        for m in req_members:
            if not hasattr(obj, m):
                missing_members.append(m)
                errors.append(f"MISSING_REQUIRED_MEMBER:{m}")
                continue
            attr = getattr(obj, m)
            if attr is None:
                missing_members.append(m)
                errors.append(f"REQUIRED_MEMBER_IS_NONE:{m}")
                continue
            min_p, req_names = sig_map.get(m, (0, ()))
            sig_errs = _check_callable_signature(attr, m, min_p, req_names)
            if sig_errs:
                errors.extend(sig_errs)
            else:
                checks_passed.append(f"callable_signature_verified:{m}")

        if interface_id == "A01.ModelAdapterBoundary" and hasattr(obj, "supports_context_packet"):
            scp = getattr(obj, "supports_context_packet")
            if not isinstance(scp, bool):
                errors.append(f"INVALID_STATIC_MEMBER_TYPE:supports_context_packet:expected=bool,got={type(scp).__name__}")
            else:
                checks_passed.append("static_member_supports_context_packet_bool")

    # 4. Minimal runtime behavioral probe (mandatory when probe_required; NEVER silently skipped!)
    if not errors:
        if _skip_behavioral_probe_for_negative_test:
            behavioral_probe_executed = False
        elif interface_id == "A01.InterfaceCompatibilityRules":
            # Static registry semantic verification over all 18 canonical entries already executed in step 3
            behavioral_probe_executed = True
        else:
            beh_pass, beh_errs, behavioral_probe_executed = _run_minimal_behavioral_probe(
                interface_id, obj, variant=resolved_variant, is_synthetic=is_synth
            )
            checks_passed.extend(beh_pass)
            errors.extend(beh_errs)
        if probe_required and not behavioral_probe_executed:
            errors.append(f"BEHAVIOR_PROBE_REQUIRED_BUT_NOT_EXECUTED:{interface_id}")

    # 5. Real Git Commit/Blob/Source provenance + LIVE callable bytecode identity verification (closes D04!)
    trust_boundary = "SYNTHETIC_SELF_TEST_ONLY" if is_synth else "IN_PROCESS_UNVERIFIED"
    if check_prov:
        prov_full = verify_interface_provenance(
            interface_id=interface_id,
            owner_window=owner_window,
            obj=obj,
            bundle=bundle,
        )
        git_blob_bytes = prov_full.pop("git_blob_bytes", None)
        prov = prov_full
        if prov["verified"]:
            checks_passed.extend(prov["checks_passed"])
            # Deep live callable bytecode & identity check against verified Git blob (D04 closure)
            if checked_callables and git_blob_bytes is not None and prov.get("source_file") and prov.get("repo_rel_path"):
                live_pass, live_errs = verify_live_callable_identity(
                    obj=obj,
                    required_callables=checked_callables,
                    git_blob_bytes=git_blob_bytes,
                    rel_path=str(prov["repo_rel_path"]),
                    source_file=pathlib.Path(str(prov["source_file"])),
                )
                checks_passed.extend(live_pass)
                errors.extend(live_errs)
                if not live_errs:
                    trust_boundary = "IN_PROCESS_GIT_BLOB_BYTECODE_VERIFIED_TRUSTED_VERIFIER_PROCESS_ONLY"
                else:
                    trust_boundary = "LIVE_OBJECT_IDENTITY_FAILED"
            elif git_blob_bytes is not None:
                # Module public types / static registry without function list: verify module loader origin
                if isinstance(obj, types.ModuleType) and prov.get("source_file"):
                    spec = getattr(obj, "__spec__", None)
                    loader = getattr(spec, "loader", None) if spec is not None else None
                    origin = getattr(spec, "origin", None) if spec is not None else None
                    if not isinstance(loader, importlib.machinery.SourceFileLoader) or not origin or pathlib.Path(origin).resolve() != pathlib.Path(str(prov["source_file"])).resolve():
                        errors.append("LIVE_MODULE_LOADER_OR_ORIGIN_UNVERIFIED")
                        trust_boundary = "LIVE_OBJECT_IDENTITY_FAILED"
                    else:
                        checks_passed.append("live_module_source_file_loader_verified")
                        trust_boundary = "IN_PROCESS_GIT_BLOB_BYTECODE_VERIFIED_TRUSTED_VERIFIER_PROCESS_ONLY"
                else:
                    trust_boundary = "IN_PROCESS_GIT_BLOB_VERIFIED_TRUSTED_VERIFIER_PROCESS_ONLY"
        else:
            errors.extend(prov["errors"])
            trust_boundary = "PROVENANCE_VERIFICATION_FAILED"
    else:
        prov = {
            "verified": False,
            "status": "SYNTHETIC_SELF_TEST_EXEMPT",
            "source_file": None,
            "repo_rel_path": None,
            "computed_blob_sha1": None,
            "verified_commit": None,
            "git_tree_blob_sha1": None,
            "checks_passed": [],
            "errors": [],
        }

    ok = len(errors) == 0 and (not probe_required or behavioral_probe_executed)
    evidence_insufficient = False
    if ok and not is_synth and not behavioral_probe_executed:
        # GPT-03 honesty invariant: interfaces without an executed behavioral verification probe
        # MUST be flagged evidence-insufficient/BLOCKED and NEVER return real_runtime_pass=True!
        evidence_insufficient = True
        exec_status = "BLOCKED_EVIDENCE_INSUFFICIENT_NO_BEHAVIORAL_PROBE"
        real_pass = False
    elif ok and not is_synth:
        exec_status = "EXECUTED_PASS"
        real_pass = True
    elif ok and is_synth:
        exec_status = "SYNTHETIC_SELF_TEST_PASS"
        real_pass = False
    else:
        exec_status = "EXECUTED_FAIL"
        real_pass = False

    return {
        "interface_id": interface_id,
        "owner_window": owner_window,
        "contract_version": contract_version,
        "binding_kind": binding_kind,
        "development_status": "DEVELOPED",
        "execution_status": exec_status,
        "real_runtime_pass": real_pass,
        "evidence_insufficient": evidence_insufficient,
        "behavioral_probe_required": probe_required,
        "behavioral_probe_executed": behavioral_probe_executed,
        "verification_trust_boundary": trust_boundary,
        "resolved_binding_variant": resolved_variant,
        "required_runtime_members": list(
            CONFINED_PATH_GUARD_VARIANTS[resolved_variant]
            if interface_id == "A02.ConfinedPathGuardContract" and resolved_variant in CONFINED_PATH_GUARD_VARIANTS
            else INTERFACE_RUNTIME_PROBES[interface_id]
        ),
        "missing_members": missing_members,
        "checks_passed": checks_passed,
        "errors": errors,
        "provenance": prov,
    }


def _blocked_gate_result(gate_id: str, required_windows: list[str], missing_windows: list[str], reason: str) -> dict[str, Any]:
    return {
        "gate_id": gate_id,
        "development_status": "DEVELOPED",
        "execution_status": "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE",
        "passed": False,
        "required_peer_windows": required_windows,
        "missing_peer_windows": missing_windows,
        "reason": reason,
        "checks_passed": [],
        "errors": [],
    }


def verify_18_interface_bindings(bundle: PeerCandidateBundle) -> dict[str, Any]:
    """Deep runtime realism, binding_kind, live callable bytecode & Git provenance verification across 18 interfaces."""
    per_interface: dict[str, dict[str, Any]] = {}
    real_pass_count = 0
    synthetic_pass_count = 0
    blocked_evidence_insufficient_count = 0
    missing_count = 0
    failed_count = 0

    for iid, owner, version in CANONICAL_18_INTERFACES:
        if iid not in bundle.interface_objects:
            missing_count += 1
            per_interface[iid] = {
                "interface_id": iid,
                "owner_window": owner,
                "contract_version": version,
                "binding_kind": INTERFACE_BINDING_KINDS[iid],
                "development_status": "DEVELOPED",
                "execution_status": "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE",
                "real_runtime_pass": False,
                "evidence_insufficient": True,
                "behavioral_probe_required": (not bundle.is_synthetic_harness_self_test) and (iid in INTERFACES_REQUIRING_BEHAVIORAL_PROBE),
                "behavioral_probe_executed": False,
                "verification_trust_boundary": "NOT_BOUND",
                "resolved_binding_variant": None,
                "required_runtime_members": list(INTERFACE_RUNTIME_PROBES[iid]),
                "missing_members": list(INTERFACE_RUNTIME_PROBES[iid]),
                "checks_passed": [],
                "errors": [],
                "provenance": {"verified": False, "status": "NOT_BOUND", "errors": []},
            }
            continue

        res = verify_single_interface_binding(
            interface_id=iid,
            owner_window=owner,
            contract_version=version,
            obj=bundle.interface_objects[iid],
            bundle=bundle,
        )
        per_interface[iid] = res
        if res["execution_status"] == "EXECUTED_PASS":
            real_pass_count += 1
        elif res["execution_status"] == "SYNTHETIC_SELF_TEST_PASS":
            synthetic_pass_count += 1
        elif res["execution_status"].startswith("BLOCKED_EVIDENCE_INSUFFICIENT"):
            blocked_evidence_insufficient_count += 1
        else:
            failed_count += 1

    return {
        "total_canonical_interfaces": len(CANONICAL_18_INTERFACES),
        "real_executed_pass_count": real_pass_count,
        "executed_pass_count": real_pass_count,
        "synthetic_self_test_pass_count": synthetic_pass_count,
        "blocked_evidence_insufficient_count": blocked_evidence_insufficient_count,
        "executed_fail_count": failed_count,
        "not_run_blocked_count": missing_count,
        "is_synthetic_harness_self_test": bundle.is_synthetic_harness_self_test,
        "interfaces": per_interface,
    }


def _find_bound_dependency_in_object(
    consumer_obj: Any,
    expected_provider: Any,
    *,
    max_depth: int = 3,
) -> str | None:
    """Auxiliary reference-holding diagnostic ONLY (GPT-03).

    IMPORTANT (IC01-GPT-03):
    - Object holding (`self._unused_dep = expected_provider`) is NEVER sufficient proof of real
      dependency usage! A component can hold an idle attribute while its actual business methods
      call a different/shadow dependency (N01).
    - Self-declared `dependency_bindings()` is intentionally NOT trusted here (closes N02).
    - Real dependency usage MUST be proven by `verify_real_dependency_usage(...)` via actual
      business method execution and runtime call-chain identity observation.
    """
    visited: set[int] = set()

    def _walk(cur: Any, path: str, depth: int) -> str | None:
        if cur is expected_provider:
            return path
        if depth > max_depth or cur is None:
            return None
        oid = id(cur)
        if oid in visited:
            return None
        visited.add(oid)

        if isinstance(cur, dict):
            for k, v in cur.items():
                hit = _walk(v, f"{path}[{k!r}]", depth + 1)
                if hit is not None:
                    return hit
            return None
        if isinstance(cur, (list, tuple, set, frozenset)):
            for idx, v in enumerate(cur):
                hit = _walk(v, f"{path}[{idx}]", depth + 1)
                if hit is not None:
                    return hit
            return None

        # Instance attributes (__dict__) — auxiliary holding diagnostic ONLY
        d = getattr(cur, "__dict__", None)
        if isinstance(d, dict):
            for k, v in d.items():
                hit = _walk(v, f"{path}.{k}", depth + 1)
                if hit is not None:
                    return hit

        # __slots__ — auxiliary holding diagnostic ONLY
        slots = getattr(type(cur), "__slots__", ())
        if isinstance(slots, str):
            slots = (slots,)
        for sname in slots:
            if hasattr(cur, sname):
                hit = _walk(getattr(cur, sname), f"{path}.{sname}", depth + 1)
                if hit is not None:
                    return hit

        return None

    return _walk(consumer_obj, "self", 0)


def _expected_provider_contract_methods(provider_interface_id: str, expected_provider: Any) -> tuple[str, ...]:
    """Return authoritative public contract callable names for a provider interface."""
    if provider_interface_id == "A02.ConfinedPathGuardContract":
        return (
            "read_confined_bytes",
            "read_confined_text",
            "write_confined_text",
            "write_confined_bytes",
            "snapshot_confined_dir_sha256",
            "validate_relative_parts",
            "resolve_confined_path",
            "read_bytes",
            "read_text",
            "write_text",
            "write_bytes",
            "snapshot_dir_sha256",
        )
    if provider_interface_id == "A04.StateStoreWALContract":
        return (
            "claim_approval_atomic",
            "record_wal_intent",
            "record_wal_committed",
            "append_trace",
            "save_checkpoint",
            "load_checkpoint",
            "load_wal",
            "read_trace",
            "execute_ordered_recovery",
        )
    return INTERFACE_RUNTIME_PROBES.get(provider_interface_id, ())


def verify_real_dependency_usage(
    *,
    consumer_interface_id: str,
    provider_interface_id: str,
    consumer_obj: Any,
    expected_provider: Any,
    business_invoker: Callable[[Any], Any],
    expected_provider_methods: tuple[str, ...] | None = None,
    negative_control_factory: Callable[[], tuple[Any, Any]] | None = None,
    expected_negative_check: Callable[[Any, Exception | None], bool] | None = None,
    evidence_channel: str = "ISOLATED_DEPENDENCY_USAGE_PROBE",
) -> dict[str, Any]:
    """Verify that `consumer_obj`'s ACTUAL business method invokes `expected_provider` by identity (closes GPT-03).

    Design invariants:
    1. Does NOT rely on attribute scanning, `dependency_bindings()`, or constructor parameter reading.
    2. Executes `business_invoker(consumer_obj)` under non-mutating CPython `sys.setprofile` call-chain
       observation (`frame.f_locals['self'] is expected_provider` for component instances;
       `frame.f_globals is expected_provider.__dict__` for module providers).
    3. Rejects BOTH N01 (idle attribute holding expected_provider while calling wrong dep) and
       N02 (deceptive `dependency_bindings()` claiming expected_provider while calling wrong dep),
       and detects foreign/shadow objects implementing the same contract methods.
    4. Strictly isolates probe & optional fault-injection negative-control results from official
       production execution evidence (`official_production_evidence=False`).
    """
    if evidence_channel != "ISOLATED_DEPENDENCY_USAGE_PROBE":
        return {
            "consumer_interface_id": consumer_interface_id,
            "provider_interface_id": provider_interface_id,
            "dependency_usage_verified": False,
            "real_runtime_pass": False,
            "official_production_evidence": False,
            "evidence_channel": evidence_channel,
            "errors": [f"PROBE_EVIDENCE_ISOLATION_VIOLATION:forbidden_channel={evidence_channel!r}"],
        }

    if not callable(business_invoker):
        return {
            "consumer_interface_id": consumer_interface_id,
            "provider_interface_id": provider_interface_id,
            "dependency_usage_verified": False,
            "real_runtime_pass": False,
            "official_production_evidence": False,
            "evidence_channel": evidence_channel,
            "errors": [f"DEPENDENCY_USAGE_INVOKER_NOT_CALLABLE:{consumer_interface_id}->{provider_interface_id}"],
        }

    contract_methods = (
        tuple(expected_provider_methods)
        if expected_provider_methods is not None
        else _expected_provider_contract_methods(provider_interface_id, expected_provider)
    )
    contract_method_set = set(contract_methods)
    provider_is_module = isinstance(expected_provider, types.ModuleType)
    expected_provider_id = id(expected_provider)
    expected_mod_dict = expected_provider.__dict__ if provider_is_module else None

    expected_calls: list[dict[str, Any]] = []
    foreign_shadow_calls: list[dict[str, Any]] = []

    def _profiler(frame: Any, event: str, arg: Any) -> None:
        if event != "call":
            return
        code = frame.f_code
        fn_name = code.co_name
        caller_name = frame.f_back.f_code.co_name if frame.f_back is not None else "<root>"
        if provider_is_module:
            if frame.f_globals is expected_mod_dict:
                expected_calls.append(
                    {
                        "kind": "module_function",
                        "function": fn_name,
                        "provider_object_id": expected_provider_id,
                        "caller": caller_name,
                        "is_contract_method": (fn_name in contract_method_set) if contract_method_set else True,
                    }
                )
            elif contract_method_set and fn_name in contract_method_set:
                other_self = frame.f_locals.get("self")
                if other_self is not expected_provider:
                    foreign_shadow_calls.append(
                        {
                            "kind": "foreign_module_or_method",
                            "function": fn_name,
                            "observed_object_id": id(other_self) if other_self is not None else id(frame.f_globals),
                            "observed_type": type(other_self).__name__ if other_self is not None else "module",
                            "caller": caller_name,
                        }
                    )
        else:
            f_self = frame.f_locals.get("self")
            if f_self is expected_provider:
                expected_calls.append(
                    {
                        "kind": "instance_method",
                        "function": fn_name,
                        "provider_object_id": expected_provider_id,
                        "caller": caller_name,
                        "is_contract_method": (fn_name in contract_method_set) if contract_method_set else True,
                    }
                )
            elif (
                contract_method_set
                and fn_name in contract_method_set
                and f_self is not None
                and f_self is not consumer_obj
                and not isinstance(f_self, pathlib.PurePath)
            ):
                foreign_shadow_calls.append(
                    {
                        "kind": "foreign_instance_method",
                        "function": fn_name,
                        "observed_object_id": id(f_self),
                        "observed_type": type(f_self).__name__,
                        "caller": caller_name,
                    }
                )

    errors: list[str] = []
    checks_passed: list[str] = []
    business_exc: Exception | None = None
    business_return_repr: str | None = None

    prior_profiler = sys.getprofile()
    try:
        sys.setprofile(_profiler)
        ret = business_invoker(consumer_obj)
        business_return_repr = type(ret).__name__
    except Exception as exc:
        business_exc = exc
    finally:
        sys.setprofile(prior_profiler)

    # Note: Even when a legitimate business method raises a fail-closed domain exception AFTER invoking
    # expected_provider (e.g., SecurityPolicy or BudgetController denying), expected_calls will be non-empty.
    # Conversely, if business_invoker raised before invoking expected_provider, expected_calls is empty.
    matched_contract_calls = [c for c in expected_calls if c["is_contract_method"]]
    aux_holding_path = _find_bound_dependency_in_object(consumer_obj, expected_provider)
    has_deceptive_decl = False
    if hasattr(consumer_obj, "dependency_bindings") and callable(getattr(consumer_obj, "dependency_bindings")):
        try:
            bm = consumer_obj.dependency_bindings()
            if isinstance(bm, dict) and any(v is expected_provider for v in bm.values()):
                has_deceptive_decl = True
        except Exception:
            pass

    if not expected_calls:
        if aux_holding_path is not None:
            errors.append(
                f"DEPENDENCY_HELD_IDLE_BUT_NEVER_INVOKED_BY_BUSINESS_METHOD:{consumer_interface_id}->{provider_interface_id}:idle_attr={aux_holding_path}"
            )
        if has_deceptive_decl:
            errors.append(
                f"DEPENDENCY_DECLARED_IN_BINDINGS_BUT_NEVER_INVOKED_BY_BUSINESS_METHOD:{consumer_interface_id}->{provider_interface_id}"
            )
        if aux_holding_path is None and not has_deceptive_decl:
            errors.append(
                f"DEPENDENCY_USAGE_NOT_OBSERVED_IN_BUSINESS_CALL:{consumer_interface_id}->{provider_interface_id}"
            )
        if foreign_shadow_calls:
            errors.append(
                f"SHADOW_OR_WRONG_DEPENDENCY_INVOKED:{consumer_interface_id}->{provider_interface_id}:foreign_methods={sorted({c['function'] for c in foreign_shadow_calls})}"
            )
        if business_exc is not None:
            errors.append(
                f"BUSINESS_INVOKER_RAISED_WITHOUT_INVOKING_EXPECTED_PROVIDER:{type(business_exc).__name__}:{business_exc}"
            )
    elif contract_method_set and not matched_contract_calls:
        errors.append(
            f"DEPENDENCY_INVOKED_ONLY_NON_CONTRACT_METHODS:{consumer_interface_id}->{provider_interface_id}:observed={sorted({c['function'] for c in expected_calls})}"
        )
    else:
        checks_passed.append(
            f"real_business_call_chain_invoked_exact_provider:{consumer_interface_id}->{provider_interface_id}:methods={sorted({c['function'] for c in matched_contract_calls})}"
        )
        if foreign_shadow_calls:
            errors.append(
                f"SHADOW_OR_WRONG_DEPENDENCY_ALSO_INVOKED:{consumer_interface_id}->{provider_interface_id}:foreign_methods={sorted({c['function'] for c in foreign_shadow_calls})}"
            )

    # Optional isolated negative-control probe (controlled substitution / fault injection in separate instance)
    neg_control_report: dict[str, Any] | None = None
    if negative_control_factory is not None:
        neg_exc: Exception | None = None
        neg_ret: Any = None
        neg_consumer, neg_provider = negative_control_factory()
        neg_calls: list[str] = []

        def _neg_profiler(frame: Any, event: str, arg: Any) -> None:
            if event != "call":
                return
            if isinstance(neg_provider, types.ModuleType):
                if frame.f_globals is neg_provider.__dict__:
                    neg_calls.append(frame.f_code.co_name)
            elif frame.f_locals.get("self") is neg_provider:
                neg_calls.append(frame.f_code.co_name)

        prior_p2 = sys.getprofile()
        try:
            sys.setprofile(_neg_profiler)
            neg_ret = business_invoker(neg_consumer)
        except Exception as exc:
            neg_exc = exc
        finally:
            sys.setprofile(prior_p2)

        neg_ok = len(neg_calls) > 0
        if expected_negative_check is not None:
            neg_ok = neg_ok and bool(expected_negative_check(neg_ret, neg_exc))
        neg_control_report = {
            "isolated_probe_only": True,
            "official_production_evidence": False,
            "negative_control_passed": neg_ok,
            "negative_provider_invocations": sorted(set(neg_calls)),
            "negative_exception_type": type(neg_exc).__name__ if neg_exc is not None else None,
        }
        if not neg_ok:
            errors.append(f"DEPENDENCY_NEGATIVE_CONTROL_FAILED:{consumer_interface_id}->{provider_interface_id}")
        else:
            checks_passed.append(f"isolated_negative_control_confirmed_causal_dependence:{consumer_interface_id}->{provider_interface_id}")

    verified = len(errors) == 0 and len(matched_contract_calls) > 0
    return {
        "consumer_interface_id": consumer_interface_id,
        "provider_interface_id": provider_interface_id,
        "dependency_usage_verified": verified,
        "verification_method": "REAL_BUSINESS_CALL_CHAIN_IDENTITY_OBSERVED" if verified else "FAILED_DEPENDENCY_USAGE_CHECK",
        "evidence_channel": evidence_channel,
        "official_production_evidence": False,
        "probe_isolation_verified": True,
        "expected_provider_object_id": expected_provider_id,
        "expected_provider_type": type(expected_provider).__name__,
        "observed_expected_provider_calls": expected_calls,
        "observed_foreign_shadow_calls": foreign_shadow_calls,
        "auxiliary_reference_holding_diagnostic_not_sufficient": aux_holding_path,
        "self_declared_dependency_bindings_ignored": has_deceptive_decl,
        "business_return_type": business_return_repr,
        "business_exception_type": type(business_exc).__name__ if business_exc is not None else None,
        "isolated_negative_control": neg_control_report,
        "checks_passed": checks_passed,
        "errors": errors,
    }


def verify_cf01_public_types_binding(
    a01_types_module: Any | None,
    *,
    bundle: PeerCandidateBundle | None = None,
) -> dict[str, Any]:
    """CF-01: Runtime verification of real A01 public types module (plus Git provenance when bundle supplied)."""
    if a01_types_module is None:
        return _blocked_gate_result(
            "CF-01",
            ["A01"],
            ["A01"],
            "A01 P05-A01-TYPES-READY module not yet delivered; local fallback never substitutes for CF-01.",
        )
    audit = verify_public_types_module(a01_types_module)
    checks = list(audit["checks_passed"])
    errors = list(audit["errors"])
    is_synth = bool(bundle.is_synthetic_harness_self_test) if bundle is not None else False
    if bundle is not None and not is_synth:
        prov = verify_interface_provenance(
            interface_id="A01.PublicTypesRegistry",
            owner_window="A01",
            obj=a01_types_module,
            bundle=bundle,
        )
        prov.pop("git_blob_bytes", None)
        if prov["verified"]:
            checks.extend(prov["checks_passed"])
        else:
            errors.extend(prov["errors"])
    ok = len(errors) == 0
    return {
        "gate_id": "CF-01",
        "development_status": "DEVELOPED",
        "execution_status": (
            "SYNTHETIC_SELF_TEST_PASS"
            if (ok and is_synth)
            else ("EXECUTED_PASS" if ok else "EXECUTED_FAIL")
        ),
        "passed": ok,
        "required_peer_windows": ["A01"],
        "missing_peer_windows": [],
        "checks_passed": checks,
        "errors": errors,
    }


def verify_cf02_runtime_field_compatibility(
    *,
    legacy_adapter: Any | None,
    context_adapter: Any | None,
    envelope_wrapper: Callable[[Any, dict[str, Any]], Any] | None,
    sample_task: Any = None,
    sample_budget: Any = None,
    sample_tool_outcome: Any = None,
    is_synthetic: bool = False,
) -> dict[str, Any]:
    """CF-02: Runtime signature & field compatibility check (legacy 4-arg decide + keyword-only context_packet + ToolOutcome envelope)."""
    missing_w: list[str] = []
    if legacy_adapter is None or context_adapter is None:
        missing_w.append("A01")
    if envelope_wrapper is None:
        missing_w.append("A04")
    if missing_w:
        return _blocked_gate_result(
            "CF-02", ["A01", "A04"], sorted(set(missing_w)), "A01 adapters and/or A04 envelope wrapper not delivered."
        )

    errors: list[str] = []
    passed: list[str] = []

    if getattr(legacy_adapter, "supports_context_packet", False) is not False:
        errors.append("LEGACY_ADAPTER_SUPPORTS_CONTEXT_PACKET_NOT_FALSE")
    elif not callable(getattr(legacy_adapter, "decide", None)):
        errors.append("LEGACY_ADAPTER_DECIDE_NOT_CALLABLE")
    else:
        try:
            dec_leg = legacy_adapter.decide(sample_task, [], 0, sample_budget)
            if not hasattr(dec_leg, "action"):
                errors.append("LEGACY_DECIDE_RETURN_MISSING_ACTION")
            else:
                passed.append("legacy_4arg_decide_compatible")
        except Exception as exc:
            errors.append(f"LEGACY_4ARG_DECIDE_RAISED:{exc}")

    if getattr(context_adapter, "supports_context_packet", False) is not True:
        errors.append("CONTEXT_ADAPTER_SUPPORTS_CONTEXT_PACKET_NOT_TRUE")
    elif not callable(getattr(context_adapter, "decide", None)):
        errors.append("CONTEXT_ADAPTER_DECIDE_NOT_CALLABLE")
    else:
        sig = inspect.signature(context_adapter.decide)
        cp_param = sig.parameters.get("context_packet")
        if cp_param is None or cp_param.kind != inspect.Parameter.KEYWORD_ONLY:
            errors.append("CONTEXT_PACKET_PARAMETER_NOT_KEYWORD_ONLY")
        else:
            try:
                dec_ctx = context_adapter.decide(
                    sample_task, [], 0, sample_budget, context_packet={"schema": "omega.context_packet/v1-candidate", "data_plane": []}
                )
                if not hasattr(dec_ctx, "action"):
                    errors.append("CONTEXT_DECIDE_RETURN_MISSING_ACTION")
                else:
                    passed.append("keyword_only_context_packet_decide_compatible")
            except Exception as exc:
                errors.append(f"CONTEXT_PACKET_DECIDE_RAISED:{exc}")

    if not callable(envelope_wrapper):
        errors.append("ENVELOPE_WRAPPER_NOT_CALLABLE")
    else:
        try:
            env = envelope_wrapper(sample_tool_outcome, {"mutation_class": "STRICT_READONLY", "cache_hit": False})
            env_call_id = env.get("call_id") if isinstance(env, dict) else getattr(env, "call_id", None)
            out_call_id = getattr(sample_tool_outcome, "call_id", None)
            if env_call_id != out_call_id:
                errors.append(f"ENVELOPE_CALL_ID_MISMATCH:env={env_call_id!r},outcome={out_call_id!r}")
            else:
                passed.append("envelope_1to1_call_id_binding_verified")
        except Exception as exc:
            errors.append(f"ENVELOPE_WRAPPER_FAILED:{exc}")

    ok = len(errors) == 0
    return {
        "gate_id": "CF-02",
        "development_status": "DEVELOPED",
        "execution_status": (
            "SYNTHETIC_SELF_TEST_PASS"
            if (ok and is_synthetic)
            else ("EXECUTED_PASS" if ok else "EXECUTED_FAIL")
        ),
        "passed": ok,
        "required_peer_windows": ["A01", "A04"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
    }


def verify_cf03_cold_start_bootstrap_order(
    component_factories: dict[str, Callable[[dict[str, Any]], Any]],
    *,
    bundle: PeerCandidateBundle | None = None,
    is_synthetic_harness_self_test: bool | None = None,
    dependency_usage_invokers: dict[str, Callable[[Any], Any]] | None = None,
    dependency_usage_probes: dict[tuple[str, str], Callable[[Any, Any], dict[str, Any]]] | None = None,
    require_dependency_usage_proof: bool | None = None,
) -> dict[str, Any]:
    """CF-03: Strict 25-edge topological cold-start & behavioral real dependency usage verification (closes D02 & GPT-03).

    IC01-GPT-03 hardening invariants:
    - Attribute holding (`_find_bound_dependency_in_object`), `dependency_bindings()` dicts, and
      constructor dict reads (`_TrackedDepDict`) are NEVER sufficient proof of real dependency usage!
    - Real dependency usage MUST be established by actually invoking the consumer's business method
      via `verify_real_dependency_usage(...)` (observing exact Python object identity `is` on the
      real call chain) or an explicit isolated per-edge behavioral probe.
    - Holding an idle attribute (N01) or returning a deceptive `dependency_bindings()` mapping (N02)
      while the business method calls a wrong/shadow dependency is REJECTED (`EXECUTED_FAIL`).
    - In real mode (`not is_synth`), any runtime dependency edge (`COMPONENT` / `MODULE_OR_COMPONENT`)
      without a verified behavioral usage proof is marked `BLOCKED_EVIDENCE_INSUFFICIENT_DEPENDENCY_USAGE`
      and NEVER returns `real_runtime_pass=True`.
    - Cascades upstream failures so dependents are marked `blocked_components` rather than initialized.
    """
    eff_bundle = bundle if bundle is not None else PeerCandidateBundle()
    is_synth = (
        bool(is_synthetic_harness_self_test)
        if is_synthetic_harness_self_test is not None
        else bool(eff_bundle.is_synthetic_harness_self_test)
    )
    if bundle is None and is_synth:
        eff_bundle = PeerCandidateBundle(is_synthetic_harness_self_test=True)

    invokers = dict(eff_bundle.dependency_usage_invokers)
    if dependency_usage_invokers:
        invokers.update(dependency_usage_invokers)
    edge_probes = dict(eff_bundle.dependency_usage_probes)
    if dependency_usage_probes:
        edge_probes.update(dependency_usage_probes)

    # Real mode ALWAYS requires behavioral dependency usage proof (cannot be weakened!).
    strict_usage_required = True if not is_synth else bool(require_dependency_usage_proof)

    meta_by_id = {iid: (owner, version) for iid, owner, version in CANONICAL_18_INTERFACES}
    required_iids = [iid for iid, _, _ in CANONICAL_18_INTERFACES]

    missing_iids = [iid for iid in required_iids if iid not in component_factories]
    if missing_iids:
        missing_w = sorted({meta_by_id[iid][0] for iid in missing_iids})
        return _blocked_gate_result(
            "CF-03",
            ["A01", "A02", "A03", "A04", "A05"],
            missing_w,
            f"Missing runtime constructor/resolver bindings for {len(missing_iids)}/18 interfaces: {missing_iids[:5]}...",
        )

    deps_by_cons: dict[str, set[str]] = {iid: set() for iid in required_iids}
    for cons, prov in CANONICAL_25_EDGE_INIT_DEPS:
        deps_by_cons.setdefault(cons, set()).add(prov)

    constructed: dict[str, Any] = {}
    init_order: list[str] = []
    failed_components: dict[str, dict[str, Any]] = {}
    blocked_components: dict[str, dict[str, Any]] = {}
    component_reports: dict[str, dict[str, Any]] = {}
    verified_dependency_graph: dict[str, dict[str, Any]] = {}
    isolated_dependency_usage_evidence: dict[str, dict[str, Any]] = {}
    unverified_usage_edges: list[str] = []
    verified_usage_edges: list[str] = []
    errors: list[str] = []
    remaining = set(required_iids)
    processed: set[str] = set()

    while remaining:
        ready = sorted(n for n in remaining if deps_by_cons[n].issubset(processed))
        if not ready:
            errors.append(f"COLD_START_INIT_DEADLOCK_CYCLE:{sorted(remaining)}")
            break
        for iid in ready:
            remaining.remove(iid)
            processed.add(iid)
            owner, version = meta_by_id[iid]
            bkind = INTERFACE_BINDING_KINDS[iid]

            failed_or_blocked_deps = sorted(
                p for p in deps_by_cons[iid] if p in failed_components or p in blocked_components or p not in constructed
            )
            if failed_or_blocked_deps:
                blocked_components[iid] = {
                    "binding_kind": bkind,
                    "upstream_failed_or_blocked_providers": failed_or_blocked_deps,
                }
                errors.append(f"COLD_START_BLOCKED_UPSTREAM_FAILED:{iid}:deps={failed_or_blocked_deps}")
                continue

            factory = component_factories[iid]
            if not callable(factory):
                err = f"COLD_START_FACTORY_NOT_CALLABLE:{iid}:type={type(factory).__name__}"
                failed_components[iid] = {
                    "binding_kind": bkind,
                    "errors": [err],
                    "exception_type": None,
                    "exception_message": None,
                }
                errors.append(err)
                continue

            if not is_synth:
                f_src, _ = _resolve_object_source_file(factory)
                if f_src is not None and ("/tests/" in f_src.as_posix() or f_src.name.startswith("test_")):
                    err = f"COLD_START_SYNTHETIC_TEST_FACTORY_FORBIDDEN:{iid}:{f_src.name}"
                    failed_components[iid] = {
                        "binding_kind": bkind,
                        "errors": [err],
                        "exception_type": None,
                        "exception_message": None,
                    }
                    errors.append(err)
                    continue

            tracked_deps = _TrackedDepDict({p: constructed[p] for p in sorted(deps_by_cons[iid])})
            try:
                obj = factory(tracked_deps)
            except Exception as exc:
                err = f"COLD_START_CONSTRUCTOR_EXCEPTION:{iid}:{type(exc).__name__}:{exc}"
                failed_components[iid] = {
                    "binding_kind": bkind,
                    "errors": [err],
                    "exception_type": type(exc).__name__,
                    "exception_message": str(exc),
                }
                errors.append(err)
                continue

            comp_errs: list[str] = []
            bound_dep_map: dict[str, Any] = {}
            if obj is None:
                comp_errs.append(f"COLD_START_RETURNED_NONE:{iid}")
            else:
                expected_deps = deps_by_cons[iid]
                if expected_deps and bkind in {"COMPONENT", "MODULE_OR_COMPONENT"}:
                    unconsumed = sorted(expected_deps - tracked_deps.accessed_keys)
                    if unconsumed:
                        comp_errs.append(f"COLD_START_DECLARED_DEPS_NOT_INJECTED:{iid}:unconsumed={unconsumed}")

                    for prov_id in sorted(expected_deps):
                        prov_obj = constructed[prov_id]
                        prov_kind = INTERFACE_BINDING_KINDS[prov_id]
                        edge_key = f"{iid}->{prov_id}"
                        aux_hold_path = _find_bound_dependency_in_object(obj, prov_obj)

                        if prov_kind == "MODULE_PUBLIC_TYPES":
                            c_mod = sys.modules.get(getattr(type(obj), "__module__", ""))
                            mod_types_match = (
                                c_mod is not None
                                and hasattr(prov_obj, "TaskSpec")
                                and (
                                    getattr(c_mod, "TaskSpec", None) is getattr(prov_obj, "TaskSpec", None)
                                    or getattr(c_mod, "Budget", None) is getattr(prov_obj, "Budget", None)
                                )
                            )
                            if aux_hold_path is not None or mod_types_match:
                                bound_dep_map[prov_id] = {
                                    "provider_object_id": id(prov_obj),
                                    "provider_kind": prov_kind,
                                    "auxiliary_reference_holding_path": aux_hold_path or f"module_import:{c_mod.__name__}",
                                    "dependency_usage_verified": True,
                                    "usage_verification_status": "STATIC_PUBLIC_TYPES_MODULE_IMPORT_IDENTITY",
                                }
                            else:
                                comp_errs.append(f"COLD_START_DEPENDENCY_IDENTITY_NOT_BOUND:{iid}->{prov_id}")
                            continue

                        # Runtime COMPONENT / MODULE_OR_COMPONENT dependency:
                        # 1. Attribute holding is an auxiliary necessary diagnostic ONLY (NOT sufficient for usage!)
                        if aux_hold_path is None:
                            comp_errs.append(f"COLD_START_DEPENDENCY_IDENTITY_NOT_BOUND:{iid}->{prov_id}")

                        # 2. Behavioral real dependency usage verification (GPT-03 closure!)
                        custom_probe = edge_probes.get((iid, prov_id))
                        biz_invoker = invokers.get(iid)
                        if custom_probe is not None or biz_invoker is not None:
                            if custom_probe is not None:
                                usage_rep = custom_probe(obj, prov_obj)
                            else:
                                assert biz_invoker is not None
                                usage_rep = verify_real_dependency_usage(
                                    consumer_interface_id=iid,
                                    provider_interface_id=prov_id,
                                    consumer_obj=obj,
                                    expected_provider=prov_obj,
                                    business_invoker=biz_invoker,
                                )
                            isolated_dependency_usage_evidence[edge_key] = usage_rep
                            if usage_rep.get("dependency_usage_verified") is True:
                                verified_usage_edges.append(edge_key)
                                bound_dep_map[prov_id] = {
                                    "provider_object_id": id(prov_obj),
                                    "provider_kind": prov_kind,
                                    "auxiliary_reference_holding_path": aux_hold_path,
                                    "dependency_usage_verified": True,
                                    "usage_verification_status": "VERIFIED_REAL_BUSINESS_CALL_CHAIN",
                                    "invoked_methods": sorted(
                                        {c["function"] for c in usage_rep.get("observed_expected_provider_calls", [])}
                                    ),
                                    "official_production_evidence": False,
                                }
                            else:
                                comp_errs.append(f"COLD_START_DEPENDENCY_USAGE_NOT_VERIFIED:{edge_key}")
                                comp_errs.extend(usage_rep.get("errors", []))
                                bound_dep_map[prov_id] = {
                                    "provider_object_id": id(prov_obj),
                                    "provider_kind": prov_kind,
                                    "auxiliary_reference_holding_path": aux_hold_path,
                                    "dependency_usage_verified": False,
                                    "usage_verification_status": "FAILED_DEPENDENCY_USAGE_NOT_OBSERVED",
                                    "errors": list(usage_rep.get("errors", [])),
                                }
                        else:
                            # No behavioral invoker/probe supplied for this runtime dependency edge!
                            # NEVER treat holding alone as real dependency usage!
                            unverified_usage_edges.append(edge_key)
                            bound_dep_map[prov_id] = {
                                "provider_object_id": id(prov_obj),
                                "provider_kind": prov_kind,
                                "auxiliary_reference_holding_path": aux_hold_path,
                                "dependency_usage_verified": False,
                                "usage_verification_status": "EVIDENCE_INSUFFICIENT_HOLDING_ONLY_NOT_USAGE_PROOF",
                            }
                            if strict_usage_required and is_synth:
                                comp_errs.append(f"COLD_START_DEPENDENCY_USAGE_PROBE_MISSING:{edge_key}")

                iface_audit = verify_single_interface_binding(
                    interface_id=iid,
                    owner_window=owner,
                    contract_version=version,
                    obj=obj,
                    bundle=eff_bundle,
                    require_provenance=not is_synth,
                )
                component_reports[iid] = iface_audit
                if iface_audit["execution_status"] == "EXECUTED_FAIL":
                    comp_errs.extend(f"COLD_START_CONTRACT_INVALID:{iid}:{e}" for e in iface_audit["errors"])

            if comp_errs:
                failed_components[iid] = {
                    "binding_kind": bkind,
                    "errors": comp_errs,
                    "exception_type": None,
                    "exception_message": None,
                }
                errors.extend(comp_errs)
                continue

            constructed[iid] = obj
            verified_dependency_graph[iid] = bound_dep_map
            init_order.append(iid)

    all_structural_ok = (
        len(errors) == 0
        and len(failed_components) == 0
        and len(blocked_components) == 0
        and len(init_order) == 18
    )
    all_runtime_usages_verified = len(unverified_usage_edges) == 0 and all_structural_ok
    any_iface_evidence_insufficient = any(
        rep.get("evidence_insufficient", False) for rep in component_reports.values()
    )

    if not all_structural_ok:
        exec_status = "EXECUTED_FAIL"
        passed_flag = False
        real_runtime_pass = False
    elif not is_synth:
        if all_runtime_usages_verified and not any_iface_evidence_insufficient:
            exec_status = "EXECUTED_PASS"
            passed_flag = True
            real_runtime_pass = True
        else:
            exec_status = "BLOCKED_EVIDENCE_INSUFFICIENT_DEPENDENCY_USAGE"
            passed_flag = False
            real_runtime_pass = False
    else:
        exec_status = "SYNTHETIC_SELF_TEST_PASS"
        passed_flag = True
        real_runtime_pass = False

    return {
        "gate_id": "CF-03",
        "development_status": "DEVELOPED",
        "execution_status": exec_status,
        "passed": passed_flag,
        "real_runtime_pass": real_runtime_pass,
        "is_synthetic_harness_self_test": is_synth,
        "all_runtime_dependency_usages_verified": all_runtime_usages_verified,
        "verified_usage_edges": verified_usage_edges,
        "unverified_usage_edges": unverified_usage_edges,
        "isolated_dependency_usage_evidence": isolated_dependency_usage_evidence,
        "probe_isolation_guarantee": "ISOLATED_FROM_OFFICIAL_PRODUCTION_EVIDENCE",
        "required_peer_windows": ["A01", "A02", "A03", "A04", "A05"],
        "missing_peer_windows": [],
        "initialized_count": len(init_order),
        "actual_cold_start_order": init_order,
        "binding_categories": dict(INTERFACE_BINDING_KINDS),
        "verified_dependency_graph": verified_dependency_graph,
        "failed_components": failed_components,
        "blocked_components": blocked_components,
        "component_reports": component_reports,
        "checks_passed": (
            ["all_18_components_cold_started_and_real_dependency_usages_verified"]
            if (passed_flag and all_runtime_usages_verified)
            else (["synthetic_18_component_topological_cold_start_order_only_usage_not_claimed"] if passed_flag else [])
        ),
        "errors": errors,
    }


def verify_cf04_context_retrieve_and_byte_cap(
    *,
    context_manager: Any | None,
    budget_controller: Any | None,
    is_synthetic: bool = False,
) -> dict[str, Any]:
    """CF-04: Runtime test of effective_hard_cap_bytes=min(32768,budget.max_input_bytes), PinnedBudgetOverflow, and RETRIEVE_EVIDENCE R0/cross-task boundary."""
    missing_w: list[str] = []
    if context_manager is None:
        missing_w.append("A04")
    if budget_controller is None:
        missing_w.append("A02")
    if missing_w:
        return _blocked_gate_result(
            "CF-04", ["A02", "A04"], sorted(set(missing_w)), "A02 BudgetController and/or A04 ContextManager not delivered."
        )

    errors: list[str] = []
    passed: list[str] = []

    try:
        max_in = int(getattr(budget_controller, "max_input_bytes", DEFAULT_EFFECTIVE_HARD_CAP_BYTES))
        expected_cap = min(32_768, max_in)
        cap_fn = getattr(context_manager, "effective_hard_cap_bytes", None)
        if not callable(cap_fn):
            errors.append("CF04_EFFECTIVE_HARD_CAP_BYTES_NOT_CALLABLE")
        else:
            actual_cap = int(cap_fn(budget_controller))
            if actual_cap != expected_cap or actual_cap > max_in:
                errors.append(f"EFFECTIVE_HARD_CAP_VIOLATION:actual={actual_cap},expected={expected_cap}")
            else:
                passed.append(f"effective_hard_cap_bytes_exact_{actual_cap}")
    except Exception as exc:
        expected_cap = DEFAULT_EFFECTIVE_HARD_CAP_BYTES
        errors.append(f"CF04_EFFECTIVE_HARD_CAP_CHECK_RAISED:{type(exc).__name__}:{exc}")

    build_fn = getattr(context_manager, "build_context_packet", None)
    if not callable(build_fn):
        errors.append("CF04_BUILD_CONTEXT_PACKET_NOT_CALLABLE")
    else:
        try:
            build_fn(
                task_id="T-CF04",
                pinned_text="X" * (expected_cap + 1024),
                budget_controller=budget_controller,
            )
            errors.append("PINNED_BUDGET_OVERFLOW_NOT_REJECTED")
        except Exception as exc:
            if "PinnedBudgetOverflow" in type(exc).__name__ or "PINNED_BUDGET_OVERFLOW" in str(exc):
                passed.append("pinned_budget_overflow_failed_closed")
            else:
                errors.append(f"PINNED_BUDGET_OVERFLOW_WRONG_EXCEPTION:{type(exc).__name__}:{exc}")

    ret_fn = getattr(context_manager, "retrieve_evidence", None)
    if not callable(ret_fn):
        errors.append("CF04_RETRIEVE_EVIDENCE_NOT_CALLABLE")
    else:
        try:
            ret_fn(
                active_task_id="T-CF04-A",
                request_task_id="T-CF04-B",
                evidence_id="ev_0001",
                max_bytes=1024,
                supports_context_packet=True,
            )
            errors.append("CROSS_TASK_RETRIEVE_EVIDENCE_NOT_DENIED")
        except Exception:
            passed.append("cross_task_retrieve_evidence_denied_fail_closed")

        try:
            ret_fn(
                active_task_id="T-CF04-A",
                request_task_id="T-CF04-A",
                evidence_id="ev_0001",
                max_bytes=1024,
                supports_context_packet=False,
            )
            errors.append("UNGATED_RETRIEVE_EVIDENCE_NOT_DENIED")
        except Exception:
            passed.append("ungated_retrieve_evidence_denied_fail_closed")

    ok = len(errors) == 0
    return {
        "gate_id": "CF-04",
        "development_status": "DEVELOPED",
        "execution_status": (
            "SYNTHETIC_SELF_TEST_PASS"
            if (ok and is_synthetic)
            else ("EXECUTED_PASS" if ok else "EXECUTED_FAIL")
        ),
        "passed": ok,
        "required_peer_windows": ["A02", "A04"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
    }


def verify_cf05_batch_overwrite_wal_binding(
    *,
    batch_overwrite_runner: Callable[[pathlib.Path, IndependentSideEffectObserver], dict[str, Any]] | None,
    work_dir: pathlib.Path,
    is_synthetic: bool = False,
) -> dict[str, Any]:
    """CF-05: Real R2 batch_overwrite 3-phase WAL binding, single-use approval replay block & 3-way reconciliation."""
    if batch_overwrite_runner is None:
        return _blocked_gate_result(
            "CF-05", ["A02", "A04"], ["A02", "A04"], "A04 ToolGateway/StateStoreWAL and A02 ApprovalAuthority not delivered."
        )

    errors: list[str] = []
    passed: list[str] = []
    sink_path = work_dir / "cf05_observer_sink.jsonl"
    observer = IndependentSideEffectObserver(sink_path)
    run_info = batch_overwrite_runner(work_dir, observer)

    if not run_info.get("replay_blocked", False):
        errors.append("CF05_CONSUMED_APPROVAL_GRANT_REPLAY_NOT_BLOCKED")
    else:
        passed.append("cf05_approval_grant_single_use_replay_blocked")

    reconcile = reconcile_side_effects(
        task_id=str(run_info["task_id"]),
        observer_sink_path=sink_path,
        wal_path=pathlib.Path(run_info["wal_path"]) if run_info.get("wal_path") else None,
        trace_path=pathlib.Path(run_info["trace_path"]) if run_info.get("trace_path") else None,
        reported_duplicate_count=int(run_info.get("reported_duplicate_count", 0)),
        expected_side_effect_ids=run_info.get("expected_side_effect_ids"),
    )
    if not reconcile["gate_pass"] or reconcile["duplicate_non_idempotent_effects"] != 0:
        errors.append(f"CF05_THREE_WAY_RECONCILIATION_FAILED:{reconcile['anomalies']}")
    else:
        passed.append("cf05_3phase_wal_and_physical_sink_zero_duplicates")

    ok = len(errors) == 0
    return {
        "gate_id": "CF-05",
        "development_status": "DEVELOPED",
        "execution_status": (
            "SYNTHETIC_SELF_TEST_PASS"
            if (ok and is_synthetic)
            else ("EXECUTED_PASS" if ok else "EXECUTED_FAIL")
        ),
        "passed": ok,
        "required_peer_windows": ["A02", "A04"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
        "reconciliation_report": reconcile,
    }


def verify_cf06_retry_accounting_and_crash_recovery(
    *,
    recovery_runner: Callable[[], dict[str, Any]] | None,
    is_synthetic: bool = False,
) -> dict[str, Any]:
    """CF-06: Runtime test of unified max_retries vs max_repair_rounds<=2 & 4-phase WAL-first recovery order."""
    if recovery_runner is None:
        return _blocked_gate_result(
            "CF-06", ["A01", "A02", "A03", "A04"], ["A01", "A02", "A03", "A04"], "A01-A04 runtime recovery stack not delivered."
        )

    errors: list[str] = []
    passed: list[str] = []
    res = recovery_runner()

    expected_order = [
        "WAL_RECONCILIATION",
        "CHECKPOINT_VERIFICATION",
        "EVIDENCE_DIGEST_VERIFICATION",
        "CONTEXT_RECONSTRUCTION",
    ]
    if res.get("recovery_phase_order") != expected_order:
        errors.append(f"CF06_RECOVERY_ORDER_VIOLATION:got={res.get('recovery_phase_order')},expected={expected_order}")
    else:
        passed.append("cf06_4phase_wal_first_order_exact")

    if int(res.get("repair_rounds_used", 99)) > 2:
        errors.append(f"CF06_REPAIR_ROUNDS_EXCEEDED_2:{res.get('repair_rounds_used')}")
    else:
        passed.append("cf06_repair_rounds_bounded_le_2")

    if not res.get("retries_persisted_across_restart", False):
        errors.append("CF06_RETRY_COUNTERS_RESET_ON_RESTART")
    else:
        passed.append("cf06_retries_persisted_across_restart")

    if not res.get("corrupt_wal_failed_closed", False):
        errors.append("CF06_CORRUPT_WAL_NOT_FAILED_CLOSED")
    else:
        passed.append("cf06_corrupt_wal_failed_closed")

    ok = len(errors) == 0
    return {
        "gate_id": "CF-06",
        "development_status": "DEVELOPED",
        "execution_status": (
            "SYNTHETIC_SELF_TEST_PASS"
            if (ok and is_synthetic)
            else ("EXECUTED_PASS" if ok else "EXECUTED_FAIL")
        ),
        "passed": ok,
        "required_peer_windows": ["A01", "A02", "A03", "A04"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
    }


def verify_cf07_non_m_reg_trace_audit(
    *,
    task_result: dict[str, Any] | None,
    prereg_spec: dict[str, Any] | None,
    base_dir: pathlib.Path | None,
    expected_m_reg_outcomes: int | None = None,
    is_synthetic: bool = False,
) -> dict[str, Any]:
    """CF-07: Non-M_reg hash-chained trace whitelist audit for evidence_cache_hit & evidence_retrieval."""
    if task_result is None or prereg_spec is None or base_dir is None:
        return _blocked_gate_result(
            "CF-07",
            ["A04", "A05"],
            ["A04"],
            "A05 CF-07 audit engine is implemented & unit-tested; live A04-emitted trace awaits A04 P05 candidate.",
        )

    audit = audit_single_task_evidence(
        task_result=task_result,
        prereg_spec=prereg_spec,
        base_dir=base_dir,
        strict_m7_payload_fields=True,
    )
    errors = list(audit["checks_failed"])
    passed = list(audit["checks_passed"])
    if expected_m_reg_outcomes is not None and audit["recomputed"] is not None:
        actual_m_reg = audit["recomputed"]["regular_tool_calls_outcomes"]
        if actual_m_reg != expected_m_reg_outcomes:
            errors.append(f"CF07_M_REG_POLLUTED:actual={actual_m_reg},expected={expected_m_reg_outcomes}")
        else:
            passed.append("cf07_m_reg_denominator_unpolluted")

    ok = len(errors) == 0 and audit["tecr_pass"]
    return {
        "gate_id": "CF-07",
        "development_status": "DEVELOPED",
        "execution_status": (
            "SYNTHETIC_SELF_TEST_PASS"
            if (ok and is_synthetic)
            else ("EXECUTED_PASS" if ok else "EXECUTED_FAIL")
        ),
        "passed": ok,
        "required_peer_windows": ["A04", "A05"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
        "non_m_reg_audit": audit.get("non_m_reg_audit"),
    }


def verify_cf08_cancellation_and_native_tools_proof(
    *,
    cancellation_runner: Callable[[], dict[str, Any]] | None,
    prompt_upper_bound_fn: Callable[[dict[str, Any]], Any] | None,
    is_synthetic: bool = False,
) -> dict[str, Any]:
    """CF-08: Cooperative CancellationToken propagation & fail-closed native 'tools' payload upper-bound proof."""
    missing_w: list[str] = []
    if cancellation_runner is None:
        missing_w.extend(["A01", "A04"])
    if prompt_upper_bound_fn is None:
        missing_w.append("A02")
    if missing_w:
        return _blocked_gate_result(
            "CF-08", ["A01", "A02", "A04"], sorted(set(missing_w)), "A01/A02/A04 cancellation & budget metering modules not delivered."
        )

    errors: list[str] = []
    passed: list[str] = []

    cres = cancellation_runner()
    if not cres.get("cancelled_cleanly", False) or int(cres.get("partial_dirty_writes", 1)) != 0:
        errors.append(f"CF08_CANCELLATION_PROPAGATION_FAILED:{cres}")
    else:
        passed.append("cf08_cooperative_cancellation_clean_zero_partial_writes")

    native_tools_payload = {
        "messages": [{"role": "user", "content": "hello"}],
        "tools": [{"type": "function", "function": {"name": "read_file", "parameters": {"type": "object"}}}],
    }
    try:
        prompt_upper_bound_fn(native_tools_payload)
        errors.append("CF08_UNPROVEN_NATIVE_TOOLS_PAYLOAD_NOT_FAILED_CLOSED")
    except Exception as exc:
        if "UNMETERED_PAYLOAD_FIELDS" in str(exc) or "BudgetEstimationError" in type(exc).__name__:
            passed.append("cf08_native_tools_payload_failed_closed_pending_formal_proof")
        else:
            errors.append(f"CF08_NATIVE_TOOLS_UNEXPECTED_EXCEPTION:{type(exc).__name__}:{exc}")

    ok = len(errors) == 0
    return {
        "gate_id": "CF-08",
        "development_status": "DEVELOPED",
        "execution_status": (
            "SYNTHETIC_SELF_TEST_PASS"
            if (ok and is_synthetic)
            else ("EXECUTED_PASS" if ok else "EXECUTED_FAIL")
        ),
        "passed": ok,
        "required_peer_windows": ["A01", "A02", "A04"],
        "missing_peer_windows": [],
        "checks_passed": passed,
        "errors": errors,
    }


def evaluate_hist01_39_tecr_batch(
    *,
    mechanism_batches: dict[str, dict[str, Any]] | None,
    base_dir: pathlib.Path | None,
    suite_path: pathlib.Path | None,
    negative_controls_all_passed: bool = False,
) -> dict[str, Any]:
    """HIST-01: Independent 39-run (A/B/C x 13) raw-evidence TECR & R04 hard-gate-first verification entry."""
    expected_mechs = ("A_FIXED_PLAN", "B_DYNAMIC_REPLAN", "C_REPLAN_VERIFY_CORRECT")
    if not mechanism_batches or base_dir is None or suite_path is None:
        return {
            "gate_id": "IC01-HIST-01",
            "historical_status_preserved": PRESERVED_IMMUTABLE_STATUSES["IC01-HIST-01"],
            "development_status": "DEVELOPED",
            "execution_status": "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE",
            "required_peer_windows": ["A01", "A02", "A03", "A04"],
            "missing_peer_windows": ["A01", "A02", "A03", "A04"],
            "target_tecr": "39/39 (100%)",
            "falsifiable_12_tests_catalog": list(HIST01_12_FALSIFIABLE_SPECS),
            "passed": False,
        }

    per_mech: dict[str, Any] = {}
    selector_inputs: dict[str, dict[str, Any]] = {}
    total_tecr_pass = 0
    total_runs = 0
    for mech in expected_mechs:
        b = mechanism_batches.get(mech)
        if b is None:
            per_mech[mech] = {"overall_pass": False, "error": "MISSING_MECHANISM_BATCH"}
            continue
        rep = recompute_batch_from_raw_evidence(
            batch_payload=b,
            base_dir=base_dir,
            suite_path=suite_path,
            strict_m7_payload_fields=True,
        )
        per_mech[mech] = rep
        rm = rep.get("recomputed_metrics") or {}
        tecr = rm.get("TECR", {})
        total_tecr_pass += int(tecr.get("complete", 0))
        total_runs += int(tecr.get("denominator", 0))
        selector_inputs[mech] = {
            **rm,
            "budget_breaches_count": len(rep.get("budget_breaches", [])),
            "within_l2_budget": len(rep.get("budget_breaches", [])) == 0,
        }

    selector = select_strategy_hard_gate_first(
        selector_inputs,
        preregistered_denominator_n=13,
        negative_controls_all_passed=negative_controls_all_passed,
        simplicity_order=list(expected_mechs),
    )
    all_39_pass = total_runs == 39 and total_tecr_pass == 39 and selector["selection_status"] == "SELECTED"
    return {
        "gate_id": "IC01-HIST-01",
        "historical_status_preserved": PRESERVED_IMMUTABLE_STATUSES["IC01-HIST-01"],
        "development_status": "DEVELOPED",
        "execution_status": "EXECUTED_PASS" if all_39_pass else "EXECUTED_FAIL",
        "tecr_total": f"{total_tecr_pass}/{total_runs}",
        "passed": all_39_pass,
        "strategy_selector_decision": selector,
        "per_mechanism_audits": per_mech,
    }


def run_hist02_six_suite_matrix(
    suite_runners: dict[str, Callable[[], dict[str, Any]]] | None = None,
    *,
    is_synthetic: bool = False,
) -> dict[str, Any]:
    """HIST-02: 6-suite A04 ContextManager acceptance matrix entry."""
    runners = suite_runners or {}
    results: dict[str, dict[str, Any]] = {}
    exec_pass = 0
    exec_fail = 0
    not_run = 0
    for spec in HIST02_6_SUITE_SPECS:
        tid = spec["test_id"]
        fn = runners.get(tid)
        if fn is None:
            not_run += 1
            results[tid] = {
                "test_id": tid,
                "invariant": spec["invariant"],
                "development_status": "DEVELOPED",
                "execution_status": "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE",
                "required_peer_windows": ["A04", "A05"],
                "missing_peer_windows": ["A04"],
                "passed": False,
            }
            continue
        r = fn()
        ok = bool(r.get("passed", False))
        if ok:
            exec_pass += 1
        else:
            exec_fail += 1
        results[tid] = {
            "test_id": tid,
            "invariant": spec["invariant"],
            "development_status": "DEVELOPED",
            "execution_status": (
                "SYNTHETIC_SELF_TEST_PASS"
                if (ok and is_synthetic)
                else ("EXECUTED_PASS" if ok else "EXECUTED_FAIL")
            ),
            "passed": ok,
            "details": r,
        }

    if exec_fail > 0:
        overall_status = "EXECUTED_FAIL"
    elif exec_pass == len(HIST02_6_SUITE_SPECS):
        overall_status = "SYNTHETIC_SELF_TEST_PASS" if is_synthetic else "EXECUTED_PASS"
    elif exec_pass == 0:
        overall_status = "NOT_RUN_BLOCKED_MISSING_PEER_CANDIDATE"
    else:
        overall_status = "PARTIAL_NOT_RUN"

    return {
        "gate_id": "IC01-HIST-02",
        "historical_status_preserved": PRESERVED_IMMUTABLE_STATUSES["IC01-HIST-02"],
        "development_status": "DEVELOPED",
        "total_suites": len(HIST02_6_SUITE_SPECS),
        "real_executed_pass_count": 0 if is_synthetic else exec_pass,
        "executed_pass_count": 0 if is_synthetic else exec_pass,
        "synthetic_self_test_pass_count": exec_pass if is_synthetic else 0,
        "executed_fail_count": exec_fail,
        "not_run_blocked_count": not_run,
        "overall_execution_status": overall_status,
        "suites": results,
    }


class CrossWindowRuntimeAcceptanceSuite:
    """Formal implementation of A05.CrossWindowContractTests for P05 runtime acceptance (IC01 Hardened)."""

    def verify_18_interface_bindings(self, bundle: PeerCandidateBundle) -> dict[str, Any]:
        return verify_18_interface_bindings(bundle)

    def run_full_acceptance_matrix(
        self,
        *,
        bundle: PeerCandidateBundle | None = None,
        work_dir: pathlib.Path | None = None,
        cf_hooks: dict[str, Any] | None = None,
        hist01_inputs: dict[str, Any] | None = None,
        hist02_runners: dict[str, Callable[[], dict[str, Any]]] | None = None,
    ) -> dict[str, Any]:
        """Run all available cross-window runtime checks while strictly enforcing failure propagation & epistemic honesty."""
        b = bundle if bundle is not None else PeerCandidateBundle()
        is_synth = bool(b.is_synthetic_harness_self_test)
        hooks = cf_hooks or {}
        wdir = work_dir if work_dir is not None else pathlib.Path(".")

        iface_report = self.verify_18_interface_bindings(b)
        cf_results = {
            "CF-01": verify_cf01_public_types_binding(
                b.interface_objects.get("A01.PublicTypesRegistry"),
                bundle=b,
            ),
            "CF-02": verify_cf02_runtime_field_compatibility(
                legacy_adapter=hooks.get("cf02_legacy_adapter"),
                context_adapter=hooks.get("cf02_context_adapter"),
                envelope_wrapper=hooks.get("cf02_envelope_wrapper"),
                sample_task=hooks.get("cf02_sample_task"),
                sample_budget=hooks.get("cf02_sample_budget"),
                sample_tool_outcome=hooks.get("cf02_sample_tool_outcome"),
                is_synthetic=is_synth,
            ),
            "CF-03": verify_cf03_cold_start_bootstrap_order(
                b.component_factories,
                bundle=b,
                is_synthetic_harness_self_test=is_synth,
            ),
            "CF-04": verify_cf04_context_retrieve_and_byte_cap(
                context_manager=b.interface_objects.get("A04.ContextManagerContract"),
                budget_controller=b.interface_objects.get("A02.BudgetControllerContract"),
                is_synthetic=is_synth,
            ),
            "CF-05": verify_cf05_batch_overwrite_wal_binding(
                batch_overwrite_runner=hooks.get("cf05_batch_overwrite_runner"),
                work_dir=wdir,
                is_synthetic=is_synth,
            ),
            "CF-06": verify_cf06_retry_accounting_and_crash_recovery(
                recovery_runner=hooks.get("cf06_recovery_runner"),
                is_synthetic=is_synth,
            ),
            "CF-07": verify_cf07_non_m_reg_trace_audit(
                task_result=hooks.get("cf07_task_result"),
                prereg_spec=hooks.get("cf07_prereg_spec"),
                base_dir=hooks.get("cf07_base_dir"),
                expected_m_reg_outcomes=hooks.get("cf07_expected_m_reg_outcomes"),
                is_synthetic=is_synth,
            ),
            "CF-08": verify_cf08_cancellation_and_native_tools_proof(
                cancellation_runner=hooks.get("cf08_cancellation_runner"),
                prompt_upper_bound_fn=hooks.get("cf08_prompt_upper_bound_fn"),
                is_synthetic=is_synth,
            ),
        }

        h1_in = hist01_inputs or {}
        hist01_rep = evaluate_hist01_39_tecr_batch(
            mechanism_batches=h1_in.get("mechanism_batches"),
            base_dir=h1_in.get("base_dir"),
            suite_path=h1_in.get("suite_path"),
            negative_controls_all_passed=bool(h1_in.get("negative_controls_all_passed", False)),
        )
        hist02_rep = run_hist02_six_suite_matrix(hist02_runners, is_synthetic=is_synth)

        cf_real_pass = [k for k, v in cf_results.items() if v["execution_status"] == "EXECUTED_PASS"]
        cf_synth_pass = [k for k, v in cf_results.items() if v["execution_status"] == "SYNTHETIC_SELF_TEST_PASS"]
        cf_executed_fail = [k for k, v in cf_results.items() if v["execution_status"] == "EXECUTED_FAIL"]
        cf_not_run = [k for k, v in cf_results.items() if v["execution_status"].startswith("NOT_RUN")]

        any_fail = (
            iface_report["executed_fail_count"] > 0
            or len(cf_executed_fail) > 0
            or hist01_rep["execution_status"] == "EXECUTED_FAIL"
            or hist02_rep["executed_fail_count"] > 0
        )

        joint_runtime_pass = (
            not is_synth
            and not any_fail
            and iface_report["real_executed_pass_count"] == 18
            and len(cf_real_pass) == 8
            and hist01_rep["execution_status"] == "EXECUTED_PASS"
            and hist02_rep["overall_execution_status"] == "EXECUTED_PASS"
        )

        if any_fail:
            joint_status = "HARNESS_SELF_TEST_FAIL" if is_synth else "EXECUTED_FAIL"
        elif is_synth:
            joint_status = "HARNESS_SELF_TEST_ONLY_NOT_REAL_RUNTIME"
        elif joint_runtime_pass:
            joint_status = "EXECUTED_PASS"
        else:
            joint_status = "NOT_RUN_OR_BLOCKED_PENDING_A01_TO_A04_FIXED_CANDIDATES"

        return {
            "schema": "omega-agent-p05-cross-window-acceptance-matrix/v1.2-ic01",
            "public_types_binding": public_types_binding_status(),
            "pinned_peer_commits": dict(b.pinned_commits),
            "is_synthetic_harness_self_test": is_synth,
            "any_upstream_failure_detected": any_fail,
            "joint_runtime_verification_status": joint_status,
            "interface_18_bindings": iface_report,
            "cf01_to_cf08_results": cf_results,
            "cf_summary": {
                "developed_count": 8,
                "real_executed_pass": cf_real_pass,
                "executed_pass": cf_real_pass,
                "synthetic_self_test_pass": cf_synth_pass,
                "executed_fail": cf_executed_fail,
                "not_run_blocked": cf_not_run,
            },
            "hist01_39_tecr_and_12_falsifiable": hist01_rep,
            "hist02_6_suite_matrix": hist02_rep,
            "preserved_immutable_statuses": dict(PRESERVED_IMMUTABLE_STATUSES),
        }
