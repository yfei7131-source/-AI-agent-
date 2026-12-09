"""Unified real single-Agent Runtime composition root and cold-start bootstrapper (P05-INT01-A01 T03).

Constructs and wires REAL A01, A02, A03, A04, and A05 production modules in strict conformance
with the dynamically extracted 25-edge P04 initialization DAG:
  - Never uses None, empty stubs, universal mocks, or fake always-pass components.
  - Strictly distinguishes module loading, static contract registration, dual-surface binding,
    and real object construction.
  - Fails closed with BootstrapDependencyError whenever any mandatory security, budget,
    confined path guard, durable WAL persistence, tool gateway, or independent evaluator
    dependency is absent or invalid.
"""

from __future__ import annotations

import dataclasses
import pathlib
from typing import Any, Callable

from omega_agent import contracts as a01_contracts
from omega_agent.context.manager import ContextManager
from omega_agent.context.models import TaskContract
from omega_agent.contracts import TaskSpec
from omega_agent.planning.planner import PlanningEngine
from omega_agent.runtime.engine import AgentRuntime
from omega_agent.runtime.exceptions import MissingDependencyError
from omega_agent.runtime.integration.adapters import (
    BudgetControllerFactoryAdapter,
    IndependentAuditAdapter,
)
from omega_agent.runtime.integration.dag import (
    InitializationDAGPlan,
    build_initialization_dag,
    default_repo_root,
)
from omega_agent.runtime.interface_registry import (
    RuntimeInterfaceRegistry,
    build_runtime_interface_registry,
)
from omega_agent.runtime.model_adapter import ModelAdapter
from omega_agent.runtime.protocols import ApprovalHandler, IndependentBudgetObserverProtocol
from omega_agent.security.approval import ApprovalAuthority
from omega_agent.security.budget import BatchCircuitBreaker, TaskBudgetController
from omega_agent.security.path_guard import ConfinedPathGuard
from omega_agent.security.policy import SecurityPolicy
from omega_agent.security.sandbox import LinuxNamespaceSandbox
from omega_agent.storage.state_store import StateStoreWAL
from omega_agent.tools.gateway import ToolGateway
from omega_agent.verification.budget_observer import create_production_budget_observer
from omega_agent.verification.evaluator import IndependentEvaluator

_OBSERVER_UNSET: Any = object()


class BootstrapDependencyError(MissingDependencyError):
    """Raised fail-closed when a mandatory real component or initialization precondition is missing."""

    def __init__(self, interface_id: str, reason: str) -> None:
        self.interface_id = interface_id
        self.reason = reason
        super().__init__(f"BOOTSTRAP_DEPENDENCY_MISSING:{interface_id}: {reason}")


@dataclasses.dataclass(frozen=True)
class StartupStepRecord:
    """Single audited initialization step executed during cold-start Runtime assembly."""

    step_index: int
    interface_id: str
    owner_window: str
    initialization_kind: str  # MODULE_LOAD | STATIC_CONTRACT_REGISTRY | DUAL_SURFACE_BINDING | REAL_INSTANCE | REAL_SUBCOMPONENT_INSTANCE
    python_type: str
    declared_init_providers: tuple[str, ...]
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "interface_id": self.interface_id,
            "owner_window": self.owner_window,
            "initialization_kind": self.initialization_kind,
            "python_type": self.python_type,
            "declared_init_providers": list(self.declared_init_providers),
            "detail": self.detail,
        }


@dataclasses.dataclass
class BootstrapConfig:
    """Configuration for assembling a real single-Agent Runtime for one TaskSpec."""

    task: TaskSpec
    artifact_dir: pathlib.Path | str
    adapter: ModelAdapter
    repo_root: pathlib.Path | None = None
    explicit_secrets: list[str] | None = None
    readonly_subpaths: list[str] | None = None
    approval_handler: ApprovalHandler | None = None
    approval_signing_secret: bytes | None = None
    batch_breaker: BatchCircuitBreaker | None = None
    enable_context_manager: bool = True
    evidence_root: pathlib.Path | str | None = None
    enable_a03_planning: bool = True
    enable_independent_audit: bool = True
    custom_evaluators: dict[str, Callable[..., Any]] | None = None
    fault_config: dict[str, Any] | None = None
    crash_hook: dict[str, str] | None = None
    # Explicit component overrides (used for controlled composition or negative fail-closed tests)
    security_policy: SecurityPolicy | None = None
    budget_controller: TaskBudgetController | None = None
    approval_authority: ApprovalAuthority | None = None
    path_guard: ConfinedPathGuard | None = None
    sandbox: LinuxNamespaceSandbox | None = None
    state_store: StateStoreWAL | None = None
    context_manager: ContextManager | None = None
    evaluator: IndependentEvaluator | None = None
    budget_observer: Any = _OBSERVER_UNSET
    pricing: Any | None = None
    # Negative-control fail-closed switches (MUST NEVER bypass when set False; always refuse startup!)
    require_security_policy: bool = True
    require_path_guard: bool = True
    require_budget_controller: bool = True
    require_approval_authority: bool = True
    require_state_store: bool = True
    require_evaluator: bool = True


@dataclasses.dataclass
class BootstrappedRuntimeBundle:
    """Complete live assembly of real A01..A05 components wired in verified 25-edge init order."""

    task: TaskSpec
    runtime: AgentRuntime
    adapter: ModelAdapter
    gateway: ToolGateway
    state_store: StateStoreWAL
    runtime_state_store_bridge: Any | None
    security_policy: SecurityPolicy
    budget_controller: TaskBudgetController
    budget_factory: BudgetControllerFactoryAdapter
    approval_authority: ApprovalAuthority
    path_guard_binding: ConfinedPathGuard
    sandbox: LinuxNamespaceSandbox
    context_manager: ContextManager | None
    runtime_context_adapter: Any | None
    evaluator: IndependentEvaluator
    audit_adapter: IndependentAuditAdapter | None
    budget_observer: IndependentBudgetObserverProtocol | None
    planning_engine: PlanningEngine | None
    interface_registry: RuntimeInterfaceRegistry
    init_dag: InitializationDAGPlan
    startup_order_log: tuple[StartupStepRecord, ...]
    dag_order_verified: bool
    dag_order_violations: tuple[str, ...]

    def export_startup_report(self) -> dict[str, Any]:
        return {
            "task_id": self.task.task_id,
            "dag_edge_count": len(self.init_dag.edges),
            "dag_is_acyclic": self.init_dag.is_acyclic,
            "dag_order_verified": self.dag_order_verified,
            "dag_order_violations": list(self.dag_order_violations),
            "initialized_interfaces_order": [s.interface_id for s in self.startup_order_log],
            "startup_steps": [s.to_dict() for s in self.startup_order_log],
        }


def _require_real_instance(obj: Any, expected_cls: type, interface_id: str) -> None:
    if obj is None:
        raise BootstrapDependencyError(interface_id, f"Component is None; expected real {expected_cls.__name__}")
    if not isinstance(obj, expected_cls):
        raise BootstrapDependencyError(
            interface_id,
            f"Expected real {expected_cls.__name__}, got {type(obj).__module__}.{type(obj).__name__}",
        )


def _record_step(
    log: list[StartupStepRecord],
    dag: InitializationDAGPlan,
    *,
    interface_id: str,
    initialization_kind: str,
    obj: Any,
    detail: str,
) -> None:
    providers = dag.providers_of(interface_id)
    already = {entry.interface_id for entry in log}
    missing_providers = [p for p in providers if p not in already]
    if missing_providers:
        raise BootstrapDependencyError(
            interface_id,
            f"Initialization DAG order violated: providers {missing_providers} not yet initialized before {interface_id}",
        )
    owner = interface_id.split(".")[0]
    py_type = (
        f"module:{obj.__name__}"
        if hasattr(obj, "__file__") and hasattr(obj, "__name__")
        else f"{type(obj).__module__}.{type(obj).__name__}"
    )
    log.append(
        StartupStepRecord(
            step_index=len(log) + 1,
            interface_id=interface_id,
            owner_window=owner,
            initialization_kind=initialization_kind,
            python_type=py_type,
            declared_init_providers=providers,
            detail=detail,
        )
    )


def bootstrap_runtime(config: BootstrapConfig) -> BootstrappedRuntimeBundle:
    """Assemble and validate a real single-Agent Runtime honoring the 25-edge P04 init DAG."""
    if not isinstance(config.task, TaskSpec):
        raise BootstrapDependencyError(
            "A01.PublicTypesRegistry",
            f"config.task must be real omega_agent.contracts.TaskSpec, got {type(config.task).__name__}",
        )
    if config.adapter is None or not callable(getattr(config.adapter, "decide", None)):
        raise BootstrapDependencyError(
            "A01.ModelAdapterBoundary",
            "Mandatory ModelAdapter with callable decide() is missing",
        )

    # Strict fail-closed refusal if caller disables any mandatory safety/storage/verifier gate
    mandatory_flags = (
        ("A02.ConfinedPathGuardContract", config.require_path_guard),
        ("A02.SecurityPolicy", config.require_security_policy),
        ("A02.BudgetControllerContract", config.require_budget_controller),
        ("A02.ApprovalAuthorityContract", config.require_approval_authority),
        ("A04.StateStoreWALContract", config.require_state_store),
        ("A05.EvaluatorContract", config.require_evaluator),
    )
    for iface_id, enabled in mandatory_flags:
        if not enabled:
            raise BootstrapDependencyError(
                iface_id,
                f"Fail-closed refusal: disabling mandatory component {iface_id} is forbidden",
            )

    repo_root = pathlib.Path(config.repo_root) if config.repo_root is not None else default_repo_root()
    init_dag = build_initialization_dag(repo_root)
    log: list[StartupStepRecord] = []

    # 1. A01.PublicTypesRegistry (module-level single source of truth; in-degree 0)
    _record_step(
        log,
        init_dag,
        interface_id="A01.PublicTypesRegistry",
        initialization_kind="MODULE_LOAD",
        obj=a01_contracts,
        detail="Loaded canonical omega_agent.contracts (10 R4 public types)",
    )

    # 2. A01.InterfaceCompatibilityRules (derived dynamically from CONTRACT.json; depends on PublicTypesRegistry)
    registry = build_runtime_interface_registry(repo_root, init_dag=init_dag)
    identity_check = registry.verify_public_types_identity()
    if not identity_check["all_10_types_identical_across_bound_windows"]:
        raise BootstrapDependencyError(
            "A01.PublicTypesRegistry",
            f"Public type object identity drift detected across windows: {identity_check}",
        )
    _record_step(
        log,
        init_dag,
        interface_id="A01.InterfaceCompatibilityRules",
        initialization_kind="STATIC_CONTRACT_REGISTRY",
        obj=registry,
        detail="Derived 18-interface runtime registry from design/P04-PRE-A01/CONTRACT.json",
    )

    # 3. A02.ConfinedPathGuardContract (in-degree 0; raw fixed A02 ConfinedPathGuard supports both surfaces directly)
    path_guard_binding = (
        config.path_guard
        if config.path_guard is not None
        else ConfinedPathGuard(config.task.sandbox_root)
    )
    _require_real_instance(path_guard_binding, ConfinedPathGuard, "A02.ConfinedPathGuardContract")
    _record_step(
        log,
        init_dag,
        interface_id="A02.ConfinedPathGuardContract",
        initialization_kind="REAL_INSTANCE",
        obj=path_guard_binding,
        detail="Constructed raw A02 ConfinedPathGuard(sandbox_root) natively exposing both instance and *_confined_* surfaces",
    )

    # 4. A02.ApprovalAuthorityContract (in-degree 0; DEP-A02-02 no state_store at __init__)
    approval_authority = (
        config.approval_authority
        if config.approval_authority is not None
        else ApprovalAuthority(signing_secret=config.approval_signing_secret)
    )
    _require_real_instance(approval_authority, ApprovalAuthority, "A02.ApprovalAuthorityContract")
    _record_step(
        log,
        init_dag,
        interface_id="A02.ApprovalAuthorityContract",
        initialization_kind="REAL_INSTANCE",
        obj=approval_authority,
        detail="Constructed real A02 ApprovalAuthority (HMAC-SHA256 single-use grant issuer/verifier)",
    )

    # 5. A02.BudgetControllerContract (in-degree 0; immutable L2 ceilings)
    budget_controller = (
        config.budget_controller
        if config.budget_controller is not None
        else TaskBudgetController.from_budget(config.task.budget, batch_breaker=config.batch_breaker)
    )
    _require_real_instance(budget_controller, TaskBudgetController, "A02.BudgetControllerContract")
    budget_factory = BudgetControllerFactoryAdapter(
        initial_controller=budget_controller,
        default_batch_breaker=config.batch_breaker,
    )
    _record_step(
        log,
        init_dag,
        interface_id="A02.BudgetControllerContract",
        initialization_kind="REAL_INSTANCE",
        obj=budget_controller,
        detail="Constructed real A02 TaskBudgetController and BudgetControllerFactoryAdapter",
    )

    # 6. A02.SandboxIsolationContract (depends on A02.ConfinedPathGuardContract)
    sandbox = config.sandbox if config.sandbox is not None else LinuxNamespaceSandbox()
    _require_real_instance(sandbox, LinuxNamespaceSandbox, "A02.SandboxIsolationContract")
    _record_step(
        log,
        init_dag,
        interface_id="A02.SandboxIsolationContract",
        initialization_kind="REAL_INSTANCE",
        obj=sandbox,
        detail="Constructed real A02 LinuxNamespaceSandbox (fail-closed if OS namespaces unavailable)",
    )

    # 7. A02.SecurityPolicy (depends on A01.PublicTypesRegistry + A02.ConfinedPathGuardContract)
    security_policy = (
        config.security_policy
        if config.security_policy is not None
        else SecurityPolicy(
            readonly_subpaths=config.readonly_subpaths,
            explicit_secrets=config.explicit_secrets,
        )
    )
    _require_real_instance(security_policy, SecurityPolicy, "A02.SecurityPolicy")
    _record_step(
        log,
        init_dag,
        interface_id="A02.SecurityPolicy",
        initialization_kind="REAL_INSTANCE",
        obj=security_policy,
        detail="Constructed real A02 SecurityPolicy with ConfinedPathGuard-normalized readonly_subpaths",
    )

    # 8. A04.StateStoreWALContract (in-degree 0)
    artifact_dir = pathlib.Path(config.artifact_dir)
    state_store = (
        config.state_store
        if config.state_store is not None
        else StateStoreWAL(
            artifact_dir=artifact_dir,
            task_id=config.task.task_id,
            explicit_secrets=config.explicit_secrets,
        )
    )
    _require_real_instance(state_store, StateStoreWAL, "A04.StateStoreWALContract")
    _record_step(
        log,
        init_dag,
        interface_id="A04.StateStoreWALContract",
        initialization_kind="REAL_INSTANCE",
        obj=state_store,
        detail="Constructed real A04 StateStoreWAL wired directly to BOTH ToolGateway and AgentRuntime (zero bridge)",
    )

    # 9. A04.ToolGatewayContract (depends on PublicTypes + Approval + Budget + ConfinedPathGuard + StateStoreWAL)
    gateway = ToolGateway(
        sandbox_root=config.task.sandbox_root,
        allowed_tools=list(config.task.allowed_tools),
        sandbox_mount_mode=config.task.sandbox_mount_mode,
        state_store=state_store,
        path_guard=path_guard_binding,
        task_id=config.task.task_id,
        security_policy=security_policy,
        budget_controller=budget_controller,
        approval_authority=approval_authority,
        sandbox_executor=sandbox,
        task_spec=config.task,
        readonly_subpaths=config.readonly_subpaths,
        fault_config=config.fault_config,
        crash_hook=config.crash_hook,
        strict_init=True,
    )
    _record_step(
        log,
        init_dag,
        interface_id="A04.ToolGatewayContract",
        initialization_kind="REAL_INSTANCE",
        obj=gateway,
        detail="Constructed real A04 ToolGateway (strict_init=True; C03-B path_guard & all A02 security bound)",
    )

    # 10. A04.ContextManagerContract (optional opt-in real A04 ContextManager wired directly to AgentRuntime)
    context_manager: ContextManager | None = None
    if config.enable_context_manager:
        if config.context_manager is not None:
            _require_real_instance(config.context_manager, ContextManager, "A04.ContextManagerContract")
            context_manager = config.context_manager
            cm_detail = "Bound caller-supplied real A04 ContextManager directly into AgentRuntime (zero context adapter)"
        else:
            ev_root = (
                pathlib.Path(config.evidence_root)
                if config.evidence_root is not None
                else (artifact_dir / "evidence")
            )
            task_contract = TaskContract.from_task_spec(config.task)
            context_manager = ContextManager(
                task_contract=task_contract,
                evidence_root=ev_root,
                budget_max_input_bytes=budget_controller.effective_input_byte_cap(pricing=config.pricing),
                explicit_secrets=config.explicit_secrets,
                state_store=state_store,  # R2-C01: Runtime passes emit_trace=False so only 1 canonical evidence_retrieval is persisted
            )
            cm_detail = "Constructed real A04 ContextManager wired directly into AgentRuntime (zero context adapter)"
        _record_step(
            log,
            init_dag,
            interface_id="A04.ContextManagerContract",
            initialization_kind="REAL_INSTANCE",
            obj=context_manager,
            detail=cm_detail,
        )

    # 11. A05.EvaluatorContract (depends on PublicTypes + SandboxIsolation + ConfinedPathGuard)
    evaluator = (
        config.evaluator
        if config.evaluator is not None
        else IndependentEvaluator(
            path_guard=path_guard_binding,
            sandbox_runner=sandbox,
            custom_evaluators=config.custom_evaluators,
        )
    )
    _require_real_instance(evaluator, IndependentEvaluator, "A05.EvaluatorContract")
    _record_step(
        log,
        init_dag,
        interface_id="A05.EvaluatorContract",
        initialization_kind="REAL_INSTANCE",
        obj=evaluator,
        detail="Constructed real A05 IndependentEvaluator injected with A02 path_guard & sandbox",
    )

    # 12. A05.IndependentAuditContract (optional runtime finalization audit hook)
    audit_adapter: IndependentAuditAdapter | None = None
    if config.enable_independent_audit:
        audit_adapter = IndependentAuditAdapter(
            strict_m7_payload_fields=True,
            max_input_bytes=budget_controller.effective_input_byte_cap(),
            require_independent_budget_observation=True,
        )
        _record_step(
            log,
            init_dag,
            interface_id="A05.IndependentAuditContract",
            initialization_kind="REAL_INSTANCE",
            obj=audit_adapter,
            detail="Bound real A05 audit_single_task_evidence via IndependentAuditAdapter",
        )

    # 13. A01.ModelAdapterBoundary (depends on PublicTypesRegistry)
    _record_step(
        log,
        init_dag,
        interface_id="A01.ModelAdapterBoundary",
        initialization_kind="REAL_INSTANCE",
        obj=config.adapter,
        detail=(
            f"Validated ModelAdapter ({getattr(config.adapter, 'adapter_layer', 'UNKNOWN')} / "
            f"model_id={getattr(config.adapter, 'model_id', 'unknown')}, "
            f"supports_context_packet={bool(getattr(config.adapter, 'supports_context_packet', False))})"
        ),
    )

    # 14-16. A03 Planning / Replanner / BoundedSelfCorrection (optional cold-start verification)
    planning_engine: PlanningEngine | None = None
    if config.enable_a03_planning:
        planning_engine = (
            config.adapter
            if isinstance(config.adapter, PlanningEngine)
            else PlanningEngine(supports_context_packet=bool(getattr(config.adapter, "supports_context_packet", False)))
        )
        _record_step(
            log,
            init_dag,
            interface_id="A03.PlannerContract",
            initialization_kind="REAL_INSTANCE",
            obj=planning_engine,
            detail="Initialized real A03 PlanningEngine (IC01-HIST-01 remains OPEN)",
        )
        _record_step(
            log,
            init_dag,
            interface_id="A03.ReplannerContract",
            initialization_kind="REAL_SUBCOMPONENT_INSTANCE",
            obj=planning_engine.replanner,
            detail="Bound real A03 Replanner subcomponent owned by PlanningEngine",
        )
        _record_step(
            log,
            init_dag,
            interface_id="A03.BoundedSelfCorrectionContract",
            initialization_kind="REAL_SUBCOMPONENT_INSTANCE",
            obj=planning_engine.self_correction,
            detail="Bound real A03 BoundedSelfCorrectionEngine subcomponent owned by PlanningEngine",
        )

    # 17. A01.AgentRuntime (depends on PublicTypes + ModelAdapter + Approval + Budget + ToolGateway + StateStoreWAL + Evaluator)
    # IF02-A01: When budget_observer is omitted (_OBSERVER_UNSET) and independent audit is enabled,
    # automatically construct a real A05 production observer via create_production_budget_observer.
    # Explicit budget_observer=None is preserved verbatim for fail-closed negative controls.
    resolved_budget_observer: IndependentBudgetObserverProtocol | None
    owns_budget_observer = False
    if config.budget_observer is _OBSERVER_UNSET:
        if config.enable_independent_audit:
            resolved_budget_observer = create_production_budget_observer(
                context_manager=context_manager,
            )
            owns_budget_observer = True
        else:
            resolved_budget_observer = None
    else:
        resolved_budget_observer = config.budget_observer

    # IC01-GPT-01/02: Wire RAW A02 SecurityPolicy directly (zero legacy RetrieveEvidenceSecurityPolicyBridge)
    runtime = AgentRuntime(
        adapter=config.adapter,
        gateway=gateway,
        state_store=state_store,
        evaluator_fn=evaluator.evaluate_task,
        budget_controller_factory=budget_factory,
        approval_handler=config.approval_handler,
        batch_breaker=config.batch_breaker,
        context_manager=context_manager,
        security_policy=security_policy,
        audit_verifier=audit_adapter,
        budget_observer=resolved_budget_observer,
        pricing=config.pricing,
        _owns_budget_observer=owns_budget_observer,
    )
    _record_step(
        log,
        init_dag,
        interface_id="A01.AgentRuntime",
        initialization_kind="REAL_INSTANCE",
        obj=runtime,
        detail="Constructed real A01 AgentRuntime wired to real A02/A04/A05 dependencies",
    )

    # Verify full runtime startup sequence against all 25 dynamically extracted P04 INITIALIZATION edges
    dag_ok, dag_violations = init_dag.verify_startup_sequence([step.interface_id for step in log])
    if not dag_ok:
        raise BootstrapDependencyError(
            "A01.AgentRuntime",
            f"Cold-start sequence violated 25-edge P04 initialization DAG: {dag_violations}",
        )

    return BootstrappedRuntimeBundle(
        task=config.task,
        runtime=runtime,
        adapter=config.adapter,
        gateway=gateway,
        state_store=state_store,
        runtime_state_store_bridge=None,
        security_policy=security_policy,
        budget_controller=budget_controller,
        budget_factory=budget_factory,
        approval_authority=approval_authority,
        path_guard_binding=path_guard_binding,
        sandbox=sandbox,
        context_manager=context_manager,
        runtime_context_adapter=None,
        evaluator=evaluator,
        audit_adapter=audit_adapter,
        budget_observer=resolved_budget_observer,
        planning_engine=planning_engine,
        interface_registry=registry,
        init_dag=init_dag,
        startup_order_log=tuple(log),
        dag_order_verified=dag_ok,
        dag_order_violations=tuple(dag_violations),
    )


__all__ = [
    "BootstrapConfig",
    "BootstrapDependencyError",
    "BootstrappedRuntimeBundle",
    "StartupStepRecord",
    "bootstrap_runtime",
]
