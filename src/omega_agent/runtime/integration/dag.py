"""Dynamic 25-edge initialization DAG extractor and verifier (P05-INT01-A01 T03).

Reads authoritative P04 declarations directly from:
  - design/P04-PRE-A01/CONTRACT.json (18 canonical interface IDs)
  - design/P04-PRE-A01..A05/DEPENDENCIES.json (intra_window_initialization_edges + dependencies)

Never hardcodes a substitute topology; computes deterministic Kahn init-first order
directly from declared INITIALIZATION edges and fails closed on cycles or missing declarations.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
from typing import Any

WINDOWS: tuple[str, ...] = ("A01", "A02", "A03", "A04", "A05")
EXPECTED_APPROVED_INIT_EDGE_COUNT: int = 25


class InitializationDAGError(RuntimeError):
    """Raised fail-closed when authoritative P04 initialization declarations are missing or invalid."""


class InitializationCycleError(InitializationDAGError):
    """Raised fail-closed if dynamically extracted INITIALIZATION edges contain a cycle."""


@dataclasses.dataclass(frozen=True)
class InitDependencyEdge:
    """Single declared INITIALIZATION edge where provider must initialize before consumer."""

    edge_scope: str  # "INTRA_WINDOW" | "CROSS_WINDOW"
    declared_by_window: str
    provider_window: str
    consumer_window: str
    provider_interface_id: str
    consumer_interface_id: str
    version_requirement: str
    relation_type: str
    init_required: bool

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class InitializationDAGPlan:
    """Dynamically constructed, cycle-verified initialization plan across all 18 canonical interfaces."""

    repo_root: str
    source_files: dict[str, str]  # rel_path -> LF SHA-256
    canonical_interfaces: tuple[str, ...]
    edges: tuple[InitDependencyEdge, ...]
    intra_window_edge_count: int
    cross_window_edge_count: int
    topological_order: tuple[str, ...]
    is_acyclic: bool

    def providers_of(self, consumer_interface_id: str) -> tuple[str, ...]:
        return tuple(
            sorted(
                {
                    e.provider_interface_id
                    for e in self.edges
                    if e.consumer_interface_id == consumer_interface_id
                }
            )
        )

    def consumers_of(self, provider_interface_id: str) -> tuple[str, ...]:
        return tuple(
            sorted(
                {
                    e.consumer_interface_id
                    for e in self.edges
                    if e.provider_interface_id == provider_interface_id
                }
            )
        )

    def verify_startup_sequence(self, initialized_interfaces: list[str]) -> tuple[bool, list[str]]:
        """Verify that every initialized interface appears strictly AFTER all of its declared init providers."""
        pos: dict[str, int] = {}
        violations: list[str] = []
        for idx, iid in enumerate(initialized_interfaces):
            if iid not in pos:
                pos[iid] = idx
        for edge in self.edges:
            if edge.consumer_interface_id in pos:
                if edge.provider_interface_id not in pos:
                    violations.append(
                        f"MISSING_INIT_PROVIDER:{edge.provider_interface_id}->{edge.consumer_interface_id}"
                    )
                elif pos[edge.provider_interface_id] >= pos[edge.consumer_interface_id]:
                    violations.append(
                        f"INIT_ORDER_VIOLATION:{edge.provider_interface_id}(idx={pos[edge.provider_interface_id]})"
                        f"-> {edge.consumer_interface_id}(idx={pos[edge.consumer_interface_id]})"
                    )
        return len(violations) == 0, violations

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo_root": self.repo_root,
            "source_files": dict(self.source_files),
            "canonical_interfaces_count": len(self.canonical_interfaces),
            "canonical_interfaces": list(self.canonical_interfaces),
            "total_edge_count": len(self.edges),
            "intra_window_edge_count": self.intra_window_edge_count,
            "cross_window_edge_count": self.cross_window_edge_count,
            "is_acyclic": self.is_acyclic,
            "topological_order": list(self.topological_order),
            "edges": [e.to_dict() for e in self.edges],
        }


def default_repo_root() -> pathlib.Path:
    """Resolve repository root from src/omega_agent/runtime/integration/dag.py."""
    return pathlib.Path(__file__).resolve().parents[4]


def _lf_sha256(path: pathlib.Path) -> str:
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def load_authoritative_registry_entries(repo_root: pathlib.Path | None = None) -> tuple[list[dict[str, Any]], str]:
    """Read the sole authoritative 18-interface table from design/P04-PRE-A01/CONTRACT.json."""
    root = pathlib.Path(repo_root) if repo_root is not None else default_repo_root()
    contract_path = root / "design" / "P04-PRE-A01" / "CONTRACT.json"
    if not contract_path.is_file():
        raise InitializationDAGError(f"Missing authoritative registry contract: {contract_path}")
    data = json.loads(contract_path.read_text(encoding="utf-8"))
    for iface in data.get("interfaces", []):
        if iface.get("interface_id") == "A01.InterfaceCompatibilityRules":
            entries = iface.get("inputs", {}).get("registry_entries", [])
            if len(entries) != 18:
                raise InitializationDAGError(
                    f"Expected 18 authoritative registry entries, found {len(entries)}"
                )
            return list(entries), _lf_sha256(contract_path)
    raise InitializationDAGError("A01.InterfaceCompatibilityRules not found in design/P04-PRE-A01/CONTRACT.json")


def build_initialization_dag(
    repo_root: pathlib.Path | None = None,
    *,
    expected_edge_count: int = EXPECTED_APPROVED_INIT_EDGE_COUNT,
) -> InitializationDAGPlan:
    """Dynamically extract all INITIALIZATION edges from design/P04-PRE-A01..A05 and compute Kahn order."""
    root = pathlib.Path(repo_root) if repo_root is not None else default_repo_root()
    entries, contract_sha = load_authoritative_registry_entries(root)
    canonical_ids = tuple(str(e["interface_id"]) for e in entries)
    canonical_set = set(canonical_ids)

    source_files: dict[str, str] = {"design/P04-PRE-A01/CONTRACT.json": contract_sha}
    edges: list[InitDependencyEdge] = []
    seen_pairs: set[tuple[str, str]] = set()
    intra_count = 0
    cross_count = 0

    for win in WINDOWS:
        rel_path = f"design/P04-PRE-{win}/DEPENDENCIES.json"
        dep_path = root / rel_path
        if not dep_path.is_file():
            raise InitializationDAGError(f"Missing dependency declaration file: {dep_path}")
        source_files[rel_path] = _lf_sha256(dep_path)
        dep_doc = json.loads(dep_path.read_text(encoding="utf-8"))

        for scope_label, key in (
            ("INTRA_WINDOW", "intra_window_initialization_edges"),
            ("CROSS_WINDOW", "dependencies"),
        ):
            for row in dep_doc.get(key, []):
                if row.get("relation_type") != "INITIALIZATION":
                    continue
                if not bool(row.get("init_required", False)):
                    continue
                provider_id = str(row["dependency_interface_id"])
                consumer_id = str(row["consumer_interface_id"])
                if provider_id not in canonical_set:
                    raise InitializationDAGError(
                        f"Unknown provider_interface_id {provider_id!r} in {rel_path}"
                    )
                if consumer_id not in canonical_set:
                    raise InitializationDAGError(
                        f"Unknown consumer_interface_id {consumer_id!r} in {rel_path}"
                    )
                if provider_id == consumer_id:
                    raise InitializationCycleError(f"Self-loop initialization dependency: {provider_id}")
                pair = (provider_id, consumer_id)
                if pair in seen_pairs:
                    raise InitializationDAGError(f"Duplicate initialization edge {pair} in {rel_path}")
                seen_pairs.add(pair)
                edge = InitDependencyEdge(
                    edge_scope=scope_label,
                    declared_by_window=win,
                    provider_window=str(row.get("provider_window", provider_id.split(".")[0])),
                    consumer_window=str(row.get("consumer_window", consumer_id.split(".")[0])),
                    provider_interface_id=provider_id,
                    consumer_interface_id=consumer_id,
                    version_requirement=str(row.get("version_requirement", "")),
                    relation_type="INITIALIZATION",
                    init_required=True,
                )
                edges.append(edge)
                if scope_label == "INTRA_WINDOW":
                    intra_count += 1
                else:
                    cross_count += 1

    if expected_edge_count > 0 and len(edges) != expected_edge_count:
        raise InitializationDAGError(
            f"Expected {expected_edge_count} approved INITIALIZATION edges, dynamically extracted {len(edges)}"
        )

    # Deterministic Kahn topological sort (provider strictly before consumer)
    in_degree: dict[str, int] = {iid: 0 for iid in canonical_ids}
    adj: dict[str, list[str]] = {iid: [] for iid in canonical_ids}
    for e in edges:
        adj[e.provider_interface_id].append(e.consumer_interface_id)
        in_degree[e.consumer_interface_id] += 1

    ready = sorted(iid for iid, deg in in_degree.items() if deg == 0)
    topo: list[str] = []
    while ready:
        cur = ready.pop(0)
        topo.append(cur)
        for nxt in sorted(adj[cur]):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                ready.append(nxt)
                ready.sort()

    if len(topo) != len(canonical_ids):
        cyclic_nodes = sorted(iid for iid, deg in in_degree.items() if deg > 0)
        raise InitializationCycleError(
            f"Initialization DAG contains cycle(s) involving nodes: {cyclic_nodes}"
        )

    return InitializationDAGPlan(
        repo_root=str(root),
        source_files=source_files,
        canonical_interfaces=canonical_ids,
        edges=tuple(edges),
        intra_window_edge_count=intra_count,
        cross_window_edge_count=cross_count,
        topological_order=tuple(topo),
        is_acyclic=True,
    )


__all__ = [
    "EXPECTED_APPROVED_INIT_EDGE_COUNT",
    "InitDependencyEdge",
    "InitializationCycleError",
    "InitializationDAGError",
    "InitializationDAGPlan",
    "WINDOWS",
    "build_initialization_dag",
    "default_repo_root",
    "load_authoritative_registry_entries",
]
