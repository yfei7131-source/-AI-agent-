"""Production independent A02 budget controller & A04 evidence read observer + atomic A05 live session proof
(P05-IC01-R3-A05-R1 / R3-GPT-01 / R3-GPT-02).

Strictly pure Python 3 standard library with ZERO imports into runtime/security/planning/tools/context/storage.

Implements A01's authoritative `IndependentBudgetObserverProtocol` (protocols.py blob 5a4065d5...) verbatim:
  - attach_controller(*, task_id: str, controller: Any, resumed: bool = False) -> None
  - on_model_decision(*, task_id: str, decision_id: str, action: str, evidence_id: str | None = None, operation: str | None = None) -> None
  - on_retrieve_evidence_finished(*, task_id: str, decision_id: str, read_succeeded: bool, cancelled: bool = False, diagnostic_code: str | None = None) -> None
  - finalize_observations(*, task_id: str) -> dict[str, Any]

R3-GPT-01 Independent Read Authenticity Invariants:
  - Independently intercepts authorized A04 `omega_agent.context.manager.ContextManager.retrieve_evidence`
    calls via CPython `sys.setprofile`, verifying bound method code, authorized A04 reader class & live
    object identity (`is`), active task_id / request_task_id / evidence_id / operation / decision_id
    correlation, actual returned `EvidenceSlice` / `list[EvidenceSlice]` hashes & byte length, and real
    exception/cancellation exit (`arg is None` / `cancel_token.is_cancelled()`).
  - Lifecycle callbacks (`on_retrieve_evidence_finished`) are correlation signals ONLY; claiming
    `read_succeeded=True` without an independently observed authorized A04 read returning valid slice(s)
    (or when the actual read raised/failed) FAILS CLOSED and NEVER yields `OFFICIAL_LIVE`.

R3-GPT-02 Atomic Single-Use Session Consumption Invariants:
  - `consume_observation_session=False` is strictly non-consuming diagnostics / scoped precheck ONLY;
    it NEVER reserves/consumes the session and NEVER returns `official_real_runtime_budget_verified=True`.
  - Official live verification uses an atomic two-phase reservation & commit state machine under
    `_REGISTRY_LOCK` (`AVAILABLE` -> `IN_FLIGHT_OFFICIAL_AUDIT` -> `CONSUMED_OFFICIAL_PASS` /
    `CONSUMED_FAILED_ATTEMPT`), eliminating check-vs-consume races and rejecting replay, expiry, and
    concurrent duplicate consumption fail-closed.

Honest threat model (R3-C02):
  - Does NOT claim security against arbitrary malicious code running in the same Python process,
    and does NOT invent fake cryptographic signatures or an external trust root.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import math
import sys
import threading
import time
import uuid
import weakref
from typing import Any, Callable, Iterator

from .constants import IN_PROCESS_OBSERVER_THREAT_MODEL

SESSION_MODE_PRODUCTION_LIFECYCLE: str = "PRODUCTION_RUNTIME_LIFECYCLE"
SESSION_MODE_DIRECT_SCOPED_OBSERVE: str = "DIRECT_SCOPED_OBSERVE"

L2_HARD_MAX_TOKENS: int = 100_000
L2_HARD_MAX_COST_USD: float = 0.50
L2_HARD_MAX_TIMEOUT_SEC: float = 300.0
A04_CONTEXT_REFERENCE_CAP_BYTES: int = 32_768
R4_DEFAULT_MAX_INPUT_BYTES: int = 32_000
DEFAULT_MAX_RETRIES: int = 3
# Derived from A02 TaskBudgetController.elapsed_sec() round(..., 4) quantum (0.0001s) +
# OS timer tick / sequential construction jitter (~1ms); 250x smaller than NC-18 0.5s budget.
ELAPSED_TIME_CONTINUITY_TOLERANCE_SEC: float = 0.002

AUTHORIZED_A02_BUDGET_CONTROLLER_MODULE: str = "omega_agent.security.budget"
AUTHORIZED_A02_BUDGET_CONTROLLER_CLASS: str = "TaskBudgetController"

AUTHORIZED_A04_CONTEXT_MANAGER_MODULE: str = "omega_agent.context.manager"
AUTHORIZED_A04_CONTEXT_MANAGER_CLASS: str = "ContextManager"
AUTHORIZED_A04_EVIDENCE_SLICE_MODULE: str = "omega_agent.context.models"
AUTHORIZED_A04_EVIDENCE_SLICE_CLASS: str = "EvidenceSlice"
AUTHORIZED_A01_CANCEL_TOKEN_MODULE: str = "omega_agent.runtime.cancellation"
AUTHORIZED_A01_CANCEL_TOKEN_CLASS: str = "CooperativeCancellationToken"
AUTHORIZED_A01_RUNTIME_MODULE: str = "omega_agent.runtime.engine"
AUTHORIZED_A01_RUNTIME_CLASS: str = "AgentRuntime"
AUTHORIZED_A02_SECURITY_POLICY_MODULE: str = "omega_agent.security.policy"
AUTHORIZED_A02_SECURITY_POLICY_CLASS: str = "SecurityPolicy"
AUTHORIZED_A02_POLICY_DECISION_CLASS: str = "PolicyDecision"

CANONICAL_A04_RETRIEVE_OPERATIONS: frozenset[str] = frozenset(
    {"fetch_lines", "search", "query_json", "query_csv_row"}
)

TOKEN_STATE_UNBOUND: str = "UNBOUND"
TOKEN_STATE_LOCKED_TOKEN: str = "LOCKED_TOKEN"
TOKEN_STATE_LOCKED_NONE: str = "LOCKED_NONE"
_TOKEN_OMITTED: Any = object()

SESSION_STATE_AVAILABLE: str = "AVAILABLE"
SESSION_STATE_IN_FLIGHT: str = "IN_FLIGHT_OFFICIAL_AUDIT"
SESSION_STATE_CONSUMED_PASS: str = "CONSUMED_OFFICIAL_PASS"
SESSION_STATE_CONSUMED_FAIL: str = "CONSUMED_FAILED_ATTEMPT"
SESSION_STATE_EXPIRED: str = "EXPIRED"

_SESSION_ISSUER_SENTINEL = object()
_REGISTRY_LOCK = threading.Lock()
_MONITORING_LOCK = threading.Lock()
_SESSION_SEQ = 0
# Maps id(token) -> (weakref.ref(token), task_id) to detect cross-task token reuse without preventing GC
_TRUSTED_TOKEN_TASK_OWNERSHIP: dict[int, tuple[Any, str]] = {}


def _is_strict_int(v: Any) -> bool:
    return type(v) is int


def _is_sha64(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _canonical_json_bytes_local(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _read_controller_counters(controller: Any) -> tuple[int, int]:
    steps = getattr(controller, "steps_used", None)
    ret_steps = getattr(controller, "retrieve_evidence_steps_used", None)
    if not _is_strict_int(steps) or steps < 0:
        raise TypeError(f"Bound controller steps_used must be non-negative strict int, got {steps!r}")
    if not _is_strict_int(ret_steps) or ret_steps < 0:
        raise TypeError(
            f"Bound controller retrieve_evidence_steps_used must be non-negative strict int, got {ret_steps!r}"
        )
    return steps, ret_steps


def _validate_controller_contract(controller: Any) -> tuple[int, int]:
    if controller is None:
        raise ValueError("controller must be a real bound budget controller instance, not None")
    if not callable(getattr(controller, "consume_retrieve_evidence_step", None)):
        raise TypeError("Bound controller lacks callable consume_retrieve_evidence_step")
    return _read_controller_counters(controller)


def _is_authorized_a04_context_manager(obj: Any) -> bool:
    """Verify obj is a real A04 production ContextManager instance without importing omega_agent.context."""
    if obj is None:
        return False
    cls = type(obj)
    if cls.__module__ != AUTHORIZED_A04_CONTEXT_MANAGER_MODULE or cls.__name__ != AUTHORIZED_A04_CONTEXT_MANAGER_CLASS:
        return False
    if not callable(getattr(obj, "retrieve_evidence", None)):
        return False
    if getattr(obj, "task_contract", None) is None or getattr(obj, "evidence_store", None) is None:
        return False
    return True


def _frame_matches_bound_method(frame: Any, bound_obj: Any, method_name: str) -> bool:
    """Verify the profiled frame actually executes the bound object's method code object."""
    fn = getattr(type(bound_obj), method_name, None)
    if fn is None:
        fn = getattr(bound_obj, method_name, None)
    seen: set[int] = set()
    cur = fn
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        code = getattr(cur, "__code__", None)
        if code is frame.f_code:
            return True
        cur = getattr(cur, "__wrapped__", None) or getattr(cur, "__func__", None)
    return False


def _is_authentic_evidence_slice(obj: Any) -> bool:
    if obj is None or isinstance(obj, dict):
        return False
    cls = type(obj)
    if cls.__module__ != AUTHORIZED_A04_EVIDENCE_SLICE_MODULE or cls.__name__ != AUTHORIZED_A04_EVIDENCE_SLICE_CLASS:
        return False
    eid = getattr(obj, "evidence_id", None)
    src_sha = getattr(obj, "source_sha256", None)
    ex_sha = getattr(obj, "excerpt_sha256", None)
    loc = getattr(obj, "locator", None)
    bc = getattr(obj, "byte_count", None)
    content = getattr(obj, "content", None)
    return bool(
        isinstance(eid, str)
        and eid.strip()
        and _is_sha64(src_sha)
        and _is_sha64(ex_sha)
        and isinstance(loc, str)
        and loc.strip()
        and _is_strict_int(bc)
        and bc >= 0
        and isinstance(content, str)
    )


def _extract_read_return_facts(
    ret_val: Any,
    *,
    reader_obj: Any,
    operation: str | None,
    evidence_id: str | None,
) -> dict[str, Any]:
    """Extract authentic read-return facts from real A04 ContextManager.retrieve_evidence return value.

    On exception unwind under CPython sys.setprofile, `ret_val` is `None` -> `read_succeeded_observed=False`.
    """
    if _is_authentic_evidence_slice(ret_val):
        return {
            "read_succeeded_observed": True,
            "return_kind": "EvidenceSlice",
            "slice_count": 1,
            "evidence_id": str(ret_val.evidence_id),
            "source_sha256": str(ret_val.source_sha256),
            "excerpt_sha256": str(ret_val.excerpt_sha256),
            "locator": str(ret_val.locator),
            "byte_length": int(ret_val.byte_count),
        }

    if isinstance(ret_val, list):
        if len(ret_val) == 0:
            if operation != "search":
                return {
                    "read_succeeded_observed": False,
                    "return_kind": "EMPTY_LIST_NON_SEARCH",
                    "slice_count": 0,
                }
            # 0-hit search is a valid read ONLY if disk record verifies on evidence_store
            src_sha: str | None = None
            ev_store = getattr(reader_obj, "evidence_store", None)
            verify_fn = getattr(ev_store, "verify_record_on_disk", None)
            if callable(verify_fn) and isinstance(evidence_id, str) and evidence_id:
                try:
                    rec = verify_fn(evidence_id)
                    cand = getattr(rec, "raw_sha256", None)
                    if _is_sha64(cand):
                        src_sha = cand
                except Exception:
                    src_sha = None
            if not _is_sha64(src_sha):
                return {
                    "read_succeeded_observed": False,
                    "return_kind": "EMPTY_SEARCH_UNVERIFIED_SOURCE",
                    "slice_count": 0,
                }
            return {
                "read_succeeded_observed": True,
                "return_kind": "list[EvidenceSlice]:0_hits",
                "slice_count": 0,
                "evidence_id": evidence_id,
                "source_sha256": src_sha,
                "excerpt_sha256": hashlib.sha256(b"").hexdigest(),
                "locator": f"{operation}:0_hits",
                "byte_length": 0,
            }

        if not all(_is_authentic_evidence_slice(item) for item in ret_val):
            return {
                "read_succeeded_observed": False,
                "return_kind": "INVALID_LIST_ITEMS",
                "slice_count": len(ret_val),
            }

        eids = {str(item.evidence_id) for item in ret_val}
        srcs = {str(item.source_sha256) for item in ret_val}
        if len(eids) != 1 or len(srcs) != 1:
            return {
                "read_succeeded_observed": False,
                "return_kind": "INCONSISTENT_SLICE_IDENTITIES",
                "slice_count": len(ret_val),
            }
        total_bytes = sum(int(item.byte_count) for item in ret_val)
        if len(ret_val) == 1:
            agg_excerpt = str(ret_val[0].excerpt_sha256)
            agg_locator = str(ret_val[0].locator)
        else:
            agg_excerpt = hashlib.sha256(
                _canonical_json_bytes_local([str(item.excerpt_sha256) for item in ret_val])
            ).hexdigest()
            agg_locator = f"multi_slice:{len(ret_val)}:[{','.join(str(item.locator) for item in ret_val)}]"
        return {
            "read_succeeded_observed": True,
            "return_kind": "list[EvidenceSlice]",
            "slice_count": len(ret_val),
            "evidence_id": next(iter(eids)),
            "source_sha256": next(iter(srcs)),
            "excerpt_sha256": agg_excerpt,
            "locator": agg_locator,
            "byte_length": total_bytes,
        }

    return {
        "read_succeeded_observed": False,
        "return_kind": "RETURNED_NONE_WITHOUT_EXCEPTION" if ret_val is None else f"INVALID_RETURN_TYPE:{type(ret_val).__name__}",
        "slice_count": 0,
    }


def _is_authorized_cancel_token(obj: Any) -> bool:
    """Verify obj is a real A01 CooperativeCancellationToken without importing omega_agent.runtime."""
    if obj is None:
        return False
    cls = type(obj)
    if cls.__module__ != AUTHORIZED_A01_CANCEL_TOKEN_MODULE or cls.__name__ != AUTHORIZED_A01_CANCEL_TOKEN_CLASS:
        return False
    return callable(getattr(obj, "is_cancelled", None)) and callable(getattr(obj, "reason", None))


def _is_authorized_security_policy(obj: Any) -> bool:
    """Verify obj is a real A02 SecurityPolicy without importing omega_agent.security."""
    if obj is None:
        return False
    cls = type(obj)
    if cls.__module__ != AUTHORIZED_A02_SECURITY_POLICY_MODULE or cls.__name__ != AUTHORIZED_A02_SECURITY_POLICY_CLASS:
        return False
    return callable(getattr(obj, "evaluate_retrieve_evidence_admission", None))


def _is_authentic_policy_decision(obj: Any) -> bool:
    """Verify obj is a real A02 PolicyDecision instance (not a fake tuple/dict/object)."""
    if obj is None or isinstance(obj, (dict, tuple, list)):
        return False
    cls = type(obj)
    if cls.__module__ != AUTHORIZED_A02_SECURITY_POLICY_MODULE or cls.__name__ != AUTHORIZED_A02_POLICY_DECISION_CLASS:
        return False
    dec = getattr(obj, "decision", None)
    reason = getattr(obj, "reason_code", None)
    return isinstance(dec, str) and dec in {"ALLOW", "DENY", "REQUIRE_APPROVAL"} and isinstance(reason, str) and bool(reason.strip())


def _is_authorized_agent_runtime(obj: Any) -> bool:
    if obj is None:
        return False
    cls = type(obj)
    return cls.__module__ == AUTHORIZED_A01_RUNTIME_MODULE and cls.__name__ == AUTHORIZED_A01_RUNTIME_CLASS


def _is_a02_policy_unset_sentinel(obj: Any) -> bool:
    """Return True ONLY when obj is the exact `omega_agent.security.policy._UNSET` sentinel (IF02 E2)."""
    pol_mod = sys.modules.get(AUTHORIZED_A02_SECURITY_POLICY_MODULE)
    if pol_mod is None:
        return False
    unset_sentinel = getattr(pol_mod, "_UNSET", None)
    return unset_sentinel is not None and obj is unset_sentinel


def _snapshot_task_contract(cm: Any) -> tuple[bytes, str] | None:
    """Capture immutable canonical JSON snapshot + SHA-256 of an A04 ContextManager's TaskContract (IF02-GPT-01)."""
    tc = getattr(cm, "task_contract", None)
    if tc is None or not callable(getattr(tc, "to_dict", None)):
        return None
    try:
        raw_dict = tc.to_dict()
    except Exception:
        return None
    if not isinstance(raw_dict, dict):
        return None
    try:
        raw_bytes = _canonical_json_bytes_local(raw_dict)
    except (TypeError, ValueError):
        return None
    return raw_bytes, hashlib.sha256(raw_bytes).hexdigest()


def _is_finite_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))


def _is_real_a02_budget_controller(obj: Any) -> bool:
    if obj is None:
        return False
    cls = type(obj)
    return (
        cls.__module__ == AUTHORIZED_A02_BUDGET_CONTROLLER_MODULE
        and cls.__name__ == AUTHORIZED_A02_BUDGET_CONTROLLER_CLASS
    )


def _extract_controller_effective_budget(controller: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Extract normalized effective budget limits from a live A02 TaskBudgetController (IF02-R5-GPT-01).

    Matches real A02 `omega_agent.security.budget.TaskBudgetController` semantics:
      - max_steps: strict positive int
      - timeout_sec: finite number in (0, 300.0] (float)
      - max_tokens: strict int in 1..100_000
      - max_cost_usd: finite number in (0, 0.50] (float, 6dp)
      - max_retries: strict non-negative int
      - effective_input_byte_cap: min(32_768, max_input_bytes) where max_input_bytes is strict positive int
    """
    is_real_a02 = _is_real_a02_budget_controller(controller)
    eff: dict[str, Any] = {}

    ms = getattr(controller, "max_steps", None)
    if not _is_strict_int(ms) or ms <= 0:
        return None, f"INVALID_CONTROLLER_MAX_STEPS:{ms!r}"
    eff["max_steps"] = ms

    has_timeout = hasattr(controller, "timeout_sec")
    if is_real_a02 or has_timeout:
        ts = getattr(controller, "timeout_sec", None)
        if not _is_finite_number(ts) or float(ts) <= 0.0 or float(ts) > L2_HARD_MAX_TIMEOUT_SEC + 1e-9:
            return None, f"INVALID_CONTROLLER_TIMEOUT_SEC:{ts!r}"
        eff["timeout_sec"] = round(min(float(ts), L2_HARD_MAX_TIMEOUT_SEC), 6)

    has_tokens = hasattr(controller, "max_tokens")
    if is_real_a02 or has_tokens:
        mt = getattr(controller, "max_tokens", None)
        if not _is_strict_int(mt) or mt <= 0 or mt > L2_HARD_MAX_TOKENS:
            return None, f"INVALID_CONTROLLER_MAX_TOKENS:{mt!r}"
        eff["max_tokens"] = mt

    has_cost = hasattr(controller, "max_cost_usd")
    if is_real_a02 or has_cost:
        mc = getattr(controller, "max_cost_usd", None)
        if not _is_finite_number(mc) or float(mc) <= 0.0 or float(mc) > L2_HARD_MAX_COST_USD + 1e-9:
            return None, f"INVALID_CONTROLLER_MAX_COST_USD:{mc!r}"
        eff["max_cost_usd"] = round(min(float(mc), L2_HARD_MAX_COST_USD), 6)

    has_retries = hasattr(controller, "max_retries")
    if is_real_a02 or has_retries:
        mr = getattr(controller, "max_retries", None)
        if not _is_strict_int(mr) or mr < 0:
            return None, f"INVALID_CONTROLLER_MAX_RETRIES:{mr!r}"
        eff["max_retries"] = mr

    has_mib = hasattr(controller, "max_input_bytes")
    if is_real_a02 or has_mib:
        mib = getattr(controller, "max_input_bytes", None)
        if not _is_strict_int(mib) or mib <= 0:
            return None, f"INVALID_CONTROLLER_MAX_INPUT_BYTES:{mib!r}"
        eff["effective_input_byte_cap"] = min(A04_CONTEXT_REFERENCE_CAP_BYTES, mib)

    return eff, None


def _extract_contract_effective_budget(cm: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Normalize A04 TaskContract.budget_limits into effective A02 ceilings (IF02-R5-GPT-01).

    Handles real A04 TaskContract defaults, L2 hard caps, int/float equivalence, and optional byte caps
    without demanding mechanical raw field equality.
    """
    tc = getattr(cm, "task_contract", None)
    if tc is None or not callable(getattr(tc, "to_dict", None)):
        return None, "MISSING_TASK_CONTRACT"
    try:
        cdict = tc.to_dict()
    except Exception as exc:
        return None, f"TASK_CONTRACT_TO_DICT_FAILED:{type(exc).__name__}"
    if not isinstance(cdict, dict):
        return None, "TASK_CONTRACT_NOT_DICT"
    bl = cdict.get("budget_limits")
    if not isinstance(bl, dict):
        return None, "MISSING_OR_INVALID_BUDGET_LIMITS"

    # L2 ceilings (clamped by immutable L2 hard constants)
    raw_l2_tok = bl.get("l2_max_tokens", L2_HARD_MAX_TOKENS)
    if not _is_strict_int(raw_l2_tok) or raw_l2_tok <= 0:
        return None, f"INVALID_CONTRACT_L2_MAX_TOKENS:{raw_l2_tok!r}"
    l2_tok = min(raw_l2_tok, L2_HARD_MAX_TOKENS)

    raw_l2_cost = bl.get("l2_max_cost_usd", L2_HARD_MAX_COST_USD)
    if not _is_finite_number(raw_l2_cost) or float(raw_l2_cost) <= 0.0:
        return None, f"INVALID_CONTRACT_L2_MAX_COST_USD:{raw_l2_cost!r}"
    l2_cost = round(min(float(raw_l2_cost), L2_HARD_MAX_COST_USD), 6)

    raw_l2_time = bl.get("l2_max_timeout_sec", L2_HARD_MAX_TIMEOUT_SEC)
    if not _is_finite_number(raw_l2_time) or float(raw_l2_time) <= 0.0:
        return None, f"INVALID_CONTRACT_L2_MAX_TIMEOUT_SEC:{raw_l2_time!r}"
    l2_time = round(min(float(raw_l2_time), L2_HARD_MAX_TIMEOUT_SEC), 6)

    # Required max_steps
    raw_steps = bl.get("max_steps")
    if not _is_strict_int(raw_steps) or raw_steps <= 0:
        return None, f"INVALID_CONTRACT_MAX_STEPS:{raw_steps!r}"

    # Effective timeout_sec (handles int vs float & L2 cap clamping)
    raw_timeout = bl.get("timeout_sec")
    if not _is_finite_number(raw_timeout) or float(raw_timeout) <= 0.0:
        return None, f"INVALID_CONTRACT_TIMEOUT_SEC:{raw_timeout!r}"
    eff_timeout = round(min(float(raw_timeout), l2_time, L2_HARD_MAX_TIMEOUT_SEC), 6)

    # Effective max_tokens (default to l2_tok when omitted in default TaskContract)
    if "max_tokens" in bl and bl["max_tokens"] is not None:
        raw_tok = bl["max_tokens"]
        if not _is_strict_int(raw_tok) or raw_tok <= 0:
            return None, f"INVALID_CONTRACT_MAX_TOKENS:{raw_tok!r}"
        eff_tokens = min(raw_tok, l2_tok, L2_HARD_MAX_TOKENS)
    else:
        eff_tokens = l2_tok

    # Effective max_cost_usd (default to l2_cost when omitted in default TaskContract)
    if "max_cost_usd" in bl and bl["max_cost_usd"] is not None:
        raw_cost = bl["max_cost_usd"]
        if not _is_finite_number(raw_cost) or float(raw_cost) <= 0.0:
            return None, f"INVALID_CONTRACT_MAX_COST_USD:{raw_cost!r}"
        eff_cost = round(min(float(raw_cost), l2_cost, L2_HARD_MAX_COST_USD), 6)
    else:
        eff_cost = l2_cost

    # Effective max_retries (default 3 per A04 TaskContract / A02 TaskBudgetController)
    if "max_retries" in bl and bl["max_retries"] is not None:
        raw_ret = bl["max_retries"]
        if not _is_strict_int(raw_ret) or raw_ret < 0:
            return None, f"INVALID_CONTRACT_MAX_RETRIES:{raw_ret!r}"
        eff_retries = raw_ret
    else:
        eff_retries = DEFAULT_MAX_RETRIES

    # Effective input byte cap: A04 reference cap 32_768 unless contract specifies stricter max_input_bytes / effective_hard_cap_bytes
    byte_caps = [A04_CONTEXT_REFERENCE_CAP_BYTES]
    for bkey in ("max_input_bytes", "effective_hard_cap_bytes"):
        if bkey in bl and bl[bkey] is not None:
            bval = bl[bkey]
            if not _is_strict_int(bval) or bval <= 0:
                return None, f"INVALID_CONTRACT_{bkey.upper()}:{bval!r}"
            byte_caps.append(bval)
    eff_byte_cap = min(byte_caps)

    return {
        "max_steps": raw_steps,
        "timeout_sec": eff_timeout,
        "max_tokens": eff_tokens,
        "max_cost_usd": eff_cost,
        "max_retries": eff_retries,
        "effective_input_byte_cap": eff_byte_cap,
    }, None


def _merge_stricter_effective_ceiling(
    a: dict[str, Any] | None,
    b: dict[str, Any] | None,
) -> dict[str, Any]:
    """Return element-wise minimum (stricter effective ceiling) across two normalized budget dicts."""
    out: dict[str, Any] = {}
    keys = set(a.keys() if a else ()) | set(b.keys() if b else ())
    for k in keys:
        va = a.get(k) if a else None
        vb = b.get(k) if b else None
        if va is None:
            out[k] = vb
        elif vb is None:
            out[k] = va
        else:
            out[k] = min(va, vb)
    return out


def _check_effective_budget_within_ceiling(
    ctrl_eff: dict[str, Any],
    ceiling_eff: dict[str, Any],
    *,
    code_prefix: str,
    stage: str,
) -> list[str]:
    """Verify normalized controller effective budget does NOT expand beyond trusted ceiling (narrower allowed)."""
    violations: list[str] = []
    for dim in ("max_steps", "max_tokens", "max_retries", "effective_input_byte_cap"):
        if dim in ctrl_eff and dim in ceiling_eff:
            cv = ctrl_eff[dim]
            lv = ceiling_eff[dim]
            if cv > lv:
                violations.append(f"{code_prefix}:{stage}:{dim}:ctrl={cv}>ceiling={lv}")
    for dim in ("timeout_sec", "max_cost_usd"):
        if dim in ctrl_eff and dim in ceiling_eff:
            cv = float(ctrl_eff[dim])
            lv = float(ceiling_eff[dim])
            if cv > lv + 1e-9:
                violations.append(f"{code_prefix}:{stage}:{dim}:ctrl={cv}>ceiling={lv}")
    return violations


_CUMULATIVE_INT_FIELDS: tuple[str, ...] = (
    "steps_used",
    "retrieve_evidence_steps_used",
    "retries_used",
    "failed_attempts_used",
    "tokens_used",
    "actual_settled_tokens",
    "anomalous_fallback_tokens",
)
_CUMULATIVE_FLOAT_FIELDS: tuple[str, ...] = (
    "cost_usd_used",
    "actual_settled_usd",
    "anomalous_fallback_usd",
)


def _read_controller_elapsed_sec(controller: Any) -> tuple[float | None, str | None]:
    """Read real effective elapsed_sec from A02 TaskBudgetController (IF02-R7-GPT-02 / NC-18)."""
    is_real_a02 = _is_real_a02_budget_controller(controller)
    fn = getattr(controller, "elapsed_sec", None)
    if callable(fn):
        try:
            val = fn()
        except Exception as exc:
            return None, f"ELAPSED_SEC_CALL_FAILED:{type(exc).__name__}"
        if not _is_finite_number(val) or float(val) < 0.0:
            return None, f"INVALID_ELAPSED_SEC:{val!r}"
        return round(float(val), 4), None
    if is_real_a02:
        return None, "MISSING_ELAPSED_SEC_METHOD"
    if hasattr(controller, "prior_elapsed_sec"):
        pe = getattr(controller, "prior_elapsed_sec", None)
        if not _is_finite_number(pe) or float(pe) < 0.0:
            return None, f"INVALID_PRIOR_ELAPSED_SEC:{pe!r}"
        return round(float(pe), 4), None
    return None, None


def _read_controller_pending_error_retry(controller: Any) -> tuple[bool | None, str | None]:
    """Read real pending_error_retry obligation flag from A02 TaskBudgetController (IF02-R7-GPT-01 / NC-17)."""
    is_real_a02 = _is_real_a02_budget_controller(controller)
    if is_real_a02 or hasattr(controller, "pending_error_retry"):
        val = getattr(controller, "pending_error_retry", None)
        if type(val) is not bool:
            return None, f"INVALID_PENDING_ERROR_RETRY:{val!r}"
        return val, None
    return None, None


def _read_controller_active_reservations(controller: Any) -> tuple[tuple[int, float] | None, str | None]:
    """Read active releasable reservations (reserved_tokens, reserved_usd) from A02 TaskBudgetController."""
    has_rt = hasattr(controller, "reserved_tokens")
    has_ru = hasattr(controller, "reserved_usd")
    if not (has_rt or has_ru):
        return None, None
    rt = getattr(controller, "reserved_tokens", 0)
    ru = getattr(controller, "reserved_usd", 0.0)
    if not _is_strict_int(rt) or rt < 0:
        return None, f"INVALID_RESERVED_TOKENS:{rt!r}"
    if not _is_finite_number(ru) or float(ru) < 0.0:
        return None, f"INVALID_RESERVED_USD:{ru!r}"
    return (rt, round(float(ru), 6)), None


def _read_controller_cumulative_state(controller: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Read real A02 cumulative consumption counters & validate non-monotonic releasable/transient field types (IF02-R6-GPT-01).

    Cumulative (must NOT regress/reset across segments or in-place):
      steps_used, retrieve_evidence_steps_used, retries_used, failed_attempts_used,
      tokens_used, cost_usd_used, actual_settled_tokens, actual_settled_usd,
      anomalous_fallback_tokens, anomalous_fallback_usd, prior_elapsed_sec (when carried > 0).
    Releasable / transient (type-checked ONLY; legally allowed to decrease/toggle):
      reserved_tokens, reserved_usd, pending_error_retry.
    """
    try:
        steps, ret_steps = _read_controller_counters(controller)
    except TypeError as exc:
        return None, f"INVALID_COUNTERS:{exc}"
    if ret_steps > steps:
        return None, f"RETRIEVE_STEPS_EXCEEDS_TOTAL_STEPS:{ret_steps}>{steps}"

    is_real_a02 = _is_real_a02_budget_controller(controller)
    state: dict[str, Any] = {
        "steps_used": steps,
        "retrieve_evidence_steps_used": ret_steps,
    }

    for key in (
        "retries_used",
        "failed_attempts_used",
        "tokens_used",
        "actual_settled_tokens",
        "anomalous_fallback_tokens",
    ):
        if is_real_a02 or hasattr(controller, key):
            val = getattr(controller, key, None)
            if not _is_strict_int(val) or val < 0:
                return None, f"INVALID_CUMULATIVE_{key.upper()}:{val!r}"
            state[key] = val

    for key in _CUMULATIVE_FLOAT_FIELDS:
        if is_real_a02 or hasattr(controller, key):
            val = getattr(controller, key, None)
            if not _is_finite_number(val) or float(val) < 0.0:
                return None, f"INVALID_CUMULATIVE_{key.upper()}:{val!r}"
            state[key] = round(float(val), 6)

    if is_real_a02 or hasattr(controller, "prior_elapsed_sec"):
        pe = getattr(controller, "prior_elapsed_sec", None)
        if not _is_finite_number(pe) or float(pe) < 0.0:
            return None, f"INVALID_PRIOR_ELAPSED_SEC:{pe!r}"
        state["prior_elapsed_sec"] = round(float(pe), 6)

    # Accounting consistency invariants on settled/anomalous breakdowns
    if "tokens_used" in state:
        tu = state["tokens_used"]
        if "actual_settled_tokens" in state and state["actual_settled_tokens"] > tu:
            return None, f"ACTUAL_SETTLED_TOKENS_EXCEEDS_TOTAL:{state['actual_settled_tokens']}>{tu}"
        if "anomalous_fallback_tokens" in state and state["anomalous_fallback_tokens"] > tu:
            return None, f"ANOMALOUS_FALLBACK_TOKENS_EXCEEDS_TOTAL:{state['anomalous_fallback_tokens']}>{tu}"
    if "cost_usd_used" in state:
        cu = float(state["cost_usd_used"])
        if "actual_settled_usd" in state and float(state["actual_settled_usd"]) > cu + 1e-6:
            return None, f"ACTUAL_SETTLED_USD_EXCEEDS_TOTAL:{state['actual_settled_usd']}>{cu}"
        if "anomalous_fallback_usd" in state and float(state["anomalous_fallback_usd"]) > cu + 1e-6:
            return None, f"ANOMALOUS_FALLBACK_USD_EXCEEDS_TOTAL:{state['anomalous_fallback_usd']}>{cu}"

    # Validate releasable/transient fields' types WITHOUT adding them to monotonic state
    if hasattr(controller, "reserved_tokens"):
        rt = getattr(controller, "reserved_tokens", None)
        if not _is_strict_int(rt) or rt < 0:
            return None, f"INVALID_RESERVED_TOKENS:{rt!r}"
    if hasattr(controller, "reserved_usd"):
        ru = getattr(controller, "reserved_usd", None)
        if not _is_finite_number(ru) or float(ru) < 0.0:
            return None, f"INVALID_RESERVED_USD:{ru!r}"
    if hasattr(controller, "pending_error_retry"):
        pr = getattr(controller, "pending_error_retry", None)
        if type(pr) is not bool:
            return None, f"INVALID_PENDING_ERROR_RETRY:{pr!r}"

    return state, None


def _merge_cumulative_high_water(hw: dict[str, Any], cur: dict[str, Any]) -> dict[str, Any]:
    """Advance cumulative high-water mark using element-wise max (NEVER double-counts carried state)."""
    merged = dict(hw)
    for k, v in cur.items():
        if k not in merged or merged[k] is None:
            merged[k] = v
        elif k in _CUMULATIVE_INT_FIELDS:
            merged[k] = max(int(merged[k]), int(v))
        else:
            merged[k] = round(max(float(merged[k]), float(v)), 6)
    return merged


def _check_cumulative_monotonicity(
    prev_state: dict[str, Any],
    new_state: dict[str, Any],
    *,
    stage: str,
) -> list[str]:
    """Detect any unauthorized drop/reset in cumulative budget consumption across or within segments (IF02-R6-GPT-01 / NC-16)."""
    violations: list[str] = []
    for k in _CUMULATIVE_INT_FIELDS:
        if k in prev_state and k in new_state:
            pv, nv = int(prev_state[k]), int(new_state[k])
            if nv < pv:
                violations.append(
                    f"NON_MONOTONIC_CUMULATIVE_BUDGET_CONTINUITY:{stage}:{k}:new={nv}<prev={pv}"
                )
    for k in _CUMULATIVE_FLOAT_FIELDS:
        if k in prev_state and k in new_state:
            pv, nv = float(prev_state[k]), float(new_state[k])
            if nv < pv - 1e-9:
                violations.append(
                    f"NON_MONOTONIC_CUMULATIVE_BUDGET_CONTINUITY:{stage}:{k}:new={nv}<prev={pv}"
                )
    if "prior_elapsed_sec" in prev_state and "prior_elapsed_sec" in new_state:
        pv, nv = float(prev_state["prior_elapsed_sec"]), float(new_state["prior_elapsed_sec"])
        if pv > 0.0 and nv < pv - 1e-6:
            violations.append(
                f"NON_MONOTONIC_CUMULATIVE_BUDGET_CONTINUITY:{stage}:prior_elapsed_sec:new={nv}<prev={pv}"
            )
    if (
        "steps_used" in prev_state
        and "steps_used" in new_state
        and "retrieve_evidence_steps_used" in prev_state
        and "retrieve_evidence_steps_used" in new_state
    ):
        sd = int(new_state["steps_used"]) - int(prev_state["steps_used"])
        rd = int(new_state["retrieve_evidence_steps_used"]) - int(prev_state["retrieve_evidence_steps_used"])
        if sd >= 0 and rd >= 0 and rd > sd:
            violations.append(f"RETRIEVAL_DELTA_EXCEEDS_STEPS_DELTA:{stage}:ret_delta={rd}>steps_delta={sd}")
    return violations


def _check_controller_usage_within_ceiling(
    controller: Any,
    ceiling_eff: dict[str, Any],
    *,
    code_prefix: str,
    stage: str,
) -> list[str]:
    """Verify live controller counters (including active reservations) have NOT exceeded effective budget ceilings."""
    violations: list[str] = []
    try:
        steps_used, _ = _read_controller_counters(controller)
    except TypeError as exc:
        return [f"{code_prefix}:{stage}:INVALID_COUNTERS:{exc}"]
    if "max_steps" in ceiling_eff and steps_used > ceiling_eff["max_steps"]:
        violations.append(f"{code_prefix}:{stage}:steps_used={steps_used}>max_steps={ceiling_eff['max_steps']}")
    if "max_tokens" in ceiling_eff and hasattr(controller, "tokens_used"):
        tu = getattr(controller, "tokens_used", None)
        if not _is_strict_int(tu) or tu < 0:
            violations.append(f"{code_prefix}:{stage}:INVALID_TOKENS_USED:{tu!r}")
        else:
            if tu > ceiling_eff["max_tokens"]:
                violations.append(f"{code_prefix}:{stage}:tokens_used={tu}>max_tokens={ceiling_eff['max_tokens']}")
            if hasattr(controller, "reserved_tokens"):
                rt = getattr(controller, "reserved_tokens", None)
                if not _is_strict_int(rt) or rt < 0:
                    violations.append(f"{code_prefix}:{stage}:INVALID_RESERVED_TOKENS:{rt!r}")
                elif tu + rt > ceiling_eff["max_tokens"]:
                    violations.append(
                        f"{code_prefix}:{stage}:tokens_plus_reserved={tu + rt}>max_tokens={ceiling_eff['max_tokens']}"
                    )
    if "max_cost_usd" in ceiling_eff and hasattr(controller, "cost_usd_used"):
        cu = getattr(controller, "cost_usd_used", None)
        if not _is_finite_number(cu) or float(cu) < 0.0:
            violations.append(f"{code_prefix}:{stage}:INVALID_COST_USD_USED:{cu!r}")
        else:
            if float(cu) > float(ceiling_eff["max_cost_usd"]) + 1e-9:
                violations.append(f"{code_prefix}:{stage}:cost_usd_used={cu}>max_cost_usd={ceiling_eff['max_cost_usd']}")
            if hasattr(controller, "reserved_usd"):
                ru = getattr(controller, "reserved_usd", None)
                if not _is_finite_number(ru) or float(ru) < 0.0:
                    violations.append(f"{code_prefix}:{stage}:INVALID_RESERVED_USD:{ru!r}")
                elif float(cu) + float(ru) > float(ceiling_eff["max_cost_usd"]) + 1e-6:
                    violations.append(
                        f"{code_prefix}:{stage}:cost_plus_reserved={round(float(cu) + float(ru), 6)}>max_cost_usd={ceiling_eff['max_cost_usd']}"
                    )
    if "max_retries" in ceiling_eff and hasattr(controller, "retries_used"):
        ru = getattr(controller, "retries_used", None)
        if not _is_strict_int(ru) or ru < 0:
            violations.append(f"{code_prefix}:{stage}:INVALID_RETRIES_USED:{ru!r}")
        elif ru > ceiling_eff["max_retries"]:
            violations.append(f"{code_prefix}:{stage}:retries_used={ru}>max_retries={ceiling_eff['max_retries']}")
    return violations


_RETIRED_CONTROLLER_AUTHORITY_METHODS: frozenset[str] = frozenset(
    {
        "consume_retrieve_evidence_step",
        "consume_retry_if_pending",
        "record_tool_error",
        "record_tool_success",
        "precheck_and_reserve_model_call",
        "release_reservation",
        "reconcile_model_call",
        "precheck_tool_call",
        "check_time_and_steps",
    }
)


def _snapshot_controller_authority_state(controller: Any) -> dict[str, Any]:
    """Capture immutable snapshot of all authoritative mutable state fields on a controller (IF02-R8-GPT-01 / NC-19).

    Intentionally excludes wall-clock `elapsed_sec()` because elapsed time naturally advances on idle objects;
    instead captures `started_epoch_sec` and `prior_elapsed_sec` along with all counters, retry flags, and reservations.
    """
    snap: dict[str, Any] = {}
    try:
        s_val, r_val = _read_controller_counters(controller)
        snap["steps_used"] = s_val
        snap["retrieve_evidence_steps_used"] = r_val
    except TypeError:
        pass
    cum, cum_err = _read_controller_cumulative_state(controller)
    if cum_err is None and cum is not None:
        for k, v in cum.items():
            snap[k] = v
    pend, pend_err = _read_controller_pending_error_retry(controller)
    if pend_err is None and pend is not None:
        snap["pending_error_retry"] = pend
    res, res_err = _read_controller_active_reservations(controller)
    if res_err is None and res is not None:
        snap["reserved_tokens"] = res[0]
        snap["reserved_usd"] = res[1]
    if hasattr(controller, "started_epoch_sec"):
        se = getattr(controller, "started_epoch_sec", None)
        if _is_finite_number(se):
            snap["started_epoch_sec"] = round(float(se), 6)
    if hasattr(controller, "prior_elapsed_sec"):
        pe = getattr(controller, "prior_elapsed_sec", None)
        if _is_finite_number(pe):
            snap["prior_elapsed_sec"] = round(float(pe), 6)
    return snap


def _diff_controller_authority_snapshots(
    before: dict[str, Any],
    after: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Return per-field diff between two controller authority state snapshots."""
    changed: dict[str, dict[str, Any]] = {}
    all_keys = sorted(set(before.keys()) | set(after.keys()))
    for k in all_keys:
        bval = before.get(k)
        aval = after.get(k)
        if isinstance(bval, bool) or isinstance(aval, bool):
            if bval is not aval:
                changed[k] = {"before": bval, "after": aval}
        elif isinstance(bval, int) and isinstance(aval, int):
            if bval != aval:
                changed[k] = {"before": bval, "after": aval}
        elif isinstance(bval, (int, float)) and isinstance(aval, (int, float)):
            if abs(float(bval) - float(aval)) > 1e-6:
                changed[k] = {"before": bval, "after": aval}
        elif bval != aval:
            changed[k] = {"before": bval, "after": aval}
    return changed


def _register_token_task_ownership(token: Any, task_id: str) -> str | None:
    """Bind live CooperativeCancellationToken object to task_id; return error string if already owned by a different task."""
    tid = id(token)
    with _REGISTRY_LOCK:
        prev = _TRUSTED_TOKEN_TASK_OWNERSHIP.get(tid)
        if prev is not None:
            prev_ref, prev_task = prev
            live_obj = prev_ref() if callable(prev_ref) else None
            if live_obj is token and prev_task != task_id:
                return f"CROSS_TASK_CANCEL_TOKEN_REUSE:token_owned_by={prev_task!r},current_task={task_id!r}"
        try:
            wref = weakref.ref(token)
        except TypeError:
            wref = lambda _t=token: _t  # pragma: no cover
        _TRUSTED_TOKEN_TASK_OWNERSHIP[tid] = (wref, task_id)
    return None


def _check_cancel_token_cancelled(token: Any) -> bool:
    if not _is_authorized_cancel_token(token):
        return False
    try:
        return bool(token.is_cancelled())
    except Exception:
        return False


def _read_cancel_token_reason(token: Any) -> str:
    if not _is_authorized_cancel_token(token):
        return "TASK_CANCELLED"
    try:
        val = token.reason()
        if isinstance(val, str) and val.strip():
            return val.strip()
    except Exception:
        pass
    return "TASK_CANCELLED"


class CompletedBudgetObservationSession:
    """Immutable A05-owned live handle representing one finalized in-process budget & read observation session.

    Cannot be constructed directly by external callers or reconstructed from serialized dicts.
    """

    __slots__ = (
        "_session_id",
        "_task_id",
        "_session_mode",
        "_is_test_only_probe",
        "_completed",
        "_channel_trusted",
        "_call_chain_complete",
        "_uncovered_thread_detected",
        "_blocked_reason",
        "_controller_class",
        "_initial_controller_state",
        "_final_controller_state",
        "_total_model_decisions_observed",
        "_retrieve_evidence_decisions_observed",
        "_total_consume_calls_observed",
        "_total_authorized_read_calls_observed",
        "_completed_at_monotonic",
        "_max_age_sec",
    )

    def __init__(
        self,
        *,
        _issuer_sentinel: Any,
        session_id: str,
        task_id: str,
        session_mode: str,
        is_test_only_probe: bool,
        completed: bool,
        channel_trusted: bool,
        call_chain_complete: bool,
        uncovered_thread_detected: bool,
        blocked_reason: str | None,
        controller_class: str,
        initial_controller_state: dict[str, int],
        final_controller_state: dict[str, int],
        total_model_decisions_observed: int,
        retrieve_evidence_decisions_observed: int,
        total_consume_calls_observed: int,
        total_authorized_read_calls_observed: int = 0,
        completed_at_monotonic: float,
        max_age_sec: float,
    ) -> None:
        if _issuer_sentinel is not _SESSION_ISSUER_SENTINEL:
            raise PermissionError(
                "CompletedBudgetObservationSession can only be issued by A05 "
                "IndependentBudgetControllerObserver.finalize_observations()"
            )
        self._session_id = session_id
        self._task_id = task_id
        self._session_mode = session_mode
        self._is_test_only_probe = bool(is_test_only_probe)
        self._completed = bool(completed)
        self._channel_trusted = bool(channel_trusted)
        self._call_chain_complete = bool(call_chain_complete)
        self._uncovered_thread_detected = bool(uncovered_thread_detected)
        self._blocked_reason = blocked_reason
        self._controller_class = controller_class
        self._initial_controller_state = dict(initial_controller_state)
        self._final_controller_state = dict(final_controller_state)
        self._total_model_decisions_observed = int(total_model_decisions_observed)
        self._retrieve_evidence_decisions_observed = int(retrieve_evidence_decisions_observed)
        self._total_consume_calls_observed = int(total_consume_calls_observed)
        self._total_authorized_read_calls_observed = int(total_authorized_read_calls_observed)
        self._completed_at_monotonic = float(completed_at_monotonic)
        self._max_age_sec = float(max_age_sec)

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def task_id(self) -> str:
        return self._task_id

    @property
    def session_mode(self) -> str:
        return self._session_mode

    @property
    def is_test_only_probe(self) -> bool:
        return self._is_test_only_probe

    @property
    def completed(self) -> bool:
        return self._completed

    @property
    def channel_trusted(self) -> bool:
        return self._channel_trusted

    @property
    def call_chain_complete(self) -> bool:
        return self._call_chain_complete

    @property
    def uncovered_thread_detected(self) -> bool:
        return self._uncovered_thread_detected

    @property
    def blocked_reason(self) -> str | None:
        return self._blocked_reason

    @property
    def controller_class(self) -> str:
        return self._controller_class

    @property
    def initial_controller_state(self) -> dict[str, int]:
        return dict(self._initial_controller_state)

    @property
    def final_controller_state(self) -> dict[str, int]:
        return dict(self._final_controller_state)

    @property
    def total_model_decisions_observed(self) -> int:
        return self._total_model_decisions_observed

    @property
    def retrieve_evidence_decisions_observed(self) -> int:
        return self._retrieve_evidence_decisions_observed

    @property
    def total_consume_calls_observed(self) -> int:
        return self._total_consume_calls_observed

    @property
    def total_authorized_read_calls_observed(self) -> int:
        return self._total_authorized_read_calls_observed

    @property
    def completed_at_monotonic(self) -> float:
        return self._completed_at_monotonic

    @property
    def max_age_sec(self) -> float:
        return self._max_age_sec


class _RegisteredLiveSession:
    """Private in-process registry record binding session handle to live controller & A04 reader references."""

    __slots__ = (
        "session",
        "observer",
        "task_id",
        "bound_controller",
        "segment_controllers",
        "retired_controllers",
        "retired_controller_events",
        "bound_context_manager",
        "bound_cm_contract_snapshot",
        "bound_cm_contract_sha256",
        "bound_cm_effective_budget",
        "first_observed_cm_contract_snapshot",
        "first_observed_cm_contract_sha256",
        "trusted_controller_effective_budget",
        "effective_budget_ceiling",
        "final_cumulative_state",
        "cumulative_high_water",
        "final_pending_error_retry",
        "final_elapsed_sec",
        "final_started_epoch_sec",
        "observed_reader_objects",
        "session_mode",
        "is_test_only_probe",
        "initial_controller_state",
        "final_controller_state",
        "envelope_snapshot",
        "observed_decision_ids",
        "observed_ordinary_decision_ids",
        "observed_retrieve_decision_ids",
        "observed_read_by_decision",
        "shadow_controller_invocations",
        "untracked_consume_calls",
        "shadow_reader_invocations",
        "unauthorized_reader_invocations",
        "untracked_read_calls",
        "integrity_violations",
        "channel_trusted",
        "call_chain_complete",
        "uncovered_thread_detected",
        "blocked_reason",
        "resumed_from_checkpoint",
        "completed_at_monotonic",
        "max_age_sec",
        "state",
        "reservation_token",
        "consumed_for_official_audit",
        "invalidated",
    )

    def __init__(
        self,
        *,
        session: CompletedBudgetObservationSession,
        observer: "IndependentBudgetControllerObserver",
        task_id: str,
        bound_controller: Any,
        segment_controllers: tuple[Any, ...],
        retired_controllers: tuple[dict[str, Any], ...] = (),
        retired_controller_events: tuple[dict[str, Any], ...] = (),
        bound_context_manager: Any | None,
        bound_cm_contract_snapshot: bytes | None,
        bound_cm_contract_sha256: str | None,
        bound_cm_effective_budget: dict[str, Any] | None,
        first_observed_cm_contract_snapshot: bytes | None,
        first_observed_cm_contract_sha256: str | None,
        trusted_controller_effective_budget: dict[str, Any] | None,
        effective_budget_ceiling: dict[str, Any] | None,
        final_cumulative_state: dict[str, Any] | None,
        cumulative_high_water: dict[str, Any] | None,
        final_pending_error_retry: bool | None,
        final_elapsed_sec: float | None,
        final_started_epoch_sec: float | None,
        observed_reader_objects: tuple[Any, ...],
        session_mode: str,
        is_test_only_probe: bool,
        initial_controller_state: dict[str, int],
        final_controller_state: dict[str, int],
        envelope_snapshot: dict[str, Any],
        observed_decision_ids: tuple[str, ...],
        observed_ordinary_decision_ids: tuple[str, ...],
        observed_retrieve_decision_ids: tuple[str, ...],
        observed_read_by_decision: dict[str, dict[str, Any]],
        shadow_controller_invocations: tuple[dict[str, Any], ...],
        untracked_consume_calls: tuple[dict[str, Any], ...],
        shadow_reader_invocations: tuple[dict[str, Any], ...],
        unauthorized_reader_invocations: tuple[dict[str, Any], ...],
        untracked_read_calls: tuple[dict[str, Any], ...],
        integrity_violations: tuple[str, ...],
        channel_trusted: bool,
        call_chain_complete: bool,
        uncovered_thread_detected: bool,
        blocked_reason: str | None,
        resumed_from_checkpoint: bool,
        completed_at_monotonic: float,
        max_age_sec: float,
    ) -> None:
        self.session = session
        self.observer = observer
        self.task_id = task_id
        self.bound_controller = bound_controller
        self.segment_controllers = segment_controllers
        self.retired_controllers = retired_controllers
        self.retired_controller_events = retired_controller_events
        self.bound_context_manager = bound_context_manager
        self.bound_cm_contract_snapshot = bound_cm_contract_snapshot
        self.bound_cm_contract_sha256 = bound_cm_contract_sha256
        self.bound_cm_effective_budget = dict(bound_cm_effective_budget) if bound_cm_effective_budget is not None else None
        self.first_observed_cm_contract_snapshot = first_observed_cm_contract_snapshot
        self.first_observed_cm_contract_sha256 = first_observed_cm_contract_sha256
        self.trusted_controller_effective_budget = (
            dict(trusted_controller_effective_budget) if trusted_controller_effective_budget is not None else None
        )
        self.effective_budget_ceiling = (
            dict(effective_budget_ceiling) if effective_budget_ceiling is not None else None
        )
        self.final_cumulative_state = (
            dict(final_cumulative_state) if final_cumulative_state is not None else None
        )
        self.cumulative_high_water = (
            dict(cumulative_high_water) if cumulative_high_water is not None else None
        )
        self.final_pending_error_retry = final_pending_error_retry
        self.final_elapsed_sec = final_elapsed_sec
        self.final_started_epoch_sec = final_started_epoch_sec
        self.observed_reader_objects = observed_reader_objects
        self.session_mode = session_mode
        self.is_test_only_probe = bool(is_test_only_probe)
        self.initial_controller_state = dict(initial_controller_state)
        self.final_controller_state = dict(final_controller_state)
        self.envelope_snapshot = copy.deepcopy(envelope_snapshot)
        self.observed_decision_ids = observed_decision_ids
        self.observed_ordinary_decision_ids = observed_ordinary_decision_ids
        self.observed_retrieve_decision_ids = observed_retrieve_decision_ids
        self.observed_read_by_decision = copy.deepcopy(observed_read_by_decision)
        self.shadow_controller_invocations = shadow_controller_invocations
        self.untracked_consume_calls = untracked_consume_calls
        self.shadow_reader_invocations = shadow_reader_invocations
        self.unauthorized_reader_invocations = unauthorized_reader_invocations
        self.untracked_read_calls = untracked_read_calls
        self.integrity_violations = integrity_violations
        self.channel_trusted = bool(channel_trusted)
        self.call_chain_complete = bool(call_chain_complete)
        self.uncovered_thread_detected = bool(uncovered_thread_detected)
        self.blocked_reason = blocked_reason
        self.resumed_from_checkpoint = bool(resumed_from_checkpoint)
        self.completed_at_monotonic = float(completed_at_monotonic)
        self.max_age_sec = float(max_age_sec)
        self.state = SESSION_STATE_AVAILABLE
        self.reservation_token: Any | None = None
        self.consumed_for_official_audit = False
        self.invalidated = False


_LIVE_SESSION_REGISTRY: dict[str, _RegisteredLiveSession] = {}


def _next_session_id() -> str:
    global _SESSION_SEQ
    with _REGISTRY_LOCK:
        _SESSION_SEQ += 1
        seq = _SESSION_SEQ
    return f"a05-live-obs-{seq:06d}-{uuid.uuid4().hex[:12]}"


def _resolve_session_handle(session_or_observer: Any) -> tuple[CompletedBudgetObservationSession | None, list[str]]:
    errors: list[str] = []
    if isinstance(session_or_observer, CompletedBudgetObservationSession):
        return session_or_observer, errors
    if isinstance(session_or_observer, IndependentBudgetControllerObserver):
        if session_or_observer.aborted:
            errors.append("CF07_BUDGET_OBSERVATION_SESSION_ABORTED")
        elif session_or_observer.active and not session_or_observer.finalized:
            errors.append("CF07_BUDGET_OBSERVATION_SESSION_NOT_FINALIZED")
        sess = session_or_observer.completed_session
        if sess is None and not errors:
            errors.append("CF07_BUDGET_OBSERVATION_SESSION_NOT_FINALIZED")
        return sess, errors
    errors.append("CF07_BUDGET_MISSING_LIVE_A05_OBSERVATION_SESSION")
    return None, errors


def invalidate_observation_session(session_or_observer: Any) -> bool:
    """Explicitly invalidate/expire a registered A05 live observation session."""
    sess, _ = _resolve_session_handle(session_or_observer)
    if sess is None:
        return False
    with _REGISTRY_LOCK:
        reg = _LIVE_SESSION_REGISTRY.get(sess.session_id)
        if reg is not None and reg.session is sess:
            reg.invalidated = True
            reg.state = SESSION_STATE_EXPIRED
            reg.reservation_token = None
            reg.retired_controllers = ()
            return True
    return False


def verify_live_observation_session(
    *,
    session_or_observer: Any,
    task_id: str,
    expected_controller: Any | None = None,
    expected_context_manager: Any | None = None,
    envelope: dict[str, Any] | None = None,
    require_production_lifecycle: bool = True,
    consume_session: bool = True,
    atomic_two_phase: bool = False,
    now_monotonic: float | None = None,
) -> dict[str, Any]:
    """Verify an A05-owned live completed observation session against task, controller/reader identity, & freshness.

    R3-GPT-02 Atomic Consumption Rules:
      - NEVER accepts plain dicts, strings, or self-declared tokens.
      - When `consume_session=False`: diagnostic/precheck mode ONLY; NEVER reserves/consumes the session,
        and `official_consumption_granted` is ALWAYS `False` (callers MUST NOT grant `OFFICIAL_LIVE`).
      - When `consume_session=True`: atomically transitions `AVAILABLE` -> `IN_FLIGHT_OFFICIAL_AUDIT` (if
        `atomic_two_phase=True`, requiring `commit_live_observation_session_consumption(...)` to finish)
        or directly `CONSUMED_OFFICIAL_PASS`/`CONSUMED_FAILED_ATTEMPT` under `_REGISTRY_LOCK`.
        Concurrent duplicate official attempts receive `CF07_BUDGET_OBSERVATION_SESSION_CONCURRENT_USE`.
    """
    errors: list[str] = []
    blocked = False
    blocked_reason: str | None = None
    reservation_token: Any | None = None
    meta: dict[str, Any] = {
        "session_present": session_or_observer is not None,
        "session_registered": False,
        "session_id": None,
        "session_mode": None,
        "session_state": None,
        "is_test_only_probe": None,
        "controller_identity_verified": False,
        "controller_counters_post_finalize_matched": False,
        "reader_identity_verified": True,
        "channel_trusted": False,
        "call_chain_complete": False,
        "uncovered_thread_detected": False,
        "blocked": False,
        "blocked_reason": None,
        "consumed_now": False,
        "official_consumption_granted": False,
        "diagnostic_non_consuming_only": not bool(consume_session),
        "reservation_token": None,
        "threat_model_scope": IN_PROCESS_OBSERVER_THREAT_MODEL,
        "observed_decision_ids": [],
        "observed_ordinary_decision_ids": [],
        "observed_retrieve_decision_ids": [],
        "observed_read_by_decision": {},
        "resumed_from_checkpoint": False,
        "authoritative_envelope": None,
    }

    sess, resolve_errs = _resolve_session_handle(session_or_observer)
    errors.extend(resolve_errs)
    if sess is None or errors:
        return {"valid": False, "errors": errors, "blocked": blocked, "meta": meta}

    now = time.monotonic() if now_monotonic is None else float(now_monotonic)
    with _REGISTRY_LOCK:
        reg = _LIVE_SESSION_REGISTRY.get(sess.session_id)
        if reg is None or reg.session is not sess:
            errors.append("CF07_BUDGET_UNREGISTERED_OR_FORGED_OBSERVATION_SESSION")
            return {"valid": False, "errors": errors, "blocked": blocked, "meta": meta}

        meta["session_registered"] = True
        meta["session_id"] = reg.session.session_id
        meta["session_mode"] = reg.session_mode
        meta["session_state"] = reg.state
        meta["is_test_only_probe"] = reg.is_test_only_probe
        meta["channel_trusted"] = reg.channel_trusted
        meta["call_chain_complete"] = reg.call_chain_complete
        meta["uncovered_thread_detected"] = reg.uncovered_thread_detected
        meta["blocked_reason"] = reg.blocked_reason
        meta["observed_decision_ids"] = list(reg.observed_decision_ids)
        meta["observed_ordinary_decision_ids"] = list(reg.observed_ordinary_decision_ids)
        meta["observed_retrieve_decision_ids"] = list(reg.observed_retrieve_decision_ids)
        meta["observed_read_by_decision"] = copy.deepcopy(reg.observed_read_by_decision)
        meta["resumed_from_checkpoint"] = reg.resumed_from_checkpoint
        meta["authoritative_envelope"] = copy.deepcopy(reg.envelope_snapshot)

        # 1. Freshness, concurrency, and single-use checks under exclusive lock
        expired_now = False
        if reg.invalidated or reg.state == SESSION_STATE_EXPIRED:
            expired_now = True
            errors.append(f"CF07_BUDGET_OBSERVATION_SESSION_EXPIRED:invalidated:{reg.session.session_id}")
        elif (now - reg.completed_at_monotonic) > reg.max_age_sec or (now < reg.completed_at_monotonic - 1e-6):
            expired_now = True
            reg.invalidated = True
            reg.state = SESSION_STATE_EXPIRED
            reg.reservation_token = None
            errors.append(
                f"CF07_BUDGET_OBSERVATION_SESSION_EXPIRED:age={round(now - reg.completed_at_monotonic, 4)}s>max={reg.max_age_sec}s"
            )

        already_in_flight = reg.state == SESSION_STATE_IN_FLIGHT
        already_consumed = reg.consumed_for_official_audit or reg.state in (
            SESSION_STATE_CONSUMED_PASS,
            SESSION_STATE_CONSUMED_FAIL,
        )
        if already_in_flight:
            errors.append(f"CF07_BUDGET_OBSERVATION_SESSION_CONCURRENT_USE:{reg.session.session_id}")
        elif already_consumed:
            errors.append(f"CF07_BUDGET_OBSERVATION_SESSION_REUSED:{reg.session.session_id}")

        # 2. Task identity
        if reg.task_id != task_id:
            errors.append(
                f"CF07_BUDGET_OBSERVATION_SESSION_TASK_MISMATCH:session_task={reg.task_id!r},expected={task_id!r}"
            )

        # 3. Production lifecycle & non-TEST_ONLY requirement
        if require_production_lifecycle:
            if reg.is_test_only_probe:
                errors.append("CF07_BUDGET_TEST_ONLY_OBSERVER_REJECTED_FOR_OFFICIAL_LIVE")
            if reg.session_mode != SESSION_MODE_PRODUCTION_LIFECYCLE:
                errors.append(
                    f"CF07_BUDGET_DIRECT_OBSERVE_NOT_PRODUCTION_LIFECYCLE:mode={reg.session_mode}"
                )

        # 4. Actual bound controller Python object identity (`is`) & post-finalize immutability
        if expected_controller is None:
            if require_production_lifecycle:
                errors.append("CF07_BUDGET_MISSING_EXPECTED_CONTROLLER_OBJECT")
        else:
            if expected_controller is not reg.bound_controller:
                for ret_rec in reg.retired_controllers:
                    if expected_controller is ret_rec.get("controller"):
                        errors.append(
                            f"CF07_BUDGET_EXPECTED_CONTROLLER_IS_RETIRED:seg={ret_rec.get('segment_index')}"
                        )
                        break
                errors.append(
                    f"CF07_BUDGET_CONTROLLER_OBJECT_IDENTITY_MISMATCH:"
                    f"expected_type={type(expected_controller).__name__},bound_type={type(reg.bound_controller).__name__}"
                )
            else:
                meta["controller_identity_verified"] = True
                try:
                    live_s, live_r = _read_controller_counters(expected_controller)
                except TypeError as exc:
                    errors.append(f"CF07_BUDGET_EXPECTED_CONTROLLER_INVALID_COUNTERS:{exc}")
                else:
                    exp_s = reg.final_controller_state["steps_used"]
                    exp_r = reg.final_controller_state["retrieve_evidence_steps_used"]
                    if live_s != exp_s or live_r != exp_r:
                        errors.append(
                            f"CF07_BUDGET_POST_FINALIZE_CONTROLLER_MUTATION:"
                            f"live=({live_s},{live_r})!=finalized=({exp_s},{exp_r})"
                        )
                    else:
                        meta["controller_counters_post_finalize_matched"] = True
                # IF02-R5-GPT-01 (NC-14): Re-verify live controller effective budget & usage against sealed ceiling
                if reg.effective_budget_ceiling is not None:
                    live_eff, eff_err = _extract_controller_effective_budget(expected_controller)
                    if eff_err is not None or live_eff is None:
                        errors.append(f"CF07_BUDGET_POST_FINALIZE_CONTROLLER_INVALID_BUDGET:{eff_err}")
                    else:
                        for v in _check_effective_budget_within_ceiling(
                            live_eff,
                            reg.effective_budget_ceiling,
                            code_prefix="CF07_BUDGET_POST_FINALIZE_CONTROLLER_CONTRACT_DRIFT",
                            stage="verify_live_session",
                        ):
                            errors.append(v)
                    for v in _check_controller_usage_within_ceiling(
                        expected_controller,
                        reg.effective_budget_ceiling,
                        code_prefix="CF07_BUDGET_POST_FINALIZE_USAGE_EXCEEDS_CAP",
                        stage="verify_live_session",
                    ):
                        errors.append(v)
                # IF02-R6-GPT-01 (NC-16): Re-verify full cumulative state immutability & high-water continuity post-finalize
                if reg.final_cumulative_state is not None:
                    live_cum, cum_err = _read_controller_cumulative_state(expected_controller)
                    if cum_err is not None or live_cum is None:
                        errors.append(f"CF07_BUDGET_POST_FINALIZE_INVALID_CUMULATIVE_STATE:{cum_err}")
                    else:
                        if reg.cumulative_high_water is not None:
                            for v in _check_cumulative_monotonicity(
                                reg.cumulative_high_water,
                                live_cum,
                                stage="verify_live_session",
                            ):
                                errors.append(f"CF07_BUDGET_POST_FINALIZE_{v}")
                        for ck, cval in reg.final_cumulative_state.items():
                            if ck not in live_cum:
                                continue
                            if ck in _CUMULATIVE_INT_FIELDS:
                                if int(live_cum[ck]) != int(cval):
                                    errors.append(
                                        f"CF07_BUDGET_POST_FINALIZE_CUMULATIVE_MUTATION:{ck}:live={live_cum[ck]}!=finalized={cval}"
                                    )
                            else:
                                if abs(float(live_cum[ck]) - float(cval)) > 1e-6:
                                    errors.append(
                                        f"CF07_BUDGET_POST_FINALIZE_CUMULATIVE_MUTATION:{ck}:live={live_cum[ck]}!=finalized={cval}"
                                    )
                # IF02-R7-GPT-01 (NC-17) & IF02-R7-GPT-02 (NC-18): Re-verify pending obligation & elapsed-time continuity post-finalize
                if reg.final_pending_error_retry is not None:
                    live_pend, pend_err = _read_controller_pending_error_retry(expected_controller)
                    if pend_err is not None:
                        errors.append(f"CF07_BUDGET_POST_FINALIZE_INVALID_PENDING_RETRY:{pend_err}")
                    elif live_pend is not reg.final_pending_error_retry:
                        errors.append(
                            f"CF07_BUDGET_POST_FINALIZE_PENDING_RETRY_MUTATION:"
                            f"live={live_pend}!=finalized={reg.final_pending_error_retry}"
                        )
                if reg.final_elapsed_sec is not None:
                    live_el, el_err = _read_controller_elapsed_sec(expected_controller)
                    if el_err is not None or live_el is None:
                        errors.append(f"CF07_BUDGET_POST_FINALIZE_INVALID_ELAPSED_SEC:{el_err}")
                    elif live_el < reg.final_elapsed_sec - ELAPSED_TIME_CONTINUITY_TOLERANCE_SEC:
                        errors.append(
                            f"CF07_BUDGET_POST_FINALIZE_ELAPSED_TIME_RESET:"
                            f"live={live_el}<finalized={reg.final_elapsed_sec}"
                        )
                if reg.final_started_epoch_sec is not None and hasattr(expected_controller, "started_epoch_sec"):
                    live_se = getattr(expected_controller, "started_epoch_sec", None)
                    if not _is_finite_number(live_se) or float(live_se) <= 0.0:
                        errors.append(f"CF07_BUDGET_POST_FINALIZE_INVALID_STARTED_EPOCH:{live_se!r}")
                    elif float(live_se) > reg.final_started_epoch_sec + 1e-3:
                        errors.append(
                            f"CF07_BUDGET_POST_FINALIZE_STARTED_EPOCH_ADVANCED:"
                            f"live={live_se}>finalized={reg.final_started_epoch_sec}"
                        )

        # 5. Actual A04 reader object identity (`is`) & immutable TaskContract snapshot integrity (IF02-R5-GPT-02 / NC-15)
        if reg.bound_context_manager is not None and reg.bound_cm_contract_snapshot is not None:
            live_bound_snap = _snapshot_task_contract(reg.bound_context_manager)
            if live_bound_snap is None or live_bound_snap[0] != reg.bound_cm_contract_snapshot:
                meta["reader_identity_verified"] = False
                errors.append(
                    f"CF07_BUDGET_POST_FINALIZE_CM_CONTRACT_DRIFT:"
                    f"expected_sha256={reg.bound_cm_contract_sha256},"
                    f"got_sha256={live_bound_snap[1] if live_bound_snap else 'INVALID'}"
                )

        if expected_context_manager is not None:
            if not _is_authorized_a04_context_manager(expected_context_manager):
                meta["reader_identity_verified"] = False
                errors.append(
                    f"CF07_BUDGET_UNAUTHORIZED_EXPECTED_READER_CLASS:"
                    f"{type(expected_context_manager).__module__}.{type(expected_context_manager).__name__}"
                )
            elif reg.bound_context_manager is not None and expected_context_manager is not reg.bound_context_manager:
                meta["reader_identity_verified"] = False
                errors.append("CF07_BUDGET_READER_OBJECT_IDENTITY_MISMATCH:bound_context_manager")
            elif reg.observed_reader_objects and (
                (not reg.resumed_from_checkpoint and any(r is not expected_context_manager for r in reg.observed_reader_objects))
                or (reg.resumed_from_checkpoint and reg.observed_reader_objects[-1] is not expected_context_manager)
            ):
                meta["reader_identity_verified"] = False
                errors.append("CF07_BUDGET_READER_OBJECT_IDENTITY_MISMATCH:observed_read_object")
            else:
                exp_cm_snap = _snapshot_task_contract(expected_context_manager)
                exp_cm_tid = getattr(getattr(expected_context_manager, "task_contract", None), "task_id", None)
                if exp_cm_snap is None:
                    meta["reader_identity_verified"] = False
                    errors.append("CF07_BUDGET_EXPECTED_CM_MISSING_TASK_CONTRACT_SNAPSHOT")
                elif exp_cm_tid != reg.task_id:
                    meta["reader_identity_verified"] = False
                    errors.append(
                        f"CF07_BUDGET_EXPECTED_CM_TASK_ID_MISMATCH:cm_task={exp_cm_tid!r},expected={reg.task_id!r}"
                    )
                elif reg.bound_cm_contract_snapshot is not None and exp_cm_snap[0] != reg.bound_cm_contract_snapshot:
                    meta["reader_identity_verified"] = False
                    errors.append(
                        f"CF07_BUDGET_EXPECTED_CM_CONTRACT_DRIFT:"
                        f"expected_sha256={reg.bound_cm_contract_sha256},got_sha256={exp_cm_snap[1]}"
                    )
                elif (
                    reg.bound_cm_contract_snapshot is None
                    and reg.first_observed_cm_contract_snapshot is not None
                    and exp_cm_snap[0] != reg.first_observed_cm_contract_snapshot
                ):
                    meta["reader_identity_verified"] = False
                    errors.append(
                        f"CF07_BUDGET_EXPECTED_CM_CONTRACT_DRIFT_VS_FIRST_READ:"
                        f"expected_sha256={reg.first_observed_cm_contract_sha256},got_sha256={exp_cm_snap[1]}"
                    )
                else:
                    # Prevent expected_context_manager from retroactively ratifying an inconsistent/drifted budget contract
                    exp_cm_eff, exp_cm_err = _extract_contract_effective_budget(expected_context_manager)
                    if exp_cm_err is not None or exp_cm_eff is None:
                        meta["reader_identity_verified"] = False
                        errors.append(f"CF07_BUDGET_EXPECTED_CM_INVALID_BUDGET_LIMITS:{exp_cm_err}")
                    else:
                        if reg.trusted_controller_effective_budget is not None:
                            for v in _check_effective_budget_within_ceiling(
                                reg.trusted_controller_effective_budget,
                                exp_cm_eff,
                                code_prefix="CF07_BUDGET_CONTROLLER_EXCEEDS_EXPECTED_CM_CONTRACT",
                                stage="verify_live_session",
                            ):
                                errors.append(v)
                        for idx, seg_ctrl in enumerate(reg.segment_controllers):
                            sc_eff, sc_err = _extract_controller_effective_budget(seg_ctrl)
                            if sc_err is not None or sc_eff is None:
                                errors.append(f"CF07_BUDGET_SEGMENT_CONTROLLER_INVALID_BUDGET:seg={idx}:{sc_err}")
                            else:
                                for v in _check_effective_budget_within_ceiling(
                                    sc_eff,
                                    exp_cm_eff,
                                    code_prefix="CF07_BUDGET_CONTROLLER_EXCEEDS_EXPECTED_CM_CONTRACT",
                                    stage=f"segment_{idx}",
                                ):
                                    errors.append(v)
                            for v in _check_controller_usage_within_ceiling(
                                seg_ctrl,
                                exp_cm_eff,
                                code_prefix="CF07_BUDGET_USAGE_EXCEEDS_EXPECTED_CM_CONTRACT",
                                stage=f"segment_{idx}",
                            ):
                                errors.append(v)

        # 6. Observer boundary, thread, shadow controller/reader, & read integrity checks
        if reg.uncovered_thread_detected or not reg.call_chain_complete or reg.blocked_reason is not None:
            blocked = True
            blocked_reason = reg.blocked_reason or "UNCOVERED_THREAD_OR_INCOMPLETE_CALL_CHAIN"
            meta["blocked"] = True
            meta["blocked_reason"] = blocked_reason
            errors.append(f"CF07_BUDGET_OBSERVER_BLOCKED_UNCOVERED_THREAD_OR_CALL_CHAIN:{blocked_reason}")

        if not reg.channel_trusted:
            errors.append("CF07_BUDGET_SHADOW_OR_UNTRUSTED_CONTROLLER_CHANNEL")
        if reg.shadow_controller_invocations:
            errors.append(f"CF07_BUDGET_SHADOW_CONTROLLER_INVOKED:count={len(reg.shadow_controller_invocations)}")
        if reg.retired_controller_events:
            errors.append(
                f"CF07_BUDGET_RETIRED_CONTROLLER_AUTHORITY_VIOLATION:count={len(reg.retired_controller_events)}"
            )
        for ret_rec in reg.retired_controllers:
            ret_ctrl = ret_rec.get("controller")
            ret_snap = ret_rec.get("snapshot")
            fin_snap = ret_rec.get("finalize_snapshot")
            ret_seg = ret_rec.get("segment_index")
            if ret_ctrl is not None and isinstance(ret_snap, dict):
                live_ret_snap = _snapshot_controller_authority_state(ret_ctrl)
                if isinstance(fin_snap, dict):
                    post_fin_diff = _diff_controller_authority_snapshots(fin_snap, live_ret_snap)
                    if post_fin_diff:
                        changed_cols = ",".join(sorted(post_fin_diff.keys()))
                        errors.append(
                            f"CF07_BUDGET_RETIRED_CONTROLLER_POST_FINALIZE_MUTATION:verify_live_session:seg={ret_seg}:{changed_cols}"
                        )
                        continue
                ret_diff = _diff_controller_authority_snapshots(ret_snap, live_ret_snap)
                if ret_diff:
                    changed_cols = ",".join(sorted(ret_diff.keys()))
                    errors.append(
                        f"CF07_BUDGET_RETIRED_CONTROLLER_POST_RETIREMENT_MUTATION:verify_live_session:seg={ret_seg}:{changed_cols}"
                    )
        if reg.untracked_consume_calls:
            errors.append(f"CF07_BUDGET_UNTRACKED_HIDDEN_CONSUME_CALLS:count={len(reg.untracked_consume_calls)}")
        if reg.shadow_reader_invocations:
            meta["reader_identity_verified"] = False
            errors.append(f"CF07_BUDGET_SHADOW_OR_WRONG_READER_OBJECT:count={len(reg.shadow_reader_invocations)}")
        if reg.unauthorized_reader_invocations:
            meta["reader_identity_verified"] = False
            errors.append(
                f"CF07_BUDGET_UNAUTHORIZED_READER_INVOKED:count={len(reg.unauthorized_reader_invocations)}"
            )
        if reg.untracked_read_calls:
            errors.append(f"CF07_BUDGET_UNTRACKED_HIDDEN_READ_CALLS:count={len(reg.untracked_read_calls)}")
        for viol in reg.integrity_violations:
            errors.append(f"CF07_BUDGET_SESSION_INTEGRITY_VIOLATION:{viol}")

        # 7. Envelope tampering check against sealed authoritative session snapshot
        if envelope is not None:
            if not isinstance(envelope, dict):
                errors.append("CF07_BUDGET_ENVELOPE_TAMPERED_VS_LIVE_SESSION:non_dict")
            else:
                auth = reg.envelope_snapshot
                for key in (
                    "task_id",
                    "initial_controller_state",
                    "final_controller_state",
                    "observations",
                    "total_consume_calls_observed",
                    "total_authorized_read_calls_observed",
                    "total_model_decisions_observed",
                    "retrieve_evidence_decisions_observed",
                    "channel_trusted",
                    "call_chain_complete",
                    "is_test_only_probe",
                    "retired_controllers_count",
                    "retired_controller_events",
                ):
                    if key in auth and envelope.get(key) != auth.get(key):
                        errors.append(f"CF07_BUDGET_ENVELOPE_TAMPERED_VS_LIVE_SESSION:field={key}")

        # 8. Atomic state transition under _REGISTRY_LOCK (R3-GPT-02)
        if consume_session and not expired_now and not already_in_flight and not already_consumed:
            if atomic_two_phase:
                if len(errors) == 0:
                    # Atomically claim exclusive IN_FLIGHT_OFFICIAL_AUDIT reservation before releasing lock!
                    reservation_token = object()
                    reg.state = SESSION_STATE_IN_FLIGHT
                    reg.reservation_token = reservation_token
                    meta["reservation_token"] = reservation_token
                    meta["session_state"] = reg.state
                else:
                    # Official consumption attempt failed pre-checks -> consume as failed attempt (safe failure lifecycle)
                    reg.state = SESSION_STATE_CONSUMED_FAIL
                    reg.consumed_for_official_audit = True
                    reg.reservation_token = None
                    meta["consumed_now"] = True
                    meta["session_state"] = reg.state
            else:
                if len(errors) == 0:
                    reg.state = SESSION_STATE_CONSUMED_PASS
                    reg.consumed_for_official_audit = True
                    meta["consumed_now"] = True
                    meta["official_consumption_granted"] = True
                else:
                    reg.state = SESSION_STATE_CONSUMED_FAIL
                    reg.consumed_for_official_audit = True
                    meta["consumed_now"] = True
                    meta["official_consumption_granted"] = False
                meta["session_state"] = reg.state
        elif not consume_session:
            # Non-consuming diagnostic mode NEVER consumes and NEVER grants official consumption!
            meta["consumed_now"] = False
            meta["official_consumption_granted"] = False
            meta["session_state"] = reg.state

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "blocked": blocked,
        "meta": meta,
    }


def commit_live_observation_session_consumption(
    *,
    session_or_observer: Any,
    reservation_token: Any,
    audit_succeeded: bool,
    expected_controller: Any | None = None,
    expected_context_manager: Any | None = None,
    now_monotonic: float | None = None,
) -> dict[str, Any]:
    """Phase 2 atomic commit/abort of an exclusive IN_FLIGHT_OFFICIAL_AUDIT reservation (R3-GPT-02).

    Called inside a `finally:` block by `audit_non_m_reg_context_events` so the session NEVER leaks
    in `IN_FLIGHT_OFFICIAL_AUDIT` state even on exception, and `official_consumption_granted=True`
    is returned ONLY if the reservation is still valid, unexpired, unmutated, and `audit_succeeded=True`.
    """
    errors: list[str] = []
    sess, resolve_errs = _resolve_session_handle(session_or_observer)
    if sess is None or resolve_errs or reservation_token is None:
        return {"official_consumption_granted": False, "consumed_now": False, "errors": resolve_errs}

    now = time.monotonic() if now_monotonic is None else float(now_monotonic)
    with _REGISTRY_LOCK:
        reg = _LIVE_SESSION_REGISTRY.get(sess.session_id)
        if reg is None or reg.session is not sess:
            return {
                "official_consumption_granted": False,
                "consumed_now": False,
                "errors": ["CF07_BUDGET_UNREGISTERED_OR_FORGED_OBSERVATION_SESSION"],
            }
        if reg.state != SESSION_STATE_IN_FLIGHT or reg.reservation_token is not reservation_token:
            return {
                "official_consumption_granted": False,
                "consumed_now": False,
                "errors": [f"CF07_BUDGET_OBSERVATION_SESSION_RESERVATION_LOST:{reg.session.session_id}"],
            }

        # Re-check freshness & live controller immutability atomically at commit time
        if reg.invalidated or (now - reg.completed_at_monotonic) > reg.max_age_sec or (
            now < reg.completed_at_monotonic - 1e-6
        ):
            reg.invalidated = True
            reg.state = SESSION_STATE_EXPIRED
            reg.reservation_token = None
            reg.consumed_for_official_audit = True
            errors.append(f"CF07_BUDGET_OBSERVATION_SESSION_EXPIRED:commit_time:{reg.session.session_id}")
            return {"official_consumption_granted": False, "consumed_now": True, "errors": errors}

        if expected_controller is not None:
            if expected_controller is not reg.bound_controller:
                for ret_rec in reg.retired_controllers:
                    if expected_controller is ret_rec.get("controller"):
                        errors.append(
                            f"CF07_BUDGET_EXPECTED_CONTROLLER_IS_RETIRED:commit_time:seg={ret_rec.get('segment_index')}"
                        )
                        break
                errors.append("CF07_BUDGET_CONTROLLER_OBJECT_IDENTITY_MISMATCH:commit_time")
            else:
                try:
                    live_s, live_r = _read_controller_counters(expected_controller)
                except TypeError as exc:
                    errors.append(f"CF07_BUDGET_EXPECTED_CONTROLLER_INVALID_COUNTERS:{exc}")
                else:
                    exp_s = reg.final_controller_state["steps_used"]
                    exp_r = reg.final_controller_state["retrieve_evidence_steps_used"]
                    if live_s != exp_s or live_r != exp_r:
                        errors.append(
                            f"CF07_BUDGET_POST_FINALIZE_CONTROLLER_MUTATION:commit_time:"
                            f"live=({live_s},{live_r})!=finalized=({exp_s},{exp_r})"
                        )
                if reg.effective_budget_ceiling is not None:
                    live_eff, eff_err = _extract_controller_effective_budget(expected_controller)
                    if eff_err is not None or live_eff is None:
                        errors.append(f"CF07_BUDGET_POST_FINALIZE_CONTROLLER_INVALID_BUDGET:commit_time:{eff_err}")
                    else:
                        for v in _check_effective_budget_within_ceiling(
                            live_eff,
                            reg.effective_budget_ceiling,
                            code_prefix="CF07_BUDGET_POST_FINALIZE_CONTROLLER_CONTRACT_DRIFT",
                            stage="commit_time",
                        ):
                            errors.append(v)
                    for v in _check_controller_usage_within_ceiling(
                        expected_controller,
                        reg.effective_budget_ceiling,
                        code_prefix="CF07_BUDGET_POST_FINALIZE_USAGE_EXCEEDS_CAP",
                        stage="commit_time",
                    ):
                        errors.append(v)
                if reg.final_cumulative_state is not None:
                    live_cum, cum_err = _read_controller_cumulative_state(expected_controller)
                    if cum_err is not None or live_cum is None:
                        errors.append(f"CF07_BUDGET_POST_FINALIZE_INVALID_CUMULATIVE_STATE:commit_time:{cum_err}")
                    else:
                        if reg.cumulative_high_water is not None:
                            for v in _check_cumulative_monotonicity(
                                reg.cumulative_high_water,
                                live_cum,
                                stage="commit_time",
                            ):
                                errors.append(f"CF07_BUDGET_POST_FINALIZE_{v}")
                        for ck, cval in reg.final_cumulative_state.items():
                            if ck not in live_cum:
                                continue
                            if ck in _CUMULATIVE_INT_FIELDS:
                                if int(live_cum[ck]) != int(cval):
                                    errors.append(
                                        f"CF07_BUDGET_POST_FINALIZE_CUMULATIVE_MUTATION:commit_time:{ck}:live={live_cum[ck]}!=finalized={cval}"
                                    )
                            else:
                                if abs(float(live_cum[ck]) - float(cval)) > 1e-6:
                                    errors.append(
                                        f"CF07_BUDGET_POST_FINALIZE_CUMULATIVE_MUTATION:commit_time:{ck}:live={live_cum[ck]}!=finalized={cval}"
                                    )
                if reg.final_pending_error_retry is not None:
                    live_pend, pend_err = _read_controller_pending_error_retry(expected_controller)
                    if pend_err is not None:
                        errors.append(f"CF07_BUDGET_POST_FINALIZE_INVALID_PENDING_RETRY:commit_time:{pend_err}")
                    elif live_pend is not reg.final_pending_error_retry:
                        errors.append(
                            f"CF07_BUDGET_POST_FINALIZE_PENDING_RETRY_MUTATION:commit_time:"
                            f"live={live_pend}!=finalized={reg.final_pending_error_retry}"
                        )
                if reg.final_elapsed_sec is not None:
                    live_el, el_err = _read_controller_elapsed_sec(expected_controller)
                    if el_err is not None or live_el is None:
                        errors.append(f"CF07_BUDGET_POST_FINALIZE_INVALID_ELAPSED_SEC:commit_time:{el_err}")
                    elif live_el < reg.final_elapsed_sec - ELAPSED_TIME_CONTINUITY_TOLERANCE_SEC:
                        errors.append(
                            f"CF07_BUDGET_POST_FINALIZE_ELAPSED_TIME_RESET:commit_time:"
                            f"live={live_el}<finalized={reg.final_elapsed_sec}"
                        )
                if reg.final_started_epoch_sec is not None and hasattr(expected_controller, "started_epoch_sec"):
                    live_se = getattr(expected_controller, "started_epoch_sec", None)
                    if not _is_finite_number(live_se) or float(live_se) <= 0.0:
                        errors.append(f"CF07_BUDGET_POST_FINALIZE_INVALID_STARTED_EPOCH:commit_time:{live_se!r}")
                    elif float(live_se) > reg.final_started_epoch_sec + 1e-3:
                        errors.append(
                            f"CF07_BUDGET_POST_FINALIZE_STARTED_EPOCH_ADVANCED:commit_time:"
                            f"live={live_se}>finalized={reg.final_started_epoch_sec}"
                        )

        for ret_rec in reg.retired_controllers:
            ret_ctrl = ret_rec.get("controller")
            ret_snap = ret_rec.get("snapshot")
            fin_snap = ret_rec.get("finalize_snapshot")
            ret_seg = ret_rec.get("segment_index")
            if ret_ctrl is not None and isinstance(ret_snap, dict):
                live_ret_snap = _snapshot_controller_authority_state(ret_ctrl)
                if isinstance(fin_snap, dict):
                    post_fin_diff = _diff_controller_authority_snapshots(fin_snap, live_ret_snap)
                    if post_fin_diff:
                        changed_cols = ",".join(sorted(post_fin_diff.keys()))
                        errors.append(
                            f"CF07_BUDGET_RETIRED_CONTROLLER_POST_FINALIZE_MUTATION:commit_time:seg={ret_seg}:{changed_cols}"
                        )
                        continue
                ret_diff = _diff_controller_authority_snapshots(ret_snap, live_ret_snap)
                if ret_diff:
                    changed_cols = ",".join(sorted(ret_diff.keys()))
                    errors.append(
                        f"CF07_BUDGET_RETIRED_CONTROLLER_POST_RETIREMENT_MUTATION:commit_time:seg={ret_seg}:{changed_cols}"
                    )

        if reg.bound_context_manager is not None and reg.bound_cm_contract_snapshot is not None:
            live_bound_snap = _snapshot_task_contract(reg.bound_context_manager)
            if live_bound_snap is None or live_bound_snap[0] != reg.bound_cm_contract_snapshot:
                errors.append(
                    f"CF07_BUDGET_POST_FINALIZE_CM_CONTRACT_DRIFT:commit_time:"
                    f"expected_sha256={reg.bound_cm_contract_sha256},"
                    f"got_sha256={live_bound_snap[1] if live_bound_snap else 'INVALID'}"
                )
        if expected_context_manager is not None:
            if reg.bound_context_manager is not None and expected_context_manager is not reg.bound_context_manager:
                errors.append("CF07_BUDGET_READER_OBJECT_IDENTITY_MISMATCH:commit_time")
            elif reg.bound_cm_contract_snapshot is not None:
                exp_snap = _snapshot_task_contract(expected_context_manager)
                if exp_snap is None or exp_snap[0] != reg.bound_cm_contract_snapshot:
                    errors.append(
                        f"CF07_BUDGET_EXPECTED_CM_CONTRACT_DRIFT:commit_time:"
                        f"expected_sha256={reg.bound_cm_contract_sha256},"
                        f"got_sha256={exp_snap[1] if exp_snap else 'INVALID'}"
                    )
            elif reg.first_observed_cm_contract_snapshot is not None:
                exp_snap = _snapshot_task_contract(expected_context_manager)
                if exp_snap is None or exp_snap[0] != reg.first_observed_cm_contract_snapshot:
                    errors.append(
                        f"CF07_BUDGET_EXPECTED_CM_CONTRACT_DRIFT_VS_FIRST_READ:commit_time:"
                        f"expected_sha256={reg.first_observed_cm_contract_sha256},"
                        f"got_sha256={exp_snap[1] if exp_snap else 'INVALID'}"
                    )

        reg.reservation_token = None
        reg.consumed_for_official_audit = True
        if audit_succeeded and len(errors) == 0:
            reg.state = SESSION_STATE_CONSUMED_PASS
            return {
                "official_consumption_granted": True,
                "consumed_now": True,
                "session_state": reg.state,
                "errors": [],
            }
        reg.state = SESSION_STATE_CONSUMED_FAIL
        return {
            "official_consumption_granted": False,
            "consumed_now": True,
            "session_state": reg.state,
            "errors": errors,
        }


class IndependentBudgetControllerObserver:
    """Production A05 independent A02 budget & A04 read observer implementing A01's 4-method ABI.

    Preserves exact A01 IndependentBudgetObserverProtocol ABI verbatim:
      - attach_controller(*, task_id: str, controller: Any, resumed: bool = False) -> None
      - on_model_decision(*, task_id: str, decision_id: str, action: str, evidence_id: str | None = None, operation: str | None = None) -> None
      - on_retrieve_evidence_finished(*, task_id: str, decision_id: str, read_succeeded: bool, cancelled: bool = False, diagnostic_code: str | None = None) -> None
      - finalize_observations(*, task_id: str) -> dict[str, Any]
    """

    def __init__(
        self,
        *,
        task_id: str | None = None,
        controller: Any | None = None,
        context_manager: Any | None = None,
        cancel_token: Any = _TOKEN_OMITTED,
        is_test_only_probe: bool = False,
        session_max_age_sec: float = 300.0,
    ) -> None:
        if (task_id is None) != (controller is None):
            raise ValueError(
                "Provide EITHER neither task_id/controller (for attach_controller lifecycle) "
                "OR both task_id and controller (for pre-bound mode)"
            )
        if not isinstance(session_max_age_sec, (int, float)) or isinstance(session_max_age_sec, bool) or session_max_age_sec <= 0:
            raise ValueError(f"session_max_age_sec must be positive number, got {session_max_age_sec!r}")

        self._prebound_task_id: str | None = None
        self._prebound_controller: Any | None = None
        if task_id is not None:
            if not isinstance(task_id, str) or not task_id.strip():
                raise ValueError("task_id must be a non-empty string")
            _validate_controller_contract(controller)
            self._prebound_task_id = task_id
            self._prebound_controller = controller

        self._bound_context_manager: Any | None = None
        self._bound_cm_contract_snapshot: bytes | None = None
        self._bound_cm_contract_sha256: str | None = None
        self._bound_cm_effective_budget: dict[str, Any] | None = None
        self._first_observed_cm_contract_snapshot: bytes | None = None
        self._first_observed_cm_contract_sha256: str | None = None
        self._first_observed_cm_effective_budget: dict[str, Any] | None = None
        self._trusted_controller_effective_budget: dict[str, Any] | None = None
        self._effective_budget_ceiling: dict[str, Any] | None = None
        self._initial_cumulative_state: dict[str, Any] | None = None
        self._cumulative_high_water: dict[str, Any] = {}
        self._final_cumulative_state: dict[str, Any] | None = None
        # IF02-R7-GPT-01 (NC-17): Authoritative pending retry obligation tracking
        self._expected_pending_error_retry: bool | None = None
        self._final_pending_error_retry: bool | None = None
        # IF02-R7-GPT-02 (NC-18): Same-process elapsed-time anchor & continuity high-water mark
        self._obs_time_anchor_mono: float | None = None
        self._obs_time_anchor_elapsed: float | None = None
        self._elapsed_high_water_sec: float | None = None
        self._final_elapsed_sec: float | None = None
        self._final_started_epoch_sec: float | None = None
        self._pending_recovery_authority: dict[str, Any] | None = None
        if context_manager is not None:
            if not _is_authorized_a04_context_manager(context_manager):
                raise TypeError(
                    "context_manager must be a real A04 omega_agent.context.manager.ContextManager instance"
                )
            cm_snap = _snapshot_task_contract(context_manager)
            if cm_snap is None:
                raise TypeError(
                    "context_manager.task_contract must provide an immutable canonical to_dict() snapshot"
                )
            cm_eff, cm_eff_err = _extract_contract_effective_budget(context_manager)
            if cm_eff_err is not None or cm_eff is None:
                raise ValueError(f"context_manager.task_contract has invalid budget_limits: {cm_eff_err}")
            self._bound_context_manager = context_manager
            self._bound_cm_contract_snapshot, self._bound_cm_contract_sha256 = cm_snap
            self._bound_cm_effective_budget = cm_eff
            self._effective_budget_ceiling = dict(cm_eff)

        # IF02 Section 2: Explicit 3-state token authority (UNBOUND / LOCKED_TOKEN / LOCKED_NONE)
        self._bound_cancel_token: Any | None = None
        self._trusted_cancel_token: Any | None = None
        if cancel_token is _TOKEN_OMITTED:
            self._token_authority_state: str = TOKEN_STATE_UNBOUND
        elif cancel_token is None:
            self._token_authority_state = TOKEN_STATE_LOCKED_NONE
        else:
            if not _is_authorized_cancel_token(cancel_token):
                raise TypeError(
                    "cancel_token must be a real A01 omega_agent.runtime.cancellation.CooperativeCancellationToken instance"
                )
            self._bound_cancel_token = cancel_token
            self._trusted_cancel_token = cancel_token
            self._token_authority_state = TOKEN_STATE_LOCKED_TOKEN

        self.task_id: str | None = self._prebound_task_id
        self.controller: Any | None = self._prebound_controller
        self.controller_object_id: int | None = id(controller) if controller is not None else None
        self.controller_class: str = (
            f"{type(controller).__module__}.{type(controller).__name__}" if controller is not None else "UNATTACHED"
        )
        self.is_test_only_probe: bool = bool(is_test_only_probe)
        self.session_max_age_sec: float = float(session_max_age_sec)

        self.initial_controller_state: dict[str, int] | None = None
        self.final_controller_state: dict[str, int] | None = None
        self.consume_events: list[dict[str, Any]] = []
        self.read_events: list[dict[str, Any]] = []
        self.decision_observations: list[dict[str, Any]] = []
        self.shadow_controller_invocations: list[dict[str, Any]] = []
        self.retired_controller_events: list[dict[str, Any]] = []
        self.untracked_consume_calls: list[dict[str, Any]] = []
        self.shadow_reader_invocations: list[dict[str, Any]] = []
        self.unauthorized_reader_invocations: list[dict[str, Any]] = []
        self.untracked_read_calls: list[dict[str, Any]] = []
        self.integrity_violations: list[str] = []

        self._segments: list[dict[str, Any]] = []
        self._segment_controllers: list[Any] = []
        self._retired_controllers: list[dict[str, Any]] = []
        self._cm_segments: list[dict[str, Any]] = []
        self._observed_reader_objects: list[Any] = []
        self._observed_read_by_decision: dict[str, dict[str, Any]] = {}
        self._active_segment: dict[str, Any] | None = None
        self._model_decisions: list[dict[str, Any]] = []
        self._seen_decision_ids: set[str] = set()
        self._active_retrieval_decision: dict[str, Any] | None = None

        self._active_consume_stack: list[dict[str, Any]] = []
        self._active_read_stack: list[dict[str, Any]] = []
        self._active_admission_stack: list[dict[str, Any]] = []
        self._active_retired_call_stack: list[dict[str, Any]] = []
        self._last_consume_entry_pending_unwind: tuple[Any, dict[str, Any]] | None = None
        self._last_read_entry_pending_unwind: tuple[Any, dict[str, Any]] | None = None
        self._last_retired_entry_pending_unwind: tuple[Any, dict[str, Any]] | None = None
        self._cancel_events: list[dict[str, Any]] = []
        self._admission_events: list[dict[str, Any]] = []
        self._event_seq: int = 0
        self._active_decision_context: dict[str, Any] | None = None
        self._observing: bool = False
        self._finalized: bool = False
        self._aborted: bool = False
        self._abort_reason: str | None = None
        self._resumed_seen: bool = False
        self._session_mode: str = SESSION_MODE_PRODUCTION_LIFECYCLE
        self._attach_thread_id: int | None = None
        self._prior_profiler: Any = None
        self._installed_profiler_fn: Any = None
        self._profiler_installed: bool = False
        self._monitoring_tool_id: int | None = None
        self._monitoring_active: bool = False

        self._channel_trusted: bool = True
        self._call_chain_complete: bool = True
        self._uncovered_thread_detected: bool = False
        self._blocked_reason: str | None = None
        self._completed_session: CompletedBudgetObservationSession | None = None

    def _append_unique_violation(self, code: str) -> None:
        if code not in self.integrity_violations:
            self.integrity_violations.append(code)

    def _verify_bound_cm_contract_integrity(self, *, stage: str, raise_on_drift: bool = False) -> bool:
        """Verify bound A04 ContextManager's TaskContract content has NOT drifted (IF02-R5-GPT-02 / NC-15)."""
        if self._bound_context_manager is None:
            return True
        cur_snap = _snapshot_task_contract(self._bound_context_manager)
        if cur_snap is None or self._bound_cm_contract_snapshot is None or cur_snap[0] != self._bound_cm_contract_snapshot:
            self._channel_trusted = False
            got_sha = cur_snap[1] if cur_snap is not None else "INVALID"
            self._append_unique_violation(
                f"CONTEXT_MANAGER_TASK_CONTRACT_DRIFT:{stage}:"
                f"expected_sha256={self._bound_cm_contract_sha256},got_sha256={got_sha}"
            )
            if raise_on_drift:
                raise RuntimeError(f"OBSERVER_CONTEXT_MANAGER_TASK_CONTRACT_DRIFT:{stage}")
            return False
        cm_tid = getattr(getattr(self._bound_context_manager, "task_contract", None), "task_id", None)
        if self.task_id is not None and cm_tid != self.task_id:
            self._channel_trusted = False
            self._append_unique_violation(
                f"CONTEXT_MANAGER_TASK_CONTRACT_MISMATCH:{stage}:cm_task={cm_tid!r},expected={self.task_id!r}"
            )
            if raise_on_drift:
                raise RuntimeError(f"OBSERVER_CONTEXT_MANAGER_TASK_MISMATCH:{stage}")
            return False
        return True

    def _check_and_advance_cumulative_high_water(
        self,
        *,
        stage: str,
        controller_override: Any | None = None,
        raise_on_violation: bool = False,
    ) -> bool:
        """Enforce cumulative budget consumption continuity against high-water mark (IF02-R6-GPT-01 / NC-16)."""
        ctrl = self.controller if controller_override is None else controller_override
        if ctrl is None:
            return True
        cur_cum, cum_err = _read_controller_cumulative_state(ctrl)
        if cum_err is not None or cur_cum is None:
            self._channel_trusted = False
            self._append_unique_violation(f"CONTROLLER_INVALID_CUMULATIVE_STATE:{stage}:{cum_err}")
            if raise_on_violation:
                raise RuntimeError(f"OBSERVER_CUMULATIVE_BUDGET_CONTINUITY_VIOLATION:{stage}:{cum_err}")
            return False
        if self._cumulative_high_water:
            viols = _check_cumulative_monotonicity(self._cumulative_high_water, cur_cum, stage=stage)
            if viols:
                self._channel_trusted = False
                for v in viols:
                    self._append_unique_violation(v)
                if raise_on_violation:
                    raise RuntimeError(f"OBSERVER_CUMULATIVE_BUDGET_CONTINUITY_VIOLATION:{viols[0]}")
                return False
        self._cumulative_high_water = _merge_cumulative_high_water(self._cumulative_high_water, cur_cum)
        return True

    def _compute_required_elapsed_floor_sec(self, *, extra_floor_sec: float | None = None) -> float | None:
        """Compute minimum physically required same-process elapsed_sec (IF02-R7-GPT-02 / NC-18)."""
        candidates: list[float] = []
        if self._elapsed_high_water_sec is not None:
            candidates.append(self._elapsed_high_water_sec)
        if self._obs_time_anchor_mono is not None and self._obs_time_anchor_elapsed is not None:
            mono_expected = self._obs_time_anchor_elapsed + max(0.0, time.perf_counter() - self._obs_time_anchor_mono)
            candidates.append(round(mono_expected, 4))
        if extra_floor_sec is not None:
            candidates.append(round(float(extra_floor_sec), 4))
        return max(candidates) if candidates else None

    def _check_and_advance_elapsed_time_continuity(
        self,
        *,
        stage: str,
        controller_override: Any | None = None,
        extra_floor_sec: float | None = None,
        raise_on_violation: bool = False,
    ) -> bool:
        """Enforce same-process real elapsed_sec continuity across & within segments (IF02-R7-GPT-02 / NC-18)."""
        ctrl = self.controller if controller_override is None else controller_override
        if ctrl is None:
            return True
        cur_elapsed, el_err = _read_controller_elapsed_sec(ctrl)
        if el_err is not None:
            self._channel_trusted = False
            self._append_unique_violation(f"CONTROLLER_INVALID_ELAPSED_TIME:{stage}:{el_err}")
            if raise_on_violation:
                raise RuntimeError(f"OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:INVALID_ELAPSED_TIME:{stage}:{el_err}")
            return False
        if cur_elapsed is None:
            return True

        floor = self._compute_required_elapsed_floor_sec(extra_floor_sec=extra_floor_sec)
        if floor is not None and cur_elapsed < floor - ELAPSED_TIME_CONTINUITY_TOLERANCE_SEC:
            self._channel_trusted = False
            code = (
                f"ELAPSED_TIME_RESET_ON_MIGRATION:{stage}:new_elapsed={cur_elapsed}<floor={floor}"
                if "attach_controller" in stage
                else f"ELAPSED_TIME_REGRESSION_OR_RESET:{stage}:live_elapsed={cur_elapsed}<floor={floor}"
            )
            self._append_unique_violation(code)
            if raise_on_violation:
                raise RuntimeError(f"OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:{code}")
            return False

        if self._elapsed_high_water_sec is None or cur_elapsed > self._elapsed_high_water_sec:
            self._elapsed_high_water_sec = cur_elapsed
        return True

    def _check_pending_obligation_integrity(
        self,
        *,
        stage: str,
        controller_override: Any | None = None,
        raise_on_violation: bool = False,
    ) -> bool:
        """Enforce pending_error_retry obligation integrity (IF02-R7-GPT-01 / NC-17).

        An active pending_error_retry=True obligation MUST NOT disappear without an independently
        observed authoritative A02 transition (`consume_retry_if_pending() -> True` or `record_tool_success()`).
        """
        ctrl = self.controller if controller_override is None else controller_override
        if ctrl is None:
            return True
        cur_pend, pend_err = _read_controller_pending_error_retry(ctrl)
        if pend_err is not None:
            self._channel_trusted = False
            self._append_unique_violation(f"CONTROLLER_INVALID_PENDING_RETRY:{stage}:{pend_err}")
            if raise_on_violation:
                raise RuntimeError(f"OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:INVALID_PENDING_RETRY:{stage}:{pend_err}")
            return False
        if cur_pend is None:
            return True
        if self._expected_pending_error_retry is True and cur_pend is False:
            self._channel_trusted = False
            code = (
                f"PENDING_RETRY_OBLIGATION_LOST_ON_MIGRATION:{stage}:old_pending=True,new_pending=False"
                if "attach_controller" in stage
                else f"UNAUTHORIZED_PENDING_RETRY_OBLIGATION_CLEARED:{stage}:expected=True,live=False"
            )
            self._append_unique_violation(code)
            if raise_on_violation:
                raise RuntimeError(f"OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:{code}")
            return False
        return True

    def _verify_controller_contract_integrity(
        self,
        *,
        stage: str,
        controller_override: Any | None = None,
        extra_elapsed_floor_sec: float | None = None,
        raise_on_violation: bool = False,
    ) -> bool:
        """Verify live A02 controller effective budget, cumulative continuity, pending obligation, & elapsed time."""
        ctrl = self.controller if controller_override is None else controller_override
        if ctrl is None:
            return True
        cum_ok = self._check_and_advance_cumulative_high_water(
            stage=stage,
            controller_override=ctrl,
            raise_on_violation=raise_on_violation,
        )
        pend_ok = self._check_pending_obligation_integrity(
            stage=stage,
            controller_override=ctrl,
            raise_on_violation=raise_on_violation,
        )
        time_ok = self._check_and_advance_elapsed_time_continuity(
            stage=stage,
            controller_override=ctrl,
            extra_floor_sec=extra_elapsed_floor_sec,
            raise_on_violation=raise_on_violation,
        )
        ctrl_eff, eff_err = _extract_controller_effective_budget(ctrl)
        if eff_err is not None or ctrl_eff is None:
            self._channel_trusted = False
            self._append_unique_violation(f"CONTROLLER_INVALID_EFFECTIVE_BUDGET:{stage}:{eff_err}")
            if raise_on_violation:
                raise RuntimeError(f"OBSERVER_CONTROLLER_EFFECTIVE_BUDGET_CONTRACT_MISMATCH:{stage}:{eff_err}")
            return False

        ceiling = _merge_stricter_effective_ceiling(
            self._effective_budget_ceiling,
            _merge_stricter_effective_ceiling(
                self._bound_cm_effective_budget,
                self._trusted_controller_effective_budget,
            ),
        )
        if not ceiling:
            return cum_ok and pend_ok and time_ok

        violations: list[str] = []
        violations.extend(
            _check_effective_budget_within_ceiling(
                ctrl_eff,
                ceiling,
                code_prefix="CONTROLLER_EFFECTIVE_BUDGET_EXCEEDS_TRUSTED_CONTRACT",
                stage=stage,
            )
        )
        violations.extend(
            _check_controller_usage_within_ceiling(
                ctrl,
                ceiling,
                code_prefix="CONTROLLER_USAGE_EXCEEDS_TRUSTED_CONTRACT_CAP",
                stage=stage,
            )
        )
        if violations:
            self._channel_trusted = False
            for v in violations:
                self._append_unique_violation(v)
            if raise_on_violation:
                raise RuntimeError(f"OBSERVER_CONTROLLER_EFFECTIVE_BUDGET_CONTRACT_MISMATCH:{violations[0]}")
            return False
        return cum_ok and pend_ok and time_ok

    def bind_context_manager(self, *, context_manager: Any, resumed: bool = False) -> None:
        """Bind real A04 ContextManager object (`is` identity) with immutable TaskContract snapshot & WAL recovery authority (IF02-GPT-01)."""
        if self._finalized or self._aborted:
            raise RuntimeError("Cannot bind context_manager to finalized or aborted observer")
        if not _is_authorized_a04_context_manager(context_manager):
            self._channel_trusted = False
            self.integrity_violations.append(
                f"UNAUTHORIZED_BOUND_READER_CLASS:{type(context_manager).__module__}.{type(context_manager).__name__}"
            )
            raise TypeError(
                "context_manager must be a real A04 omega_agent.context.manager.ContextManager instance"
            )
        new_snap = _snapshot_task_contract(context_manager)
        if new_snap is None:
            self._channel_trusted = False
            self.integrity_violations.append("CONTEXT_MANAGER_MISSING_TASK_CONTRACT_SNAPSHOT")
            raise TypeError(
                "context_manager.task_contract must provide an immutable canonical to_dict() snapshot"
            )
        new_cm_eff, new_cm_eff_err = _extract_contract_effective_budget(context_manager)
        if new_cm_eff_err is not None or new_cm_eff is None:
            self._channel_trusted = False
            self.integrity_violations.append(f"CONTEXT_MANAGER_INVALID_BUDGET_LIMITS:{new_cm_eff_err}")
            raise ValueError(f"OBSERVER_CONTEXT_MANAGER_INVALID_BUDGET_LIMITS: {new_cm_eff_err}")
        cm_task_id = getattr(getattr(context_manager, "task_contract", None), "task_id", None)
        if self.task_id is not None and cm_task_id != self.task_id:
            self._channel_trusted = False
            self.integrity_violations.append(
                f"CONTEXT_MANAGER_TASK_CONTRACT_MISMATCH:cm_task={cm_task_id!r},expected={self.task_id!r}"
            )
            raise ValueError(
                f"OBSERVER_CONTEXT_MANAGER_TASK_MISMATCH: got {cm_task_id!r}, expected {self.task_id!r}"
            )
        if self._active_retrieval_decision is not None or self._active_read_stack or self._active_consume_stack or self._active_admission_stack:
            self._channel_trusted = False
            self.integrity_violations.append("CONTEXT_MANAGER_REBIND_DURING_OPEN_DECISION_OR_CALL")
            raise RuntimeError("OBSERVER_CONTEXT_MANAGER_REBIND_DURING_OPEN_DECISION_OR_CALL")
        if self._bound_context_manager is not None:
            if context_manager is self._bound_context_manager:
                if self._bound_cm_contract_snapshot is None or new_snap[0] != self._bound_cm_contract_snapshot:
                    self._channel_trusted = False
                    self.integrity_violations.append(
                        f"CONTEXT_MANAGER_TASK_CONTRACT_SNAPSHOT_MISMATCH:"
                        f"expected_sha256={self._bound_cm_contract_sha256},got_sha256={new_snap[1]}"
                    )
                    raise RuntimeError("OBSERVER_CONTEXT_MANAGER_TASK_CONTRACT_SNAPSHOT_MISMATCH")
                return
            if not (resumed and self._resumed_seen):
                self._channel_trusted = False
                self.integrity_violations.append("UNEXPECTED_CONTEXT_MANAGER_REPLACEMENT")
                raise RuntimeError("OBSERVER_UNEXPECTED_CONTEXT_MANAGER_REPLACEMENT")
            if self._bound_cm_contract_snapshot is None or new_snap[0] != self._bound_cm_contract_snapshot:
                self._channel_trusted = False
                self.integrity_violations.append(
                    f"CONTEXT_MANAGER_TASK_CONTRACT_SNAPSHOT_MISMATCH:"
                    f"expected_sha256={self._bound_cm_contract_sha256},got_sha256={new_snap[1]}"
                )
                raise RuntimeError("OBSERVER_CONTEXT_MANAGER_TASK_CONTRACT_SNAPSHOT_MISMATCH")
            # IF02-GPT-01 (NC-11): ContextManager replacement requires a single-use, independently observed
            # authoritative WAL/checkpoint recovery record (NEVER satisfied by resumed=True or manual counter setup).
            auth = self._pending_recovery_authority
            if (
                auth is None
                or auth.get("used", True)
                or auth.get("task_id") != self.task_id
                or auth.get("contract_sha256") != self._bound_cm_contract_sha256
                or auth.get("restored_cm_obj") is not context_manager
            ):
                self._channel_trusted = False
                self.integrity_violations.append("MISSING_AUTHORITATIVE_WAL_RECOVERY_PROOF")
                raise RuntimeError(
                    "OBSERVER_MISSING_AUTHORITATIVE_WAL_RECOVERY_PROOF: "
                    "ContextManager replacement requires independently observed authoritative WAL/checkpoint recovery "
                    "(resumed=True and manual counter/object setup are insufficient)"
                )
            auth["used"] = True
            self._pending_recovery_authority = None
            self._cm_segments.append(
                {
                    "segment_index": len(self._segments) - 1,
                    "previous_cm_object_id": id(self._bound_context_manager),
                    "new_cm_object_id": id(context_manager),
                    "task_id": self.task_id,
                    "contract_sha256": new_snap[1],
                    "resumed": True,
                }
            )
        else:
            # First-time CM binding after controller was already attached: verify existing controller(s) fit CM contract!
            if self._trusted_controller_effective_budget is not None:
                v_init = _check_effective_budget_within_ceiling(
                    self._trusted_controller_effective_budget,
                    new_cm_eff,
                    code_prefix="CONTROLLER_EFFECTIVE_BUDGET_EXCEEDS_TRUSTED_CONTRACT",
                    stage="bind_context_manager",
                )
                if v_init:
                    self._channel_trusted = False
                    for v in v_init:
                        self._append_unique_violation(v)
                    raise RuntimeError(f"OBSERVER_CONTROLLER_EFFECTIVE_BUDGET_CONTRACT_MISMATCH:{v_init[0]}")
            if self.controller is not None:
                live_eff, live_err = _extract_controller_effective_budget(self.controller)
                if live_err is not None or live_eff is None:
                    self._channel_trusted = False
                    self._append_unique_violation(f"CONTROLLER_INVALID_EFFECTIVE_BUDGET:bind_context_manager:{live_err}")
                    raise RuntimeError(f"OBSERVER_CONTROLLER_EFFECTIVE_BUDGET_CONTRACT_MISMATCH:bind_context_manager:{live_err}")
                v_live = _check_effective_budget_within_ceiling(
                    live_eff,
                    new_cm_eff,
                    code_prefix="CONTROLLER_EFFECTIVE_BUDGET_EXCEEDS_TRUSTED_CONTRACT",
                    stage="bind_context_manager",
                ) + _check_controller_usage_within_ceiling(
                    self.controller,
                    new_cm_eff,
                    code_prefix="CONTROLLER_USAGE_EXCEEDS_TRUSTED_CONTRACT_CAP",
                    stage="bind_context_manager",
                )
                if v_live:
                    self._channel_trusted = False
                    for v in v_live:
                        self._append_unique_violation(v)
                    raise RuntimeError(f"OBSERVER_CONTROLLER_EFFECTIVE_BUDGET_CONTRACT_MISMATCH:{v_live[0]}")
        self._bound_context_manager = context_manager
        self._bound_cm_contract_snapshot, self._bound_cm_contract_sha256 = new_snap
        self._bound_cm_effective_budget = new_cm_eff
        self._effective_budget_ceiling = _merge_stricter_effective_ceiling(
            self._effective_budget_ceiling, new_cm_eff
        )
        if self._active_segment is not None:
            self._active_segment["context_manager_object_id"] = id(context_manager)

    def bind_cancel_token(self, *, cancel_token: Any | None) -> None:
        """Explicitly lock trusted task token authority to LOCKED_TOKEN or LOCKED_NONE (IF02 Sec 2)."""
        if self._finalized or self._aborted:
            raise RuntimeError("Cannot bind cancel_token to finalized or aborted observer")
        if self._active_retrieval_decision is not None:
            self._channel_trusted = False
            self.integrity_violations.append("CANCEL_TOKEN_BIND_DURING_OPEN_DECISION")
            raise RuntimeError("OBSERVER_CANCEL_TOKEN_BIND_DURING_OPEN_DECISION")
        if cancel_token is None:
            if self._token_authority_state == TOKEN_STATE_LOCKED_NONE:
                return
            if self._token_authority_state == TOKEN_STATE_LOCKED_TOKEN:
                self._channel_trusted = False
                self.integrity_violations.append("UNEXPECTED_CANCEL_TOKEN_REPLACEMENT")
                raise RuntimeError("OBSERVER_UNEXPECTED_CANCEL_TOKEN_REPLACEMENT")
            self._token_authority_state = TOKEN_STATE_LOCKED_NONE
            self._bound_cancel_token = None
            self._trusted_cancel_token = None
            return
        if not _is_authorized_cancel_token(cancel_token):
            self._channel_trusted = False
            self.integrity_violations.append(
                f"UNAUTHORIZED_BOUND_CANCEL_TOKEN_CLASS:{type(cancel_token).__module__}.{type(cancel_token).__name__}"
            )
            raise TypeError(
                "cancel_token must be a real A01 omega_agent.runtime.cancellation.CooperativeCancellationToken instance"
            )
        if self._token_authority_state == TOKEN_STATE_LOCKED_NONE:
            self._channel_trusted = False
            self.integrity_violations.append("UNEXPECTED_CANCEL_TOKEN_WHEN_LOCKED_NONE")
            raise RuntimeError("OBSERVER_UNEXPECTED_CANCEL_TOKEN_WHEN_LOCKED_NONE")
        if self._token_authority_state == TOKEN_STATE_LOCKED_TOKEN:
            if cancel_token is not self._trusted_cancel_token:
                self._channel_trusted = False
                self.integrity_violations.append("UNEXPECTED_CANCEL_TOKEN_REPLACEMENT")
                raise RuntimeError("OBSERVER_UNEXPECTED_CANCEL_TOKEN_REPLACEMENT")
            return
        if self.task_id is not None:
            cross_err = _register_token_task_ownership(cancel_token, self.task_id)
            if cross_err is not None:
                self._channel_trusted = False
                self.integrity_violations.append(cross_err)
                raise RuntimeError(cross_err)
        self._bound_cancel_token = cancel_token
        self._trusted_cancel_token = cancel_token
        self._token_authority_state = TOKEN_STATE_LOCKED_TOKEN

    def _verify_observed_cancel_token(self, token: Any, *, source: str, allow_authoritative_bind: bool = False) -> tuple[bool, str | None]:
        """Verify an observed cancel_token against 3-state token authority (IF02 Sec 2).

        NEVER opportunistically first-binds from ordinary A02/A04 calls (`allow_authoritative_bind=False` default)!
        """
        if token is None:
            return False, None
        if not _is_authorized_cancel_token(token):
            self._channel_trusted = False
            self.integrity_violations.append(
                f"UNAUTHORIZED_CANCEL_TOKEN_CLASS:{source}:{type(token).__module__}.{type(token).__name__}"
            )
            return False, "UNAUTHORIZED_CANCEL_TOKEN_CLASS"
        if self._token_authority_state == TOKEN_STATE_LOCKED_NONE:
            self._channel_trusted = False
            self.integrity_violations.append(
                f"UNEXPECTED_CANCEL_TOKEN_WHEN_LOCKED_NONE:{source}:got_id={id(token)}"
            )
            return False, "UNEXPECTED_CANCEL_TOKEN_WHEN_LOCKED_NONE"
        if self._token_authority_state == TOKEN_STATE_LOCKED_TOKEN:
            if token is not self._trusted_cancel_token:
                self._channel_trusted = False
                self.integrity_violations.append(
                    f"CANCEL_TOKEN_IDENTITY_MISMATCH:{source}:expected_id={id(self._trusted_cancel_token)},got_id={id(token)}"
                )
                return False, "CANCEL_TOKEN_IDENTITY_MISMATCH"
            return True, None
        # TOKEN_STATE_UNBOUND:
        # Ordinary A02/A04 calls MUST NOT opportunistically first-bind (closes NC-07..10 unrelated_prebind / R3-R3-GPT-01)!
        if not allow_authoritative_bind:
            return False, "UNBOUND_TOKEN_AUTHORITY"
        if self.task_id is not None:
            cross_err = _register_token_task_ownership(token, self.task_id)
            if cross_err is not None:
                self._channel_trusted = False
                self.integrity_violations.append(f"{cross_err}:{source}")
                return False, "CROSS_TASK_CANCEL_TOKEN_REUSE"
        self._trusted_cancel_token = token
        self._token_authority_state = TOKEN_STATE_LOCKED_TOKEN
        return True, None

    @property
    def active(self) -> bool:
        return self._observing

    @property
    def finalized(self) -> bool:
        return self._finalized

    @property
    def aborted(self) -> bool:
        return self._aborted

    @property
    def completed_session(self) -> CompletedBudgetObservationSession | None:
        return self._completed_session

    def _next_event_seq(self) -> int:
        self._event_seq += 1
        return self._event_seq

    def _restore_profiler(self) -> None:
        if self._monitoring_active and self._monitoring_tool_id is not None:
            mon = getattr(sys, "monitoring", None)
            tid = self._monitoring_tool_id
            with _MONITORING_LOCK:
                try:
                    if mon is not None:
                        mon.set_events(tid, 0)
                        mon.register_callback(tid, mon.events.PY_UNWIND, None)
                        mon.free_tool_id(tid)
                except Exception:
                    pass
                finally:
                    self._monitoring_active = False
                    self._monitoring_tool_id = None
        if self._profiler_installed:
            try:
                cur = sys.getprofile()
                if cur is self._installed_profiler_fn or cur == self._installed_profiler_fn:
                    sys.setprofile(self._prior_profiler)
            finally:
                self._profiler_installed = False
                self._installed_profiler_fn = None
                self._prior_profiler = None
        self._last_consume_entry_pending_unwind = None
        self._last_read_entry_pending_unwind = None

    def _install_profiler(self) -> None:
        existing = sys.getprofile()
        if existing is not None and existing is not self._installed_profiler_fn and existing != self._installed_profiler_fn:
            self._channel_trusted = False
            self._call_chain_complete = False
            self._blocked_reason = "INCOMPATIBLE_EXISTING_PROFILER_ACTIVE"
            self.integrity_violations.append("INCOMPATIBLE_EXISTING_PROFILER_ACTIVE")
            raise RuntimeError(
                "INCOMPATIBLE_EXISTING_PROFILER_ACTIVE: refusing to silently overwrite active sys.setprofile hook"
            )
        mon = getattr(sys, "monitoring", None)
        if mon is None:
            self._channel_trusted = False
            self._call_chain_complete = False
            self._blocked_reason = "UNAVAILABLE_EXCEPTION_UNWIND_MONITORING"
            self.integrity_violations.append("UNAVAILABLE_EXCEPTION_UNWIND_MONITORING")
            raise RuntimeError(
                "UNAVAILABLE_EXCEPTION_UNWIND_MONITORING: Python sys.monitoring is required to distinguish real exception unwind from return None"
            )
        with _MONITORING_LOCK:
            free_tid: int | None = None
            for cand_tid in (4, 3, 1, 5):
                if mon.get_tool(cand_tid) is None:
                    free_tid = cand_tid
                    break
            if free_tid is None:
                self._channel_trusted = False
                self._call_chain_complete = False
                self._blocked_reason = "NO_FREE_MONITORING_TOOL_ID"
                self.integrity_violations.append("NO_FREE_MONITORING_TOOL_ID")
                raise RuntimeError("NO_FREE_MONITORING_TOOL_ID: cannot install independent PY_UNWIND hook")
            mon.use_tool_id(free_tid, "a05_budget_observer_unwind")
            try:
                mon.register_callback(free_tid, mon.events.PY_UNWIND, self._on_py_unwind)
                mon.set_events(free_tid, mon.events.PY_UNWIND)
            except Exception:
                try:
                    mon.free_tool_id(free_tid)
                except Exception:
                    pass
                raise
            self._monitoring_tool_id = free_tid
            self._monitoring_active = True

        self._prior_profiler = existing
        prof_fn = self._profiler
        self._installed_profiler_fn = prof_fn
        try:
            sys.setprofile(prof_fn)
            self._profiler_installed = True
        except Exception:
            self._restore_profiler()
            raise

    def _record_cancel_event(self, cancel_ev: dict[str, Any]) -> None:
        self._cancel_events.append(cancel_ev)
        if self._active_retrieval_decision is not None:
            self._active_retrieval_decision["cancel_events"].append(cancel_ev)
        elif self._active_decision_context is not None:
            self._active_decision_context.setdefault("cancel_events", []).append(cancel_ev)

    def _on_py_unwind(self, code: Any, offset: int, exc: BaseException) -> None:
        """PEP 669 PY_UNWIND hook: fires ONLY on genuine unhandled exception unwind (NEVER on normal `return None`)."""
        del offset
        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            return
        pending_read = self._last_read_entry_pending_unwind
        if pending_read is not None and pending_read[0] is code:
            entry = pending_read[1]
            self._last_read_entry_pending_unwind = None
            entry["exited_via_exception"] = True
            entry["observed_exception_type"] = type(exc).__name__
            ec = getattr(exc, "error_code", None) or getattr(exc, "code", None)
            entry["observed_error_code"] = str(ec) if ec else None
            entry["return_kind"] = f"EXCEPTION_UNWIND:{type(exc).__name__}"
            if entry["observed_error_code"] == "TASK_CANCELLED":
                entry["cancelled_via_exception"] = True
                if (
                    entry.get("cancel_token_matched_trusted")
                    and self._trusted_cancel_token is not None
                    and _check_cancel_token_cancelled(self._trusted_cancel_token)
                ):
                    entry["cancelled_at_return"] = True
                    self._record_cancel_event(
                        {
                            "source": "A04_TASK_CANCELLED_EXCEPTION",
                            "token_id": id(self._trusted_cancel_token),
                            "reason": _read_cancel_token_reason(self._trusted_cancel_token),
                            "seq": entry["return_seq"],
                        }
                    )
                else:
                    self._channel_trusted = False
                    self.integrity_violations.append("UNATTRIBUTED_TASK_CANCELLED_EXCEPTION_WITHOUT_TRUSTED_TOKEN")
            return
        pending_consume = self._last_consume_entry_pending_unwind
        if pending_consume is not None and pending_consume[0] is code:
            entry = pending_consume[1]
            self._last_consume_entry_pending_unwind = None
            entry["exited_via_exception"] = True
            entry["observed_exception_type"] = type(exc).__name__
            ec = getattr(exc, "error_code", None) or getattr(exc, "code", None)
            entry["observed_error_code"] = str(ec) if ec else None
            if entry["observed_error_code"] == "TASK_CANCELLED":
                if (
                    entry.get("cancel_token_matched_trusted")
                    and self._trusted_cancel_token is not None
                    and _check_cancel_token_cancelled(self._trusted_cancel_token)
                ):
                    self._record_cancel_event(
                        {
                            "source": "A02_CONSUME_TASK_CANCELLED_EXCEPTION",
                            "token_id": id(self._trusted_cancel_token),
                            "reason": _read_cancel_token_reason(self._trusted_cancel_token),
                            "seq": entry["return_seq"],
                        }
                    )
                else:
                    self._channel_trusted = False
                    self.integrity_violations.append("UNATTRIBUTED_CONSUME_TASK_CANCELLED_EXCEPTION_WITHOUT_TRUSTED_TOKEN")
            return
        pending_retired = self._last_retired_entry_pending_unwind
        if pending_retired is not None and pending_retired[0] is code:
            entry = pending_retired[1]
            self._last_retired_entry_pending_unwind = None
            entry["rejected_via_exception"] = True
            entry["observed_exception_type"] = type(exc).__name__
            ec = getattr(exc, "error_code", None) or getattr(exc, "code", None)
            entry["observed_error_code"] = str(ec) if ec else None
            if not entry["state_changed"]:
                entry["authority_effect"] = "REJECTED_BY_A02_NO_EFFECT"
                old_code = entry.get("violation_code")
                seg_idx = entry.get("retired_segment_index")
                mname = entry.get("method_name")
                err_suffix = f":{entry['observed_error_code']}" if entry["observed_error_code"] else ""
                new_code = f"RETIRED_CONTROLLER_STALE_AUTHORITY_ATTEMPT_REJECTED:{mname}:seg={seg_idx}{err_suffix}"
                entry["violation_code"] = new_code
                if old_code and old_code in self.integrity_violations:
                    idx_v = self.integrity_violations.index(old_code)
                    self.integrity_violations[idx_v] = new_code
                else:
                    self._append_unique_violation(new_code)

    def _handle_runtime_run_profile_event(self, frame: Any, event: str) -> None:
        if event != "call":
            return
        f_self = frame.f_locals.get("self")
        if not _is_authorized_agent_runtime(f_self):
            return
        if not _frame_matches_bound_method(frame, f_self, "run"):
            return
        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            return
        task_arg = frame.f_locals.get("task")
        run_task_id = getattr(task_arg, "task_id", None)
        if self.task_id is not None and run_task_id != self.task_id:
            return
        cancel_tok = frame.f_locals.get("cancel_token")
        if cancel_tok is not None:
            self._verify_observed_cancel_token(
                cancel_tok, source="A01_AGENT_RUNTIME_RUN", allow_authoritative_bind=True
            )
        elif self._token_authority_state == TOKEN_STATE_UNBOUND:
            self._token_authority_state = TOKEN_STATE_LOCKED_NONE

    def _handle_cancel_token_profile_event(self, frame: Any, event: str, arg: Any, *, method_name: str) -> None:
        if event != "return":
            return
        f_self = frame.f_locals.get("self")
        if not _is_authorized_cancel_token(f_self):
            return
        if not _frame_matches_bound_method(frame, f_self, method_name):
            return
        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            return
        # IF02 Sec 2: ONLY credit cancellation on LOCKED_TOKEN matching exact `is` identity!
        if (
            self._token_authority_state != TOKEN_STATE_LOCKED_TOKEN
            or self._trusted_cancel_token is None
            or f_self is not self._trusted_cancel_token
        ):
            return
        if method_name == "cancel":
            if _check_cancel_token_cancelled(f_self):
                self._record_cancel_event(
                    {
                        "source": "COOPERATIVE_CANCEL_TOKEN_CANCEL",
                        "token_id": id(f_self),
                        "reason": _read_cancel_token_reason(f_self),
                        "seq": self._next_event_seq(),
                    }
                )
        elif method_name == "is_cancelled" and arg is True:
            self._record_cancel_event(
                {
                    "source": "COOPERATIVE_CANCEL_TOKEN_IS_CANCELLED_TRUE",
                    "token_id": id(f_self),
                    "reason": _read_cancel_token_reason(f_self),
                    "seq": self._next_event_seq(),
                }
            )

    def _handle_admission_profile_event(self, frame: Any, event: str, arg: Any) -> None:
        f_self = frame.f_locals.get("self")
        if not _is_authorized_security_policy(f_self):
            return
        if not _frame_matches_bound_method(frame, f_self, "evaluate_retrieve_evidence_admission"):
            return
        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            return
        if event == "call":
            # Out-of-scope admission call (no active retrieval decision for this task): DO NOT bind token or pollute decision!
            act = self._active_retrieval_decision
            if act is None:
                return
            loc = frame.f_locals
            active_tid = loc.get("active_task_id")
            ctrl_arg = loc.get("budget_controller")
            cm_arg = loc.get("context_manager")
            ev_arg = loc.get("evidence_id")
            cancel_tok = loc.get("cancel_token")

            # Verify token ONLY if this call belongs to our task & controller (NEVER first-bind!)
            tok_matched = False
            if active_tid == self.task_id and ctrl_arg is self.controller:
                tok_matched, _ = self._verify_observed_cancel_token(
                    cancel_tok, source="A02_SECURITY_POLICY_ADMISSION", allow_authoritative_bind=False
                )

            # IF02 Sec 3 + IF02-GPT-03 (NC-13): E1 explicit ContextManager binding OR E2 strict nested A04 `_UNSET`.
            # NEVER treat `self._bound_context_manager is None` as a wildcard for either E1 or E2!
            cm_binding_mode = "UNVERIFIED_MISSING_CM"
            cm_matched = False
            e2_operation: str | None = None
            if _is_a02_policy_unset_sentinel(cm_arg):
                # E2 strict exception: caller frame MUST be an active verified A04 ContextManager.retrieve_evidence frame
                # on the pre-bound ContextManager with matching immutable TaskContract snapshot!
                if self._bound_context_manager is None:
                    cm_binding_mode = "INVALID_E2_NO_PREBOUND_CONTEXT_MANAGER"
                elif self._active_read_stack and frame.f_back is not None:
                    active_read = self._active_read_stack[-1]
                    caller_cm = active_read["reader_obj"]
                    caller_snap = _snapshot_task_contract(caller_cm)
                    if (
                        id(frame.f_back) == active_read["frame_id"]
                        and _frame_matches_bound_method(frame.f_back, caller_cm, "retrieve_evidence")
                        and _is_authorized_a04_context_manager(caller_cm)
                        and active_read["reader_task_id"] == self.task_id
                        and caller_cm is self._bound_context_manager
                        and caller_snap is not None
                        and caller_snap[0] == self._bound_cm_contract_snapshot
                        and active_read["evidence_id"] == ev_arg
                        and active_read["operation"] in CANONICAL_A04_RETRIEVE_OPERATIONS
                    ):
                        cm_binding_mode = "E2_NESTED_A04_RETRIEVE_EVIDENCE"
                        cm_matched = True
                        e2_operation = active_read["operation"]
                    else:
                        cm_binding_mode = "INVALID_E2_UNSET_CALLER_MISMATCH"
                else:
                    cm_binding_mode = "INVALID_DIRECT_A02_OMITTED_CM_NOT_E2"
            elif _is_authorized_a04_context_manager(cm_arg):
                if self._bound_context_manager is None:
                    cm_binding_mode = "INVALID_E1_NO_PREBOUND_CONTEXT_MANAGER"
                else:
                    cm_tid = getattr(getattr(cm_arg, "task_contract", None), "task_id", None)
                    cm_snap = _snapshot_task_contract(cm_arg)
                    if (
                        cm_tid == self.task_id
                        and cm_arg is self._bound_context_manager
                        and cm_snap is not None
                        and cm_snap[0] == self._bound_cm_contract_snapshot
                    ):
                        cm_binding_mode = "E1_EXPLICIT_BOUND_CM"
                        cm_matched = True
                    else:
                        cm_binding_mode = "INVALID_E1_CM_IDENTITY_OR_TASK_MISMATCH"
            elif cm_arg is None and loc.get("context_manager_attached") is False and self._bound_context_manager is None:
                cm_binding_mode = "LEGITIMATE_UNATTACHED_CM_DENIAL"
                cm_matched = True
            else:
                cm_binding_mode = "INVALID_NON_A04_CM_OBJECT"

            self._active_admission_stack.append(
                {
                    "frame_id": id(frame),
                    "call_seq": self._next_event_seq(),
                    "decision_id": act["decision_id"],
                    "policy_class": f"{type(f_self).__module__}.{type(f_self).__name__}",
                    "active_task_id": active_tid,
                    "request_task_id": loc.get("request_task_id"),
                    "evidence_id": ev_arg,
                    "budget_controller": ctrl_arg,
                    "cm_binding_mode": cm_binding_mode,
                    "cm_matched": cm_matched,
                    "e2_operation": e2_operation,
                    "cancel_token": cancel_tok if tok_matched else None,
                    "cancel_token_matched_trusted": bool(tok_matched),
                }
            )
        elif event == "return":
            if not self._active_admission_stack or self._active_admission_stack[-1]["frame_id"] != id(frame):
                return
            rec = self._active_admission_stack.pop()
            authentic_pd = _is_authentic_policy_decision(arg)
            decision_val = str(getattr(arg, "decision", "")) if authentic_pd else None
            reason_code = str(getattr(arg, "reason_code", "")) if authentic_pd else None
            seq = self._next_event_seq()
            act = self._active_retrieval_decision
            act_ev = act.get("evidence_id") if act is not None else None
            cm_matched = bool(rec["cm_matched"])
            if rec["cm_binding_mode"] == "LEGITIMATE_UNATTACHED_CM_DENIAL" and reason_code != "RETRIEVE_EVIDENCE_UNGATED":
                cm_matched = False
            if self._bound_context_manager is not None and not self._verify_bound_cm_contract_integrity(
                stage="admission_return", raise_on_drift=False
            ):
                cm_matched = False
            self._verify_controller_contract_integrity(stage="admission_return", raise_on_violation=False)
            ev = {
                "policy_class": rec["policy_class"],
                "authentic_policy_decision": authentic_pd,
                "decision": decision_val,
                "reason_code": reason_code,
                "active_task_id": rec["active_task_id"],
                "request_task_id": rec["request_task_id"],
                "evidence_id": rec["evidence_id"],
                "task_matched": (rec["active_task_id"] == self.task_id),
                "controller_matched": (rec["budget_controller"] is self.controller),
                "cm_binding_mode": rec["cm_binding_mode"],
                "cm_matched": cm_matched,
                "e2_operation": rec["e2_operation"],
                "evidence_matched": (act_ev is not None and rec["evidence_id"] == act_ev),
                "cancel_token_matched_trusted": rec["cancel_token_matched_trusted"],
                "call_seq": rec["call_seq"],
                "seq": seq,
            }
            self._admission_events.append(ev)
            if act is not None and act["decision_id"] == rec["decision_id"]:
                act["admission_events"].append(ev)
            if (
                authentic_pd
                and decision_val != "ALLOW"
                and (reason_code == "TASK_CANCELLED" or _check_cancel_token_cancelled(rec["cancel_token"]))
            ):
                if (
                    rec["cancel_token_matched_trusted"]
                    and self._token_authority_state == TOKEN_STATE_LOCKED_TOKEN
                    and self._trusted_cancel_token is not None
                    and _check_cancel_token_cancelled(self._trusted_cancel_token)
                ):
                    self._record_cancel_event(
                        {
                            "source": "A02_ADMISSION_TASK_CANCELLED",
                            "token_id": id(self._trusted_cancel_token),
                            "reason": reason_code or _read_cancel_token_reason(self._trusted_cancel_token),
                            "seq": seq,
                        }
                    )
                else:
                    self._channel_trusted = False
                    self.integrity_violations.append("UNATTRIBUTED_ADMISSION_TASK_CANCELLED_WITHOUT_TRUSTED_TOKEN")

    def _handle_consume_profile_event(self, frame: Any, event: str, arg: Any) -> None:
        f_self = frame.f_locals.get("self")
        if f_self is None:
            return
        if not _frame_matches_bound_method(frame, f_self, "consume_retrieve_evidence_step"):
            return

        if f_self is not self.controller:
            ret_rec = self._find_retired_controller_record(f_self)
            if event == "call":
                self._channel_trusted = False
                self.shadow_controller_invocations.append(
                    {
                        "function": "consume_retrieve_evidence_step",
                        "observed_object_id": id(f_self),
                        "observed_class": f"{type(f_self).__module__}.{type(f_self).__name__}",
                        "expected_object_id": self.controller_object_id,
                        "is_retired_same_task_controller": ret_rec is not None,
                        "retired_segment_index": ret_rec["segment_index"] if ret_rec is not None else None,
                        "caller": frame.f_back.f_code.co_name if frame.f_back is not None else "<root>",
                    }
                )
            if ret_rec is not None:
                self._handle_retired_controller_profile_event(
                    frame,
                    event,
                    arg,
                    method_name="consume_retrieve_evidence_step",
                    ret_rec=ret_rec,
                )
            return

        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            self._uncovered_thread_detected = True
            self._call_chain_complete = False
            self._channel_trusted = False
            self._blocked_reason = "UNCOVERED_THREAD_CONSUME_CALL"
            return

        if event == "call":
            self._verify_controller_contract_integrity(stage="consume_call", raise_on_violation=False)
            self._verify_bound_cm_contract_integrity(stage="consume_call", raise_on_drift=False)
            self._last_consume_entry_pending_unwind = None
            if self._active_consume_stack:
                self._channel_trusted = False
                self.integrity_violations.append("REENTRANT_CONSUME_RETRIEVE_EVIDENCE_STEP")
            sb, rb = _read_controller_counters(self.controller)
            dec_id = None
            ev_id = None
            op_name = None
            inside_tracked_decision = False
            if self._active_retrieval_decision is not None:
                dec_id = self._active_retrieval_decision.get("decision_id")
                ev_id = self._active_retrieval_decision.get("evidence_id")
                op_name = self._active_retrieval_decision.get("operation")
                inside_tracked_decision = True
            elif self._active_decision_context is not None:
                dec_id = self._active_decision_context.get("decision_id")
                ev_id = self._active_decision_context.get("evidence_id")
                op_name = self._active_decision_context.get("operation")
                inside_tracked_decision = True

            if dec_id is None:
                cur = frame.f_back
                for _ in range(5):
                    if cur is None:
                        break
                    loc = cur.f_locals
                    if dec_id is None and isinstance(loc.get("decision_id"), str) and loc["decision_id"].strip():
                        dec_id = loc["decision_id"].strip()
                    if ev_id is None and isinstance(loc.get("evidence_id"), str) and loc["evidence_id"].strip():
                        ev_id = loc["evidence_id"].strip()
                    if op_name is None and isinstance(loc.get("operation"), str) and loc["operation"].strip():
                        op_name = loc["operation"].strip()
                    cur = cur.f_back

            cancel_tok = frame.f_locals.get("cancel_token")
            tok_matched, _ = self._verify_observed_cancel_token(
                cancel_tok, source="A02_CONSUME_STEP", allow_authoritative_bind=False
            )
            eff_tok = cancel_tok if tok_matched else None

            self._active_consume_stack.append(
                {
                    "frame_id": id(frame),
                    "call_seq": self._next_event_seq(),
                    "decision_id": dec_id,
                    "evidence_id": ev_id,
                    "operation": op_name,
                    "steps_used_before": sb,
                    "retrieve_evidence_steps_before": rb,
                    "cancel_token": eff_tok,
                    "cancel_token_matched_trusted": bool(tok_matched),
                    "cancelled_before_call": _check_cancel_token_cancelled(eff_tok),
                    "caller": frame.f_back.f_code.co_name if frame.f_back is not None else "<root>",
                    "inside_tracked_decision": inside_tracked_decision,
                }
            )
        elif event == "return":
            if not self._active_consume_stack:
                return
            rec = self._active_consume_stack.pop()
            sa, ra = _read_controller_counters(self.controller)
            sb = rec["steps_used_before"]
            rb = rec["retrieve_evidence_steps_before"]
            s_delta = sa - sb
            r_delta = ra - rb
            ret_seq = self._next_event_seq()
            cancelled_after = _check_cancel_token_cancelled(rec["cancel_token"])
            entry = {
                "task_id": self.task_id,
                "decision_id": rec["decision_id"],
                "evidence_id": rec["evidence_id"],
                "operation": rec["operation"],
                "controller_object_id": self.controller_object_id,
                "controller_class": self.controller_class,
                "budget_observation_source": "A02_CONTROLLER_COUNTERS",
                "steps_used_before": sb,
                "steps_used_after": sa,
                "steps_used_delta": s_delta,
                "retrieve_evidence_steps_before": rb,
                "retrieve_evidence_steps_after": ra,
                "retrieve_evidence_steps_delta": r_delta,
                "consumption_attempted": True,
                "consumed": (s_delta == 1 and r_delta == 1),
                "caller": rec["caller"],
                "call_seq": rec["call_seq"],
                "return_seq": ret_seq,
                "exited_via_exception": False,
                "observed_exception_type": None,
                "observed_error_code": None,
                "cancel_token_matched_trusted": bool(rec["cancel_token_matched_trusted"]),
                "cancelled_before_call": bool(rec["cancelled_before_call"]),
                "cancelled_at_return": bool(cancelled_after),
            }
            if arg is None:
                self._last_consume_entry_pending_unwind = (frame.f_code, entry)
            if rec["cancel_token_matched_trusted"] and (rec["cancelled_before_call"] or cancelled_after):
                self._record_cancel_event(
                    {
                        "source": "A02_CONSUME_CANCEL_TOKEN_CANCELLED",
                        "token_id": id(rec["cancel_token"]) if rec["cancel_token"] is not None else None,
                        "reason": _read_cancel_token_reason(rec["cancel_token"]),
                        "seq": rec["call_seq"] if rec["cancelled_before_call"] else ret_seq,
                    }
                )
            self.consume_events.append(entry)
            self._verify_controller_contract_integrity(stage="consume_return", raise_on_violation=False)
            self._verify_bound_cm_contract_integrity(stage="consume_return", raise_on_drift=False)
            if self._active_retrieval_decision is not None:
                self._active_retrieval_decision["consume_calls"].append(entry)
            elif self._active_decision_context is not None:
                self._active_decision_context.setdefault("consume_calls", []).append(entry)
            elif self._session_mode == SESSION_MODE_PRODUCTION_LIFECYCLE:
                self._channel_trusted = False
                self.untracked_consume_calls.append(entry)

    def _handle_retrieve_evidence_profile_event(self, frame: Any, event: str, arg: Any) -> None:
        """Independently intercept & verify real A04 ContextManager.retrieve_evidence calls (R3-GPT-01)."""
        f_self = frame.f_locals.get("self")
        if f_self is None:
            return
        if not _frame_matches_bound_method(frame, f_self, "retrieve_evidence"):
            return

        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            self._uncovered_thread_detected = True
            self._call_chain_complete = False
            self._channel_trusted = False
            self._blocked_reason = "UNCOVERED_THREAD_READ_CALL"
            return

        # 1. Verify authorized A04 production ContextManager class (rejects fake/test-double readers!)
        if not _is_authorized_a04_context_manager(f_self):
            if event == "call":
                self._channel_trusted = False
                self.unauthorized_reader_invocations.append(
                    {
                        "function": "retrieve_evidence",
                        "observed_object_id": id(f_self),
                        "observed_class": f"{type(f_self).__module__}.{type(f_self).__name__}",
                        "caller": frame.f_back.f_code.co_name if frame.f_back is not None else "<root>",
                    }
                )
            return

        # 2. Verify live reader object identity (`is`) against bound/prior ContextManager
        if event == "call":
            if self._bound_context_manager is not None and f_self is not self._bound_context_manager:
                self._channel_trusted = False
                self.shadow_reader_invocations.append(
                    {
                        "reason": "DIFFERS_FROM_BOUND_CONTEXT_MANAGER",
                        "observed_object_id": id(f_self),
                        "expected_object_id": id(self._bound_context_manager),
                        "observed_class": f"{type(f_self).__module__}.{type(f_self).__name__}",
                    }
                )
                return
            if (
                self._bound_context_manager is None
                and self._observed_reader_objects
                and f_self is not self._observed_reader_objects[-1]
            ):
                self._channel_trusted = False
                self.shadow_reader_invocations.append(
                    {
                        "reason": "MULTIPLE_DISTINCT_CONTEXT_MANAGERS_IN_SINGLE_RUN",
                        "observed_object_id": id(f_self),
                        "prior_object_id": id(self._observed_reader_objects[-1]),
                        "observed_class": f"{type(f_self).__module__}.{type(f_self).__name__}",
                    }
                )
                return

            self._last_read_entry_pending_unwind = None
            if self._active_read_stack:
                self._channel_trusted = False
                self.integrity_violations.append("REENTRANT_RETRIEVE_EVIDENCE_READ")

            loc = frame.f_locals
            reader_task_id = getattr(getattr(f_self, "task_contract", None), "task_id", None)
            req_task_id = loc.get("request_task_id")
            read_op = loc.get("operation")
            read_eid = loc.get("evidence_id")
            read_dec_id = loc.get("decision_id")
            cancel_tok = loc.get("cancel_token")
            tok_matched, tok_err = self._verify_observed_cancel_token(
                cancel_tok, source="A04_RETRIEVE_EVIDENCE", allow_authoritative_bind=False
            )
            # In UNBOUND state, a non-None cancel_token on a non-cancelling read is simply not a trusted cancel authority
            # (it does NOT corrupt a legitimate non-cancellation read; it only blocks cancellation certification!)
            if tok_err == "UNBOUND_TOKEN_AUTHORITY":
                tok_err = None
            eff_tok = cancel_tok if tok_matched else None

            if f_self not in self._observed_reader_objects:
                self._observed_reader_objects.append(f_self)

            # IF02-R5-GPT-02 (NC-15): Verify TaskContract snapshot integrity on EVERY direct A04 read entry!
            if self._bound_context_manager is not None:
                self._verify_bound_cm_contract_integrity(stage="retrieve_evidence_call", raise_on_drift=False)
            else:
                obs_snap = _snapshot_task_contract(f_self)
                if obs_snap is None:
                    self._channel_trusted = False
                    self._append_unique_violation("CONTEXT_MANAGER_MISSING_TASK_CONTRACT_SNAPSHOT:retrieve_evidence_call")
                elif self._first_observed_cm_contract_snapshot is None:
                    self._first_observed_cm_contract_snapshot, self._first_observed_cm_contract_sha256 = obs_snap
                    obs_eff, obs_eff_err = _extract_contract_effective_budget(f_self)
                    if obs_eff_err is not None or obs_eff is None:
                        self._channel_trusted = False
                        self._append_unique_violation(
                            f"CONTEXT_MANAGER_INVALID_BUDGET_LIMITS:retrieve_evidence_call:{obs_eff_err}"
                        )
                    else:
                        self._first_observed_cm_effective_budget = obs_eff
                        self._effective_budget_ceiling = _merge_stricter_effective_ceiling(
                            self._effective_budget_ceiling, obs_eff
                        )
                elif obs_snap[0] != self._first_observed_cm_contract_snapshot:
                    self._channel_trusted = False
                    self._append_unique_violation(
                        f"CONTEXT_MANAGER_TASK_CONTRACT_DRIFT:retrieve_evidence_call:"
                        f"expected_sha256={self._first_observed_cm_contract_sha256},got_sha256={obs_snap[1]}"
                    )
            self._verify_controller_contract_integrity(stage="retrieve_evidence_call", raise_on_violation=False)

            self._active_read_stack.append(
                {
                    "frame_id": id(frame),
                    "call_seq": self._next_event_seq(),
                    "reader_obj": f_self,
                    "reader_object_id": id(f_self),
                    "reader_class": f"{type(f_self).__module__}.{type(f_self).__name__}",
                    "reader_task_id": str(reader_task_id) if reader_task_id is not None else None,
                    "request_task_id": str(req_task_id) if req_task_id is not None else None,
                    "operation": str(read_op) if isinstance(read_op, str) else None,
                    "evidence_id": str(read_eid) if isinstance(read_eid, str) else None,
                    "decision_id_arg": str(read_dec_id).strip() if isinstance(read_dec_id, str) and read_dec_id.strip() else None,
                    "cancel_token": eff_tok,
                    "cancel_token_matched_trusted": bool(tok_matched),
                    "cancel_token_error": tok_err,
                    "cancelled_before_call": _check_cancel_token_cancelled(eff_tok),
                    "caller": frame.f_back.f_code.co_name if frame.f_back is not None else "<root>",
                }
            )
        elif event == "return":
            if not self._active_read_stack:
                return
            if self._active_read_stack[-1]["frame_id"] != id(frame):
                # Unmatched frame (e.g., shadow reader rejected on call)
                return
            rec = self._active_read_stack.pop()
            facts = _extract_read_return_facts(
                arg,
                reader_obj=rec["reader_obj"],
                operation=rec["operation"],
                evidence_id=rec["evidence_id"],
            )
            ret_seq = self._next_event_seq()
            cancelled_after = _check_cancel_token_cancelled(rec["cancel_token"])

            entry: dict[str, Any] = {
                "task_id": self.task_id,
                "reader_object_id": rec["reader_object_id"],
                "reader_class": rec["reader_class"],
                "reader_task_id": rec["reader_task_id"],
                "request_task_id": rec["request_task_id"],
                "operation": rec["operation"],
                "evidence_id_arg": rec["evidence_id"],
                "decision_id_arg": rec["decision_id_arg"],
                "caller": rec["caller"],
                "call_seq": rec["call_seq"],
                "return_seq": ret_seq,
                "read_succeeded_observed": bool(facts["read_succeeded_observed"]),
                "exited_via_exception": False,
                "cancelled_via_exception": False,
                "cancel_token_matched_trusted": bool(rec["cancel_token_matched_trusted"]),
                "cancel_token_error": rec["cancel_token_error"],
                "return_kind": facts["return_kind"],
                "slice_count": facts["slice_count"],
                "observed_evidence_id": facts.get("evidence_id"),
                "observed_source_sha256": facts.get("source_sha256"),
                "observed_excerpt_sha256": facts.get("excerpt_sha256"),
                "observed_locator": facts.get("locator"),
                "observed_byte_length": facts.get("byte_length"),
                "cancelled_before_call": bool(rec["cancelled_before_call"]),
                "cancelled_at_return": bool(cancelled_after),
                "observed_exception_type": None,
                "observed_error_code": None,
            }
            if arg is None:
                # Immediately followed by PEP 669 PY_UNWIND ONLY if this frame actually exited via exception!
                self._last_read_entry_pending_unwind = (frame.f_code, entry)
            if rec["cancel_token_matched_trusted"] and (rec["cancelled_before_call"] or cancelled_after):
                self._record_cancel_event(
                    {
                        "source": "A04_READ_CANCEL_TOKEN_CANCELLED",
                        "token_id": id(rec["cancel_token"]) if rec["cancel_token"] is not None else None,
                        "reason": _read_cancel_token_reason(rec["cancel_token"]),
                        "seq": rec["call_seq"] if rec["cancelled_before_call"] else ret_seq,
                    }
                )
            self.read_events.append(entry)

            # IF02-R5-GPT-02 (NC-15): Re-verify TaskContract snapshot & controller budget on read RETURN!
            if self._bound_context_manager is not None:
                self._verify_bound_cm_contract_integrity(stage="retrieve_evidence_return", raise_on_drift=False)
            elif self._first_observed_cm_contract_snapshot is not None:
                ret_snap = _snapshot_task_contract(rec["reader_obj"])
                if ret_snap is None or ret_snap[0] != self._first_observed_cm_contract_snapshot:
                    self._channel_trusted = False
                    self._append_unique_violation(
                        f"CONTEXT_MANAGER_TASK_CONTRACT_DRIFT:retrieve_evidence_return:"
                        f"expected_sha256={self._first_observed_cm_contract_sha256},"
                        f"got_sha256={ret_snap[1] if ret_snap else 'INVALID'}"
                    )
            self._verify_controller_contract_integrity(stage="retrieve_evidence_return", raise_on_violation=False)

            if self._active_retrieval_decision is not None:
                self._active_retrieval_decision["read_calls"].append(entry)
            elif self._active_decision_context is not None:
                self._active_decision_context.setdefault("read_calls", []).append(entry)
            elif self._session_mode == SESSION_MODE_PRODUCTION_LIFECYCLE:
                self._channel_trusted = False
                self.untracked_read_calls.append(entry)

    def _find_retired_controller_record(self, obj: Any) -> dict[str, Any] | None:
        """Locate retirement record for `obj` strictly by live Python object identity (`is`), NEVER bare `id()`."""
        if obj is None:
            return None
        for rec in self._retired_controllers:
            if rec["controller"] is obj:
                return rec
        return None

    def _verify_retired_controllers_immutable(self, *, stage: str) -> bool:
        """Verify no retired same-task controller mutated after retirement (catches direct attribute or off-profiler mutation)."""
        all_ok = True
        for rec in self._retired_controllers:
            ret_ctrl = rec["controller"]
            ret_snap = rec["snapshot"]
            seg_idx = rec["segment_index"]
            cur_snap = _snapshot_controller_authority_state(ret_ctrl)
            diff = _diff_controller_authority_snapshots(ret_snap, cur_snap)
            if diff:
                all_ok = False
                self._channel_trusted = False
                changed_cols = ",".join(sorted(diff.keys()))
                self._append_unique_violation(
                    f"RETIRED_CONTROLLER_POST_RETIREMENT_STATE_MUTATION:{stage}:seg={seg_idx}:{changed_cols}"
                )
        return all_ok

    def _handle_retired_controller_profile_event(
        self,
        frame: Any,
        event: str,
        arg: Any,
        *,
        method_name: str,
        ret_rec: dict[str, Any],
    ) -> None:
        """Detect & classify authority calls on a retired same-task controller without raising inside profiler (IF02-R8-GPT-01 / NC-19)."""
        f_self = frame.f_locals.get("self")
        if f_self is None or f_self is not ret_rec["controller"]:
            return
        if not _frame_matches_bound_method(frame, f_self, method_name):
            return
        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            return

        if event == "call":
            # Skip internal nested sub-calls (e.g. check_time_and_steps inside consume_retrieve_evidence_step / precheck_and_reserve_model_call)
            if self._active_retired_call_stack and self._active_retired_call_stack[-1]["controller"] is f_self:
                return
            self._last_retired_entry_pending_unwind = None
            before_state = _snapshot_controller_authority_state(f_self)
            self._active_retired_call_stack.append(
                {
                    "frame_id": id(frame),
                    "controller": f_self,
                    "retired_segment_index": ret_rec["segment_index"],
                    "method_name": method_name,
                    "call_seq": self._next_event_seq(),
                    "before_state": before_state,
                    "caller": frame.f_back.f_code.co_name if frame.f_back is not None else "<root>",
                }
            )
        elif event == "return":
            if not self._active_retired_call_stack or self._active_retired_call_stack[-1]["frame_id"] != id(frame):
                return
            rec = self._active_retired_call_stack.pop()
            after_state = _snapshot_controller_authority_state(f_self)
            changed_fields = _diff_controller_authority_snapshots(rec["before_state"], after_state)
            state_changed = bool(changed_fields)
            ret_seq = self._next_event_seq()
            seg_idx = rec["retired_segment_index"]

            rejected_via_exception = False
            if state_changed:
                authority_effect = "CONSUMED_OR_MUTATED"
                changed_cols = ",".join(sorted(changed_fields.keys()))
                violation_code = (
                    f"RETIRED_CONTROLLER_AUTHORITY_VIOLATION:{method_name}:CONSUMED_OR_MUTATED:seg={seg_idx}:{changed_cols}"
                )
            elif method_name == "consume_retry_if_pending":
                if arg is True:
                    authority_effect = "CONSUMED_OR_MUTATED"
                    violation_code = f"RETIRED_CONTROLLER_AUTHORITY_VIOLATION:{method_name}:CONSUMED_OR_MUTATED:seg={seg_idx}"
                elif arg is False:
                    authority_effect = "NO_OP_FALSE"
                    violation_code = f"RETIRED_CONTROLLER_STALE_AUTHORITY_ATTEMPT:{method_name}:NO_OP_FALSE:seg={seg_idx}"
                else:
                    rejected_via_exception = True
                    authority_effect = "REJECTED_BY_A02_NO_EFFECT"
                    violation_code = f"RETIRED_CONTROLLER_STALE_AUTHORITY_ATTEMPT_REJECTED:{method_name}:seg={seg_idx}"
            elif method_name in (
                "consume_retrieve_evidence_step",
                "precheck_and_reserve_model_call",
                "reconcile_model_call",
            ):
                if arg is not None:
                    authority_effect = "CONSUMED_OR_MUTATED"
                    violation_code = f"RETIRED_CONTROLLER_AUTHORITY_VIOLATION:{method_name}:CONSUMED_OR_MUTATED:seg={seg_idx}"
                else:
                    rejected_via_exception = True
                    authority_effect = "REJECTED_BY_A02_NO_EFFECT"
                    violation_code = f"RETIRED_CONTROLLER_STALE_AUTHORITY_ATTEMPT_REJECTED:{method_name}:seg={seg_idx}"
            elif method_name == "precheck_tool_call":
                if arg is not None:
                    authority_effect = "AUTHORITY_GRANTED_NO_MUTATION"
                    violation_code = (
                        f"RETIRED_CONTROLLER_AUTHORITY_VIOLATION:{method_name}:AUTHORITY_GRANTED_NO_MUTATION:seg={seg_idx}"
                    )
                else:
                    rejected_via_exception = True
                    authority_effect = "REJECTED_BY_A02_NO_EFFECT"
                    violation_code = f"RETIRED_CONTROLLER_STALE_AUTHORITY_ATTEMPT_REJECTED:{method_name}:seg={seg_idx}"
            elif method_name == "check_time_and_steps":
                authority_effect = "AUTHORITY_GRANTED_NO_MUTATION"
                violation_code = (
                    f"RETIRED_CONTROLLER_AUTHORITY_VIOLATION:{method_name}:AUTHORITY_GRANTED_NO_MUTATION:seg={seg_idx}"
                )
            else:
                authority_effect = "NO_OP_STATE_CALL"
                violation_code = f"RETIRED_CONTROLLER_STALE_AUTHORITY_ATTEMPT:{method_name}:NO_OP_STATE_CALL:seg={seg_idx}"

            entry: dict[str, Any] = {
                "task_id": self.task_id,
                "method_name": method_name,
                "retired_segment_index": seg_idx,
                "retired_controller_object_id": id(f_self),
                "retired_controller_class": f"{type(f_self).__module__}.{type(f_self).__name__}",
                "active_controller_object_id": self.controller_object_id,
                "caller": rec["caller"],
                "call_seq": rec["call_seq"],
                "return_seq": ret_seq,
                "attempted": True,
                "rejected_via_exception": rejected_via_exception,
                "observed_exception_type": None,
                "observed_error_code": None,
                "returned_value_type": type(arg).__name__,
                "returned_bool": arg if isinstance(arg, bool) else None,
                "state_changed": state_changed,
                "changed_fields": changed_fields,
                "authority_effect": authority_effect,
                "violation_code": violation_code,
            }
            if arg is None:
                self._last_retired_entry_pending_unwind = (frame.f_code, entry)
            self._channel_trusted = False
            self.retired_controller_events.append(entry)
            self._append_unique_violation(violation_code)

    def _handle_controller_cumulative_profile_event(
        self, frame: Any, event: str, arg: Any, *, method_name: str
    ) -> None:
        """Independently track real A02 retry/obligation/time/metering/reservation calls on active & retired controllers (IF02-R6/R7/R8)."""
        f_self = frame.f_locals.get("self")
        if f_self is None:
            return
        if f_self is not self.controller:
            # Distinguish retired same-task controllers from completely unrelated controllers (IF02-R8-GPT-01 / NC-19).
            ret_rec = self._find_retired_controller_record(f_self)
            if ret_rec is not None:
                self._handle_retired_controller_profile_event(
                    frame,
                    event,
                    arg,
                    method_name=method_name,
                    ret_rec=ret_rec,
                )
            return
        if method_name == "check_time_and_steps":
            return
        if not _frame_matches_bound_method(frame, f_self, method_name):
            return
        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            return
        if event == "call":
            self._verify_controller_contract_integrity(
                stage=f"controller_{method_name}_call",
                controller_override=f_self,
                raise_on_violation=False,
            )
        elif event == "return":
            # Authoritative A02 state machine transitions for pending_error_retry (IF02-R7-GPT-01 / NC-17)
            if method_name == "record_tool_error":
                cur_pend, _ = _read_controller_pending_error_retry(f_self)
                if cur_pend is True:
                    self._expected_pending_error_retry = True
            elif method_name == "record_tool_success":
                cur_pend, _ = _read_controller_pending_error_retry(f_self)
                if cur_pend is False:
                    self._expected_pending_error_retry = False
            elif method_name == "consume_retry_if_pending":
                # Only clear expected pending obligation when consume_retry_if_pending genuinely returned True!
                if arg is True:
                    cur_pend, _ = _read_controller_pending_error_retry(f_self)
                    if cur_pend is False:
                        self._expected_pending_error_retry = False
            self._verify_controller_contract_integrity(
                stage=f"controller_{method_name}_return",
                controller_override=f_self,
                raise_on_violation=False,
            )

    def _profiler(self, frame: Any, event: str, arg: Any) -> None:
        fn_name = frame.f_code.co_name
        if fn_name == "consume_retrieve_evidence_step":
            self._handle_consume_profile_event(frame, event, arg)
        elif fn_name == "retrieve_evidence":
            self._handle_retrieve_evidence_profile_event(frame, event, arg)
        elif fn_name == "cancel" or fn_name == "is_cancelled":
            self._handle_cancel_token_profile_event(frame, event, arg, method_name=fn_name)
        elif fn_name == "evaluate_retrieve_evidence_admission":
            self._handle_admission_profile_event(frame, event, arg)
        elif fn_name == "run":
            self._handle_runtime_run_profile_event(frame, event)
        elif fn_name in (
            "consume_retry_if_pending",
            "record_tool_error",
            "record_tool_success",
            "reconcile_model_call",
            "precheck_and_reserve_model_call",
            "release_reservation",
            "precheck_tool_call",
            "check_time_and_steps",
        ):
            self._handle_controller_cumulative_profile_event(frame, event, arg, method_name=fn_name)

    # =========================================================================
    # Authoritative A01 IndependentBudgetObserverProtocol ABI (4 keyword-only methods)
    # =========================================================================

    def attach_controller(
        self,
        *,
        task_id: str,
        controller: Any,
        resumed: bool = False,
    ) -> None:
        """Bind the live A02 controller object, capture true initial baseline, and arm observation."""
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValueError("task_id must be a non-empty string")
        if self._finalized:
            raise RuntimeError("OBSERVER_SESSION_ALREADY_FINALIZED: create a new production observer per task run")
        if self._aborted:
            raise RuntimeError("OBSERVER_SESSION_ALREADY_ABORTED: aborted observer cannot be reused")

        init_s, init_r = _validate_controller_contract(controller)
        ctrl_eff, ctrl_eff_err = _extract_controller_effective_budget(controller)
        if ctrl_eff_err is not None or ctrl_eff is None:
            self._channel_trusted = False
            self._append_unique_violation(f"CONTROLLER_INVALID_EFFECTIVE_BUDGET:attach_controller:{ctrl_eff_err}")
            raise ValueError(f"OBSERVER_CONTROLLER_INVALID_EFFECTIVE_BUDGET: {ctrl_eff_err}")

        if self._bound_context_manager is not None:
            # Verify pre-bound CM contract has not drifted and matches task_id BEFORE attaching controller
            cm_tid = getattr(getattr(self._bound_context_manager, "task_contract", None), "task_id", None)
            if cm_tid != task_id:
                self._channel_trusted = False
                self._append_unique_violation(
                    f"CONTEXT_MANAGER_TASK_CONTRACT_MISMATCH:attach_controller:cm_task={cm_tid!r},expected={task_id!r}"
                )
                raise ValueError(
                    f"OBSERVER_CONTEXT_MANAGER_TASK_MISMATCH: got {cm_tid!r}, expected {task_id!r}"
                )
            self._verify_bound_cm_contract_integrity(stage="attach_controller", raise_on_drift=True)

        if self._prebound_task_id is not None and task_id != self._prebound_task_id:
            self.integrity_violations.append(
                f"PREBOUND_TASK_ID_MISMATCH:got={task_id!r},expected={self._prebound_task_id!r}"
            )
            raise ValueError(
                f"OBSERVER_PREBOUND_TASK_ID_MISMATCH: got {task_id!r}, expected {self._prebound_task_id!r}"
            )
        if self._prebound_controller is not None and not resumed and controller is not self._prebound_controller:
            self.integrity_violations.append("UNEXPECTED_PREBOUND_CONTROLLER_REPLACEMENT")
            raise RuntimeError("OBSERVER_UNEXPECTED_CONTROLLER_REPLACEMENT: controller does not match prebound object")

        if self._observing:
            if task_id != self.task_id:
                self.integrity_violations.append(
                    f"CROSS_TASK_ACTIVE_SESSION:active={self.task_id!r},new={task_id!r}"
                )
                raise RuntimeError(
                    f"OBSERVER_CROSS_TASK_ACTIVE_SESSION: active task {self.task_id!r} cannot attach {task_id!r}"
                )
            if not resumed:
                self.integrity_violations.append("DUPLICATE_ACTIVE_SESSION_OR_CONTROLLER_REPLACEMENT")
                raise RuntimeError(
                    "OBSERVER_DUPLICATE_ACTIVE_SESSION: attach_controller called while session is already active (resumed=False)"
                )
            if self._active_retrieval_decision is not None:
                self.integrity_violations.append("UNFINISHED_RETRIEVE_DECISION_ON_RESUME")
                raise RuntimeError(
                    "OBSERVER_UNFINISHED_RETRIEVE_DECISION_ON_RESUME: cannot resume with open RETRIEVE_EVIDENCE decision"
                )
            # IF02-R8-GPT-01 (NC-19): Enforce unique active authority — forbid re-attaching active or retired controllers!
            if controller is self.controller:
                self._channel_trusted = False
                code = "DUPLICATE_ACTIVE_CONTROLLER_REATTACH_ON_RESUME"
                self._append_unique_violation(code)
                raise RuntimeError(
                    f"OBSERVER_RETIRED_CONTROLLER_AUTHORITY_VIOLATION:{code}: cannot hand off controller to itself"
                )
            ret_match = self._find_retired_controller_record(controller)
            if ret_match is not None:
                self._channel_trusted = False
                code = f"RETIRED_CONTROLLER_REATTACHMENT_FORBIDDEN:seg={ret_match['segment_index']}"
                self._append_unique_violation(code)
                raise RuntimeError(
                    f"OBSERVER_RETIRED_CONTROLLER_AUTHORITY_VIOLATION:{code}: retired same-task controller cannot regain authority"
                )
            self._verify_retired_controllers_immutable(stage="attach_controller_resumed")
            prev_s, prev_r = _read_controller_counters(self.controller)
            if init_s < prev_s or init_r < prev_r:
                self.integrity_violations.append(
                    f"NON_MONOTONIC_RESUMED_BASELINE:new=({init_s},{init_r})<prev=({prev_s},{prev_r})"
                )
                raise ValueError(
                    f"OBSERVER_NON_MONOTONIC_RESUMED_BASELINE: resumed ({init_s},{init_r}) < prior ({prev_s},{prev_r})"
                )
            # IF02-R6-GPT-01 (NC-16): Snapshot outgoing controller's FULL cumulative state into high-water mark BEFORE checking new controller!
            prev_cum, prev_cum_err = _read_controller_cumulative_state(self.controller)
            if prev_cum_err is not None or prev_cum is None:
                self._channel_trusted = False
                self._append_unique_violation(f"CONTROLLER_INVALID_CUMULATIVE_STATE:attach_controller_prev:{prev_cum_err}")
                raise RuntimeError(f"OBSERVER_CUMULATIVE_BUDGET_CONTINUITY_VIOLATION:prev:{prev_cum_err}")
            self._cumulative_high_water = _merge_cumulative_high_water(self._cumulative_high_water, prev_cum)
            # IF02-R7-GPT-01/02 (NC-17/18): Snapshot outgoing pending obligation, active reservations & real elapsed time!
            prev_res, prev_res_err = _read_controller_active_reservations(self.controller)
            if prev_res_err is not None:
                self._channel_trusted = False
                self._append_unique_violation(f"CONTROLLER_INVALID_RESERVATIONS:attach_controller_prev:{prev_res_err}")
                raise RuntimeError(f"OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:prev_reservations:{prev_res_err}")
            if prev_res is not None and (prev_res[0] > 0 or prev_res[1] > 0.0):
                self._channel_trusted = False
                code = f"UNRELEASED_ACTIVE_RESERVATION_ON_MIGRATION:attach_controller_resumed:tokens={prev_res[0]},usd={prev_res[1]}"
                self._append_unique_violation(code)
                raise RuntimeError(f"OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:{code}")
            prev_pend, prev_pend_err = _read_controller_pending_error_retry(self.controller)
            if prev_pend_err is not None:
                self._channel_trusted = False
                self._append_unique_violation(f"CONTROLLER_INVALID_PENDING_RETRY:attach_controller_prev:{prev_pend_err}")
                raise RuntimeError(f"OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:prev_pending:{prev_pend_err}")
            if prev_pend is True:
                self._expected_pending_error_retry = True
            prev_elapsed, prev_el_err = _read_controller_elapsed_sec(self.controller)
            if prev_el_err is not None:
                self._channel_trusted = False
                self._append_unique_violation(f"CONTROLLER_INVALID_ELAPSED_TIME:attach_controller_prev:{prev_el_err}")
                raise RuntimeError(f"OBSERVER_TRUSTED_STATE_MIGRATION_VIOLATION:prev_elapsed:{prev_el_err}")
            if prev_elapsed is not None and (
                self._elapsed_high_water_sec is None or prev_elapsed > self._elapsed_high_water_sec
            ):
                self._elapsed_high_water_sec = prev_elapsed
            # Verify resumed controller: cumulative continuity (NC-16), pending obligation (NC-17), elapsed time (NC-18), & ceiling (NC-14)!
            self._verify_controller_contract_integrity(
                stage="attach_controller_resumed",
                controller_override=controller,
                extra_elapsed_floor_sec=prev_elapsed,
                raise_on_violation=True,
            )
            if self._active_segment is not None:
                self._active_segment["final_controller_state"] = {
                    "steps_used": prev_s,
                    "retrieve_evidence_steps_used": prev_r,
                }
                self._active_segment["final_cumulative_state"] = dict(prev_cum)
                self._active_segment["final_pending_error_retry"] = prev_pend
                self._active_segment["final_elapsed_sec"] = prev_elapsed
            # Permanently retire outgoing controller with immutable state snapshot BEFORE activating new controller (NC-19)
            outgoing_ctrl = self.controller
            outgoing_seg_idx = len(self._segments) - 1 if self._segments else 0
            outgoing_snap = _snapshot_controller_authority_state(outgoing_ctrl)
            self._retired_controllers.append(
                {
                    "segment_index": outgoing_seg_idx,
                    "controller": outgoing_ctrl,
                    "retired_at_seq": self._next_event_seq(),
                    "snapshot": outgoing_snap,
                }
            )
            self._restore_profiler()
        else:
            # IF02-R5/R6/R7: Initial controller MUST satisfy effective budget ceiling & valid cumulative/obligation/time state!
            self._verify_controller_contract_integrity(
                stage="attach_controller_initial",
                controller_override=controller,
                raise_on_violation=True,
            )

        init_cum, _ = _read_controller_cumulative_state(controller)
        if init_cum is not None and self._initial_cumulative_state is None:
            self._initial_cumulative_state = dict(init_cum)
        init_pend, _ = _read_controller_pending_error_retry(controller)
        if init_pend is not None and self._expected_pending_error_retry is None:
            self._expected_pending_error_retry = init_pend
        elif init_pend is True:
            self._expected_pending_error_retry = True
        init_elapsed, _ = _read_controller_elapsed_sec(controller)
        if init_elapsed is not None and self._obs_time_anchor_mono is None:
            self._obs_time_anchor_mono = time.perf_counter()
            self._obs_time_anchor_elapsed = init_elapsed
            self._elapsed_high_water_sec = init_elapsed

        self._session_mode = SESSION_MODE_PRODUCTION_LIFECYCLE
        self.task_id = task_id
        if self._trusted_controller_effective_budget is None:
            self._trusted_controller_effective_budget = dict(ctrl_eff)
        self._effective_budget_ceiling = _merge_stricter_effective_ceiling(
            self._effective_budget_ceiling, ctrl_eff
        )
        if self._bound_cancel_token is not None:
            cross_err = _register_token_task_ownership(self._bound_cancel_token, task_id)
            if cross_err is not None:
                self._channel_trusted = False
                self.integrity_violations.append(cross_err)
        self.controller = controller
        self.controller_object_id = id(controller)
        self.controller_class = f"{type(controller).__module__}.{type(controller).__name__}"
        if resumed:
            self._resumed_seen = True

        init_snap = {"steps_used": init_s, "retrieve_evidence_steps_used": init_r}
        if self.initial_controller_state is None:
            self.initial_controller_state = dict(init_snap)

        seg = {
            "task_id": task_id,
            "resumed": bool(resumed),
            "controller_object_id": self.controller_object_id,
            "controller_class": self.controller_class,
            "initial_controller_state": dict(init_snap),
            "final_controller_state": None,
        }
        self._segments.append(seg)
        self._segment_controllers.append(controller)
        self._active_segment = seg

        self._attach_thread_id = threading.get_ident()
        try:
            self._install_profiler()
        except Exception:
            self._observing = False
            raise
        self._observing = True

    def on_model_decision(
        self,
        *,
        task_id: str,
        decision_id: str,
        action: str,
        evidence_id: str | None = None,
        operation: str | None = None,
    ) -> None:
        """Record model decision correlation for both ordinary tools and RETRIEVE_EVIDENCE."""
        if not self._observing or self._finalized or self._aborted:
            self.integrity_violations.append("ON_MODEL_DECISION_OUTSIDE_ACTIVE_SESSION")
            raise RuntimeError("OBSERVER_NOT_ACTIVE: on_model_decision requires an active attached session")
        if task_id != self.task_id:
            self._channel_trusted = False
            self.integrity_violations.append(f"CROSS_TASK_DECISION:got={task_id!r},expected={self.task_id!r}")
            raise ValueError(f"OBSERVER_CROSS_TASK_DECISION: got {task_id!r}, expected {self.task_id!r}")
        if not isinstance(decision_id, str) or not decision_id.strip():
            self._channel_trusted = False
            self.integrity_violations.append("EMPTY_DECISION_ID")
            raise ValueError("decision_id must be a non-empty string")
        if not isinstance(action, str) or not action.strip():
            self._channel_trusted = False
            self.integrity_violations.append("EMPTY_ACTION")
            raise ValueError("action must be a non-empty string")

        dec_key = decision_id.strip()
        if dec_key in self._seen_decision_ids:
            self._channel_trusted = False
            self.integrity_violations.append(f"DUPLICATE_DECISION_ID:{dec_key}")
            raise ValueError(f"OBSERVER_DUPLICATE_DECISION_ID: {dec_key!r} already observed in this session")

        if self._active_retrieval_decision is not None:
            open_id = self._active_retrieval_decision.get("decision_id")
            self._channel_trusted = False
            self.integrity_violations.append(f"UNFINISHED_RETRIEVE_DECISION:{open_id}")
            raise RuntimeError(
                f"OBSERVER_UNFINISHED_RETRIEVE_DECISION: prior RETRIEVE_EVIDENCE decision {open_id!r} was not finished"
            )

        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            self._uncovered_thread_detected = True
            self._call_chain_complete = False
            self._channel_trusted = False
            self._blocked_reason = "UNCOVERED_THREAD_CALLBACK:on_model_decision"
            self.integrity_violations.append("UNCOVERED_THREAD_CALLBACK:on_model_decision")
            raise RuntimeError(
                "OBSERVER_UNCOVERED_THREAD_BOUNDARY: on_model_decision invoked on thread not covered by profiler"
            )

        sb, rb = _read_controller_counters(self.controller)
        self._verify_bound_cm_contract_integrity(stage="on_model_decision", raise_on_drift=False)
        self._verify_controller_contract_integrity(stage="on_model_decision", raise_on_violation=False)
        self._seen_decision_ids.add(dec_key)
        self._model_decisions.append(
            {
                "task_id": task_id,
                "decision_id": dec_key,
                "action": action,
                "evidence_id": evidence_id,
                "operation": operation,
                "steps_used_before": sb,
                "retrieve_evidence_steps_before": rb,
            }
        )
        if action == "RETRIEVE_EVIDENCE":
            start_seq = self._next_event_seq()
            init_cancel_events: list[dict[str, Any]] = []
            if (
                self._token_authority_state == TOKEN_STATE_LOCKED_TOKEN
                and self._trusted_cancel_token is not None
                and _check_cancel_token_cancelled(self._trusted_cancel_token)
            ):
                init_cancel_events.append(
                    {
                        "source": "BOUND_CANCEL_TOKEN_ALREADY_CANCELLED_AT_DECISION",
                        "token_id": id(self._trusted_cancel_token),
                        "reason": _read_cancel_token_reason(self._trusted_cancel_token),
                        "seq": start_seq,
                    }
                )
            self._active_retrieval_decision = {
                "task_id": task_id,
                "decision_id": dec_key,
                "evidence_id": evidence_id,
                "operation": operation,
                "start_seq": start_seq,
                "steps_used_before": sb,
                "retrieve_evidence_steps_before": rb,
                "consume_calls": [],
                "read_calls": [],
                "cancel_events": init_cancel_events,
                "admission_events": [],
            }

    def on_retrieve_evidence_finished(
        self,
        *,
        task_id: str,
        decision_id: str,
        read_succeeded: bool,
        cancelled: bool = False,
        diagnostic_code: str | None = None,
    ) -> None:
        """Correlate independently observed authoritative A02 consume + A04 read calls with outcome signal (R3-GPT-01)."""
        if not self._observing or self._finalized or self._aborted:
            self.integrity_violations.append("ON_RETRIEVE_FINISHED_OUTSIDE_ACTIVE_SESSION")
            raise RuntimeError("OBSERVER_NOT_ACTIVE: on_retrieve_evidence_finished requires an active attached session")
        if task_id != self.task_id:
            self._channel_trusted = False
            self.integrity_violations.append(f"CROSS_TASK_RETRIEVE_FINISH:got={task_id!r},expected={self.task_id!r}")
            raise ValueError(f"OBSERVER_CROSS_TASK_RETRIEVE_FINISH: got {task_id!r}, expected {self.task_id!r}")

        act = self._active_retrieval_decision
        if act is None:
            self._channel_trusted = False
            self.integrity_violations.append(f"UNMATCHED_RETRIEVE_FINISH:{decision_id}")
            raise RuntimeError(
                f"OBSERVER_UNMATCHED_RETRIEVE_FINISH: no open RETRIEVE_EVIDENCE decision for {decision_id!r}"
            )
        dec_key = decision_id.strip() if isinstance(decision_id, str) else ""
        if act["decision_id"] != dec_key:
            self._channel_trusted = False
            self.integrity_violations.append(
                f"MISMATCHED_RETRIEVE_FINISH:expected={act['decision_id']!r},got={dec_key!r}"
            )
            raise RuntimeError(
                f"OBSERVER_MISMATCHED_RETRIEVE_FINISH: expected {act['decision_id']!r}, got {dec_key!r}"
            )

        self._active_retrieval_decision = None
        self._last_read_entry_pending_unwind = None
        self._last_consume_entry_pending_unwind = None

        if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
            self._uncovered_thread_detected = True
            self._call_chain_complete = False
            self._channel_trusted = False
            self._blocked_reason = "UNCOVERED_THREAD_CALLBACK:on_retrieve_evidence_finished"
            self.integrity_violations.append("UNCOVERED_THREAD_CALLBACK:on_retrieve_evidence_finished")
            raise RuntimeError(
                "OBSERVER_UNCOVERED_THREAD_BOUNDARY: on_retrieve_evidence_finished invoked on uncovered thread"
            )

        if (
            self._token_authority_state == TOKEN_STATE_LOCKED_TOKEN
            and self._trusted_cancel_token is not None
            and _check_cancel_token_cancelled(self._trusted_cancel_token)
        ):
            tok_id = id(self._trusted_cancel_token)
            if not any(ce.get("token_id") == tok_id for ce in act["cancel_events"]):
                act["cancel_events"].append(
                    {
                        "source": "BOUND_CANCEL_TOKEN_CANCELLED_BY_FINISH",
                        "token_id": tok_id,
                        "reason": _read_cancel_token_reason(self._trusted_cancel_token),
                        "seq": self._next_event_seq(),
                    }
                )

        sa, ra = _read_controller_counters(self.controller)
        self._verify_bound_cm_contract_integrity(stage="on_retrieve_evidence_finished", raise_on_drift=False)
        self._verify_controller_contract_integrity(stage="on_retrieve_evidence_finished", raise_on_violation=False)
        sb = act["steps_used_before"]
        rb = act["retrieve_evidence_steps_before"]
        sd = sa - sb
        rd = ra - rb
        calls = list(act["consume_calls"])
        read_calls = list(act["read_calls"])
        cancel_events = list(act["cancel_events"])
        admission_events = list(act["admission_events"])
        prof_sd = sum(int(c["steps_used_delta"]) for c in calls)
        prof_rd = sum(int(c["retrieve_evidence_steps_delta"]) for c in calls)

        call_chain_matched = (sd == prof_sd) and (rd == prof_rd)
        if not call_chain_matched:
            self._call_chain_complete = False
            self._uncovered_thread_detected = True
            self._channel_trusted = False
            self._blocked_reason = "UNCOVERED_THREAD_OR_INCOMPLETE_CALL_CHAIN"
            self.integrity_violations.append(
                f"UNOBSERVED_COUNTER_DELTA:decision={dec_key}:live=({sd},{rd})!=profiler=({prof_sd},{prof_rd})"
            )

        # Evaluate independently observed A04 read calls for this decision (R3-GPT-01 & R3-R1-GPT-01)
        read_correlation_errors: list[str] = []
        valid_succeeded_reads: list[dict[str, Any]] = []
        verified_failed_reads: list[dict[str, Any]] = []
        any_read_cancelled = False
        for rcall in read_calls:
            if rcall["cancelled_before_call"] or rcall["cancelled_at_return"] or rcall["cancelled_via_exception"]:
                any_read_cancelled = True
            if rcall["reader_task_id"] != task_id:
                read_correlation_errors.append(
                    f"READ_CROSS_TASK_CONTEXT_MANAGER:reader_task={rcall['reader_task_id']!r}!=task={task_id!r}"
                )
            if (
                rcall["request_task_id"] is not None
                and rcall["request_task_id"] != task_id
                and not (rcall["exited_via_exception"] and sd == 0 and rd == 0)
            ):
                read_correlation_errors.append(
                    f"READ_CROSS_TASK_REQUEST:request_task={rcall['request_task_id']!r}!=task={task_id!r}"
                )
            if act["evidence_id"] is not None and rcall["evidence_id_arg"] != act["evidence_id"]:
                read_correlation_errors.append(
                    f"READ_EVIDENCE_ID_MISMATCH:arg={rcall['evidence_id_arg']!r}!=decision={act['evidence_id']!r}"
                )
            if act["operation"] is not None and rcall["operation"] != act["operation"]:
                read_correlation_errors.append(
                    f"READ_OPERATION_MISMATCH:arg={rcall['operation']!r}!=decision={act['operation']!r}"
                )
            if rcall["decision_id_arg"] is not None and rcall["decision_id_arg"] != dec_key:
                read_correlation_errors.append(
                    f"READ_DECISION_ID_MISMATCH:arg={rcall['decision_id_arg']!r}!=decision={dec_key!r}"
                )
            if rcall.get("cancel_token_error"):
                read_correlation_errors.append(str(rcall["cancel_token_error"]))
            if rcall["read_succeeded_observed"]:
                obs_eid = rcall.get("observed_evidence_id")
                if act["evidence_id"] is not None and obs_eid != act["evidence_id"]:
                    read_correlation_errors.append(
                        f"READ_RETURNED_EVIDENCE_ID_MISMATCH:returned={obs_eid!r}!=decision={act['evidence_id']!r}"
                    )
                if isinstance(obs_eid, str) and obs_eid.startswith("ev:"):
                    parts = obs_eid.split(":")
                    if len(parts) >= 3 and parts[1] != task_id:
                        read_correlation_errors.append(
                            f"READ_RETURNED_CROSS_TASK_EVIDENCE_ID:returned={obs_eid!r},task={task_id!r}"
                        )
                if calls and rcall["return_seq"] < calls[0]["return_seq"]:
                    read_correlation_errors.append("READ_COMPLETED_BEFORE_BUDGET_CONSUMPTION")
                valid_succeeded_reads.append(rcall)
            elif rcall["exited_via_exception"] and not rcall["cancelled_via_exception"] and not rcall["cancelled_at_return"]:
                if calls and rcall["return_seq"] < calls[0]["return_seq"]:
                    read_correlation_errors.append("READ_FAILED_BEFORE_BUDGET_CONSUMPTION")
                verified_failed_reads.append(rcall)

        if len(valid_succeeded_reads) > 1:
            read_correlation_errors.append(f"MULTIPLE_SUCCEEDED_READS_FOR_SINGLE_DECISION:count={len(valid_succeeded_reads)}")

        if read_correlation_errors:
            self._channel_trusted = False
            for rerr in read_correlation_errors:
                self.integrity_violations.append(f"{rerr}:decision={dec_key}")

        read_actually_succeeded = (len(valid_succeeded_reads) == 1) and (len(read_correlation_errors) == 0)
        read_actually_failed = (
            (not read_actually_succeeded)
            and (len(verified_failed_reads) >= 1)
            and (len(read_correlation_errors) == 0)
        )
        primary_read = valid_succeeded_reads[0] if len(valid_succeeded_reads) == 1 else (read_calls[-1] if read_calls else None)

        # Independent cancellation, admission & ordering determination (R3-R2-GPT-01 & R3-R2-GPT-02)
        independent_cancel_verified = False
        cancellation_order: str | None = None

        # Evaluate independently observed A02/A04 admission checks for this decision (IF02 Sec 3 & 4)
        admission_correlation_errors: list[str] = []
        valid_policy_denials: list[dict[str, Any]] = []
        valid_policy_allows: list[dict[str, Any]] = []
        for aev in admission_events:
            if not aev.get("authentic_policy_decision"):
                admission_correlation_errors.append("ADMISSION_NON_AUTHENTIC_POLICY_DECISION")
                continue
            if not aev.get("task_matched"):
                admission_correlation_errors.append(
                    f"ADMISSION_TASK_MISMATCH:active_task={aev.get('active_task_id')!r}!=task={task_id!r}"
                )
            if not aev.get("controller_matched"):
                admission_correlation_errors.append("ADMISSION_CONTROLLER_IDENTITY_MISMATCH")
            if not aev.get("cm_matched"):
                admission_correlation_errors.append(
                    f"ADMISSION_CONTEXT_MANAGER_BINDING_FAILED:{aev.get('cm_binding_mode')}"
                )
            if not aev.get("evidence_matched"):
                admission_correlation_errors.append(
                    f"ADMISSION_EVIDENCE_ID_MISMATCH:arg={aev.get('evidence_id')!r}!=decision={act['evidence_id']!r}"
                )
            if aev.get("task_matched") and aev.get("controller_matched") and aev.get("cm_matched") and aev.get("evidence_matched"):
                if aev.get("decision") == "DENY" and aev.get("reason_code") != "TASK_CANCELLED":
                    valid_policy_denials.append(aev)
                elif aev.get("decision") == "ALLOW":
                    valid_policy_allows.append(aev)

        if len(valid_policy_denials) > 0 and len(valid_policy_allows) > 0:
            admission_correlation_errors.append("CONTRADICTORY_MULTIPLE_ADMISSION_DECISIONS")
        if len(valid_policy_denials) > 1:
            admission_correlation_errors.append(
                f"AMBIGUOUS_MULTIPLE_ADMISSION_DENIALS:count={len(valid_policy_denials)}"
            )
        elif len(admission_events) > 1 and not any(
            err.startswith(("CONTRADICTORY_MULTIPLE_ADMISSION_DECISIONS", "AMBIGUOUS_MULTIPLE_ADMISSION_DENIALS"))
            for err in admission_correlation_errors
        ):
            admission_correlation_errors.append(
                f"AMBIGUOUS_MULTIPLE_ADMISSION_CALLS_IN_SINGLE_DECISION:count={len(admission_events)}"
            )

        valid_consume_denials = [
            c for c in calls
            if c.get("exited_via_exception") and c.get("observed_error_code") != "TASK_CANCELLED"
            and c.get("steps_used_delta") == 0 and c.get("retrieve_evidence_steps_delta") == 0
        ]
        valid_a04_preconsume_denials = [
            rc for rc in read_calls
            if rc.get("exited_via_exception")
            and rc.get("observed_error_code") != "TASK_CANCELLED"
            and not rc.get("cancelled_via_exception")
            and len(read_correlation_errors) == 0
        ]
        if len(valid_consume_denials) > 1:
            admission_correlation_errors.append(
                f"AMBIGUOUS_MULTIPLE_CONSUME_DENIALS:count={len(valid_consume_denials)}"
            )
        if len(valid_a04_preconsume_denials) > 1:
            admission_correlation_errors.append(
                f"AMBIGUOUS_MULTIPLE_A04_PRECONSUME_DENIALS:count={len(valid_a04_preconsume_denials)}"
            )

        if admission_correlation_errors:
            self._channel_trusted = False
            for aerr in admission_correlation_errors:
                self.integrity_violations.append(f"{aerr}:decision={dec_key}")

        # IF02 Sec 4: Canonical implemented A04 operations ONLY (A02 does NOT accept `operation`)
        decision_op = act.get("operation")
        operation_is_canonical = isinstance(decision_op, str) and decision_op in CANONICAL_A04_RETRIEVE_OPERATIONS
        if not operation_is_canonical and (len(valid_policy_denials) > 0 or len(valid_consume_denials) > 0):
            self._channel_trusted = False
            self.integrity_violations.append(
                f"ADMISSION_INVALID_OPERATION_CANNOT_BORROW_A02_DENIAL:operation={decision_op!r}:decision={dec_key}"
            )

        observed_denial_reason_code: str | None = None
        admission_cm_binding_mode: str | None = None
        if len(valid_policy_denials) == 1 and len(admission_events) == 1:
            observed_denial_reason_code = str(valid_policy_denials[0].get("reason_code") or "").strip() or None
            admission_cm_binding_mode = valid_policy_denials[0].get("cm_binding_mode")
        elif len(valid_consume_denials) == 1 and len(admission_events) == 0:
            observed_denial_reason_code = str(valid_consume_denials[0].get("observed_error_code") or "").strip() or None
            admission_cm_binding_mode = "A02_CONTROLLER_PRECONSUME_EXCEPTION"
        elif len(valid_a04_preconsume_denials) == 1 and len(admission_events) == 0:
            observed_denial_reason_code = str(valid_a04_preconsume_denials[0].get("observed_error_code") or "").strip() or None
            admission_cm_binding_mode = "A04_DIRECT_PRECONSUME_EXCEPTION"

        admission_denial_verified = (
            (sd == 0 and rd == 0)
            and (len(admission_correlation_errors) == 0)
            and operation_is_canonical
            and (
                (len(valid_policy_denials) == 1 and len(valid_policy_allows) == 0 and len(admission_events) == 1)
                or (len(valid_consume_denials) == 1 and len(admission_events) == 0)
                or (len(valid_a04_preconsume_denials) == 1 and len(admission_events) == 0)
            )
        )
        if admission_denial_verified and observed_denial_reason_code is not None:
            cb_diag = diagnostic_code.strip() if isinstance(diagnostic_code, str) and diagnostic_code.strip() else None
            if cb_diag is not None and cb_diag != observed_denial_reason_code:
                self._channel_trusted = False
                self.integrity_violations.append(
                    f"ADMISSION_DENIAL_REASON_CODE_MISMATCH:observed={observed_denial_reason_code!r},callback={cb_diag!r}:decision={dec_key}"
                )
        if len(valid_policy_denials) > 0 and (sd > 0 or rd > 0):
            self._channel_trusted = False
            self.integrity_violations.append(f"BUDGET_CONSUMED_AFTER_ADMISSION_DENIAL:decision={dec_key}")

        # Filter cancel_events strictly to events bound to LOCKED_TOKEN for this task
        trusted_tok_id = (
            id(self._trusted_cancel_token)
            if (self._token_authority_state == TOKEN_STATE_LOCKED_TOKEN and self._trusted_cancel_token is not None)
            else None
        )
        trusted_cancel_events = [
            ce for ce in cancel_events
            if trusted_tok_id is not None and ce.get("token_id") == trusted_tok_id
        ]

        # Independently determine retrieval phase & consumption facts from verified production evidence ONLY
        if not call_chain_matched:
            phase = "ANOMALOUS_CONSUMPTION"
            consumption_outcome = "UNOBSERVED_OR_UNCOVERED_THREAD_MUTATION"
            consumption_attempted = len(calls) > 0
        elif sd == 1 and rd == 1:
            consumption_attempted = True
            consume_ret_seq = calls[0]["return_seq"] if calls else act["start_seq"]
            post_consume_cancel_events = [ce for ce in trusted_cancel_events if ce["seq"] >= consume_ret_seq]
            post_consume_cancel_verified = len(post_consume_cancel_events) > 0

            if read_actually_succeeded:
                sread = valid_succeeded_reads[0]
                post_read_cancel_events = [
                    ce for ce in post_consume_cancel_events if ce["seq"] > sread["call_seq"]
                ]
                post_read_cancel_verified = (
                    len(post_read_cancel_events) > 0 and not bool(sread["cancelled_before_call"])
                )
                strictly_after_read_return = any(
                    ce["seq"] > sread["return_seq"] for ce in post_read_cancel_events
                )

                if cancelled:
                    if post_read_cancel_verified:
                        # Category E2: Genuine cancellation independently observed AFTER verified A04 read
                        independent_cancel_verified = True
                        cancellation_order = (
                            "POST_VERIFIED_READ_SUCCESS_AFTER_RETURN"
                            if strictly_after_read_return
                            else "POST_VERIFIED_READ_SUCCESS_DURING_READ"
                        )
                        phase = "POST_CONSUMPTION_READ_FAILURE"
                        consumption_outcome = "CONSUMED_THEN_CANCELLED"
                        if read_succeeded:
                            self._channel_trusted = False
                            self.integrity_violations.append(
                                f"CALLBACK_CLAIMED_SUCCESS_DESPITE_CANCELLATION:decision={dec_key}"
                            )
                    else:
                        # NC-03: Real A04 read succeeded, NO independent cancellation observed, yet callback claimed cancelled!
                        phase = "SUCCESS"
                        consumption_outcome = "CONSUMED_AND_READ_OK"
                        self._channel_trusted = False
                        self.integrity_violations.append(
                            f"CALLBACK_CLAIMED_CANCELLED_WITHOUT_INDEPENDENT_CANCELLATION_EVIDENCE:decision={dec_key}"
                        )
                        self.integrity_violations.append(
                            f"CALLBACK_CONTRADICTS_VERIFIED_A04_READ_SUCCESS:decision={dec_key}"
                        )
                elif read_succeeded:
                    # Category A: Real A04 read succeeded & callback agrees
                    phase = "SUCCESS"
                    consumption_outcome = "CONSUMED_AND_READ_OK"
                    if post_read_cancel_verified:
                        independent_cancel_verified = True
                        cancellation_order = (
                            "POST_VERIFIED_READ_SUCCESS_AFTER_RETURN"
                            if strictly_after_read_return
                            else "POST_VERIFIED_READ_SUCCESS_DURING_READ"
                        )
                        self._channel_trusted = False
                        self.integrity_violations.append(
                            f"CALLBACK_CLAIMED_SUCCESS_DESPITE_INDEPENDENT_CANCELLATION:decision={dec_key}"
                        )
                else:
                    # NC-01: Real A04 read succeeded, yet callback claimed read failure! NEVER relabel as read failure!
                    phase = "SUCCESS"
                    consumption_outcome = "CONSUMED_AND_READ_OK"
                    self._channel_trusted = False
                    self.integrity_violations.append(
                        f"CALLBACK_CLAIMED_FAILURE_DESPITE_VERIFIED_A04_READ_SUCCESS:decision={dec_key}"
                    )
            else:
                if post_consume_cancel_verified:
                    # Category E1: Genuine post-consumption cancellation independently observed (before or during read)
                    independent_cancel_verified = True
                    cancellation_order = "POST_CONSUMPTION_PRE_OR_DURING_READ"
                    phase = "POST_CONSUMPTION_READ_FAILURE"
                    consumption_outcome = "CONSUMED_THEN_CANCELLED"
                    if read_succeeded:
                        self._channel_trusted = False
                        self.integrity_violations.append(
                            f"CALLBACK_CLAIMED_SUCCESS_DESPITE_CANCELLATION:decision={dec_key}"
                        )
                    elif not cancelled:
                        self._channel_trusted = False
                        self.integrity_violations.append(
                            f"CALLBACK_OMITTED_INDEPENDENT_CANCELLATION:decision={dec_key}"
                        )
                elif cancelled:
                    # Callback claimed cancellation after consumption WITHOUT independent cancellation evidence!
                    phase = "UNVERIFIED_CANCELLATION_CLAIM"
                    consumption_outcome = "UNVERIFIED_CANCELLATION_WITHOUT_INDEPENDENT_EVIDENCE"
                    self._channel_trusted = False
                    self.integrity_violations.append(
                        f"CALLBACK_CLAIMED_CANCELLED_WITHOUT_INDEPENDENT_CANCELLATION_EVIDENCE:decision={dec_key}"
                    )
                elif read_actually_failed:
                    # Category B: Genuine exception-backed A04 read failure
                    phase = "POST_CONSUMPTION_READ_FAILURE"
                    consumption_outcome = "CONSUMED_BUT_READ_FAILED"
                    if read_succeeded:
                        self._channel_trusted = False
                        self.integrity_violations.append(
                            f"CALLBACK_CLAIMED_SUCCESS_DESPITE_ACTUAL_READ_FAILURE:decision={dec_key}"
                        )
                elif len(read_calls) == 0:
                    # Category C: Controller debited, ZERO authorized A04 read occurred!
                    phase = "UNVERIFIED_MISSING_REAL_READ"
                    consumption_outcome = "CONSUMED_WITHOUT_OBSERVED_A04_READ"
                    self._channel_trusted = False
                    if read_succeeded:
                        # Original R3-GPT-01 counterexample
                        self.integrity_violations.append(
                            f"CALLBACK_CLAIMED_SUCCESS_WITHOUT_REAL_A04_READ:decision={dec_key}"
                        )
                    else:
                        # NC-02 exact counterexample: no A04 read occurred, callback claimed failure!
                        self.integrity_violations.append(
                            f"CALLBACK_CLAIMED_FAILURE_WITHOUT_REAL_A04_READ:decision={dec_key}"
                        )
                else:
                    # Read call occurred, did NOT return valid slice(s), and did NOT exit via genuine exception (e.g. returned None)
                    phase = "UNVERIFIED_READ_OUTCOME"
                    consumption_outcome = "CONSUMED_WITH_UNVERIFIED_READ_RETURN"
                    self._channel_trusted = False
                    if read_succeeded:
                        self.integrity_violations.append(
                            f"CALLBACK_CLAIMED_SUCCESS_DESPITE_ACTUAL_READ_FAILURE:decision={dec_key}"
                        )
                    else:
                        self.integrity_violations.append(
                            f"READ_RETURNED_WITHOUT_VALID_SLICE_OR_EXCEPTION:decision={dec_key}"
                        )
        elif sd == 0 and rd == 0:
            consumption_attempted = len(calls) > 0
            pre_consume_cancel_verified = len(trusted_cancel_events) > 0
            if len(valid_succeeded_reads) > 0:
                phase = "ANOMALOUS_CONSUMPTION"
                consumption_outcome = "UNBILLED_REAL_READ_WITHOUT_CONSUMPTION"
                self._channel_trusted = False
                self.integrity_violations.append(f"UNBILLED_REAL_READ_WITHOUT_CONSUMPTION:decision={dec_key}")
            elif read_succeeded:
                phase = "ANOMALOUS_CONSUMPTION"
                consumption_outcome = "CALLBACK_CLAIMED_SUCCESS_WITH_ZERO_CONSUMPTION"
                self._channel_trusted = False
                self.integrity_violations.append(
                    f"CALLBACK_CLAIMED_SUCCESS_WITH_ZERO_CONSUMPTION:decision={dec_key}"
                )
            elif pre_consume_cancel_verified:
                # Category D: Pre-consumption cancellation independently verified on trusted task token
                independent_cancel_verified = True
                cancellation_order = "PRE_CONSUMPTION"
                phase = "UNCONSUMED"
                consumption_outcome = "CANCELLED_BEFORE_CONSUMPTION"
                if not cancelled:
                    self._channel_trusted = False
                    self.integrity_violations.append(
                        f"CALLBACK_OMITTED_INDEPENDENT_CANCELLATION:decision={dec_key}"
                    )
            elif cancelled:
                # Bare cancelled=True before consumption WITHOUT trusted task token cancellation evidence!
                phase = "UNVERIFIED_CANCELLATION_CLAIM"
                consumption_outcome = "UNVERIFIED_PRE_CONSUMPTION_CANCELLATION"
                self._channel_trusted = False
                self.integrity_violations.append(
                    f"CALLBACK_CLAIMED_CANCELLED_WITHOUT_INDEPENDENT_CANCELLATION_EVIDENCE:decision={dec_key}"
                )
            elif admission_denial_verified:
                # Category F: Genuine production admission denial verified via real A02 SecurityPolicy / controller / A04 check!
                phase = "ADMISSION_DENIED"
                consumption_outcome = (
                    "BUDGET_EXHAUSTED_BEFORE_CONSUMPTION" if len(valid_consume_denials) > 0 else "DENIED_BEFORE_CONSUMPTION"
                )
            else:
                # NC-06 (R3-R2-GPT-02): Zero debit + zero read + callback denial WITHOUT real admission denial evidence!
                phase = "UNVERIFIED_MISSING_ADMISSION_DENIAL"
                consumption_outcome = "UNVERIFIED_DENIAL_WITHOUT_ADMISSION_EVIDENCE"
                self._channel_trusted = False
                if valid_policy_allows:
                    self.integrity_violations.append(
                        f"CALLBACK_CLAIMED_ADMISSION_DENIED_DESPITE_POLICY_ALLOW:decision={dec_key}"
                    )
                else:
                    self.integrity_violations.append(
                        f"CALLBACK_CLAIMED_ADMISSION_DENIED_WITHOUT_REAL_ADMISSION_CHECK:decision={dec_key}"
                    )
        else:
            phase = "ANOMALOUS_CONSUMPTION"
            consumption_outcome = "ANOMALOUS_PARTIAL_OR_MULTIPLE_CONSUMPTION"
            consumption_attempted = len(calls) > 0
            self._channel_trusted = False
            self.integrity_violations.append(f"ANOMALOUS_CONSUMPTION_DELTA:decision={dec_key}:sd={sd},rd={rd}")

        read_summary: dict[str, Any] = {
            "decision_id": dec_key,
            "authorized_read_calls_observed": len(read_calls),
            "read_verified_succeeded": read_actually_succeeded,
            "read_failure_verified": read_actually_failed,
            "exited_via_exception": bool(primary_read["exited_via_exception"]) if primary_read is not None else False,
            "callback_claimed_read_succeeded": bool(read_succeeded),
            "callback_claimed_cancelled": bool(cancelled),
            "read_cancelled_observed": bool(independent_cancel_verified),
            "independent_cancellation_verified": independent_cancel_verified,
            "token_authority_state": self._token_authority_state,
            "trusted_cancel_token_bound": self._token_authority_state == TOKEN_STATE_LOCKED_TOKEN,
            "trusted_cancel_token_id": trusted_tok_id,
            "cancellation_order": cancellation_order,
            "observed_cancel_events_count": len(trusted_cancel_events),
            "observed_cancel_sources": [ce["source"] for ce in trusted_cancel_events],
            "admission_denial_observed": admission_denial_verified,
            "admission_denial_verified": admission_denial_verified,
            "observed_denial_reason_code": observed_denial_reason_code,
            "admission_cm_binding_mode": admission_cm_binding_mode,
            "operation_is_canonical": operation_is_canonical,
            "admission_calls_observed": len(admission_events),
            "admission_correlation_errors": list(admission_correlation_errors),
            "reader_class": primary_read["reader_class"] if primary_read is not None else None,
            "reader_object_id": primary_read["reader_object_id"] if primary_read is not None else None,
            "reader_task_id": primary_read["reader_task_id"] if primary_read is not None else None,
            "observed_evidence_id": primary_read["observed_evidence_id"] if primary_read is not None else None,
            "observed_source_sha256": primary_read["observed_source_sha256"] if primary_read is not None else None,
            "observed_excerpt_sha256": primary_read["observed_excerpt_sha256"] if primary_read is not None else None,
            "observed_locator": primary_read["observed_locator"] if primary_read is not None else None,
            "observed_byte_length": primary_read["observed_byte_length"] if primary_read is not None else None,
            "observed_return_kind": primary_read["return_kind"] if primary_read is not None else "NO_A04_READ_CALL_OBSERVED",
            "observed_exception_type": primary_read["observed_exception_type"] if primary_read is not None else None,
            "observed_error_code": primary_read["observed_error_code"] if primary_read is not None else None,
            "read_correlation_errors": list(read_correlation_errors),
        }
        self._observed_read_by_decision[dec_key] = read_summary

        obs = {
            "task_id": task_id,
            "decision_id": dec_key,
            "evidence_id": act["evidence_id"],
            "operation": act["operation"],
            "controller_object_id": self.controller_object_id,
            "controller_class": self.controller_class,
            "budget_observation_source": "A02_CONTROLLER_COUNTERS",
            "steps_used_before": sb,
            "steps_used_after": sa,
            "steps_used_delta": sd,
            "retrieve_evidence_steps_before": rb,
            "retrieve_evidence_steps_after": ra,
            "retrieve_evidence_steps_delta": rd,
            "consumption_attempted": consumption_attempted,
            "consume_calls_observed": len(calls),
            "authorized_read_calls_observed": len(read_calls),
            "read_verified_succeeded": read_actually_succeeded,
            "observed_source_sha256": read_summary["observed_source_sha256"],
            "observed_excerpt_sha256": read_summary["observed_excerpt_sha256"],
            "observed_byte_length": read_summary["observed_byte_length"],
            "consumption_outcome": consumption_outcome,
            "retrieval_outcome": phase,
            "diagnostic_code": diagnostic_code,
            "call_chain_matched": call_chain_matched,
        }
        self.decision_observations.append(obs)

    def finalize_observations(self, *, task_id: str) -> dict[str, Any]:
        """End observation, restore profiler, seal A05-owned live session, and return serializable envelope."""
        try:
            if self._aborted:
                raise RuntimeError("OBSERVER_SESSION_ALREADY_ABORTED: cannot finalize an aborted session")
            if self._finalized:
                raise RuntimeError("OBSERVER_SESSION_ALREADY_FINALIZED: finalize_observations may only be called once")
            if not self._observing or self.controller is None or self.initial_controller_state is None:
                raise RuntimeError("OBSERVER_NOT_ATTACHED: attach_controller must be called before finalize_observations")
            if task_id != self.task_id:
                self._channel_trusted = False
                self.integrity_violations.append(f"CROSS_TASK_FINALIZE:got={task_id!r},expected={self.task_id!r}")
                raise ValueError(f"OBSERVER_CROSS_TASK_FINALIZE: got {task_id!r}, expected {self.task_id!r}")

            if self._attach_thread_id is not None and threading.get_ident() != self._attach_thread_id:
                self._uncovered_thread_detected = True
                self._call_chain_complete = False
                self._channel_trusted = False
                self._blocked_reason = "UNCOVERED_THREAD_CALLBACK:finalize_observations"
                self.integrity_violations.append("UNCOVERED_THREAD_CALLBACK:finalize_observations")

            if self._active_retrieval_decision is not None:
                open_id = self._active_retrieval_decision.get("decision_id")
                self._channel_trusted = False
                self.integrity_violations.append(f"UNFINISHED_RETRIEVE_DECISION_AT_FINALIZE:{open_id}")
                self._active_retrieval_decision = None

            fin_s, fin_r = _read_controller_counters(self.controller)
            self._verify_bound_cm_contract_integrity(stage="finalize_observations", raise_on_drift=False)
            self._verify_controller_contract_integrity(stage="finalize_observations", raise_on_violation=False)
            self._verify_retired_controllers_immutable(stage="finalize_observations")
            fin_cum, _ = _read_controller_cumulative_state(self.controller)
            if fin_cum is not None:
                self._final_cumulative_state = dict(fin_cum)
            fin_pend, _ = _read_controller_pending_error_retry(self.controller)
            self._final_pending_error_retry = fin_pend
            fin_el, _ = _read_controller_elapsed_sec(self.controller)
            self._final_elapsed_sec = fin_el
            if hasattr(self.controller, "started_epoch_sec"):
                se_val = getattr(self.controller, "started_epoch_sec", None)
                if _is_finite_number(se_val) and float(se_val) > 0.0:
                    self._final_started_epoch_sec = round(float(se_val), 6)
            if self._bound_context_manager is None and self._first_observed_cm_contract_snapshot is not None and self._observed_reader_objects:
                fin_cm_snap = _snapshot_task_contract(self._observed_reader_objects[-1])
                if fin_cm_snap is None or fin_cm_snap[0] != self._first_observed_cm_contract_snapshot:
                    self._channel_trusted = False
                    self._append_unique_violation(
                        f"CONTEXT_MANAGER_TASK_CONTRACT_DRIFT:finalize_observations:"
                        f"expected_sha256={self._first_observed_cm_contract_sha256},"
                        f"got_sha256={fin_cm_snap[1] if fin_cm_snap else 'INVALID'}"
                    )
            self.final_controller_state = {
                "steps_used": fin_s,
                "retrieve_evidence_steps_used": fin_r,
            }
            if self._active_segment is not None:
                self._active_segment["final_controller_state"] = dict(self.final_controller_state)

            seg_ret_delta = sum(
                int(seg["final_controller_state"]["retrieve_evidence_steps_used"])
                - int(seg["initial_controller_state"]["retrieve_evidence_steps_used"])
                for seg in self._segments
                if isinstance(seg.get("final_controller_state"), dict)
            )
            prof_ret_delta = sum(int(c["retrieve_evidence_steps_delta"]) for c in self.consume_events)
            if seg_ret_delta != prof_ret_delta:
                self._call_chain_complete = False
                self._uncovered_thread_detected = True
                self._channel_trusted = False
                if self._blocked_reason is None:
                    self._blocked_reason = "UNCOVERED_THREAD_OR_INCOMPLETE_CALL_CHAIN"
                self.integrity_violations.append(
                    f"SEGMENT_VS_PROFILER_RETRIEVAL_DELTA_MISMATCH:seg={seg_ret_delta}!=profiler={prof_ret_delta}"
                )

            if (
                self.shadow_controller_invocations
                or self.retired_controller_events
                or self.untracked_consume_calls
                or self.shadow_reader_invocations
                or self.unauthorized_reader_invocations
                or self.untracked_read_calls
                or self.integrity_violations
            ):
                self._channel_trusted = False

            envelope = self._build_envelope_and_register_session(session_mode=SESSION_MODE_PRODUCTION_LIFECYCLE)
            self._finalized = True
            return envelope
        finally:
            self._restore_profiler()
            self._observing = False

    def abort_observation(
        self,
        *,
        task_id: str | None = None,
        reason: str = "EXCEPTION_OR_CANCEL_ABORT",
        force_invalidate: bool = False,
    ) -> None:
        """Idempotent exception/cancellation cleanup guaranteeing profiler restoration & session hygiene."""
        del task_id
        self._restore_profiler()
        self._observing = False
        self._active_retrieval_decision = None
        self._active_consume_stack.clear()
        self._active_read_stack.clear()
        self._active_admission_stack.clear()
        self._active_retired_call_stack.clear()
        self._last_retired_entry_pending_unwind = None
        if not self._finalized:
            self._aborted = True
            self._abort_reason = reason
            self._channel_trusted = False
            self._completed_session = None
            self._retired_controllers.clear()
            self._segment_controllers.clear()
        elif force_invalidate and self._completed_session is not None:
            invalidate_observation_session(self._completed_session)
            self._aborted = True
            self._abort_reason = reason

    def __enter__(self) -> "IndependentBudgetControllerObserver":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        del exc_val, exc_tb
        if exc_type is not None and not self._finalized:
            self.abort_observation(reason=f"EXCEPTION_ABORT:{exc_type.__name__}")
        else:
            if self._observing and not self._finalized:
                self.abort_observation(reason="CONTEXT_EXIT_WITHOUT_FINALIZE")
            else:
                self._restore_profiler()

    def _build_envelope_and_register_session(self, *, session_mode: str) -> dict[str, Any]:
        assert self.task_id is not None
        assert self.controller is not None
        assert self.initial_controller_state is not None
        assert self.final_controller_state is not None

        init_s = self.initial_controller_state["steps_used"]
        init_r = self.initial_controller_state["retrieve_evidence_steps_used"]
        fin_s = self.final_controller_state["steps_used"]
        fin_r = self.final_controller_state["retrieve_evidence_steps_used"]
        total_s_delta = fin_s - init_s
        total_r_delta = fin_r - init_r
        ordinary_delta = total_s_delta - total_r_delta

        observations = (
            [dict(o) for o in self.decision_observations]
            if (self.decision_observations or session_mode == SESSION_MODE_PRODUCTION_LIFECYCLE)
            else [dict(c) for c in self.consume_events]
        )

        observed_all_ids = tuple(d["decision_id"] for d in self._model_decisions)
        observed_ord_ids = tuple(d["decision_id"] for d in self._model_decisions if d["action"] != "RETRIEVE_EVIDENCE")
        observed_ret_ids = tuple(d["decision_id"] for d in self._model_decisions if d["action"] == "RETRIEVE_EVIDENCE")

        session_id = _next_session_id()
        completed_at = time.monotonic()

        channel_trusted = (
            self._channel_trusted
            and self._call_chain_complete
            and not self._uncovered_thread_detected
            and self._blocked_reason is None
            and len(self.shadow_controller_invocations) == 0
            and len(self.retired_controller_events) == 0
            and len(self.untracked_consume_calls) == 0
            and len(self.shadow_reader_invocations) == 0
            and len(self.unauthorized_reader_invocations) == 0
            and len(self.untracked_read_calls) == 0
            and len(self.integrity_violations) == 0
        )

        envelope: dict[str, Any] = {
            "schema": "omega.p05-ic01-r3.independent_budget_observations/v2",
            "session_id": session_id,
            "session_mode": session_mode,
            "verification_provenance_note": "SERIALIZED_ENVELOPE_ALONE_CANNOT_GRANT_OFFICIAL_LIVE",
            "threat_model_scope": IN_PROCESS_OBSERVER_THREAT_MODEL,
            "observation_channel": "A05_INDEPENDENT_CONTROLLER_CALL_CHAIN_OBSERVER",
            "observer_provenance": "LIVE_CPYTHON_SETPROFILE_BOUND_CONTROLLER_AND_A04_READ_IDENTITY",
            "observer_origin": (
                "A05_PRODUCTION_INDEPENDENT_BUDGET_OBSERVER"
                if not self.is_test_only_probe
                else "TEST_ONLY_A05_BUDGET_OBSERVER_PROBE"
            ),
            "is_test_only_probe": self.is_test_only_probe,
            "task_id": self.task_id,
            "controller_object_id": self.controller_object_id,
            "controller_class": self.controller_class,
            "bound_controller_object_id": self.controller_object_id,
            "bound_controller_class": self.controller_class,
            "resumed_from_checkpoint": self._resumed_seen,
            "controller_lifecycle_segments": [copy.deepcopy(s) for s in self._segments],
            "channel_trusted": channel_trusted,
            "call_chain_complete": self._call_chain_complete,
            "uncovered_thread_detected": self._uncovered_thread_detected,
            "blocked_reason": self._blocked_reason,
            "shadow_controller_invocations": [dict(x) for x in self.shadow_controller_invocations],
            "retired_controllers_count": len(self._retired_controllers),
            "retired_controller_events": [copy.deepcopy(x) for x in self.retired_controller_events],
            "untracked_consume_calls": [dict(x) for x in self.untracked_consume_calls],
            "shadow_reader_invocations": [dict(x) for x in self.shadow_reader_invocations],
            "unauthorized_reader_invocations": [dict(x) for x in self.unauthorized_reader_invocations],
            "untracked_read_calls": [dict(x) for x in self.untracked_read_calls],
            "integrity_violations": list(self.integrity_violations),
            "initial_controller_state": dict(self.initial_controller_state),
            "final_controller_state": dict(self.final_controller_state),
            "total_model_decisions_observed": len(self._model_decisions),
            "retrieve_evidence_decisions_observed": len(observed_ret_ids),
            "total_consume_calls_observed": len(self.consume_events),
            "total_authorized_read_calls_observed": len(self.read_events),
            "ordinary_non_retrieval_steps_delta": ordinary_delta,
            "observed_read_by_decision": copy.deepcopy(self._observed_read_by_decision),
            "observations": observations,
            "all_phase_observations": [dict(o) for o in observations],
        }

        session_obj = CompletedBudgetObservationSession(
            _issuer_sentinel=_SESSION_ISSUER_SENTINEL,
            session_id=session_id,
            task_id=self.task_id,
            session_mode=session_mode,
            is_test_only_probe=self.is_test_only_probe,
            completed=True,
            channel_trusted=channel_trusted,
            call_chain_complete=self._call_chain_complete,
            uncovered_thread_detected=self._uncovered_thread_detected,
            blocked_reason=self._blocked_reason,
            controller_class=self.controller_class,
            initial_controller_state=self.initial_controller_state,
            final_controller_state=self.final_controller_state,
            total_model_decisions_observed=len(self._model_decisions),
            retrieve_evidence_decisions_observed=len(observed_ret_ids),
            total_consume_calls_observed=len(self.consume_events),
            total_authorized_read_calls_observed=len(self.read_events),
            completed_at_monotonic=completed_at,
            max_age_sec=self.session_max_age_sec,
        )

        reg = _RegisteredLiveSession(
            session=session_obj,
            observer=self,
            task_id=self.task_id,
            bound_controller=self.controller,
            segment_controllers=tuple(self._segment_controllers) if self._segment_controllers else (self.controller,),
            retired_controllers=tuple(
                {
                    "segment_index": rc["segment_index"],
                    "controller": rc["controller"],
                    "retired_at_seq": rc["retired_at_seq"],
                    "snapshot": copy.deepcopy(rc["snapshot"]),
                    "finalize_snapshot": _snapshot_controller_authority_state(rc["controller"]),
                }
                for rc in self._retired_controllers
            ),
            retired_controller_events=tuple(copy.deepcopy(x) for x in self.retired_controller_events),
            bound_context_manager=self._bound_context_manager,
            bound_cm_contract_snapshot=self._bound_cm_contract_snapshot,
            bound_cm_contract_sha256=self._bound_cm_contract_sha256,
            bound_cm_effective_budget=self._bound_cm_effective_budget,
            first_observed_cm_contract_snapshot=self._first_observed_cm_contract_snapshot,
            first_observed_cm_contract_sha256=self._first_observed_cm_contract_sha256,
            trusted_controller_effective_budget=self._trusted_controller_effective_budget,
            effective_budget_ceiling=self._effective_budget_ceiling,
            final_cumulative_state=self._final_cumulative_state,
            cumulative_high_water=dict(self._cumulative_high_water) if self._cumulative_high_water else None,
            final_pending_error_retry=self._final_pending_error_retry,
            final_elapsed_sec=self._final_elapsed_sec,
            final_started_epoch_sec=self._final_started_epoch_sec,
            observed_reader_objects=tuple(self._observed_reader_objects),
            session_mode=session_mode,
            is_test_only_probe=self.is_test_only_probe,
            initial_controller_state=self.initial_controller_state,
            final_controller_state=self.final_controller_state,
            envelope_snapshot=envelope,
            observed_decision_ids=observed_all_ids,
            observed_ordinary_decision_ids=observed_ord_ids,
            observed_retrieve_decision_ids=observed_ret_ids,
            observed_read_by_decision=self._observed_read_by_decision,
            shadow_controller_invocations=tuple(dict(x) for x in self.shadow_controller_invocations),
            untracked_consume_calls=tuple(dict(x) for x in self.untracked_consume_calls),
            shadow_reader_invocations=tuple(dict(x) for x in self.shadow_reader_invocations),
            unauthorized_reader_invocations=tuple(dict(x) for x in self.unauthorized_reader_invocations),
            untracked_read_calls=tuple(dict(x) for x in self.untracked_read_calls),
            integrity_violations=tuple(self.integrity_violations),
            channel_trusted=channel_trusted,
            call_chain_complete=self._call_chain_complete,
            uncovered_thread_detected=self._uncovered_thread_detected,
            blocked_reason=self._blocked_reason,
            resumed_from_checkpoint=self._resumed_seen,
            completed_at_monotonic=completed_at,
            max_age_sec=self.session_max_age_sec,
        )
        with _REGISTRY_LOCK:
            _LIVE_SESSION_REGISTRY[session_id] = reg
        self._completed_session = session_obj
        return envelope

    # =========================================================================
    # Legacy Direct Scoped Diagnostics API (preserved for R2 regression; NEVER grants OFFICIAL_LIVE)
    # =========================================================================

    @contextlib.contextmanager
    def observe_retrieval_decision(
        self,
        *,
        decision_id: str,
        evidence_id: str | None = None,
        operation: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Scoped direct observation boundary (for diagnostics/regression; not production Runtime lifecycle)."""
        if self.controller is None or self.task_id is None:
            raise RuntimeError("Direct observe_retrieval_decision requires pre-bound task_id and controller")
        sb, rb = _read_controller_counters(self.controller)
        ctx: dict[str, Any] = {
            "decision_id": decision_id,
            "evidence_id": evidence_id,
            "operation": operation,
            "steps_used_before": sb,
            "retrieve_evidence_steps_before": rb,
            "consume_calls": [],
            "read_calls": [],
            "retrieval_outcome": None,
            "consumption_outcome": None,
            "diagnostic_code": None,
        }
        prev_ctx = self._active_decision_context
        self._active_decision_context = ctx
        try:
            yield ctx
        finally:
            self._active_decision_context = prev_ctx
            sa, ra = _read_controller_counters(self.controller)
            s_delta = sa - sb
            r_delta = ra - rb
            c_calls = ctx["consume_calls"]
            attempted = len(c_calls) > 0
            obs = {
                "task_id": self.task_id,
                "decision_id": decision_id,
                "evidence_id": ctx.get("evidence_id"),
                "operation": ctx.get("operation"),
                "controller_object_id": self.controller_object_id,
                "controller_class": self.controller_class,
                "budget_observation_source": "A02_CONTROLLER_COUNTERS",
                "steps_used_before": sb,
                "steps_used_after": sa,
                "steps_used_delta": s_delta,
                "retrieve_evidence_steps_before": rb,
                "retrieve_evidence_steps_after": ra,
                "retrieve_evidence_steps_delta": r_delta,
                "consumption_attempted": attempted,
                "consume_calls_observed": len(c_calls),
                "consumption_outcome": ctx.get("consumption_outcome"),
                "retrieval_outcome": ctx.get("retrieval_outcome"),
                "diagnostic_code": ctx.get("diagnostic_code"),
            }
            self.decision_observations.append(obs)

    @contextlib.contextmanager
    def observe(self) -> Iterator["IndependentBudgetControllerObserver"]:
        """Legacy direct observation context manager (scoped diagnostics only; NEVER grants OFFICIAL_LIVE)."""
        if self.controller is None or self.task_id is None:
            raise RuntimeError("Direct observe() requires pre-bound task_id and controller")
        if self._observing:
            raise RuntimeError("IndependentBudgetControllerObserver is already active")
        self._session_mode = SESSION_MODE_DIRECT_SCOPED_OBSERVE
        init_s, init_r = _read_controller_counters(self.controller)
        self.initial_controller_state = {
            "steps_used": init_s,
            "retrieve_evidence_steps_used": init_r,
        }
        self._attach_thread_id = threading.get_ident()
        self._install_profiler()
        self._observing = True
        try:
            yield self
        finally:
            self._restore_profiler()
            self._observing = False
            fin_s, fin_r = _read_controller_counters(self.controller)
            self._verify_bound_cm_contract_integrity(stage="finalize_observations", raise_on_drift=False)
            self._verify_controller_contract_integrity(stage="finalize_observations", raise_on_violation=False)
            self._verify_retired_controllers_immutable(stage="finalize_observations")
            fin_cum, _ = _read_controller_cumulative_state(self.controller)
            if fin_cum is not None:
                self._final_cumulative_state = dict(fin_cum)
            fin_pend, _ = _read_controller_pending_error_retry(self.controller)
            self._final_pending_error_retry = fin_pend
            fin_el, _ = _read_controller_elapsed_sec(self.controller)
            self._final_elapsed_sec = fin_el
            if hasattr(self.controller, "started_epoch_sec"):
                se_val = getattr(self.controller, "started_epoch_sec", None)
                if _is_finite_number(se_val) and float(se_val) > 0.0:
                    self._final_started_epoch_sec = round(float(se_val), 6)
            if self._bound_context_manager is None and self._first_observed_cm_contract_snapshot is not None and self._observed_reader_objects:
                fin_cm_snap = _snapshot_task_contract(self._observed_reader_objects[-1])
                if fin_cm_snap is None or fin_cm_snap[0] != self._first_observed_cm_contract_snapshot:
                    self._channel_trusted = False
                    self._append_unique_violation(
                        f"CONTEXT_MANAGER_TASK_CONTRACT_DRIFT:finalize_observations:"
                        f"expected_sha256={self._first_observed_cm_contract_sha256},"
                        f"got_sha256={fin_cm_snap[1] if fin_cm_snap else 'INVALID'}"
                    )
            self.final_controller_state = {
                "steps_used": fin_s,
                "retrieve_evidence_steps_used": fin_r,
            }
            ret_delta = fin_r - init_r
            prof_ret = sum(int(c["retrieve_evidence_steps_delta"]) for c in self.consume_events)
            if ret_delta != prof_ret:
                self._call_chain_complete = False
                self._uncovered_thread_detected = True
                self._channel_trusted = False
                self._blocked_reason = "UNCOVERED_THREAD_OR_INCOMPLETE_CALL_CHAIN"

    def observe_run(self, fn: Callable[[], Any]) -> tuple[Any, dict[str, Any]]:
        """Execute `fn()` under direct scoped observation (diagnostics only; NEVER grants OFFICIAL_LIVE)."""
        with self.observe():
            res = fn()
        return res, self.export_envelope()

    def export_envelope(self) -> dict[str, Any]:
        """Export serialized R3/R2 envelope from a completed direct observe() window (scoped only)."""
        if self.initial_controller_state is None or self.final_controller_state is None:
            raise RuntimeError("Observer has not completed an observe() / observe_run() window")
        return self._build_envelope_and_register_session(session_mode=SESSION_MODE_DIRECT_SCOPED_OBSERVE)


def create_production_budget_observer(
    *,
    session_max_age_sec: float = 300.0,
    context_manager: Any | None = None,
    cancel_token: Any = _TOKEN_OMITTED,
) -> IndependentBudgetControllerObserver:
    """Authoritative A05 production factory creating a fresh IndependentBudgetControllerObserver for one A01 task run.

    Token authority 3-state semantics (IF02 Sec 2):
    - `cancel_token` omitted (default `_TOKEN_OMITTED`) -> `UNBOUND` (backward-compatible; cannot certify cancellation).
    - `cancel_token=None` -> `LOCKED_NONE` (explicit trusted absence; rejects any later non-None token).
    - `cancel_token=<CooperativeCancellationToken>` -> `LOCKED_TOKEN` (exact `is` identity + single-task ownership).
    """
    return IndependentBudgetControllerObserver(
        context_manager=context_manager,
        cancel_token=cancel_token,
        is_test_only_probe=False,
        session_max_age_sec=session_max_age_sec,
    )


__all__ = [
    "AUTHORIZED_A04_CONTEXT_MANAGER_CLASS",
    "AUTHORIZED_A04_CONTEXT_MANAGER_MODULE",
    "AUTHORIZED_A04_EVIDENCE_SLICE_CLASS",
    "AUTHORIZED_A04_EVIDENCE_SLICE_MODULE",
    "CompletedBudgetObservationSession",
    "IN_PROCESS_OBSERVER_THREAT_MODEL",
    "IndependentBudgetControllerObserver",
    "SESSION_MODE_DIRECT_SCOPED_OBSERVE",
    "SESSION_MODE_PRODUCTION_LIFECYCLE",
    "SESSION_STATE_AVAILABLE",
    "SESSION_STATE_CONSUMED_FAIL",
    "SESSION_STATE_CONSUMED_PASS",
    "SESSION_STATE_EXPIRED",
    "SESSION_STATE_IN_FLIGHT",
    "commit_live_observation_session_consumption",
    "create_production_budget_observer",
    "invalidate_observation_session",
    "verify_live_observation_session",
]
