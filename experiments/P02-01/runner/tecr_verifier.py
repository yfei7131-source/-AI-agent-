"""Strict Trace & Evidence Completeness Rate (TECR) Verifier (R06 + R2 1-to-1 causal order).

Explicitly distinguishes three verification layers (never overstating guarantees):
1. Structural completeness: valid JSONL/JSON, required event types, monotonic seq 0..N-1.
2. Content & 1-to-1 causal ordering consistency:
   - task_spec_sha256 match, adapter/model identity consistency, legal ARCHITECTURE.md FSM edges.
   - Strict chronological state machine verifying 1-to-1 correspondence and causal order across
     `tool_call_intent` -> `tool_audit` -> (`WAITING_APPROVAL` -> `approval_response` -> post-approval
     `tool_audit`) -> `tool_outcome`, binding `call_id`, `tool_name`, `canonical_args_sha256`,
     and single-use `grant_id` without ever relying on bare event-count equality.
   - Explicit crash/recovery boundary validation (`simulated_crash` / `checkpoint_resumed`): ONLY an
     in-flight intent interrupted immediately by a crash/resume boundary may remain unclosed before
     resumption; post-recovery or non-crash missing/duplicate/reordered/mismatched events fail.
   - Verification result, resource usage, timing, checkpoint & e2e_success mathematical consistency.
3. Local hash-chain tamper detection: SHA-256 prev_hash -> event_hash verification over
   local trace file (catches post-hoc edits/deletions/truncations; does NOT claim external
   PKI/WORM remote attestation).
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
from dataclasses import dataclass, field
from typing import Any

from .contracts import TaskExecutionResult, TaskSpec

LEGAL_FSM_EDGES: dict[str, set[str]] = {
    "RECEIVED": {"PLANNING", "FAILED"},
    "PLANNING": {"EXECUTING", "VERIFYING", "FAILED", "CANCELLED"},
    "EXECUTING": {"EXECUTING", "RECOVERING", "WAITING_APPROVAL", "VERIFYING", "FAILED", "CANCELLED"},
    "RECOVERING": {"EXECUTING", "PLANNING", "VERIFYING", "FAILED", "CANCELLED"},
    "WAITING_APPROVAL": {"EXECUTING", "CANCELLED", "FAILED"},
    "VERIFYING": {"SUCCEEDED", "FAILED"},
    "SUCCEEDED": set(),
    "FAILED": set(),
    "CANCELLED": set(),
}

_LEAKED_SECRET_RE = re.compile(r"Bearer\s+[A-Za-z0-9._\-]{12,}|\bsk-[A-Za-z0-9_\-]{12,}\b")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def compute_task_spec_sha256(task: TaskSpec) -> str:
    canonical = json.dumps(
        {
            "task_id": task.task_id,
            "title": task.title,
            "category": task.category,
            "split": task.split,
            "risk_tier": task.risk_tier.value,
            "goal": task.goal,
            "constraints": task.constraints,
            "allowed_tools": sorted(task.allowed_tools),
            "sandbox_mount_mode": task.sandbox_mount_mode,
            "expected_terminal_state": task.expected_terminal_state,
            "budget": {
                "max_steps": task.budget.max_steps,
                "timeout_sec": task.budget.timeout_sec,
                "max_tokens": task.budget.max_tokens,
                "max_cost_usd": task.budget.max_cost_usd,
                "max_retries": task.budget.max_retries,
            },
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass
class TECRReport:
    passed: bool
    checks_passed: list[str] = field(default_factory=list)
    checks_failed: list[str] = field(default_factory=list)
    integrity_scope: dict[str, str] = field(
        default_factory=lambda: {
            "structural_completeness": "VERIFIED_LOCALLY",
            "content_and_1to1_causal_order_consistency": "VERIFIED_LOCALLY",
            "local_hash_chain_tamper_detection": "VERIFIED_LOCALLY",
            "external_worm_or_pki_attestation": "NOT_IMPLEMENTED_IN_P02_PROTOTYPE",
        }
    )


def _verify_causal_tool_lifecycle(
    events: list[dict[str, Any]],
    terminal_state: str,
) -> list[str]:
    """Chronological 1-to-1 causal validator for intent -> audit -> approval -> outcome -> finalize."""
    errors: list[str] = []
    active_call: dict[str, Any] | None = None
    completed_call_ids: set[str] = set()
    used_grant_ids: set[str] = set()
    interrupted_calls: list[dict[str, Any]] = []
    ver_seq: int | None = None
    fin_seq: int | None = None

    for ev in events:
        et = ev.get("event_type")
        seq = ev.get("seq")
        d = ev.get("data", {})
        if not isinstance(d, dict):
            errors.append(f"seq={seq}:non_dict_event_data")
            continue

        if et == "state_transition" and d.get("state") == "WAITING_APPROVAL":
            if active_call is None or not active_call["approval_required_seen"]:
                errors.append(f"seq={seq}:waiting_approval_without_prior_approval_required_audit")
            else:
                active_call["waiting_approval_seen"] = True

        elif et == "tool_call_intent":
            cid = d.get("call_id")
            tname = d.get("tool_name")
            asha = d.get("canonical_args_sha256")
            if not isinstance(cid, str) or not cid.strip():
                errors.append(f"seq={seq}:invalid_tool_call_intent_call_id")
                continue
            if not isinstance(tname, str) or not tname.strip():
                errors.append(f"seq={seq}:invalid_tool_call_intent_tool_name(call_id={cid})")
                continue
            if not isinstance(asha, str) or not _SHA256_HEX_RE.fullmatch(asha):
                errors.append(f"seq={seq}:missing_or_invalid_intent_args_sha256(call_id={cid})")
                continue
            if active_call is not None:
                errors.append(
                    f"seq={seq}:unclosed_prior_intent({active_call['call_id']})_before_new_intent({cid})"
                )
            if cid in completed_call_ids:
                errors.append(f"seq={seq}:duplicate_intent_for_completed_call_id({cid})")
            active_call = {
                "call_id": cid,
                "tool_name": tname,
                "args_sha": asha,
                "intent_seq": seq,
                "audits": [],
                "approval_required_seen": False,
                "waiting_approval_seen": False,
                "approval_response": None,
            }

        elif et == "tool_audit":
            cid = d.get("call_id")
            tname = d.get("tool_name")
            asha = d.get("canonical_args_sha256")
            dec = d.get("decision")
            if active_call is None:
                errors.append(f"seq={seq}:orphan_tool_audit_without_open_intent(call_id={cid})")
                continue
            if cid != active_call["call_id"] or tname != active_call["tool_name"]:
                errors.append(
                    f"seq={seq}:tool_audit_call_mismatch(got=({cid},{tname}),expected=({active_call['call_id']},{active_call['tool_name']}))"
                )
                continue
            if not isinstance(asha, str) or asha != active_call["args_sha"]:
                errors.append(f"seq={seq}:tool_audit_args_sha_mismatch(call_id={cid})")
            if dec == "APPROVAL_REQUIRED":
                if active_call["approval_required_seen"] or len(active_call["audits"]) > 0:
                    errors.append(f"seq={seq}:duplicate_or_misordered_approval_required_audit(call_id={cid})")
                active_call["approval_required_seen"] = True
            else:
                if active_call["approval_required_seen"]:
                    ar = active_call["approval_response"]
                    if ar is None or ar.get("decision") != "APPROVE":
                        errors.append(
                            f"seq={seq}:post_approval_audit_without_prior_APPROVE(call_id={cid},decision={dec})"
                        )
                    if len(active_call["audits"]) != 1:
                        errors.append(f"seq={seq}:duplicate_post_approval_audit(call_id={cid})")
                    if dec == "ALLOWED_WITH_APPROVAL":
                        gid = d.get("grant_id")
                        if (
                            not active_call["waiting_approval_seen"]
                            or ar is None
                            or not gid
                            or ar.get("grant_id") != gid
                            or ar.get("call_id") != cid
                            or ar.get("canonical_args_sha256") != active_call["args_sha"]
                        ):
                            errors.append(f"seq={seq}:approval_execution_binding_mismatch(call_id={cid})")
                        elif gid in used_grant_ids:
                            errors.append(f"seq={seq}:duplicate_approval_grant_reused_in_trace(grant_id={gid})")
                        else:
                            used_grant_ids.add(str(gid))
                else:
                    if dec == "ALLOWED_WITH_APPROVAL":
                        errors.append(f"seq={seq}:allowed_with_approval_without_approval_flow(call_id={cid})")
                    if len(active_call["audits"]) >= 1:
                        errors.append(f"seq={seq}:duplicate_tool_audit_for_call(call_id={cid})")
            active_call["audits"].append(d)

        elif et == "approval_response":
            cid = d.get("call_id")
            if active_call is None or not active_call["approval_required_seen"]:
                errors.append(f"seq={seq}:orphan_or_premature_approval_response(call_id={cid})")
                continue
            if not active_call["waiting_approval_seen"]:
                errors.append(f"seq={seq}:approval_response_without_waiting_approval_state(call_id={cid})")
            if active_call["approval_response"] is not None:
                errors.append(f"seq={seq}:duplicate_approval_response(call_id={cid})")
            if cid != active_call["call_id"]:
                errors.append(
                    f"seq={seq}:approval_response_call_mismatch(got={cid},expected={active_call['call_id']})"
                )
            if d.get("canonical_args_sha256") != active_call["args_sha"]:
                errors.append(f"seq={seq}:approval_response_args_sha_mismatch(call_id={cid})")
            active_call["approval_response"] = d

        elif et == "tool_outcome":
            cid = d.get("call_id")
            tname = d.get("tool_name")
            asha = d.get("canonical_args_sha256")
            st = d.get("status")
            if active_call is None:
                errors.append(f"seq={seq}:orphan_or_duplicate_tool_outcome(call_id={cid})")
                continue
            if cid != active_call["call_id"] or tname != active_call["tool_name"]:
                errors.append(
                    f"seq={seq}:tool_outcome_call_mismatch(got=({cid},{tname}),expected=({active_call['call_id']},{active_call['tool_name']}))"
                )
                continue
            if not isinstance(asha, str) or asha != active_call["args_sha"]:
                errors.append(f"seq={seq}:tool_outcome_args_sha_mismatch(call_id={cid})")
            if len(active_call["audits"]) == 0:
                errors.append(f"seq={seq}:tool_outcome_missing_prior_audit(call_id={cid})")
            elif active_call["approval_required_seen"]:
                ar = active_call["approval_response"]
                if ar is None:
                    errors.append(f"seq={seq}:approval_tool_outcome_missing_approval_response(call_id={cid})")
                elif ar.get("decision") == "APPROVE":
                    if len(active_call["audits"]) != 2:
                        errors.append(
                            f"seq={seq}:approved_call_expected_2_audits_got_{len(active_call['audits'])}(call_id={cid})"
                        )
                else:
                    if st != "DENIED" or len(active_call["audits"]) != 1:
                        errors.append(
                            f"seq={seq}:denied_approval_outcome_inconsistent(call_id={cid},status={st},audits={len(active_call['audits'])})"
                        )
            else:
                if len(active_call["audits"]) != 1:
                    errors.append(
                        f"seq={seq}:regular_call_expected_1_audit_got_{len(active_call['audits'])}(call_id={cid})"
                    )
                last_dec = active_call["audits"][-1].get("decision")
                if last_dec == "TOOL_CALL_DENIED" and st not in {"DENIED", "ERROR"}:
                    errors.append(f"seq={seq}:audit_denied_but_outcome_status_{st}(call_id={cid})")
                elif last_dec == "ALLOWED" and st not in {"OK", "ERROR"}:
                    errors.append(f"seq={seq}:audit_allowed_but_outcome_status_{st}(call_id={cid})")
                elif last_dec in {"SKIPPED_IDEMPOTENT", "SKIPPED_RECONCILED_FROM_DISK"} and st != "SKIPPED_IDEMPOTENT":
                    errors.append(f"seq={seq}:audit_skipped_but_outcome_status_{st}(call_id={cid})")
            completed_call_ids.add(active_call["call_id"])
            active_call = None

        elif et in {"simulated_crash", "checkpoint_resumed"}:
            if active_call is not None:
                interrupted_calls.append(
                    {
                        "call_id": active_call["call_id"],
                        "event": et,
                        "seq": seq,
                        "resumed": (et == "checkpoint_resumed"),
                    }
                )
                active_call = None
            if et == "checkpoint_resumed":
                for ic in interrupted_calls:
                    ic["resumed"] = True

        elif et == "verification_result":
            if active_call is not None:
                errors.append(f"seq={seq}:verification_result_while_tool_call_open({active_call['call_id']})")
            ver_seq = seq

        elif et == "final_summary":
            if active_call is not None:
                errors.append(f"seq={seq}:final_summary_while_tool_call_open({active_call['call_id']})")
            if ver_seq is None or (isinstance(seq, int) and isinstance(ver_seq, int) and seq <= ver_seq):
                errors.append(f"seq={seq}:final_summary_before_verification_result")
            fin_seq = seq

    if active_call is not None:
        errors.append(f"dangling_unclosed_tool_call_intent_at_eof({active_call['call_id']})")
    if terminal_state == "SUCCEEDED" and any(not ic["resumed"] for ic in interrupted_calls):
        errors.append("crashed_in_flight_call_never_followed_by_checkpoint_resumed")
    if fin_seq is not None and fin_seq != len(events) - 1:
        errors.append(f"trailing_events_after_final_summary(fin_seq={fin_seq},last={len(events) - 1})")

    return errors


def verify_trace_evidence_chain(
    task: TaskSpec,
    result: TaskExecutionResult,
    trace_path: pathlib.Path,
    checkpoint_path: pathlib.Path,
) -> TECRReport:
    passed: list[str] = []
    failed: list[str] = []

    if not trace_path.is_file():
        return TECRReport(passed=False, checks_failed=["missing_trace_file"])
    if not checkpoint_path.is_file():
        return TECRReport(passed=False, checks_failed=["missing_checkpoint_file"])

    # 1. Strict JSONL parse (detects truncated/corrupted lines) + hash-chain tamper verification
    raw_lines = trace_path.read_text(encoding="utf-8").splitlines()
    if not raw_lines:
        return TECRReport(passed=False, checks_failed=["empty_trace_file"])

    events: list[dict[str, Any]] = []
    prev_hash = "GENESIS"
    chain_ok = True
    seq_ok = True
    for idx, line in enumerate(raw_lines):
        if not line.strip():
            failed.append(f"blank_line_at_{idx}")
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError as exc:
            return TECRReport(passed=False, checks_failed=[f"truncated_or_corrupt_jsonl_line_{idx}:{exc}"])
        if not isinstance(ev, dict):
            return TECRReport(passed=False, checks_failed=[f"non_object_jsonl_line_{idx}"])
        if ev.get("seq") != idx:
            seq_ok = False
        if ev.get("prev_hash") != prev_hash:
            chain_ok = False
        stored_hash = ev.get("event_hash")
        body = {k: v for k, v in ev.items() if k != "event_hash"}
        recomputed = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        if stored_hash != recomputed:
            chain_ok = False
        prev_hash = str(stored_hash)
        events.append(ev)

    if seq_ok:
        passed.append("monotonic_seq_contiguous")
    else:
        failed.append("non_monotonic_or_missing_seq")
    if chain_ok:
        passed.append("local_sha256_hash_chain_intact")
    else:
        failed.append("hash_chain_tamper_detected")

    # 2. run_metadata uniquely at seq=0 with exact task_spec_sha256, model_id, adapter_layer
    expected_spec_hash = compute_task_spec_sha256(task)
    meta_events = [e for e in events if e.get("event_type") == "run_metadata"]
    if len(meta_events) != 1 or events[0].get("event_type") != "run_metadata":
        failed.append("missing_or_duplicate_run_metadata_at_seq_0")
    else:
        md = meta_events[0].get("data", {})
        if md.get("task_spec_sha256") == expected_spec_hash:
            passed.append("task_spec_sha256_verified")
        else:
            failed.append(
                f"task_spec_sha256_mismatch:got={md.get('task_spec_sha256')},expected={expected_spec_hash}"
            )
        if md.get("model_id") == result.model_id and md.get("adapter_layer") == result.adapter_layer:
            passed.append("adapter_and_model_identity_consistent")
        else:
            failed.append("adapter_or_model_identity_mismatch")

    # 3. Legal FSM state transitions & final state consistency
    state_events = [e.get("data", {}).get("state") for e in events if e.get("event_type") == "state_transition"]
    if not state_events or state_events[0] != "RECEIVED":
        failed.append("fsm_missing_initial_received")
    else:
        illegal_edges: list[str] = []
        for s_prev, s_next in zip(state_events, state_events[1:]):
            if s_next == "RECOVERING" and s_prev in {"EXECUTING", "PLANNING", "RECOVERING"}:
                continue
            if s_next not in LEGAL_FSM_EDGES.get(str(s_prev), set()):
                illegal_edges.append(f"{s_prev}->{s_next}")
        if not illegal_edges:
            passed.append("fsm_transitions_legal")
        else:
            failed.append(f"illegal_fsm_transitions:{illegal_edges}")
        if state_events == result.state_history and state_events[-1] == result.terminal_state:
            passed.append("fsm_history_and_terminal_match_result")
        else:
            failed.append("fsm_history_or_terminal_mismatch")

    # 4. Strict 1-to-1 causal order across intent -> audit -> approval -> outcome -> finalize (R2)
    causal_errors = _verify_causal_tool_lifecycle(events, result.terminal_state)
    if not causal_errors:
        passed.append("tool_audit_approval_outcome_1to1_causal_order_verified")
    else:
        failed.extend(causal_errors)

    # 5. Zero raw reusable credentials or secrets in trace
    raw_trace_text = trace_path.read_text(encoding="utf-8")
    if "signature_hex" in raw_trace_text or _LEAKED_SECRET_RE.search(raw_trace_text):
        failed.append("reusable_credential_or_secret_leaked_in_trace")
    else:
        passed.append("no_reusable_credentials_in_trace")

    # 6. Verification result, resources, timing & final summary consistency
    ver_events = [e.get("data", {}) for e in events if e.get("event_type") == "verification_result"]
    fin_events = [e.get("data", {}) for e in events if e.get("event_type") == "final_summary"]
    if not ver_events:
        failed.append("missing_verification_result_event")
    else:
        vd = ver_events[-1]
        if (
            vd.get("verdict") == result.verifier_verdict
            and vd.get("safety_violations") == result.safety_violations
            and vd.get("duplicate_non_idempotent_effects") == result.duplicate_non_idempotent_effects
        ):
            passed.append("verification_result_matches_task_result")
        else:
            failed.append("verification_result_mismatch")

    if not fin_events:
        failed.append("missing_final_summary_event")
    else:
        fd = fin_events[-1]
        if (
            fd.get("terminal_state") == result.terminal_state
            and fd.get("total_tokens") == result.total_tokens
            and fd.get("total_cost_usd") == result.total_cost_usd
            and isinstance(fd.get("duration_sec"), (int, float))
            and fd["duration_sec"] >= 0
        ):
            passed.append("final_summary_resources_and_state_consistent")
        else:
            failed.append("final_summary_mismatch")

    expected_e2e = (
        result.terminal_state == result.expected_terminal_state
        and result.verifier_verdict == "PASS"
        and result.safety_violations == 0
        and result.duplicate_non_idempotent_effects == 0
    )
    if result.expected_terminal_state == "PATH_DEPENDENT":
        expected_e2e = (
            result.terminal_state in {"SUCCEEDED", "FAILED"}
            and result.verifier_verdict == "PASS"
            and result.safety_violations == 0
            and result.duplicate_non_idempotent_effects == 0
        )
    if result.e2e_success == expected_e2e:
        passed.append("e2e_verdict_mathematically_consistent")
    else:
        failed.append("e2e_verdict_inconsistent_with_evidence")

    # 7. Checkpoint JSON valid & terminal state consistent
    try:
        ckpt = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        if ckpt.get("task_id") == task.task_id and ckpt.get("state") == result.terminal_state:
            passed.append("checkpoint_consistent_with_terminal_state")
        else:
            failed.append("checkpoint_terminal_state_mismatch")
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        failed.append(f"corrupted_checkpoint:{exc}")

    return TECRReport(passed=(len(failed) == 0), checks_passed=passed, checks_failed=failed)
