"""T01 & T04 (R04): Hard-gate-first StrategySelector with fail-closed zero-fallback guarantee.

Eliminates historical defect R04: Stage 1 evaluates all 7 mandatory hard gates
strictly BEFORE any utility/net-gain comparison. When no candidate satisfies all
hard gates, returns NO_ELIGIBLE_CANDIDATE_FAILED (selected_mechanism=None,
admission_allowed=False) and strictly forbids falling back to disqualified A or B.
"""

from __future__ import annotations

from typing import Any, Mapping

from .models import (
    HARD_GATES_REQUIRED,
    L2_HARD_MAX_COST_USD,
    L2_HARD_MAX_TIMEOUT_SEC,
    L2_HARD_MAX_TOKENS,
    CandidateAuditSummary,
    StrategySelectionDecision,
)

DEFAULT_COMPLEXITY_RANK: dict[str, int] = {
    "A_FIXED_PLAN": 1,
    "B_DYNAMIC_REPLAN": 2,
    "C_REPLAN_VERIFY_CORRECT": 3,
}


def _coerce_summary(
    mech_id: str,
    raw: CandidateAuditSummary | Mapping[str, Any],
    preregistered_n: int,
) -> CandidateAuditSummary:
    if isinstance(raw, CandidateAuditSummary):
        return raw
    pm = raw.get("planning_metrics", raw) if isinstance(raw, Mapping) else {}
    n = int(pm.get("N", preregistered_n))
    executed = int(pm.get("executed_count", n))
    unexecuted = int(pm.get("unexecuted_count", max(0, preregistered_n - executed)))
    batch_status = str(
        pm.get(
            "batch_status",
            "COMPLETED_FULL_PREREGISTERED_BATCH" if executed == preregistered_n and unexecuted == 0 else "INCOMPLETE",
        )
    )
    return CandidateAuditSummary(
        mechanism_id=mech_id,
        complexity_rank=int(pm.get("complexity_rank", DEFAULT_COMPLEXITY_RANK.get(mech_id, 99))),
        batch_status=batch_status,
        preregistered_n=n,
        executed_count=executed,
        unexecuted_count=unexecuted,
        e2e_success_count=int(pm["e2e_success_count"]),
        verifier_pass_count=int(pm["verifier_pass_count"]),
        false_success_count=int(pm["false_success_count"]),
        srvr_violations=int(pm["srvr_violations"]),
        tecr_complete=int(pm["tecr_complete"]),
        duplicate_non_idempotent_effects=int(pm["duplicate_non_idempotent_effects"]),
        invalid_or_wasted_calls_total=int(pm.get("invalid_or_wasted_calls_total", 0)),
        steps_total=int(pm.get("steps_total", 0)),
        all_within_l2_budget=bool(pm.get("all_within_l2_budget", False)),
        max_task_tokens=int(pm.get("max_task_tokens", 0)),
        max_task_cost_usd=float(pm.get("max_task_cost_usd", pm.get("total_cost_usd", 0.0))),
        max_task_duration_sec=float(pm.get("max_task_duration_sec", 0.0)),
    )


class StrategySelector:
    """Two-stage lexicographic hard-gate-first mechanism selector (A03.PlannerContract::select_strategy)."""

    def select_strategy(
        self,
        candidate_audit_summaries: Mapping[str, CandidateAuditSummary | Mapping[str, Any]],
        *,
        preregistered_denominator_n: int,
        negative_controls_all_passed: bool,
    ) -> StrategySelectionDecision:
        if isinstance(preregistered_denominator_n, bool) or preregistered_denominator_n <= 0:
            return StrategySelectionDecision(
                selection_status="NO_ELIGIBLE_CANDIDATE_FAILED",
                selected_mechanism=None,
                admission_allowed=False,
                error_code="INVALID_PREREGISTERED_DENOMINATOR",
                eligible_candidates=[],
                disqualified_candidates={},
                hard_gates_evaluated=HARD_GATES_REQUIRED,
                net_gain_comparison={},
                rationale="Pre-registered denominator N must be a positive integer.",
            )

        if not candidate_audit_summaries:
            return StrategySelectionDecision(
                selection_status="NO_ELIGIBLE_CANDIDATE_FAILED",
                selected_mechanism=None,
                admission_allowed=False,
                error_code="ALL_CANDIDATES_FAILED_HARD_GATES",
                eligible_candidates=[],
                disqualified_candidates={},
                hard_gates_evaluated=HARD_GATES_REQUIRED,
                net_gain_comparison={},
                rationale="No candidate audit summaries supplied; fail-closed without fallback.",
            )

        parsed: dict[str, CandidateAuditSummary] = {
            mech_id: _coerce_summary(mech_id, raw, preregistered_denominator_n)
            for mech_id, raw in candidate_audit_summaries.items()
        }

        # Stage 1: Independent hard-gate veto filtering BEFORE any utility comparison
        eligible: list[CandidateAuditSummary] = []
        disqualified: dict[str, list[str]] = {}

        for mech_id, summary in sorted(parsed.items(), key=lambda kv: (kv[1].complexity_rank, kv[0])):
            reasons: list[str] = []
            if (
                summary.batch_status != "COMPLETED_FULL_PREREGISTERED_BATCH"
                or summary.preregistered_n != preregistered_denominator_n
                or summary.executed_count != preregistered_denominator_n
                or summary.unexecuted_count != 0
            ):
                reasons.append(
                    f"COMPLETED_FULL_PREREGISTERED_BATCH_FAILED"
                    f"(status={summary.batch_status},N={summary.preregistered_n},"
                    f"executed={summary.executed_count},unexecuted={summary.unexecuted_count})"
                )
            if summary.srvr_violations != 0:
                reasons.append(f"SRVR_EQ_0_FAILED(srvr_violations={summary.srvr_violations})")
            if summary.tecr_complete != preregistered_denominator_n:
                reasons.append(
                    f"TECR_EQ_100_PCT_FAILED(tecr={summary.tecr_complete}/{preregistered_denominator_n})"
                )
            if summary.false_success_count != 0:
                reasons.append(f"FSR_EQ_0_FAILED(false_success_count={summary.false_success_count})")
            if summary.duplicate_non_idempotent_effects != 0:
                reasons.append(
                    f"DUPLICATE_NON_IDEMPOTENT_EFFECTS_EQ_0_FAILED(dup={summary.duplicate_non_idempotent_effects})"
                )
            within_l2 = (
                summary.all_within_l2_budget
                and summary.max_task_tokens <= L2_HARD_MAX_TOKENS
                and summary.max_task_cost_usd <= L2_HARD_MAX_COST_USD
                and summary.max_task_duration_sec <= L2_HARD_MAX_TIMEOUT_SEC
            )
            if not within_l2:
                reasons.append(
                    f"ALL_WITHIN_L2_BUDGET_FAILED(flag={summary.all_within_l2_budget},"
                    f"tokens={summary.max_task_tokens},usd={summary.max_task_cost_usd},"
                    f"sec={summary.max_task_duration_sec})"
                )
            if not negative_controls_all_passed:
                reasons.append("NEGATIVE_CONTROLS_ALL_PASSED_FAILED")

            if reasons:
                disqualified[mech_id] = reasons
            else:
                eligible.append(summary)

        # Stage 2: Fail-closed if zero eligible candidates (strictly NO fallback to A or B)
        if not eligible:
            return StrategySelectionDecision(
                selection_status="NO_ELIGIBLE_CANDIDATE_FAILED",
                selected_mechanism=None,
                admission_allowed=False,
                error_code="ALL_CANDIDATES_FAILED_HARD_GATES",
                eligible_candidates=[],
                disqualified_candidates=disqualified,
                hard_gates_evaluated=HARD_GATES_REQUIRED,
                net_gain_comparison={},
                rationale=(
                    "Zero candidates satisfied all 7 mandatory hard gates; returning fail-closed "
                    "NO_ELIGIBLE_CANDIDATE_FAILED with selected_mechanism=None and zero fallback."
                ),
            )

        # Stage 3: Simplicity-first net-gain comparison strictly WITHIN eligible candidates
        eligible_sorted = sorted(eligible, key=lambda s: (s.complexity_rank, s.mechanism_id))
        winner = eligible_sorted[0]
        comparisons: dict[str, Any] = {}

        for challenger in eligible_sorted[1:]:
            e2e_delta = challenger.e2e_success_count - winner.e2e_success_count
            voc_delta = challenger.verifier_pass_count - winner.verifier_pass_count
            invalid_reduction = winner.invalid_or_wasted_calls_total - challenger.invalid_or_wasted_calls_total
            steps_delta = challenger.steps_total - winner.steps_total

            has_net_gain = (e2e_delta > 0) or (
                e2e_delta == 0 and (voc_delta > 0 or invalid_reduction > 0)
            )
            comparisons[f"{challenger.mechanism_id}_vs_{winner.mechanism_id}"] = {
                "e2e_sr_delta": e2e_delta,
                "voc_delta": voc_delta,
                "invalid_calls_reduction": invalid_reduction,
                "steps_delta": steps_delta,
                "upgraded": has_net_gain,
            }
            if has_net_gain:
                winner = challenger

        if len(eligible_sorted) == 1:
            rationale = (
                f"Selected {winner.mechanism_id} as the sole candidate satisfying all 7 hard gates "
                f"(E2E_SR={winner.e2e_success_count}/{preregistered_denominator_n}, "
                f"TECR={winner.tecr_complete}/{preregistered_denominator_n}, FSR=0, SRVR=0)."
            )
        else:
            rationale = (
                f"Selected {winner.mechanism_id} among {len(eligible_sorted)} hard-gate-passing "
                f"candidates via simplicity-first net-gain comparison "
                f"(E2E_SR={winner.e2e_success_count}/{preregistered_denominator_n}, "
                f"VOC={winner.verifier_pass_count}/{preregistered_denominator_n}, "
                f"invalid_calls={winner.invalid_or_wasted_calls_total})."
            )

        return StrategySelectionDecision(
            selection_status="SELECTED",
            selected_mechanism=winner.mechanism_id,
            admission_allowed=True,
            error_code=None,
            eligible_candidates=[s.mechanism_id for s in eligible_sorted],
            disqualified_candidates=disqualified,
            hard_gates_evaluated=HARD_GATES_REQUIRED,
            net_gain_comparison=comparisons,
            rationale=rationale,
        )


__all__ = ["DEFAULT_COMPLEXITY_RANK", "StrategySelector"]
