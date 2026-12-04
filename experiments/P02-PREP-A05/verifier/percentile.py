"""Independent exact nearest-rank percentile calculator (ACCEPTANCE_METRICS.md §2 M5).

Uses exact rational arithmetic (fractions.Fraction) for rank k = ceil(p * N) so
IEEE-754 binary floating-point representation artifacts cannot distort rank indices.
Enforces timeout capping and zero tail-dropping across the full N-task denominator.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from .constants import D013_THRESHOLDS, L2_HARD_MAX_TIMEOUT_SEC


@dataclass(frozen=True)
class LatencySample:
    task_id: str
    raw_duration_sec: float | None
    timeout_sec: float
    executed: bool
    timed_out: bool
    effective_duration_sec: float
    capping_reason: str | None


def _exact_ceil_product(p_str_or_float: float | str | Fraction, n: int) -> int:
    """Compute exact math.ceil(p * n) using decimal-exact Fraction conversion."""
    if n <= 0:
        raise ValueError(f"Sample size n must be positive, got {n}")
    p_frac = p_str_or_float if isinstance(p_str_or_float, Fraction) else Fraction(str(p_str_or_float))
    if p_frac <= 0 or p_frac > 1:
        raise ValueError(f"Percentile p must be in (0, 1], got {p_str_or_float!r}")
    prod = p_frac * n
    # Exact ceiling of a rational number a / b: (a + b - 1) // b
    rank = (prod.numerator + prod.denominator - 1) // prod.denominator
    return max(1, min(n, rank))


def nearest_rank_exact(
    values: list[float],
    p: float | str | Fraction,
    *,
    precision: int = 4,
) -> dict[str, Any]:
    """Compute exact nearest-rank percentile with full audit metadata."""
    if not values:
        raise ValueError("Cannot compute nearest-rank percentile of empty sequence")
    cleaned: list[float] = []
    for idx, v in enumerate(values):
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError(f"Non-numeric duration at index {idx}: {v!r}")
        fv = float(v)
        if math.isnan(fv) or math.isinf(fv) or fv < 0.0:
            raise ValueError(f"Invalid duration at index {idx}: {fv!r}")
        cleaned.append(fv)

    ordered = sorted(cleaned)
    n = len(ordered)
    rank_1based = _exact_ceil_product(p, n)
    raw_val = ordered[rank_1based - 1]
    return {
        "p": float(Fraction(str(p))) if not isinstance(p, Fraction) else float(p),
        "n": n,
        "rank_1based": rank_1based,
        "value_exact": raw_val,
        "value_rounded": round(raw_val, precision),
    }


def build_effective_latency_samples(
    preregistered_tasks: list[dict[str, Any]],
    executed_by_id: dict[str, dict[str, Any]],
    *,
    default_timeout_sec: float = L2_HARD_MAX_TIMEOUT_SEC,
) -> tuple[list[LatencySample], list[str]]:
    """Construct the immutable N-element latency vector with strict timeout & unexecuted capping.

    Per ACCEPTANCE_METRICS.md §2 M5:
    - All N pre-registered tasks MUST be included (never drop tail / failed / unexecuted samples).
    - Timed-out tasks are capped at that task's timeout_sec.
    - Unexecuted tasks are conservatively assigned that task's timeout_sec (default 300.0s).
    """
    samples: list[LatencySample] = []
    anomalies: list[str] = []

    for spec in preregistered_tasks:
        tid = str(spec["task_id"])
        raw_to = spec.get("timeout_sec", default_timeout_sec)
        if isinstance(raw_to, bool) or not isinstance(raw_to, (int, float)) or float(raw_to) <= 0:
            anomalies.append(f"{tid}:invalid_prereg_timeout_sec:{raw_to!r}")
            timeout_sec = default_timeout_sec
        else:
            timeout_sec = float(raw_to)
            if timeout_sec > L2_HARD_MAX_TIMEOUT_SEC:
                anomalies.append(f"{tid}:timeout_sec_exceeds_l2_300s:{timeout_sec}")

        rec = executed_by_id.get(tid)
        if rec is None:
            samples.append(
                LatencySample(
                    task_id=tid,
                    raw_duration_sec=None,
                    timeout_sec=timeout_sec,
                    executed=False,
                    timed_out=False,
                    effective_duration_sec=timeout_sec,
                    capping_reason="UNEXECUTED_CAPPED_AT_TIMEOUT_SEC",
                )
            )
            continue

        raw_dur = rec.get("duration_sec")
        if isinstance(raw_dur, bool) or not isinstance(raw_dur, (int, float)):
            anomalies.append(f"{tid}:missing_or_non_numeric_duration:{raw_dur!r}")
            samples.append(
                LatencySample(
                    task_id=tid,
                    raw_duration_sec=None,
                    timeout_sec=timeout_sec,
                    executed=True,
                    timed_out=True,
                    effective_duration_sec=timeout_sec,
                    capping_reason="INVALID_DURATION_CAPPED_AT_TIMEOUT_SEC",
                )
            )
            continue

        fdur = float(raw_dur)
        if math.isnan(fdur) or math.isinf(fdur) or fdur < 0.0:
            anomalies.append(f"{tid}:negative_or_nonfinite_duration:{fdur!r}")
            samples.append(
                LatencySample(
                    task_id=tid,
                    raw_duration_sec=fdur,
                    timeout_sec=timeout_sec,
                    executed=True,
                    timed_out=True,
                    effective_duration_sec=timeout_sec,
                    capping_reason="NONFINITE_OR_NEGATIVE_DURATION_CAPPED",
                )
            )
            continue

        diag = str(rec.get("diagnostic_code") or "")
        is_timeout_diag = diag in {
            "TIMEOUT_EXCEEDED",
            "SANDBOX_TIMEOUT",
            "APPROVAL_TIMEOUT",
            "APPROVAL_TIMED_OUT",
        }
        if is_timeout_diag or fdur > timeout_sec:
            effective = timeout_sec
            reason = (
                "TIMEOUT_DIAGNOSTIC_CAPPED_AT_TIMEOUT_SEC"
                if is_timeout_diag
                else "DURATION_EXCEEDED_TIMEOUT_SEC_CAPPED"
            )
            if fdur > timeout_sec:
                anomalies.append(
                    f"{tid}:raw_duration_exceeded_timeout_sec:raw={fdur}>timeout={timeout_sec}"
                )
            samples.append(
                LatencySample(
                    task_id=tid,
                    raw_duration_sec=fdur,
                    timeout_sec=timeout_sec,
                    executed=True,
                    timed_out=True,
                    effective_duration_sec=effective,
                    capping_reason=reason,
                )
            )
        else:
            samples.append(
                LatencySample(
                    task_id=tid,
                    raw_duration_sec=fdur,
                    timeout_sec=timeout_sec,
                    executed=True,
                    timed_out=False,
                    effective_duration_sec=fdur,
                    capping_reason=None,
                )
            )

    return samples, anomalies


def compute_nearest_rank_summary(
    preregistered_tasks: list[dict[str, Any]],
    executed_by_id: dict[str, dict[str, Any]],
    *,
    precision: int = 4,
) -> dict[str, Any]:
    """Compute complete nearest-rank P50/P95 latency report and D013 threshold checks."""
    if not preregistered_tasks:
        return {
            "algorithm": "nearest-rank",
            "N": 0,
            "status": "INVALID_BATCH",
            "P50": None,
            "P95": None,
            "min": None,
            "max": None,
            "anomalies": ["EMPTY_PREREGISTERED_BATCH"],
        }

    samples, anomalies = build_effective_latency_samples(preregistered_tasks, executed_by_id)
    effective_values = [s.effective_duration_sec for s in samples]
    ordered = sorted(effective_values)
    p50_info = nearest_rank_exact(effective_values, "0.50", precision=precision)
    p95_info = nearest_rank_exact(effective_values, "0.95", precision=precision)

    p50_limit = float(D013_THRESHOLDS["LATENCY_SEC"]["p50_max_sec"])
    p95_limit = float(D013_THRESHOLDS["LATENCY_SEC"]["p95_max_sec"])
    p50_pass = p50_info["value_exact"] <= p50_limit
    p95_pass = p95_info["value_exact"] <= p95_limit

    return {
        "algorithm": "nearest-rank",
        "N": len(samples),
        "P50": p50_info["value_rounded"],
        "P50_rank_1based": p50_info["rank_1based"],
        "P95": p95_info["value_rounded"],
        "P95_rank_1based": p95_info["rank_1based"],
        "min": round(ordered[0], precision),
        "max": round(ordered[-1], precision),
        "sorted_effective_durations_sec": [round(v, precision) for v in ordered],
        "capped_tasks": [
            {
                "task_id": s.task_id,
                "raw_duration_sec": s.raw_duration_sec,
                "effective_duration_sec": s.effective_duration_sec,
                "timeout_sec": s.timeout_sec,
                "reason": s.capping_reason,
            }
            for s in samples
            if s.capping_reason is not None
        ],
        "d013_gates": {
            "p50_threshold_sec": p50_limit,
            "p95_threshold_sec": p95_limit,
            "p50_pass": p50_pass,
            "p95_pass": p95_pass,
            "all_pass": p50_pass and p95_pass,
            "small_sample_extreme_note": (
                "N=5 implies ceil(0.95*5)=5 so P95 equals max(t); per ACCEPTANCE_METRICS.md §2.2."
                if len(samples) == 5
                else None
            ),
        },
        "anomalies": anomalies,
    }
