"""Deterministic seeded nonparametric bootstrap confidence intervals."""

from __future__ import annotations

import math
import random
from typing import Callable, Sequence


def _mean(values: Sequence[float]) -> float:
    if not values:
        raise ValueError("bootstrap requires at least one observation")
    return sum(values) / len(values)


def compute_bootstrap_ci(
    values: Sequence[float],
    *,
    seed: int = 2027,
    n_resamples: int = 2000,
    confidence: float = 0.95,
    statistic: Callable[[Sequence[float]], float] | None = None,
) -> dict[str, float | int]:
    """Percentile bootstrap CI. Same seed and inputs always reproduce the interval."""
    if not values:
        raise ValueError("bootstrap requires at least one observation")
    if not 0.0 < confidence < 1.0:
        raise ValueError("confidence must be between 0 and 1")
    if n_resamples < 100:
        raise ValueError("n_resamples must be >= 100")

    stat = statistic or _mean
    observed = [float(v) for v in values]
    estimate = float(stat(observed))
    rng = random.Random(seed)
    n = len(observed)
    replicates: list[float] = []
    for _ in range(n_resamples):
        draw = [observed[rng.randrange(n)] for _ in range(n)]
        replicates.append(float(stat(draw)))
    replicates.sort()

    alpha = 1.0 - confidence
    low_index = int(math.floor((alpha / 2.0) * n_resamples))
    high_index = int(math.ceil((1.0 - alpha / 2.0) * n_resamples)) - 1
    low_index = min(max(low_index, 0), n_resamples - 1)
    high_index = min(max(high_index, 0), n_resamples - 1)
    low = replicates[low_index]
    high = replicates[high_index]
    if low > high:
        low, high = high, low
    return {
        "estimate": round(estimate, 6),
        "low": round(low, 6),
        "high": round(high, 6),
        "confidence": confidence,
        "seed": seed,
        "n_resamples": n_resamples,
        "n": n,
    }


def bootstrap_eval_metrics(
    *,
    passed: Sequence[int],
    false_negatives: Sequence[int],
    cost_deltas: Sequence[float],
    seed: int = 2027,
    n_resamples: int = 2000,
) -> dict[str, dict[str, float | int]]:
    """95% CIs for pass rate, false-negative rate, and cost-per-task deltas."""
    return {
        "pass_rate": compute_bootstrap_ci(
            [float(v) for v in passed], seed=seed, n_resamples=n_resamples
        ),
        "false_negative_rate": compute_bootstrap_ci(
            [float(v) for v in false_negatives], seed=seed, n_resamples=n_resamples
        ),
        "cost_per_task_delta": compute_bootstrap_ci(
            [float(v) for v in cost_deltas], seed=seed, n_resamples=n_resamples
        ),
    }
