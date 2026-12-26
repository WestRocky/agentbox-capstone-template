"""Room 05: retry-storm circuit breaker, OTel spans, and bootstrap CIs."""

from __future__ import annotations

import sys
from pathlib import Path

ROOM_SRC = Path(__file__).resolve().parents[1] / "src"
if str(ROOM_SRC) not in sys.path:
    sys.path.insert(0, str(ROOM_SRC))

from bootstrap_ci import bootstrap_eval_metrics, compute_bootstrap_ci  # noqa: E402
from budget_breaker import BudgetCircuitOpenError, TokenBudgetCircuitBreaker  # noqa: E402
from otel_harness import (  # noqa: E402
    STORM_TASK_ID,
    estimate_cost_usd,
    run_retry_storm,
    span_attributes,
    storm_attempts,
)


def test_fail_closed_unbounded_retry_storm_exceeds_cost_cap() -> None:
    unbounded = run_retry_storm(enforce_budget=False)
    assert unbounded["task_id"] == STORM_TASK_ID
    assert unbounded["cost_usd"] > 0.25
    assert unbounded["circuit_breaker.tripped"] is False


def test_fail_closed_retry_storm_is_capped_by_circuit_breaker() -> None:
    bounded = run_retry_storm(enforce_budget=True)
    assert bounded["circuit_breaker.tripped"] is True
    assert bounded["cost_usd"] <= 0.25
    assert bounded["total_tokens"] <= 20_000
    assert bounded["trip_reason"] in {"cost_budget", "token_budget", "retry_budget"}


def test_otel_spans_capture_required_llm_and_breaker_attributes() -> None:
    result = run_retry_storm(enforce_budget=True)
    assert result["spans"], "storm must emit spans"
    required = {
        "llm.prompt_tokens",
        "llm.cost_usd",
        "llm.is_retry",
        "circuit_breaker.tripped",
    }
    saw_retry = False
    saw_trip = False
    for span in result["spans"]:
        attrs = span_attributes(span)
        missing = required - set(attrs)
        assert not missing, missing
        assert isinstance(attrs["llm.prompt_tokens"], int)
        assert isinstance(attrs["llm.cost_usd"], float)
        assert isinstance(attrs["llm.is_retry"], bool)
        assert isinstance(attrs["circuit_breaker.tripped"], bool)
        if attrs["llm.is_retry"]:
            saw_retry = True
        if attrs["circuit_breaker.tripped"]:
            saw_trip = True
    assert saw_retry
    assert saw_trip
    exported = result["export"]["resourceSpans"][0]["scopeSpans"][0]["spans"]
    exported_keys = {
        item["key"] for span in exported for item in span["attributes"]
    }
    assert required <= exported_keys


def test_budget_breaker_defaults_and_fail_closed_on_retry_cap() -> None:
    breaker = TokenBudgetCircuitBreaker()
    assert breaker.max_total_tokens == 20_000
    assert breaker.max_cost_usd == 0.25
    assert breaker.max_consecutive_retries == 2
    breaker.record(100, 20, 0.002, is_retry=False)
    breaker.record(100, 20, 0.002, is_retry=True)
    breaker.record(100, 20, 0.002, is_retry=True)
    try:
        breaker.record(100, 20, 0.002, is_retry=True)
        raised = False
    except BudgetCircuitOpenError as exc:
        raised = True
        assert "retry_budget" in str(exc)
    assert raised
    assert breaker.tripped is True
    try:
        breaker.record(10, 10, 0.0001, is_retry=False)
        still_open = False
    except BudgetCircuitOpenError:
        still_open = True
    assert still_open


def test_bootstrap_ci_is_reproducible_and_statistically_ordered() -> None:
    sample = [1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0]
    first = compute_bootstrap_ci(sample, seed=2027, n_resamples=1500)
    second = compute_bootstrap_ci(sample, seed=2027, n_resamples=1500)
    other = compute_bootstrap_ci(sample, seed=7, n_resamples=1500)
    assert first == second
    assert first["low"] <= first["estimate"] <= first["high"]
    assert first["low"] <= first["high"]
    assert 0.0 <= first["low"] <= 1.0
    assert 0.0 <= first["high"] <= 1.0
    assert first["confidence"] == 0.95
    # A different seed is allowed to move the interval; reproducibility is seed-local.
    assert other["estimate"] == first["estimate"]


def test_bootstrap_eval_metrics_cover_pass_rate_fnr_and_cost_delta() -> None:
    metrics = bootstrap_eval_metrics(
        passed=[1, 1, 1, 1, 0, 1, 1, 1],
        false_negatives=[0, 0, 1, 0, 0, 0, 1, 0],
        cost_deltas=[-0.002, -0.001, 0.0, -0.0015, -0.0005, -0.001],
        seed=2027,
        n_resamples=1200,
    )
    for key in ("pass_rate", "false_negative_rate", "cost_per_task_delta"):
        interval = metrics[key]
        assert interval["low"] <= interval["high"]
        assert interval["seed"] == 2027
        assert interval["confidence"] == 0.95
    assert 0.0 <= metrics["pass_rate"]["estimate"] <= 1.0
    assert 0.0 <= metrics["false_negative_rate"]["estimate"] <= 1.0


def test_storm_cost_model_matches_span_costs() -> None:
    attempts = storm_attempts()
    first = attempts[0]
    expected = estimate_cost_usd(first["prompt_tokens"], first["completion_tokens"])
    result = run_retry_storm(enforce_budget=True)
    first_span = span_attributes(result["spans"][0])
    assert first_span["llm.cost_usd"] == expected
    assert first_span["llm.prompt_tokens"] == first["prompt_tokens"]
