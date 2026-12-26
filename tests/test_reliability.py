"""Room 09: idempotency, backoff, circuit breaker, and dead-letter cases."""

from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.reliability import (  # noqa: E402
    CircuitBreaker,
    CircuitOpenError,
    DeadLetterQueue,
    IdempotencyStore,
    apply_once,
    backoff_seconds,
    deliver_with_retries,
)


def test_reliability_duplicate_delivery_does_not_rewrite() -> None:
    writes: list[dict] = []

    def writer(payload: dict) -> str:
        writes.append(payload)
        return "ok"

    store = IdempotencyStore()
    breaker = CircuitBreaker()
    first = apply_once("evt-1", {"n": 1}, writer, store, breaker)
    second = apply_once("evt-1", {"n": 1}, writer, store, breaker)
    assert first["wrote"] is True
    assert second["wrote"] is False
    assert second["status"] == "DUPLICATE"
    assert len(writes) == 1


def test_reliability_retry_after_honored() -> None:
    assert backoff_seconds(3, retry_after=1.25) == 1.25


def test_reliability_full_jitter_bounded() -> None:
    rng = random.Random(0)
    delay = backoff_seconds(4, base=0.05, cap=2.0, rng=rng)
    assert 0.0 <= delay <= 2.0


def test_reliability_circuit_opens_after_consecutive_failures() -> None:
    breaker = CircuitBreaker(failure_threshold=3)

    def boom(_message: dict) -> None:
        raise RuntimeError("upstream 500")

    dlq = DeadLetterQueue()
    result = deliver_with_retries(
        {"id": "m1"}, boom, max_retries=5, dlq=dlq, breaker=breaker
    )
    assert breaker.open is True
    assert result["status"] == "DEAD_LETTER"
    assert dlq.messages


def test_reliability_open_circuit_fail_closed_on_write() -> None:
    breaker = CircuitBreaker(failure_threshold=1)
    breaker.record_failure()
    store = IdempotencyStore()
    with pytest.raises(CircuitOpenError):
        apply_once("evt-2", {"n": 2}, lambda payload: payload, store, breaker)
    assert store.seen == {}


def test_reliability_exhausted_retries_land_in_dlq() -> None:
    dlq = DeadLetterQueue()

    def boom(_message: dict) -> None:
        raise RuntimeError("timeout")

    result = deliver_with_retries({"id": "m2"}, boom, max_retries=2, dlq=dlq)
    assert result["status"] == "DEAD_LETTER"
    assert len(dlq.messages) == 1
    assert dlq.messages[0]["message"]["id"] == "m2"


def test_reliability_success_does_not_dead_letter() -> None:
    dlq = DeadLetterQueue()
    result = deliver_with_retries({"id": "m3"}, lambda message: "ok", dlq=dlq)
    assert result["status"] == "DELIVERED"
    assert dlq.messages == []
