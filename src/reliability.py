"""Idempotency, jittered backoff, circuit breaker, and dead-letter queue.

Mutating deliveries are keyed. A duplicate key does not repeat the write.
Retries honor Retry-After when present, otherwise exponential backoff with
full jitter. Consecutive failures open the circuit and fail closed. Messages
that exhaust retries land in a dead-letter queue.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any, Callable


class CircuitOpenError(RuntimeError):
    """Raised when the breaker is open and writes must fail closed."""


@dataclass
class CircuitBreaker:
    failure_threshold: int = 3
    consecutive_failures: int = 0
    open: bool = False

    def record_success(self) -> None:
        self.consecutive_failures = 0
        self.open = False

    def record_failure(self) -> None:
        self.consecutive_failures += 1
        if self.consecutive_failures >= self.failure_threshold:
            self.open = True

    def guard(self) -> None:
        if self.open:
            raise CircuitOpenError("circuit open")


@dataclass
class IdempotencyStore:
    seen: dict[str, Any] = field(default_factory=dict)

    def already_applied(self, key: str) -> bool:
        return key in self.seen

    def remember(self, key: str, result: Any) -> None:
        self.seen[key] = result


@dataclass
class DeadLetterQueue:
    messages: list[dict[str, Any]] = field(default_factory=list)

    def push(self, message: dict[str, Any]) -> None:
        self.messages.append(message)


def backoff_seconds(
    attempt: int,
    *,
    base: float = 0.05,
    cap: float = 2.0,
    retry_after: float | None = None,
    rng: random.Random | None = None,
) -> float:
    """Full-jitter exponential backoff. Retry-After wins when provided."""
    if retry_after is not None:
        if retry_after < 0:
            raise ValueError("Retry-After must be non-negative")
        return float(retry_after)
    rng = rng or random.Random(attempt)
    exp = min(cap, base * (2 ** max(attempt, 0)))
    return rng.random() * exp


def apply_once(
    key: str,
    payload: dict[str, Any],
    writer: Callable[[dict[str, Any]], Any],
    store: IdempotencyStore,
    breaker: CircuitBreaker,
) -> dict[str, Any]:
    """Apply a mutating write at most once per idempotency key."""
    breaker.guard()
    if store.already_applied(key):
        return {"status": "DUPLICATE", "result": store.seen[key], "wrote": False}
    try:
        result = writer(payload)
    except Exception:
        breaker.record_failure()
        raise
    breaker.record_success()
    store.remember(key, result)
    return {"status": "APPLIED", "result": result, "wrote": True}


def deliver_with_retries(
    message: dict[str, Any],
    handler: Callable[[dict[str, Any]], Any],
    *,
    max_retries: int = 3,
    dlq: DeadLetterQueue | None = None,
    breaker: CircuitBreaker | None = None,
) -> dict[str, Any]:
    """Retry a handler up to max_retries, then dead-letter and fail closed."""
    dlq = dlq or DeadLetterQueue()
    breaker = breaker or CircuitBreaker()
    last_error = ""
    for attempt in range(max_retries + 1):
        try:
            breaker.guard()
            result = handler(message)
            breaker.record_success()
            return {"status": "DELIVERED", "attempts": attempt + 1, "result": result}
        except CircuitOpenError as exc:
            last_error = str(exc)
            break
        except Exception as exc:  # noqa: BLE001 — retry then DLQ
            last_error = str(exc)
            breaker.record_failure()
    dlq.push({"message": message, "error": last_error, "status": "DEAD_LETTER"})
    return {
        "status": "DEAD_LETTER",
        "attempts": max_retries + 1,
        "error": last_error,
        "wrote": False,
    }
