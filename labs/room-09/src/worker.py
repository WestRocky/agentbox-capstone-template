"""At-most-once webhook worker with jittered retries, circuit breaking, and a DLQ."""

from __future__ import annotations

import random
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable


class TransientUpstreamError(Exception):
    """Retryable upstream fault such as HTTP 429, 503, or a timeout."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = int(status_code)
        self.message = str(message)


class WorkerCrashError(Exception):
    """Mid-flight worker crash. The delivery is not marked complete."""


class CircuitOpenError(RuntimeError):
    """Raised when the sliding-window breaker is open."""


@dataclass
class DLQEntry:
    idempotency_key: str
    event: dict[str, Any]
    error: str
    attempts: int
    status_code: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class SlidingWindowCircuitBreaker:
    """Open after ``failure_threshold`` failures; half-open after ``reset_timeout_s``."""

    def __init__(
        self,
        failure_threshold: int = 5,
        reset_timeout_s: float = 0.05,
        window_s: float = 1.0,
    ) -> None:
        self.failure_threshold = int(failure_threshold)
        self.reset_timeout_s = float(reset_timeout_s)
        self.window_s = float(window_s)
        self._failures: deque[float] = deque()
        self._state = "closed"
        self._opened_at = 0.0
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        with self._lock:
            self._maybe_half_open_locked(time.monotonic())
            return self._state

    def _maybe_half_open_locked(self, now: float) -> None:
        if self._state == "open" and (now - self._opened_at) >= self.reset_timeout_s:
            self._state = "half_open"

    def guard(self) -> None:
        with self._lock:
            now = time.monotonic()
            self._maybe_half_open_locked(now)
            if self._state == "open":
                raise CircuitOpenError("circuit open")

    def record_success(self) -> None:
        with self._lock:
            self._failures.clear()
            self._state = "closed"
            self._opened_at = 0.0

    def record_failure(self) -> None:
        with self._lock:
            now = time.monotonic()
            self._failures.append(now)
            cutoff = now - self.window_s
            while self._failures and self._failures[0] < cutoff:
                self._failures.popleft()
            if self._state == "half_open" or len(self._failures) >= self.failure_threshold:
                self._state = "open"
                self._opened_at = now


class ResilientWebhookWorker:
    """Deliver webhook events at most once per idempotency key."""

    def __init__(
        self,
        downstream_fn: Callable[[dict[str, Any]], Any],
        max_attempts: int = 4,
        base_backoff_s: float = 0.002,
        seed: int = 20261225,
        breaker: SlidingWindowCircuitBreaker | None = None,
    ) -> None:
        self.downstream_fn = downstream_fn
        self.max_attempts = int(max_attempts)
        self.base_backoff_s = float(base_backoff_s)
        self.seed = int(seed)
        self._rng = random.Random(self.seed)
        self._rng_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._completed: dict[str, Any] = {}
        self._in_flight: set[str] = set()
        self.dlq: list[DLQEntry] = []
        self.breaker = breaker or SlidingWindowCircuitBreaker()
        self.apply_counts: dict[str, int] = {}

    def _backoff(self, attempt: int) -> float:
        ceiling = self.base_backoff_s * (2 ** max(attempt, 0))
        with self._rng_lock:
            jitter = self._rng.random()
        return jitter * ceiling

    @staticmethod
    def _valid_key(event: Any) -> str | None:
        if not isinstance(event, dict):
            return None
        key = event.get("idempotency_key")
        if not isinstance(key, str):
            return None
        stripped = key.strip()
        return stripped or None

    def handle(self, event: dict[str, Any]) -> dict[str, Any]:
        key = self._valid_key(event)
        if key is None:
            return {"status": "REJECTED", "reason": "INVALID_IDEMPOTENCY_KEY"}

        with self._state_lock:
            if key in self._completed:
                return {
                    "status": "DUPLICATE",
                    "idempotency_key": key,
                    "result": self._completed[key],
                }
            if key in self._in_flight:
                return {
                    "status": "DUPLICATE",
                    "idempotency_key": key,
                    "reason": "IN_FLIGHT",
                }
            self._in_flight.add(key)

        last_error = "exhausted"
        last_status: int | None = None
        attempts = 0
        try:
            for attempt in range(self.max_attempts):
                attempts = attempt + 1
                try:
                    self.breaker.guard()
                    result = self.downstream_fn(event)
                    self.breaker.record_success()
                    with self._state_lock:
                        self._completed[key] = result
                        self.apply_counts[key] = self.apply_counts.get(key, 0) + 1
                        self._in_flight.discard(key)
                    return {
                        "status": "APPLIED",
                        "idempotency_key": key,
                        "result": result,
                        "attempts": attempts,
                    }
                except CircuitOpenError as exc:
                    last_error = str(exc)
                    last_status = 503
                    self.breaker.record_failure()
                except TransientUpstreamError as exc:
                    last_error = exc.message
                    last_status = exc.status_code
                    self.breaker.record_failure()
                except WorkerCrashError as exc:
                    last_error = str(exc) or "worker crash"
                    last_status = None
                    self.breaker.record_failure()
                if attempt + 1 < self.max_attempts:
                    time.sleep(self._backoff(attempt))
        except Exception as exc:  # noqa: BLE001 — unexpected faults still leave the key retryable
            last_error = type(exc).__name__
            self.breaker.record_failure()

        entry = DLQEntry(
            idempotency_key=key,
            event=dict(event),
            error=last_error,
            attempts=attempts,
            status_code=last_status,
        )
        with self._state_lock:
            self._in_flight.discard(key)
            self.dlq.append(entry)
        return {
            "status": "DLQ",
            "idempotency_key": key,
            "error": last_error,
            "attempts": attempts,
        }
