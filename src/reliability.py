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


# Hardened concurrent delivery pipeline for ROOM-09.
import copy
import hashlib
import hmac
import json
import math
import threading
import time


class DeliveryConflict(ValueError):
    pass


class HTTPDeliveryError(RuntimeError):
    def __init__(self, status: int):
        super().__init__(f"HTTP {status}")
        self.status = status


def _delivery_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise DeliveryConflict("invalid delivery payload") from exc


def delivery_digest(value):
    return hashlib.sha256(_delivery_bytes(value)).hexdigest()


def _finite_number(value):
    return type(value) in (int, float) and math.isfinite(value)


class HashBoundIdempotency:
    """Serialize concurrent deliveries and bind each key to its canonical payload."""

    def __init__(self):
        self._lock = threading.RLock()
        self._entries = {}

    def apply(self, key, payload, writer):
        if not isinstance(key, str) or not key.strip() or not isinstance(payload, dict):
            raise DeliveryConflict("invalid idempotency request")
        frozen = json.loads(_delivery_bytes(payload))
        digest = delivery_digest(frozen)
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None:
                if not hmac.compare_digest(entry["sha256"], digest):
                    raise DeliveryConflict("idempotency key reused with different payload")
                if entry["state"] != "complete":
                    raise DeliveryConflict("previous delivery outcome is uncertain")
                return {"status": "DUPLICATE", "result": copy.deepcopy(entry["result"]), "wrote": False}
            # Reserve before writing: an exception may occur after a side effect.
            self._entries[key] = {"sha256": digest, "state": "uncertain", "result": None}
            result = writer(copy.deepcopy(frozen))
            self._entries[key].update(state="complete", result=copy.deepcopy(result))
            return {"status": "APPLIED", "result": copy.deepcopy(result), "wrote": True}


def retry_http(operation, *, max_retries=3, base=0.1, cap=2.0, sleep=time.sleep, rng=None):
    """Retry only HTTP 429 and 503, with bounded full-jitter exponential delays."""
    if type(max_retries) is not int or not 0 <= max_retries <= 20:
        raise ValueError("invalid retry limit")
    if not _finite_number(base) or not _finite_number(cap) or base <= 0 or cap < base:
        raise ValueError("invalid backoff bounds")
    rng = rng if rng is not None else random.Random()
    delays = []
    for attempt in range(max_retries + 1):
        try:
            value = operation()
            return {"status": "DELIVERED", "attempts": attempt + 1, "result": value, "delays": delays}
        except HTTPDeliveryError as exc:
            if exc.status not in (429, 503) or attempt == max_retries:
                raise
            ceiling = min(cap, base * (2 ** attempt))
            unit = rng.random()
            if not _finite_number(unit) or not 0 <= unit <= 1:
                raise ValueError("invalid jitter source")
            delay = ceiling * unit
            delays.append(delay)
            sleep(delay)
    raise RuntimeError("unreachable retry state")


class RecoveryCircuitBreaker:
    """Closed -> open -> half-open breaker allowing a single recovery probe."""

    def __init__(self, failure_threshold=3, recovery_timeout=10.0, clock=time.monotonic):
        if type(failure_threshold) is not int or failure_threshold < 1:
            raise ValueError("invalid failure threshold")
        if not _finite_number(recovery_timeout) or recovery_timeout <= 0:
            raise ValueError("invalid recovery timeout")
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.clock = clock
        self.state = "closed"
        self.failures = 0
        self.opened_at = None
        self._probe_active = False
        self._lock = threading.RLock()

    def call(self, operation):
        with self._lock:
            if self.state == "open":
                if self.clock() - self.opened_at < self.recovery_timeout:
                    raise CircuitOpenError("circuit open")
                self.state = "half-open"
            if self.state == "half-open":
                if self._probe_active:
                    raise CircuitOpenError("half-open probe already active")
                self._probe_active = True
        try:
            result = operation()
        except Exception:
            with self._lock:
                self.failures += 1
                if self.state == "half-open" or self.failures >= self.failure_threshold:
                    self.state = "open"
                    self.opened_at = self.clock()
                self._probe_active = False
            raise
        with self._lock:
            # A concurrent request started before the circuit opened must not close it.
            if self.state == "open":
                return result
            self.failures = 0
            self.state = "closed"
            self.opened_at = None
            self._probe_active = False
        return result


class QuarantineQueue:
    """Integrity-checked dead letters requiring explicit approval for replay."""

    def __init__(self, max_attempts=3):
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError("invalid attempt limit")
        self.max_attempts = max_attempts
        self._messages = {}
        self._lock = threading.RLock()

    def submit(self, message_id, payload, handler):
        if not isinstance(message_id, str) or not message_id or not isinstance(payload, dict):
            raise DeliveryConflict("invalid queue message")
        frozen = json.loads(_delivery_bytes(payload))
        with self._lock:
            if message_id in self._messages:
                raise DeliveryConflict("message already quarantined or processed")
            last_error = ""
            for attempt in range(1, self.max_attempts + 1):
                try:
                    result = handler(copy.deepcopy(frozen))
                    return {"status": "DELIVERED", "attempts": attempt, "result": result}
                except ValueError as exc:
                    last_error = str(exc)
                    break  # Permanent poison message: quarantine immediately.
                except Exception as exc:
                    last_error = str(exc)
            self._messages[message_id] = {
                "payload": frozen, "sha256": delivery_digest(frozen),
                "attempts": attempt, "error": last_error, "status": "QUARANTINED",
                "replays": 0,
            }
            return {"status": "QUARANTINED", "attempts": attempt, "error": last_error}

    def inspect(self, message_id):
        with self._lock:
            if message_id not in self._messages:
                raise KeyError(message_id)
            return copy.deepcopy(self._messages[message_id])

    def replay(self, message_id, handler, *, approved=False, expected_sha256=None):
        with self._lock:
            if message_id not in self._messages:
                raise DeliveryConflict("unknown dead letter")
            entry = self._messages[message_id]
            if approved is not True:
                raise DeliveryConflict("replay requires explicit approval")
            if entry["status"] != "QUARANTINED":
                raise DeliveryConflict("dead letter already replayed")
            actual = delivery_digest(entry["payload"])
            if (not isinstance(expected_sha256, str) or len(expected_sha256) != 64
                    or any(c not in "0123456789abcdef" for c in expected_sha256)
                    or not hmac.compare_digest(actual, entry["sha256"])
                    or not hmac.compare_digest(actual, expected_sha256)):
                raise DeliveryConflict("dead letter integrity mismatch")
            if entry["replays"] >= 1:
                raise DeliveryConflict("replay limit exceeded")
            entry["replays"] += 1
            entry["status"] = "REPLAYING"
            try:
                result = handler(copy.deepcopy(entry["payload"]))
            except Exception as exc:
                entry["status"] = "QUARANTINED"
                entry["error"] = str(exc)
                return {"status": "QUARANTINED", "error": str(exc)}
            entry["status"] = "REPLAYED"
            return {"status": "REPLAYED", "result": result}
