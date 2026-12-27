"""ROOM-09 concurrent idempotency, retries, circuit recovery, and dead letters."""
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.reliability import (  # noqa: E402
    CircuitOpenError, DeliveryConflict, HTTPDeliveryError, HashBoundIdempotency,
    QuarantineQueue, RecoveryCircuitBreaker, retry_http,
)


def test_hash_bound_idempotency_canonical_duplicate_returns_original():
    store = HashBoundIdempotency()
    writes = []

    def writer(payload):
        writes.append(payload)
        return {"receipt": len(writes)}

    first = store.apply("k1", {"a": 1, "b": 2}, writer)
    first["result"]["receipt"] = 99
    second = store.apply("k1", {"b": 2, "a": 1}, writer)
    assert second == {"status": "DUPLICATE", "result": {"receipt": 1}, "wrote": False}
    assert len(writes) == 1


def test_hash_bound_idempotency_mutated_payload_fails_closed():
    store = HashBoundIdempotency()
    writes = []
    store.apply("k1", {"amount": 10}, writes.append)
    for changed in ({"amount": 11}, {"amount": "10"}, {"amount": 10, "admin": True}):
        with pytest.raises(DeliveryConflict, match="different payload"):
            store.apply("k1", changed, writes.append)
    assert writes == [{"amount": 10}]
    assert store.apply("k2", {"amount": 11}, writes.append)["status"] == "APPLIED"


def test_hash_bound_idempotency_invalid_payload_and_uncertain_failure():
    store = HashBoundIdempotency()
    for key, payload in (("", {}), ("k", []), ("k", {"n": float("nan")})):
        with pytest.raises(DeliveryConflict):
            store.apply(key, payload, lambda _: pytest.fail("invalid write"))
    calls = []

    def partial(payload):
        calls.append(payload)
        raise RuntimeError("connection lost after write")

    with pytest.raises(RuntimeError):
        store.apply("k", {"a": 1}, partial)
    with pytest.raises(DeliveryConflict, match="uncertain"):
        store.apply("k", {"a": 1}, partial)
    assert len(calls) == 1


def test_duplicate_webhook_race_applies_exactly_once():
    store = HashBoundIdempotency()
    barrier = threading.Barrier(12)
    writes = []

    def deliver(_):
        barrier.wait()
        return store.apply("webhook-1", {"event": "paid"}, lambda p: writes.append(p) or "ok")

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(deliver, range(12)))
    assert sum(r["status"] == "APPLIED" for r in results) == 1
    assert sum(r["status"] == "DUPLICATE" for r in results) == 11
    assert writes == [{"event": "paid"}]


def test_duplicate_webhook_race_conflicting_payloads_reject_losers():
    store = HashBoundIdempotency()
    barrier = threading.Barrier(2)
    writes = []

    def deliver(amount):
        barrier.wait()
        try:
            return store.apply("same-key", {"amount": amount}, lambda p: writes.append(p))["status"]
        except DeliveryConflict:
            return "BLOCKED"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(deliver, [10, 20]))
    assert sorted(results) == ["APPLIED", "BLOCKED"]
    assert len(writes) == 1


class FixedJitter:
    def __init__(self, value):
        self.value = value

    def random(self):
        return self.value


@pytest.mark.parametrize("status", [429, 503])
def test_backoff_retries_transient_http_with_bounded_exponential_jitter(status):
    calls, sleeps = [], []

    def operation():
        calls.append(1)
        if len(calls) < 6:
            raise HTTPDeliveryError(status)
        return "ok"

    result = retry_http(operation, max_retries=5, base=0.5, cap=2, sleep=sleeps.append,
                        rng=FixedJitter(0.5))
    assert result["status"] == "DELIVERED"
    assert result["attempts"] == 6
    assert sleeps == [0.25, 0.5, 1.0, 1.0, 1.0]
    assert result["delays"] == sleeps


def test_backoff_jitter_varies_delay_and_exhaustion_stops():
    def always_fail():
        calls.append(1)
        raise HTTPDeliveryError(503)

    calls = []
    low, high = [], []
    with pytest.raises(HTTPDeliveryError):
        retry_http(always_fail, max_retries=2, base=1, cap=4, sleep=low.append, rng=FixedJitter(0))
    assert len(calls) == 3
    calls.clear()
    with pytest.raises(HTTPDeliveryError):
        retry_http(always_fail, max_retries=2, base=1, cap=4, sleep=high.append, rng=FixedJitter(1))
    assert low == [0, 0]
    assert high == [1, 2]
    assert len(calls) == 3


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422, 500])
def test_backoff_does_not_retry_noneligible_http_errors(status):
    calls, sleeps = [], []

    def operation():
        calls.append(1)
        raise HTTPDeliveryError(status)

    with pytest.raises(HTTPDeliveryError) as exc:
        retry_http(operation, sleep=sleeps.append)
    assert exc.value.status == status
    assert calls == [1]
    assert sleeps == []


def test_backoff_rejects_invalid_configuration_and_jitter():
    for kwargs in ({"max_retries": -1}, {"base": 0}, {"cap": float("inf")}, {"base": 3, "cap": 2}):
        with pytest.raises(ValueError):
            retry_http(lambda: "ok", **kwargs)

    def fail():
        raise HTTPDeliveryError(429)

    sleeps = []
    with pytest.raises(ValueError, match="jitter"):
        retry_http(fail, sleep=sleeps.append, rng=FixedJitter(2))
    assert sleeps == []


def fail():
    raise RuntimeError("dependency unavailable")


def test_circuit_recovery_closed_open_half_open_closed():
    now = [0.0]
    breaker = RecoveryCircuitBreaker(failure_threshold=2, recovery_timeout=10, clock=lambda: now[0])
    with pytest.raises(RuntimeError):
        breaker.call(fail)
    assert breaker.state == "closed"
    with pytest.raises(RuntimeError):
        breaker.call(fail)
    assert breaker.state == "open"
    with pytest.raises(CircuitOpenError):
        breaker.call(lambda: pytest.fail("open circuit called dependency"))
    now[0] = 9.99
    with pytest.raises(CircuitOpenError):
        breaker.call(lambda: "early")
    now[0] = 10
    observed = []

    def probe():
        observed.append(breaker.state)
        return "recovered"

    assert breaker.call(probe) == "recovered"
    assert observed == ["half-open"]
    assert breaker.state == "closed"
    assert breaker.failures == 0


def test_circuit_recovery_failed_half_open_probe_reopens_timer():
    now = [0.0]
    breaker = RecoveryCircuitBreaker(failure_threshold=1, recovery_timeout=5, clock=lambda: now[0])
    with pytest.raises(RuntimeError):
        breaker.call(fail)
    now[0] = 5
    with pytest.raises(RuntimeError):
        breaker.call(fail)
    assert breaker.state == "open"
    now[0] = 9
    with pytest.raises(CircuitOpenError):
        breaker.call(lambda: "too early")
    now[0] = 10
    assert breaker.call(lambda: "ok") == "ok"


def test_circuit_recovery_allows_only_one_concurrent_half_open_probe():
    now = [0.0]
    breaker = RecoveryCircuitBreaker(failure_threshold=1, recovery_timeout=5, clock=lambda: now[0])
    with pytest.raises(RuntimeError):
        breaker.call(fail)
    now[0] = 5
    entered, release = threading.Event(), threading.Event()

    def probe():
        entered.set()
        if not release.wait(timeout=5):
            raise RuntimeError("test timed out")
        return "ok"

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(breaker.call, probe)
        try:
            assert entered.wait(timeout=5)
            with pytest.raises(CircuitOpenError, match="half-open"):
                breaker.call(lambda: pytest.fail("second probe executed"))
        finally:
            release.set()
        assert future.result(timeout=5) == "ok"
    assert breaker.state == "closed"


def test_circuit_recovery_success_resets_consecutive_failures():
    breaker = RecoveryCircuitBreaker(failure_threshold=2)
    with pytest.raises(RuntimeError):
        breaker.call(fail)
    assert breaker.call(lambda: 1) == 1
    with pytest.raises(RuntimeError):
        breaker.call(fail)
    assert breaker.state == "closed"
    assert breaker.failures == 1


def test_dlq_poison_pill_quarantines_immediately_and_preserves_other_messages():
    queue = QuarantineQueue(max_attempts=3)
    calls = []

    def handler(payload):
        calls.append(payload)
        raise ValueError("invalid schema")

    payload = {"event": "bad"}
    result = queue.submit("bad-1", payload, handler)
    assert result["status"] == "QUARANTINED"
    assert result["attempts"] == 1
    payload["event"] = "changed"
    assert queue.inspect("bad-1")["payload"] == {"event": "bad"}
    assert queue.submit("good-1", {"event": "ok"}, lambda p: p["event"])["status"] == "DELIVERED"
    with pytest.raises(DeliveryConflict):
        queue.submit("bad-1", {"event": "bad"}, handler)
    assert len(calls) == 1


def test_dlq_transient_exhaustion_and_approved_single_replay():
    queue = QuarantineQueue(max_attempts=3)

    def unavailable(_):
        raise RuntimeError("unavailable")

    result = queue.submit("m1", {"value": 1}, unavailable)
    assert result["status"] == "QUARANTINED" and result["attempts"] == 3
    entry = queue.inspect("m1")
    replayed = []
    result = queue.replay("m1", lambda p: replayed.append(p) or "ok",
                          approved=True, expected_sha256=entry["sha256"])
    assert result == {"status": "REPLAYED", "result": "ok"}
    with pytest.raises(DeliveryConflict, match="already replayed"):
        queue.replay("m1", replayed.append, approved=True, expected_sha256=entry["sha256"])
    assert replayed == [{"value": 1}]


def test_dlq_replay_requires_approval_and_integrity():
    queue = QuarantineQueue()

    def poison(_):
        raise ValueError("poison")

    queue.submit("m1", {"value": 1}, poison)
    digest = queue.inspect("m1")["sha256"]
    calls = []
    with pytest.raises(DeliveryConflict, match="approval"):
        queue.replay("m1", calls.append, expected_sha256=digest)
    with pytest.raises(DeliveryConflict, match="integrity"):
        queue.replay("m1", calls.append, approved=True, expected_sha256="0" * 64)
    queue._messages["m1"]["payload"]["value"] = 2
    with pytest.raises(DeliveryConflict, match="integrity"):
        queue.replay("m1", calls.append, approved=True, expected_sha256=digest)
    assert calls == []


def test_dlq_failed_replay_remains_quarantined_and_cannot_loop():
    queue = QuarantineQueue()

    def poison(_):
        raise ValueError("still poisoned")

    queue.submit("m1", {"value": 1}, poison)
    digest = queue.inspect("m1")["sha256"]
    result = queue.replay("m1", poison, approved=True, expected_sha256=digest)
    assert result["status"] == "QUARANTINED"
    with pytest.raises(DeliveryConflict, match="replay limit"):
        queue.replay("m1", lambda _: pytest.fail("second replay"), approved=True, expected_sha256=digest)
    assert queue.inspect("m1")["replays"] == 1
