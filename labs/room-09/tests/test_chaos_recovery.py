"""Room 09: concurrent duplicates, chaos storm, circuit breaker, and DLQ replay."""

from __future__ import annotations

import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pytest

ROOM_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
ROOM_SRC = ROOM_ROOT / "src"
for path in (str(REPO_ROOT), str(ROOM_SRC)):
    if path not in sys.path:
        sys.path.insert(0, path)

from dlq_replay import replay_dlq  # noqa: E402
from worker import (  # noqa: E402
    CircuitOpenError,
    ResilientWebhookWorker,
    SlidingWindowCircuitBreaker,
    TransientUpstreamError,
    WorkerCrashError,
)

REPORT_PATH = ROOM_ROOT / "eval_report.json"


@pytest.fixture(scope="session", autouse=True)
def write_room09_eval_report(request: pytest.FixtureRequest):
    started = time.time()
    yield
    failed = int(getattr(request.session, "testsfailed", 0) or 0)
    report = {
        "room_id": "ROOM-09",
        "blind_suite_version": "room-09-v2.0.0",
        "metrics": {
            "concurrent_duplicates": 100,
            "unique_invoices": 20,
            "chaos_events": 30,
            "elapsed_s": round(time.time() - started, 3),
            "failed_tests": failed,
        },
        "verdict": "PASS" if failed == 0 else "FAIL",
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def test_rejects_missing_or_invalid_idempotency_key() -> None:
    worker = ResilientWebhookWorker(lambda event: event)
    missing = worker.handle({"invoice_id": "INV-0"})
    blank = worker.handle({"invoice_id": "INV-0", "idempotency_key": "  "})
    wrong_type = worker.handle({"invoice_id": "INV-0", "idempotency_key": 12})
    assert missing["status"] == "REJECTED"
    assert blank["status"] == "REJECTED"
    assert wrong_type["status"] == "REJECTED"
    assert worker.dlq == []


def test_one_hundred_concurrent_duplicate_webhooks_apply_exactly_once() -> None:
    applied: list[str] = []
    lock = threading.Lock()

    def downstream(event: dict) -> dict:
        time.sleep(0.001)
        with lock:
            applied.append(event["idempotency_key"])
        return {"invoice_id": event["invoice_id"], "wrote": True}

    worker = ResilientWebhookWorker(downstream, seed=20261225)
    events = []
    for invoice in range(20):
        key = f"inv-{invoice:02d}"
        for _dup in range(5):
            events.append({"invoice_id": f"INV-{invoice:02d}", "idempotency_key": key})

    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=20) as pool:
        futures = [pool.submit(worker.handle, event) for event in events]
        for future in as_completed(futures):
            results.append(future.result())

    statuses = [row["status"] for row in results]
    assert len(results) == 100
    assert statuses.count("APPLIED") == 20
    assert statuses.count("DUPLICATE") == 80
    assert worker.dlq == []
    assert sorted(applied) == [f"inv-{i:02d}" for i in range(20)]
    assert all(count == 1 for count in worker.apply_counts.values())
    assert len(worker._completed) == 20


def test_chaos_storm_then_dlq_replay_settles_exactly_once() -> None:
    applied: list[str] = []
    outage = {"active": True}
    fault_cycle = ("429", "503", "timeout", "crash")

    def downstream(event: dict) -> dict:
        if outage["active"]:
            kind = fault_cycle[int(event["seq"]) % 4]
            if kind == "429":
                raise TransientUpstreamError(429, "rate limited")
            if kind == "503":
                raise TransientUpstreamError(503, "unavailable")
            if kind == "timeout":
                raise TransientUpstreamError(408, "timeout")
            raise WorkerCrashError("mid-flight crash")
        applied.append(event["idempotency_key"])
        return {"seq": event["seq"], "wrote": True}

    worker = ResilientWebhookWorker(
        downstream,
        max_attempts=4,
        base_backoff_s=0.002,
        seed=20261225,
    )
    events = [
        {"seq": i, "idempotency_key": f"chaos-{i:02d}", "invoice_id": f"INV-C{i:02d}"}
        for i in range(30)
    ]
    storm = [worker.handle(event) for event in events]
    assert all(row["status"] == "DLQ" for row in storm)
    assert len(worker.dlq) == 30
    assert applied == []

    outage["active"] = False
    time.sleep(0.06)
    replay = replay_dlq(worker)
    assert replay["input_count"] == 30
    assert replay["replayed_ok"] == 30
    assert replay["replayed_deduped"] == 0
    assert replay["still_failed"] == 0
    assert worker.dlq == []
    assert sorted(applied) == [f"chaos-{i:02d}" for i in range(30)]
    assert len(worker._completed) == 30

    second = replay_dlq(worker)
    assert second["input_count"] == 0
    duplicate = worker.handle(events[0])
    assert duplicate["status"] == "DUPLICATE"
    assert applied.count("chaos-00") == 1


def test_circuit_breaker_opens_after_threshold_and_resets() -> None:
    breaker = SlidingWindowCircuitBreaker(failure_threshold=5, reset_timeout_s=0.05)
    for _ in range(5):
        breaker.guard()
        breaker.record_failure()
    assert breaker.state == "open"
    raised = False
    try:
        breaker.guard()
    except CircuitOpenError:
        raised = True
    assert raised
    time.sleep(0.06)
    breaker.guard()
    breaker.record_success()
    assert breaker.state == "closed"


def test_seeded_backoff_is_deterministic_across_workers() -> None:
    delays_a: list[float] = []
    delays_b: list[float] = []

    def boom(_event: dict) -> None:
        raise TransientUpstreamError(503, "down")

    worker_a = ResilientWebhookWorker(boom, max_attempts=3, base_backoff_s=0.002, seed=20261225)
    worker_b = ResilientWebhookWorker(boom, max_attempts=3, base_backoff_s=0.002, seed=20261225)
    original_sleep = time.sleep

    def capture(bucket: list[float]):
        def _sleep(seconds: float) -> None:
            bucket.append(seconds)
            original_sleep(0)

        return _sleep

    time.sleep = capture(delays_a)  # type: ignore[assignment]
    try:
        worker_a.handle({"idempotency_key": "seed-a"})
    finally:
        time.sleep = original_sleep  # type: ignore[assignment]

    time.sleep = capture(delays_b)  # type: ignore[assignment]
    try:
        worker_b.handle({"idempotency_key": "seed-b"})
    finally:
        time.sleep = original_sleep  # type: ignore[assignment]

    assert delays_a == delays_b
    assert delays_a
    assert all(delay >= 0.0 for delay in delays_a)
