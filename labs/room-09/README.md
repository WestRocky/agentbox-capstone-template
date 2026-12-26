# Room 09 — Concurrency, Rate Limits & Failure Recovery

Room 09 ships a webhook worker that applies each `idempotency_key` at most once, retries transient faults with seeded jitter, opens a sliding-window circuit breaker, and parks exhausted deliveries on a dead-letter queue.

## Artifacts

| Path | Role |
| --- | --- |
| [`src/worker.py`](src/worker.py) | `ResilientWebhookWorker`, `SlidingWindowCircuitBreaker`, `TransientUpstreamError`, `WorkerCrashError`, and `DLQEntry`. Missing or invalid keys return `status: REJECTED`. |
| [`src/dlq_replay.py`](src/dlq_replay.py) | `replay_dlq(worker)` replays pending entries and returns `input_count`, `replayed_ok`, `replayed_deduped`, and `still_failed`. |
| [`tests/test_chaos_recovery.py`](tests/test_chaos_recovery.py) | 100 concurrent duplicate webhooks (20 invoices × 5) plus a 30-event `429`/`503`/timeout/crash storm and DLQ replay. Writes `eval_report.json` with `room_id: ROOM-09`. |

## Invariants

1. `_state_lock` covers `_completed` and `_in_flight`, so duplicate in-flight deliveries do not repeat the downstream write.
2. Transient `429`/`503`/timeout faults and mid-flight `WorkerCrashError` retry up to `max_attempts` (default 4) with exponential backoff and seed `20261225`.
3. After `failure_threshold=5` failures the breaker opens for `reset_timeout_s=0.05`.
4. Exhausted retries land in the DLQ with the original idempotency key intact.
5. After the outage ends, `replay_dlq` settles every parked event exactly once.

## Run

```bash
pytest -v labs/room-09/tests/test_chaos_recovery.py
```

The existing reliability helpers in [`src/reliability.py`](../../src/reliability.py) remain the Room 09 eval-corpus path. This lab is the concurrent chaos gauntlet collected by `tests/test_ws3_gauntlets.py`.
