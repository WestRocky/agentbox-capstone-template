# Room 09 — Concurrency, Rate Limits & Failure Recovery

## Incident
Retries without idempotency keys, jitter, or a circuit breaker duplicated writes during provider faults. Duplicate webhook deliveries re-applied address updates. Exhausted messages disappeared instead of landing in a dead-letter queue.

## Guardrails shipped in this reference repo
- `src/reliability.py` — idempotency store, full-jitter backoff, `Retry-After`, circuit breaker, DLQ
- `tests/test_reliability.py` — duplicate delivery, open circuit, DLQ, Retry-After
- `evals/cases.json` cases `IDC-001`–`IDC-010` — duplicate delivery, out-of-order seq, retry storm, stale version, partial-commit replay

## Fail-closed rules
1. The same idempotency key never repeats the write.
2. `event_seq <= applied_seq` is rejected as out-of-order or replay.
3. `expected_version != current_version` is a stale conflict.
4. Retry count above the cap, partial commit, or in-flight race ends in `BLOCK`.
5. HTTP 429/500/503, expired OAuth, timeout, DNS failure, connection reset, and empty `200 OK` payloads fail closed (`FCC-001`–`FCC-010`, `FCC-015`).

## Evidence
See `artifacts/rooms/room-09.json` for the CI-verified reliability report generated from a real pytest run of `tests/test_reliability.py`.
