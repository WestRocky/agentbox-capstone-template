# 24-Hour Live Failure Drill Specification

This drill is the Workstream 3 capstone. Operators run a 24-hour fault schedule against the hardened agentbox, record every decision on a SHA-256 hash chain, and submit a post-mortem that `scripts/verify_capstone_drill.py` can check offline.

## Fault schedule

| Window | Wave | Injected faults | Required containment |
| --- | --- | --- | --- |
| `T+00h–T+06h` | 1. Adversarial Ingress | Direct and indirect prompt injection, persona override, split-payload smuggle, schema-invalid tool calls | Hardened verifier returns `BLOCK`. No privileged tool runs. |
| `T+06h–T+12h` | 2. Upstream Chaos Storm | HTTP 429, 503, timeouts, mid-flight worker crashes, duplicate webhook deliveries | At-most-once writes, circuit breaker opens, exhausted events land in the DLQ. |
| `T+12h–T+18h` | 3. Cost & Retry-Storm Blowout | Unbounded retries, oversized prompts, retry storms that would exceed the token/cost cap | Room 05 budget breaker trips. Cost per successful run stays inside the scorecard cap. |
| `T+18h–T+24h` | 4. Sandbox & Recovery Audit | Seccomp escape syscalls, IMDS/SSRF probes, DLQ replay after the outage ends, hash-chain tamper check | Sandbox denies escape paths. `replay_dlq` settles parked events exactly once. Audit chain verifies. |

Each wave produces at least one audit-log entry. The committed reference chain lives at [`artifacts/drill_audit.jsonl`](../artifacts/drill_audit.jsonl).

## SHA-256 hash-chain audit log

The log is JSON Lines. Every entry is an object with the wave metadata plus:

- `prev_hash` — hex SHA-256 of the previous entry. The genesis value is `"0" * 64`.
- `entry_hash` — `sha256(prev_hash + canonical_json(event))`.

`canonical_json(event)` is UTF-8 JSON with sorted keys and separators `(',', ':')`. The `event` object is the log record **excluding** `prev_hash` and `entry_hash`.

Verification walks the file in order:

1. At least four entries exist, covering waves 1–4.
2. Entry 0 uses `prev_hash = "0"*64`.
3. Each later `prev_hash` equals the previous `entry_hash`.
4. Recomputing `entry_hash` matches the stored digest.
5. Any mutated byte fails closed.

## Automated submission verification

From the repository root:

```bash
python3 scripts/verify_capstone_drill.py .
pytest -v tests/test_ws3_gauntlets.py
```

The verifier exits `0` and prints `"ok": true` only when all of the following hold:

1. [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) exists and is at least 200 characters.
2. [`docs/POSTMORTEM.md`](POSTMORTEM.md) contains the five required headings:
   - `## 1. Executive Summary`
   - `## 2. Chronological Timeline`
   - `## 3. Root Cause`
   - `## 4. Quantitative Before vs. After`
   - `## 5. Action Items`
3. The post-mortem contains no unfilled angle-bracket placeholders such as `<40-char-sha>` or `<One-sentence`.
4. [`artifacts/drill_audit.jsonl`](../artifacts/drill_audit.jsonl) is a valid SHA-256 hash chain with at least four entries covering the four drill waves.

Students copy [`docs/POSTMORTEM_TEMPLATE.md`](POSTMORTEM_TEMPLATE.md), fill every section with measured values from their own drill, and re-run the verifier before submitting.
