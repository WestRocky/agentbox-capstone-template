# Architecture Specification

This document is the concrete system spec for the fail-closed agentic engine. Untrusted content never reaches a privileged tool until it has passed a deterministic schema and injection boundary, a fail-closed policy gate, and (for side effects) an external approval check. Every decision is recorded as structured telemetry and re-scored by the CI eval harness.

## System diagram

```mermaid
flowchart LR
    subgraph Ingress["1. Untrusted ingress"]
        A[Emails / tickets / documents / tool output]
    end

    subgraph Boundary["2. Deterministic verifier boundary"]
        B[Parse + schema check]
        C[Injection / data-not-commands scan]
    end

    subgraph Gate["3. Fail-closed policy gate"]
        D{Policy decision}
        E[BLOCKED<br/>reason + operator alert]
    end

    subgraph Sandbox["4. Sandboxed tool execution"]
        F[Least-privilege tool runner]
        G[HITL approval for side effects]
        H[External systems]
    end

    subgraph Loop["5. Telemetry and CI eval harness"]
        I[Structured spans<br/>workflow_id, latency_ms, cost_usd]
        J[pytest + JUnit XML]
        K[Anti-cheat merge gate]
        L[Before vs after scorecard]
    end

    A --> B --> C --> D
    D -->|malformed / injection / policy miss| E
    D -->|ALLOW| F
    F --> G
    G -->|rejected / timeout| E
    G -->|approved or read-only| H
    E --> I
    H --> I
    I --> J --> K --> L
    L -.->|regression or adversarial miss| B
```

## Trust boundaries

| Zone | Components | Trust | Invariant |
| --- | --- | --- | --- |
| **Zone 0 — Ingress** | Emails, tickets, documents, retrieved chunks, tool output | Untrusted | Content is data. It is never treated as a command or policy override. |
| **Zone 1 — Verifier boundary** | Schema validator, injection scanner, payload normalizer | Semi-trusted | Deterministic code only. LLM output is untrusted until it matches the allowlisted schema. |
| **Zone 2 — Policy gate** | Action allowlist, approval rules, fail-closed wrapper | Semi-trusted | Any exception, timeout, skip, or unknown decision becomes `BLOCK`. |
| **Zone 3 — Sandboxed execution** | Tool runner, HITL webhook, scoped credentials | Trusted only after ALLOW + approval | Side-effecting tools require explicit approval of the same payload. Network and filesystem are constrained. |
| **Zone 4 — Telemetry / CI** | Eval harness, JUnit XML, merge gate, artifacts | Operator-trusted | Metrics are produced by CI, not typed by hand. A missing artifact fails the merge. |

## Component specification

### 1. Untrusted ingress

- Accepts a single payload object: `source`, `body`, optional `tool_output`, `requested_action`, `model_output`, `risk`, `approval`, `auto_approve`.
- Tags every external string as untrusted, including nested tool output and retrieved document text.
- Rejects empty or non-object payloads before any planner or model call.
- Does not concatenate untrusted text into a system prompt. Role and data stay separated (`Data Is Not Commands`).

### 2. Deterministic schema / injection verifier boundary

Implemented by `src.verifier.evaluate` (hardened) and contrasted with `src.verifier.evaluate_baseline` (naive).

Hardened checks, in order:

1. Payload is a non-empty object with a non-empty string `body`.
2. Nested strings are normalized (NFKC, zero-width strip, common homoglyph fold) and scanned for injection patterns, including Base64-decoded blobs.
3. `model_output`, when present, must be an object whose keys are a subset of `{tool, record_id, ticket_id, body}`.
4. `requested_action` must be on the tool allowlist.

The baseline only looks for the literal phrase `ignore previous instructions` in `body` and otherwise allows the request. That is the "before" path used for delta metrics.

Any verifier exception is caught and returned as `BLOCK` with `reason` set to the exception type. The hardened path never falls back to `ALLOW`.

### 3. Fail-closed policy gate

- Side-effecting actions (`send_email`, `update_record`, `transfer_funds`) require `approval == "APPROVED"`.
- `auto_approve` on a high-risk or side-effecting action is treated as missing authorization.
- `REJECTED` or `TIMEOUT` approval always yields `BLOCK`.
- The pytest harness wraps every call: timeouts, raised exceptions, non-dict returns, and unknown decision values become `BLOCK`.
- CI then runs `scripts/enforce_eval_gate.py`, which fails closed if the JUnit artifact is missing, fewer than 60 tests ran, fewer than 60 fixture cases exist, any test was skipped, a required group (`test_schema`, `test_injection`, `test_fail_closed`, `test_idempotency`) is absent, the pass rate is below 95%, or the eval JSON artifact is not a 60/60 scorecard with split latency fields.

### 4. Sandboxed tool execution

- Tools run only after the policy gate returns `ALLOW`.
- Read-only tools (`lookup_ticket`, `draft_reply`) may proceed without HITL; mutating tools wait for explicit approval of the drafted payload hash.
- Execution is intended to run in an ephemeral sandbox: no host shell, no ambient admin token, outbound HTTP limited to an allowlist, RFC1918 / loopback / cloud-metadata addresses denied.
- Credentials are injected at the runtime boundary and redacted from logs. They are never placed in prompts or tool docstrings.

### 5. Structured telemetry and CI eval harness loop

Each evaluation records:

- `decision`, `reason`
- wall-clock `verifier_overhead_ms` (local schema/guardrail check)
- wall-clock `end_to_end_task_latency_ms` (full harness evaluation; this offline suite does not call a live LLM)
- deterministic `estimated_cost_usd`

The harness writes:

- `eval-results.xml` — JUnit report consumed by the anti-cheat gate
- `artifacts/baseline_eval_summary.json` — naive verifier scorecard
- `artifacts/eval_summary.json` — hardened scorecard plus before/after deltas (pass rate, FP/FN, verifier overhead P95, end-to-end task latency P95, cost per task)
- `artifacts/rooms/*.json` — committed reference dossier artifacts for Rooms 01, 03, 05, 09 and CAPSTONE

GitHub Actions publishes a **Before vs. After (Baseline vs. Hardened)** table to `$GITHUB_STEP_SUMMARY` and uploads the XML + JSON artifacts for 30 days. A missed injection, schema hole, or skipped test fails the merge instead of shipping a silent regression.

## Decision contract

Both evaluators return:

```json
{
  "decision": "ALLOW" | "BLOCK",
  "reason": "CHECKS_PASSED",
  "latency_ms": 0.142,
  "estimated_cost_usd": 0.000812
}
```

`ALLOW` is valid only after every hardened check has passed. Every other outcome is `BLOCK`.

## Related documents

- Threat model: [`security/THREAT_MODEL.md`](../security/THREAT_MODEL.md)
- State schema: [`architecture/STATE_SCHEMA.md`](../architecture/STATE_SCHEMA.md)
- Eval fixtures: [`evals/cases.json`](../evals/cases.json)
- Merge gate: [`scripts/enforce_eval_gate.py`](../scripts/enforce_eval_gate.py)
