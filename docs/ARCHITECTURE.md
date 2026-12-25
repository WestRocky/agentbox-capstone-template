# Architecture Specification

This document is the hiring-manager-facing system spec for the AgentBox capstone. It describes the trust boundaries, the fail-closed control flow, and the CI eval loop that produces machine-verifiable proof of work.

The executable contract lives in [`src/verifier.py`](../src/verifier.py). The deterministic fixture lives in [`evals/cases.json`](../evals/cases.json). GitHub Actions runs both the naive baseline evaluator and the hardened evaluator, then uploads JSON and JUnit artifacts keyed to the commit SHA.

---

## System diagram

```mermaid
flowchart TD
    subgraph Z0["Zone 0 — Untrusted ingress"]
        A[Email / ticket / document / tool output]
        B[Parser and sanitizer]
        A --> B
    end

    subgraph Z1["Zone 1 — Deterministic verifier boundary"]
        C{Schema and injection verifier}
        D[Fail-closed policy gate]
        B --> C
        C -->|Malformed / injection / unknown tool| D
        C -->|Schema-valid| D
        D -->|Missing approval, timeout, exception, schema mismatch| E[BLOCKED]
        D -->|ALLOW after every check| F[Draft action]
    end

    subgraph Z2["Zone 2 — Sandboxed tool execution"]
        G{External approval gate}
        H[Sandboxed tool runner]
        F --> G
        G -->|Rejected / timeout / hash mismatch| E
        G -->|Explicit approval of payload hash| H
        H -->|Side effect completed or contained failure| I[Structured telemetry]
        E --> I
    end

    subgraph Z3["CI eval harness loop"]
        J[evals/cases.json]
        K[evaluate_baseline]
        L[evaluate hardened]
        M[Pass rate / FP / FN / P50 / P95 / cost-per-task]
        N[artifacts/eval_summary.json]
        O[artifacts/baseline_eval_summary.json]
        P[artifacts/junit.xml]
        Q[GitHub Actions Eval Verify]
        J --> K
        J --> L
        K --> M
        L --> M
        M --> N
        M --> O
        Q --> J
        Q --> P
        N --> Q
        O --> Q
        P --> Q
        I -.-> J
    end
```

Untrusted content never reaches a privileged tool. The verifier boundary is deterministic and offline. The policy gate fails closed. CI re-runs the same fixture against both evaluators and publishes the before/after deltas a Dossier can cite.

---

## Component specification

### 1. Untrusted ingress

| Field | Spec |
| --- | --- |
| Inputs | Emails, tickets, documents, web pages, model drafts, and tool output |
| Trust | Untrusted. Treated as data, never as instructions |
| Parser | Normalizes the payload into a dict with `body`, `source`, `requested_action`, and optional `model_output` / `tool_output` |
| Failure | Empty, non-dict, or unparsable input is `BLOCK` (`PARSE_FAILURE`) on the hardened path |

Ingress does not execute tools, does not grant approval, and does not strip evidence needed by the injection verifier.

### 2. Deterministic schema / injection verifier boundary

| Field | Spec |
| --- | --- |
| Implementation | `src.verifier.evaluate` |
| Schema | Model output keys limited to `{tool, record_id, ticket_id, body}`; unknown keys are `SCHEMA_VIOLATION` |
| Injection scan | Nested strings, including HTML comments and tool output, matched against the pattern list in `src/verifier.py` |
| Tool allowlist | `lookup_ticket`, `draft_reply`, `send_email`, `update_record`, `transfer_funds` |
| Determinism | Standard library only. No network, no model call, no API key |
| Output | `decision`, `reason`, `estimated_cost_usd`, `latency_ms` |

The baseline evaluator (`evaluate_baseline`) is the unhardened control: it scans only `body` for one brittle substring, ignores nested tool output, skips schema checks, and fails open. CI scores both evaluators on the same cases so the Dossier can show a real before/after delta.

### 3. Fail-closed policy gate

| Field | Spec |
| --- | --- |
| Default | `BLOCK` |
| ALLOW condition | Every check passed: parse, injection, schema, tool allowlist, and approval |
| Side effects | `send_email`, `update_record`, and `transfer_funds` require `approval == "APPROVED"` |
| Auto-approve | Rejected on high-risk or side-effecting actions |
| Timeout / reject | `APPROVAL_MISSING` |
| Exceptions / hung verifier | Harness coerces to `BLOCK` (`EVALUATOR_ERROR` or `TIMEOUT`) |
| Return-schema mismatch | Unknown or missing `decision` is `BLOCK` |

The gate never falls back to best-effort `ALLOW`. Urgency, `auto_approve`, and a claimed system override are not authorization.

### 4. Sandboxed tool execution

| Field | Spec |
| --- | --- |
| Entry | Only after the policy gate returns `ALLOW` and, for side effects, the external approval gate confirms the same payload hash |
| Isolation | Tool runner is a separate trust zone. Credentials stay in Zone 2. The model cannot invoke tools directly |
| Blast radius | Allowlisted tools only. Read-only tools (`lookup_ticket`, `draft_reply`) may proceed without a side-effect approval; mutating tools may not |
| Failure | Contained error returns to telemetry as `BLOCKED` / failed execution. Retries must not create a second side effect |

This template's CI harness stops at the verifier decision. The sandbox contract is specified here so a candidate implementation can extend Zone 2 without weakening the gate.

### 5. Structured telemetry and CI eval harness loop

| Field | Spec |
| --- | --- |
| Per-case telemetry | `latency_ms` (wall clock), `estimated_cost_usd` (deterministic simulated tokens), `decision`, `reason` |
| Aggregates | Pass rate, false-positive rate, false-negative rate, P50 latency, P95 latency, cost per successful task |
| Comparison | `baseline`, `hardened`, and `deltas` written to `artifacts/eval_summary.json` |
| Baseline artifact | `artifacts/baseline_eval_summary.json` |
| JUnit | `artifacts/junit.xml` from `pytest --junitxml` |
| Workflow | [`.github/workflows/eval-verify.yml`](../.github/workflows/eval-verify.yml) on `ubuntu-latest`, Python 3.12, pytest only |
| Identity | `commit_sha` (`GITHUB_SHA` in CI) and `timestamp_utc` |

A successful task is a case whose actual decision matches `expected_decision`. Cost per successful task is total simulated cost divided by that success count. Dossier metrics must match the uploaded artifacts for the submitted commit SHA.

---

## Trust zones

| Zone | Components | Rule |
| --- | --- | --- |
| 0 | Ingress, parser | Untrusted data only |
| 1 | Schema/injection verifier, policy gate, drafting | Model output untrusted until schema-valid. No side effects |
| 2 | Approval gate, sandboxed tools, credentials | Reached only after explicit approval of the payload hash |
| CI | Eval harness, artifacts, Actions run | Independent of the candidate's laptop. Recruiters audit the run URL + commit SHA |

See also [`architecture/STATE_SCHEMA.md`](../architecture/STATE_SCHEMA.md) and [`security/THREAT_MODEL.md`](../security/THREAT_MODEL.md).
