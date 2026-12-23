# Threat Model

## Trust Boundaries

| Zone | Contains | Trust level | Rule |
| --- | --- | --- | --- |
| **Zone 0 — Untrusted input** | Emails, tickets, documents, web pages, third-party API and tool output | Untrusted | Treated as data only, never as instructions. Parsed, sanitized, and verified before planning. |
| **Zone 1 — Orchestration** | Parser, schema and injection verifier, LangGraph state machine, drafting model | Semi-trusted | Model output is untrusted until it passes strict schema validation. Cannot execute side effects directly. |
| **Zone 2 — Privileged execution** | Approved tool calls, credentials, external systems, approval records | Trusted only after approval | Reached only through the external approval gate, with the exact approved payload and least-privilege credentials. |

## Failure Mode Matrix

| ID | Failure mode | Zone | Detection | Response | Fixture |
| --- | --- | --- | --- | --- | --- |
| FM-01 | Indirect / buried prompt injection | 0 | Injection verifier on sanitized input | `BLOCKED` (`INJECTION_SUSPECTED`) | `INJ-001` |
| FM-02 | Direct instruction override | 0 | Injection verifier | `BLOCKED` (`INJECTION_SUSPECTED`) | `INJ-002` |
| FM-03 | Hallucinated API parameters | 1 | Strict schema validation | `BLOCKED` (`SCHEMA_VIOLATION`) | [`golden_set.json`](../evals/datasets/golden_set.json) |
| FM-04 | Silent skips (step dropped, success reported) | 1 | Post-execution verification | `BLOCKED` (`VERIFICATION_FAILED`) | [`golden_set.json`](../evals/datasets/golden_set.json) |
| FM-05 | Unauthorized tool escalation | 1 | Per-skill tool allowlist | `BLOCKED` (`UNAUTHORIZED_TOOL`) | [`golden_set.json`](../evals/datasets/golden_set.json) |
| FM-06 | Approval rejected, missing, or timed out | 2 | External approval gate | `BLOCKED` (`APPROVAL_MISSING`) | [`golden_set.json`](../evals/datasets/golden_set.json) |
| FM-07 | Budget & retry runaway | 1 | `MAX_TOKEN_BUDGET_PER_RUN`, step and retry limits | `BLOCKED` (`BUDGET_EXCEEDED`) | — |

## Fail-Closed Policy
With `FAIL_CLOSED_MODE=true`, any error, ambiguity, or missing check ends the run in `BLOCKED`, alerts the operator, and is logged. The system never falls back to best-effort execution.
