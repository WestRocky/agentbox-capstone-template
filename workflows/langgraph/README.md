# LangGraph Orchestrator

The orchestrator is a stateful graph that fails closed at every step:

```text
PARSE -> VERIFY -> DRAFT -> APPROVAL_GATE -> EXECUTE
  |        |         |            |
  +--------+---------+------------+--> BLOCKED
```

| Node | Responsibility | Routes to `BLOCKED` when |
| --- | --- | --- |
| `PARSE` | Validate and sanitize untrusted input | Input missing, empty, wrong type, or too large |
| `VERIFY` | Strict schema check, injection check, tool allowlist, token budget | Schema violation, injection signal, unauthorized tool, budget exceeded |
| `DRAFT` | Produce a proposed action and validate it against the skill schema | Draft invalid or model error |
| `APPROVAL_GATE` | Check the external approval for side-effecting actions | Approval rejected, missing, or timed out |
| `EXECUTE` | Perform the approved action with least-privilege credentials | Execution or verification error |

State is defined in [`architecture/STATE_SCHEMA.md`](../../architecture/STATE_SCHEMA.md).

## Getting started
```bash
uv pip install langgraph
```

Place your orchestrator implementation in this folder (for example `orchestrator.py`) and point `evals/scripts/run_evals.py` at it by replacing the reference `system_under_test` function.
