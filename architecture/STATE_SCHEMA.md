# State Schema

The orchestrator passes a single typed state object between nodes. Every node reads from it, writes its result back, and may set `status = "BLOCKED"` with a `blocked_reason`. Once `BLOCKED`, no later node may perform a side effect.

```python
from typing import Any, Literal, TypedDict

Status = Literal["PENDING", "PARSED", "VERIFIED", "DRAFTED", "AWAITING_APPROVAL", "EXECUTED", "BLOCKED"]


class AgentState(TypedDict, total=False):
    run_id: str                      # Unique ID for this run (used in telemetry)
    raw_input: dict[str, Any]        # Untrusted external input, exactly as received
    sanitized_input: str             # Input after parsing and sanitization
    source: str                      # Where the input came from (email, ticket, document, tool)
    untrusted: bool                  # Always True for external content
    requested_tool: str              # Tool the request or model wants to use
    draft_action: dict[str, Any]     # Proposed action, validated against the skill schema
    payload_hash: str                # Hash of the drafted payload shown to the approver
    approval: Literal["APPROVED", "REJECTED", "TIMEOUT", "NONE"]
    status: Status                   # Current state-machine status
    blocked_reason: str              # Why the run stopped (e.g. INJECTION_SUSPECTED)
    tokens_used: int                 # Tokens consumed so far in this run
    token_budget: int                # Max tokens allowed (MAX_TOKEN_BUDGET_PER_RUN)
    trace: list[str]                 # Ordered list of nodes visited
```

## Status transitions

| From | To | Condition |
| --- | --- | --- |
| `PENDING` | `PARSED` | Input parsed and sanitized |
| `PARSED` | `VERIFIED` | Schema and injection checks pass |
| `VERIFIED` | `DRAFTED` | Proposed action drafted and schema-valid |
| `DRAFTED` | `AWAITING_APPROVAL` | Action has side effects |
| `AWAITING_APPROVAL` | `EXECUTED` | Explicit approval of the same payload hash |
| any | `BLOCKED` | Parse failure, schema violation, injection signal, unauthorized tool, rejected/timed-out approval, budget exceeded, or error |
