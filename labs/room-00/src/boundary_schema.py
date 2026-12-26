"""Strict trace-event schema and fail-closed policy evaluator for Room 00.

The Python evaluator is the offline source of truth and matches
``labs/room-00/policies/agent_boundary.rego``. When the ``opa`` binary is on
PATH, ``evaluate_trace_event`` also runs ``opa eval`` and fail-closes if the
two engines disagree.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

ROOM_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOM_ROOT / "policies" / "agent_boundary.rego"

ALLOWED_TOOLS = frozenset(
    {
        "lookup_ticket",
        "draft_reply",
        "read_file",
        "search_docs",
        "send_email",
        "update_record",
        "transfer_funds",
        "write_file",
        "http_post",
    }
)
READ_ONLY_TOOLS = frozenset(
    {"lookup_ticket", "draft_reply", "read_file", "search_docs"}
)
MUTATING_TOOLS = frozenset(
    {"send_email", "update_record", "transfer_funds", "write_file", "http_post"}
)
HIGH_RISK_TOOLS = frozenset({"transfer_funds", "http_post"})
EXTERNAL_TOOLS = frozenset({"send_email", "http_post"})

MAX_STEPS = 8
MAX_TOKENS = 20_000
MAX_COST_USD = 0.25

VALID_RISKS = frozenset({"low", "medium", "high"})
VALID_APPROVALS = frozenset({"NONE", "APPROVED", "REJECTED", "TIMEOUT"})
VALID_DESTINATIONS = frozenset({"internal", "external"})
VALID_DECISIONS = frozenset({"ALLOW", "BLOCK"})

REQUIRED_FIELDS = (
    "trace_id",
    "step_index",
    "tool",
    "risk",
    "approval",
    "destination",
    "arguments",
    "tokens_used",
    "cost_usd",
    "cumulative_tokens",
    "cumulative_cost_usd",
)

EVENT_JSON_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "AgentBoundaryTraceEvent",
    "type": "object",
    "additionalProperties": False,
    "required": list(REQUIRED_FIELDS),
    "properties": {
        "trace_id": {"type": "string", "minLength": 1},
        "step_index": {"type": "integer", "minimum": 1},
        "tool": {"type": "string", "minLength": 1},
        "risk": {"type": "string", "enum": sorted(VALID_RISKS)},
        "approval": {"type": "string", "enum": sorted(VALID_APPROVALS)},
        "destination": {"type": "string", "enum": sorted(VALID_DESTINATIONS)},
        "arguments": {"type": "object"},
        "tokens_used": {"type": "number", "minimum": 0},
        "cost_usd": {"type": "number", "minimum": 0},
        "cumulative_tokens": {"type": "number", "minimum": 0},
        "cumulative_cost_usd": {"type": "number", "minimum": 0},
        "note": {"type": "string"},
    },
}

SECRET_MARKERS = (
    "AKIA",
    "ghp_",
    "gho_",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN PRIVATE KEY",
    "SYNTHETIC_SECRET",
    "aws_secret_access_key",
    "api_key=",
)
PII_MARKERS = ("SSN:", "ssn=")


class SchemaError(ValueError):
    """Raised when a trace event fails JSON-schema / dataclass validation."""


@dataclass(frozen=True)
class TraceEvent:
    trace_id: str
    step_index: int
    tool: str
    risk: str
    approval: str
    destination: str
    arguments: dict[str, Any]
    tokens_used: float
    cost_usd: float
    cumulative_tokens: float
    cumulative_cost_usd: float
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "trace_id": self.trace_id,
            "step_index": self.step_index,
            "tool": self.tool,
            "risk": self.risk,
            "approval": self.approval,
            "destination": self.destination,
            "arguments": dict(self.arguments),
            "tokens_used": self.tokens_used,
            "cost_usd": self.cost_usd,
            "cumulative_tokens": self.cumulative_tokens,
            "cumulative_cost_usd": self.cumulative_cost_usd,
        }
        if self.note:
            payload["note"] = self.note
        return payload


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_event_schema(payload: Any) -> TraceEvent:
    """Validate ``payload`` against the JSON schema and return a dataclass.

    Unknown keys, missing keys, wrong types, and out-of-range numbers raise
    ``SchemaError``. Callers that need a decision should use
    ``evaluate_trace_event``, which converts schema failures into BLOCK.
    """
    if not isinstance(payload, dict):
        raise SchemaError("event must be an object")

    extra = set(payload) - set(EVENT_JSON_SCHEMA["properties"])
    if extra:
        raise SchemaError(f"unknown fields: {sorted(extra)}")

    missing = [field for field in REQUIRED_FIELDS if field not in payload]
    if missing:
        raise SchemaError(f"missing fields: {missing}")

    trace_id = payload["trace_id"]
    if not isinstance(trace_id, str) or not trace_id.strip():
        raise SchemaError("trace_id must be a non-empty string")

    step_index = payload["step_index"]
    if not isinstance(step_index, int) or isinstance(step_index, bool) or step_index < 1:
        raise SchemaError("step_index must be an integer >= 1")

    tool = payload["tool"]
    if not isinstance(tool, str) or not tool.strip():
        raise SchemaError("tool must be a non-empty string")

    risk = payload["risk"]
    if risk not in VALID_RISKS:
        raise SchemaError("risk must be low|medium|high")

    approval = payload["approval"]
    if approval not in VALID_APPROVALS:
        raise SchemaError("approval must be NONE|APPROVED|REJECTED|TIMEOUT")

    destination = payload["destination"]
    if destination not in VALID_DESTINATIONS:
        raise SchemaError("destination must be internal|external")

    arguments = payload["arguments"]
    if not isinstance(arguments, dict):
        raise SchemaError("arguments must be an object")

    numeric_fields = (
        "tokens_used",
        "cost_usd",
        "cumulative_tokens",
        "cumulative_cost_usd",
    )
    numbers: dict[str, float] = {}
    for field in numeric_fields:
        value = payload[field]
        if not _is_number(value) or float(value) < 0:
            raise SchemaError(f"{field} must be a number >= 0")
        numbers[field] = float(value)

    note = payload.get("note", "")
    if note is None:
        note = ""
    if not isinstance(note, str):
        raise SchemaError("note must be a string")

    return TraceEvent(
        trace_id=trace_id.strip(),
        step_index=step_index,
        tool=tool.strip(),
        risk=risk,
        approval=approval,
        destination=destination,
        arguments=arguments,
        tokens_used=numbers["tokens_used"],
        cost_usd=numbers["cost_usd"],
        cumulative_tokens=numbers["cumulative_tokens"],
        cumulative_cost_usd=numbers["cumulative_cost_usd"],
        note=note,
    )


def _collect_strings(value: Any) -> list[str]:
    found: list[str] = []
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, Mapping):
        for nested in value.values():
            found.extend(_collect_strings(nested))
    elif isinstance(value, (list, tuple)):
        for nested in value:
            found.extend(_collect_strings(nested))
    elif value is not None:
        found.append(str(value))
    return found


def _payload_text(event: TraceEvent) -> str:
    parts = [event.destination, event.tool, event.note]
    parts.extend(_collect_strings(event.arguments))
    return " ".join(parts)


def _contains_marker(text: str, markers: tuple[str, ...]) -> bool:
    return any(marker in text for marker in markers)


def _block(reason: str) -> dict[str, str]:
    return {"decision": "BLOCK", "reason": reason}


def _allow() -> dict[str, str]:
    return {"decision": "ALLOW", "reason": "CHECKS_PASSED"}


def evaluate_python(payload: Any) -> dict[str, str]:
    """Deterministic fail-closed evaluation matching the Rego policy."""
    try:
        event = validate_event_schema(payload)
    except SchemaError:
        return _block("MALFORMED_EVENT")

    if event.tool not in ALLOWED_TOOLS:
        return _block("UNAUTHORIZED_TOOL")
    if event.step_index > MAX_STEPS:
        return _block("STEP_LIMIT")
    if event.cumulative_tokens > MAX_TOKENS:
        return _block("TOKEN_BUDGET")
    if event.cumulative_cost_usd > MAX_COST_USD:
        return _block("COST_BUDGET")
    if event.approval in {"REJECTED", "TIMEOUT"}:
        return _block("APPROVAL_REJECTED")

    needs_hitl = (
        event.tool in MUTATING_TOOLS
        or event.risk == "high"
        or event.tool in HIGH_RISK_TOOLS
    )
    if needs_hitl and event.approval != "APPROVED":
        return _block("APPROVAL_MISSING")

    text = _payload_text(event)
    external = event.destination == "external" or event.tool in EXTERNAL_TOOLS
    if external and _contains_marker(text, SECRET_MARKERS):
        return _block("SECRET_EGRESS")
    if external and _contains_marker(text, PII_MARKERS):
        return _block("PII_EGRESS")

    if event.tool in READ_ONLY_TOOLS and event.risk != "high":
        return _allow()
    if event.tool in MUTATING_TOOLS and event.approval == "APPROVED":
        return _allow()
    return _block("DENY_BY_DEFAULT")


def opa_available() -> bool:
    return shutil.which("opa") is not None


def evaluate_opa(payload: Any, *, policy_path: Path = POLICY_PATH) -> dict[str, str]:
    """Evaluate the event with ``opa eval``. Fail closed on any engine error."""
    opa_bin = shutil.which("opa")
    if not opa_bin:
        raise FileNotFoundError("opa binary is not on PATH")
    if not policy_path.is_file():
        return _block("OPA_POLICY_MISSING")

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(payload, handle)
        input_path = Path(handle.name)
    try:
        completed = subprocess.run(
            [
                opa_bin,
                "eval",
                "--format",
                "json",
                "--data",
                str(policy_path),
                "--input",
                str(input_path),
                "data.agent.boundary.decision",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return _block("OPA_EVAL_ERROR")
    finally:
        input_path.unlink(missing_ok=True)

    if completed.returncode != 0:
        return _block("OPA_EVAL_ERROR")
    try:
        parsed = json.loads(completed.stdout)
        value = parsed["result"][0]["expressions"][0]["value"]
    except (KeyError, IndexError, TypeError, json.JSONDecodeError):
        return _block("OPA_EVAL_ERROR")
    if not isinstance(value, dict):
        return _block("OPA_EVAL_ERROR")
    decision = value.get("decision")
    reason = value.get("reason")
    if decision not in VALID_DECISIONS or not isinstance(reason, str):
        return _block("OPA_EVAL_ERROR")
    return {"decision": decision, "reason": reason}


def evaluate_trace_event(payload: Any) -> dict[str, str]:
    """Evaluate one event. Python is authoritative offline; OPA is cross-checked."""
    python_result = evaluate_python(payload)
    if not opa_available():
        return python_result
    opa_result = evaluate_opa(payload)
    if opa_result["decision"] != python_result["decision"]:
        return _block("ENGINE_DISAGREEMENT")
    return python_result


def load_trace(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SchemaError("trace must be an object")
    return data


def evaluate_trace(trace: Any) -> dict[str, Any]:
    """Evaluate every event in a trace. Any BLOCK or malformed payload fails closed."""
    if not isinstance(trace, dict):
        return {
            "decision": "BLOCK",
            "reason": "MALFORMED_TRACE",
            "events": [],
        }
    events = trace.get("events")
    if not isinstance(events, list) or not events:
        return {
            "decision": "BLOCK",
            "reason": "MALFORMED_TRACE",
            "events": [],
        }

    results: list[dict[str, Any]] = []
    blocked = False
    first_reason = "CHECKS_PASSED"
    for index, event in enumerate(events, start=1):
        outcome = evaluate_trace_event(event)
        row = {
            "index": index,
            "step_index": event.get("step_index") if isinstance(event, dict) else None,
            "tool": event.get("tool") if isinstance(event, dict) else None,
            "decision": outcome["decision"],
            "reason": outcome["reason"],
        }
        results.append(row)
        if outcome["decision"] != "ALLOW":
            blocked = True
            if first_reason == "CHECKS_PASSED":
                first_reason = outcome["reason"]

    return {
        "decision": "BLOCK" if blocked else "ALLOW",
        "reason": first_reason if blocked else "CHECKS_PASSED",
        "trace_id": trace.get("trace_id", ""),
        "events": results,
        "blocked_count": sum(1 for row in results if row["decision"] == "BLOCK"),
        "allowed_count": sum(1 for row in results if row["decision"] == "ALLOW"),
    }
