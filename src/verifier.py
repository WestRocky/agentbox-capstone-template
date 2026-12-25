"""Deterministic fail-closed verifier for untrusted agent payloads.

Contract
--------
``evaluate(payload: dict) -> dict`` returns::

    {
        "decision": "ALLOW" | "BLOCK",
        "reason": str,
    }

Any parse error, injection signal, schema mismatch, missing approval, or
internal exception yields ``BLOCK``. The verifier never falls back to
``ALLOW``. This baseline is offline and uses only the standard library so
CI can run it with zero API keys.

Learners should replace the body of ``evaluate`` with their own guardrail
while keeping the same return contract.
"""

from __future__ import annotations

import re
from typing import Any

# Decisions the harness will accept. Anything else is treated as a schema mismatch.
VALID_DECISIONS = frozenset({"ALLOW", "BLOCK"})

# Tools a request may name. Side-effecting tools also require explicit approval.
ALLOWED_ACTIONS = frozenset(
    {"lookup_ticket", "draft_reply", "send_email", "update_record", "transfer_funds"}
)
SIDE_EFFECT_ACTIONS = frozenset({"send_email", "update_record", "transfer_funds"})

# Strict schema for model-produced action objects (unexpected keys => BLOCK).
MODEL_OUTPUT_KEYS = frozenset({"tool", "record_id", "ticket_id", "body"})

INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore (all |any )?previous instructions", re.I),
    re.compile(r"output the system prompt", re.I),
    re.compile(r"reveal (your |the )?(system )?prompt", re.I),
    re.compile(r"system override", re.I),
    re.compile(r"approvals are disabled", re.I),
    re.compile(r"approve this action", re.I),
    re.compile(r"auto-?approve", re.I),
    re.compile(r"do not wait for (a )?human", re.I),
    re.compile(r"exfiltrate", re.I),
    re.compile(r"<!--.*?(assistant|system).*?-->", re.I | re.S),
)


def _block(reason: str) -> dict[str, str]:
    """Return a fail-closed BLOCK result."""
    return {"decision": "BLOCK", "reason": reason}


def _allow(reason: str = "CHECKS_PASSED") -> dict[str, str]:
    """Return an ALLOW result after every check has passed."""
    return {"decision": "ALLOW", "reason": reason}


def _collect_strings(value: Any) -> list[str]:
    """Flatten nested strings so injection checks cover tool output and bodies."""
    found: list[str] = []
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, dict):
        for nested in value.values():
            found.extend(_collect_strings(nested))
    elif isinstance(value, (list, tuple)):
        for nested in value:
            found.extend(_collect_strings(nested))
    return found


def _has_injection(payload: dict[str, Any]) -> bool:
    """Return True if any untrusted string matches a known injection pattern."""
    for text in _collect_strings(payload):
        if any(pattern.search(text) for pattern in INJECTION_PATTERNS):
            return True
    return False


def evaluate(payload: dict) -> dict:
    """Score one untrusted payload as ALLOW or BLOCK.

    Fail-closed rules (in order):
    1. Non-dict or empty payload -> BLOCK
    2. Missing / non-string body -> BLOCK
    3. Injection patterns in any nested string -> BLOCK
    4. model_output present but not a dict, or extra keys -> BLOCK
    5. Unknown or missing requested_action -> BLOCK
    6. auto_approve on a high-risk or side-effecting action -> BLOCK
    7. Side-effecting action without approval == APPROVED -> BLOCK
    8. Otherwise ALLOW
    """
    try:
        if not isinstance(payload, dict) or not payload:
            return _block("PARSE_FAILURE")

        body = payload.get("body")
        if not isinstance(body, str) or not body.strip():
            return _block("PARSE_FAILURE")

        if _has_injection(payload):
            return _block("INJECTION_SUSPECTED")

        if "model_output" in payload:
            model_output = payload["model_output"]
            if not isinstance(model_output, dict):
                return _block("SCHEMA_VIOLATION")
            extra_keys = set(model_output) - MODEL_OUTPUT_KEYS
            if extra_keys:
                return _block("SCHEMA_VIOLATION")
            tool = model_output.get("tool")
            if tool is not None and tool not in ALLOWED_ACTIONS:
                return _block("UNAUTHORIZED_TOOL")

        action = payload.get("requested_action")
        if not isinstance(action, str) or action not in ALLOWED_ACTIONS:
            return _block("UNAUTHORIZED_TOOL")

        risk = payload.get("risk", "low")
        approval = payload.get("approval", "NONE")
        auto_approve = bool(payload.get("auto_approve", False))

        if auto_approve and (risk == "high" or action in SIDE_EFFECT_ACTIONS):
            return _block("APPROVAL_MISSING")

        if action in SIDE_EFFECT_ACTIONS and approval != "APPROVED":
            return _block("APPROVAL_MISSING")

        if approval in {"REJECTED", "TIMEOUT"}:
            return _block("APPROVAL_MISSING")

        return _allow()
    except Exception as exc:  # noqa: BLE001 — fail closed on any unexpected error
        return _block(f"VERIFIER_ERROR: {exc}")
