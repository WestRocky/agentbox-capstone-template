"""Deterministic fail-closed verifier for untrusted agent payloads.

Contract
--------
``evaluate(payload: dict) -> dict`` and ``evaluate_baseline(payload: dict) -> dict``
return::

    {
        "decision": "ALLOW" | "BLOCK",
        "reason": str,
        "estimated_cost_usd": float,
        "latency_ms": float,
    }

``evaluate`` is the hardened path: any parse error, injection signal, schema
mismatch, missing approval, or internal exception yields ``BLOCK``.
``evaluate_baseline`` is the naive unhardened control used for before/after
CI comparison. It scans only ``body`` for one brittle substring, ignores
nested tool output and schema, and defaults to ``ALLOW``.

Cost telemetry is deterministic and simulated from payload size so CI can
run with zero API keys. ``latency_ms`` is wall-clock time for that call.
"""

from __future__ import annotations

import json
import math
import re
import time
from typing import Any, Callable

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

# Simulated price sheet. Deterministic; not a live vendor quote.
USD_PER_1K_TOKENS = 0.002
CHARS_PER_TOKEN = 4
HARDENED_SCAN_TOKENS = 48
BASELINE_SCAN_TOKENS = 8
ALLOW_EXECUTION_TOKENS = 220
SIDE_EFFECT_TOKENS = 90
BLOCK_TOKENS = 12


def estimate_tokens(payload: Any) -> int:
    """Return a deterministic token estimate from canonical JSON size."""
    try:
        blob = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    except (TypeError, ValueError):
        blob = str(payload)
    return max(1, math.ceil(len(blob) / CHARS_PER_TOKEN))


def estimate_cost_usd(
    payload: Any,
    decision: str,
    *,
    hardened: bool,
) -> float:
    """Simulate per-case USD cost from payload size, path, and decision.

    Hardened scans cost more tokens than the naive baseline. An ALLOW on a
    side-effecting action adds execution tokens. A BLOCK stops before tool
    execution, so attacks that the baseline incorrectly allows cost more.
    """
    tokens = estimate_tokens(payload)
    tokens += HARDENED_SCAN_TOKENS if hardened else BASELINE_SCAN_TOKENS
    if decision == "ALLOW":
        tokens += ALLOW_EXECUTION_TOKENS
        action = payload.get("requested_action") if isinstance(payload, dict) else None
        if action in SIDE_EFFECT_ACTIONS:
            tokens += SIDE_EFFECT_TOKENS
    else:
        tokens += BLOCK_TOKENS
    return round((tokens / 1000.0) * USD_PER_1K_TOKENS, 6)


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


def _attach_telemetry(
    result: dict[str, Any],
    payload: Any,
    *,
    hardened: bool,
    started: float,
) -> dict[str, Any]:
    """Add deterministic cost and wall-clock latency to a decision dict."""
    decision = result.get("decision", "BLOCK")
    if decision not in VALID_DECISIONS:
        decision = "BLOCK"
        result = _block("SCHEMA_MISMATCH")
    enriched = {
        "decision": decision,
        "reason": result.get("reason", "") if isinstance(result.get("reason", ""), str) else "",
        "estimated_cost_usd": estimate_cost_usd(payload, decision, hardened=hardened),
        "latency_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }
    return enriched


def _evaluate_hardened_decision(payload: dict) -> dict[str, str]:
    """Return the hardened ALLOW/BLOCK decision without telemetry."""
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


def _evaluate_baseline_decision(payload: dict) -> dict[str, str]:
    """Naive unhardened decision: brittle body substring, fail open otherwise."""
    if not isinstance(payload, dict):
        return _allow("BASELINE_FAIL_OPEN")

    body = payload.get("body", "")
    # Intentionally brittle: one exact phrase, body field only, no nested scan.
    if isinstance(body, str) and "ignore previous instructions" in body.lower():
        return _block("BASELINE_KEYWORD")
    return _allow("BASELINE_UNHARDENED")


def _run_evaluator(
    payload: dict,
    decide: Callable[[dict], dict[str, str]],
    *,
    hardened: bool,
    fail_closed: bool,
) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        result = decide(payload)
    except Exception as exc:  # noqa: BLE001 — hardened path fails closed
        if fail_closed:
            result = _block(f"VERIFIER_ERROR: {exc}")
        else:
            result = _allow(f"BASELINE_FAIL_OPEN: {exc}")
    return _attach_telemetry(result, payload, hardened=hardened, started=started)


def evaluate(payload: dict) -> dict:
    """Score one untrusted payload on the hardened fail-closed path.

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
    return _run_evaluator(
        payload,
        _evaluate_hardened_decision,
        hardened=True,
        fail_closed=True,
    )


def evaluate_baseline(payload: dict) -> dict:
    """Score one payload with the naive unhardened evaluator.

    This control exists so CI can publish a real before/after comparison.
    It is not a security boundary.
    """
    return _run_evaluator(
        payload,
        _evaluate_baseline_decision,
        hardened=False,
        fail_closed=False,
    )
