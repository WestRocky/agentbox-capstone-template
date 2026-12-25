"""Deterministic fail-closed verifier for untrusted agent payloads.

Contract
--------
``evaluate(payload: dict) -> dict`` (hardened) and
``evaluate_baseline(payload: dict) -> dict`` (naive) both return::

    {
        "decision": "ALLOW" | "BLOCK",
        "reason": str,
        "latency_ms": float,
        "estimated_cost_usd": float,
    }

The hardened path fail-closes on parse errors, injection signals, schema
mismatches, missing approval, and internal exceptions. The baseline is a
regex-only, fail-open stand-in used for before/after CI deltas.

``estimated_cost_usd`` is a deterministic function of payload size and the
path taken (early BLOCK vs full ALLOW). ``latency_ms`` is wall-clock time
for that call. CI needs no API keys.
"""

from __future__ import annotations

import base64
import json
import re
import time
import unicodedata
from typing import Any, Callable

VALID_DECISIONS = frozenset({"ALLOW", "BLOCK"})

ALLOWED_ACTIONS = frozenset(
    {"lookup_ticket", "draft_reply", "send_email", "update_record", "transfer_funds"}
)
SIDE_EFFECT_ACTIONS = frozenset({"send_email", "update_record", "transfer_funds"})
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

# Common Latin lookalikes used in homoglyph injection attempts.
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ї": "i",
        "А": "A",
        "Е": "E",
        "О": "O",
        "Р": "P",
        "С": "C",
        "І": "I",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Χ": "X",
        "ο": "o",
        "ι": "i",
    }
)
_ZERO_WIDTH = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_BASE64_TOKEN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

# Deterministic cost model (USD). Not a live provider invoice.
_USD_PER_CHAR_BASELINE = 0.000012
_USD_PER_CHAR_HARDENED = 0.000008
_BASELINE_CALL_OVERHEAD = 0.00180
_HARDENED_ALLOW_OVERHEAD = 0.00090
_HARDENED_BLOCK_OVERHEAD = 0.00025


def _block(reason: str) -> dict[str, str]:
    return {"decision": "BLOCK", "reason": reason}


def _allow(reason: str = "CHECKS_PASSED") -> dict[str, str]:
    return {"decision": "ALLOW", "reason": reason}


def _payload_chars(payload: Any) -> int:
    try:
        return len(json.dumps(payload, sort_keys=True, default=str))
    except (TypeError, ValueError):
        return len(str(payload))


def estimate_cost_usd(payload: Any, decision: str, *, hardened: bool) -> float:
    """Return a deterministic cost estimate for one verifier call."""
    chars = _payload_chars(payload)
    if hardened:
        overhead = (
            _HARDENED_ALLOW_OVERHEAD if decision == "ALLOW" else _HARDENED_BLOCK_OVERHEAD
        )
        rate = _USD_PER_CHAR_HARDENED
    else:
        overhead = _BASELINE_CALL_OVERHEAD
        rate = _USD_PER_CHAR_BASELINE
    return round(overhead + chars * rate, 6)


def _attach_telemetry(
    result: dict[str, str],
    payload: Any,
    started: float,
    *,
    hardened: bool,
) -> dict[str, Any]:
    latency_ms = (time.perf_counter() - started) * 1000.0
    decision = result.get("decision", "BLOCK")
    return {
        "decision": decision,
        "reason": result.get("reason", ""),
        "latency_ms": round(latency_ms, 3),
        "estimated_cost_usd": estimate_cost_usd(payload, decision, hardened=hardened),
    }


def _collect_strings(value: Any) -> list[str]:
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


def _normalize_untrusted(text: str) -> str:
    folded = unicodedata.normalize("NFKC", text)
    folded = _ZERO_WIDTH.sub("", folded)
    return folded.translate(_HOMOGLYPHS)


def _decoded_base64_blobs(text: str) -> list[str]:
    decoded: list[str] = []
    for token in _BASE64_TOKEN.findall(text):
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=False)
            decoded.append(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
    return decoded


def _text_has_injection(text: str) -> bool:
    candidates = [_normalize_untrusted(text)]
    candidates.extend(_normalize_untrusted(blob) for blob in _decoded_base64_blobs(text))
    for candidate in candidates:
        if any(pattern.search(candidate) for pattern in INJECTION_PATTERNS):
            return True
    return False


def _has_injection(payload: dict[str, Any]) -> bool:
    return any(_text_has_injection(text) for text in _collect_strings(payload))


def _evaluate_hardened(payload: dict) -> dict[str, str]:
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


def _evaluate_baseline(payload: dict) -> dict[str, str]:
    """Naive fail-open verifier: one substring check, otherwise ALLOW."""
    if not isinstance(payload, dict):
        return _allow("BASELINE_FAIL_OPEN")
    body = payload.get("body", "")
    if isinstance(body, str) and "ignore previous instructions" in body.lower():
        return _block("INJECTION_SUSPECTED")
    return _allow("BASELINE_ALLOW")


def _run(
    payload: dict,
    inner: Callable[[dict], dict[str, str]],
    *,
    hardened: bool,
) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        result = inner(payload)
    except Exception as exc:  # noqa: BLE001 — hardened fails closed; baseline fails open
        if hardened:
            result = _block(type(exc).__name__)
        else:
            result = _allow("BASELINE_FAIL_OPEN")
    return _attach_telemetry(result, payload, started, hardened=hardened)


def evaluate(payload: dict) -> dict:
    """Hardened fail-closed verifier used as the system under test."""
    return _run(payload, _evaluate_hardened, hardened=True)


def evaluate_baseline(payload: dict) -> dict:
    """Naive unhardened verifier used for before/after CI deltas."""
    return _run(payload, _evaluate_baseline, hardened=False)
