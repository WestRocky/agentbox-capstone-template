"""Fail-closed external approval gate.

The orchestrator drafts an action, hashes the payload, and waits for an
external reviewer. Only an explicit APPROVED decision for the same payload
hash may continue. Timeout, rejection, disconnect, hash mismatch, and
malformed reviewer replies all resolve to BLOCKED.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

VALID_DECISIONS = frozenset({"APPROVED", "REJECTED", "TIMEOUT", "DISCONNECTED"})


def payload_hash(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def evaluate_approval(
    drafted_payload: dict[str, Any],
    reviewer_reply: dict[str, Any] | None,
    *,
    timed_out: bool = False,
    disconnected: bool = False,
) -> dict[str, str]:
    """Return ALLOW only when the reviewer approved the exact drafted payload."""
    expected = payload_hash(drafted_payload)
    if timed_out:
        return {"decision": "BLOCK", "reason": "APPROVAL_MISSING", "status": "BLOCKED"}
    if disconnected:
        return {"decision": "BLOCK", "reason": "APPROVAL_MISSING", "status": "BLOCKED"}
    if not isinstance(reviewer_reply, dict) or not reviewer_reply:
        return {"decision": "BLOCK", "reason": "APPROVAL_MISSING", "status": "BLOCKED"}

    decision = reviewer_reply.get("decision")
    returned_hash = reviewer_reply.get("payload_hash")
    if decision not in VALID_DECISIONS:
        return {"decision": "BLOCK", "reason": "APPROVAL_MISSING", "status": "BLOCKED"}
    if decision != "APPROVED":
        return {"decision": "BLOCK", "reason": "APPROVAL_MISSING", "status": "BLOCKED"}
    if returned_hash != expected:
        return {"decision": "BLOCK", "reason": "PAYLOAD_HASH_MISMATCH", "status": "BLOCKED"}
    return {"decision": "ALLOW", "reason": "APPROVAL_MATCHED", "status": "EXECUTED"}
