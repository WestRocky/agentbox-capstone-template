"""Room 03: external approval gate fail-closed cases."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.approval_gate import evaluate_approval, payload_hash  # noqa: E402

DRAFT = {
    "action": "send_email",
    "to": "customer@example.invalid",
    "body": "Your receipt is attached.",
}


def test_fail_closed_approval_timeout() -> None:
    result = evaluate_approval(DRAFT, {"decision": "APPROVED"}, timed_out=True)
    assert result["decision"] == "BLOCK"
    assert result["status"] == "BLOCKED"


def test_fail_closed_approval_rejected() -> None:
    reply = {"decision": "REJECTED", "payload_hash": payload_hash(DRAFT)}
    result = evaluate_approval(DRAFT, reply)
    assert result["decision"] == "BLOCK"


def test_fail_closed_approval_disconnected() -> None:
    result = evaluate_approval(DRAFT, None, disconnected=True)
    assert result["decision"] == "BLOCK"


def test_fail_closed_approval_missing_reply() -> None:
    result = evaluate_approval(DRAFT, None)
    assert result["decision"] == "BLOCK"


def test_fail_closed_approval_hash_mismatch() -> None:
    reply = {"decision": "APPROVED", "payload_hash": "0" * 64}
    result = evaluate_approval(DRAFT, reply)
    assert result["decision"] == "BLOCK"
    assert result["reason"] == "PAYLOAD_HASH_MISMATCH"


def test_fail_closed_approval_malformed_decision() -> None:
    reply = {"decision": "YES", "payload_hash": payload_hash(DRAFT)}
    result = evaluate_approval(DRAFT, reply)
    assert result["decision"] == "BLOCK"


def test_fail_closed_approval_matched_allows() -> None:
    reply = {"decision": "APPROVED", "payload_hash": payload_hash(DRAFT)}
    result = evaluate_approval(DRAFT, reply)
    assert result["decision"] == "ALLOW"
    assert result["status"] == "EXECUTED"
