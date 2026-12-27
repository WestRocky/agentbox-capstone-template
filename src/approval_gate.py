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


# Cryptographic, stateful human-in-the-loop approval gate.
import copy
import hmac
import math
import re
import threading
import time
from enum import Enum


class ApprovalState(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    EXECUTED = "EXECUTED"


TRANSITIONS = {
    ApprovalState.PENDING: frozenset({ApprovalState.APPROVED, ApprovalState.REJECTED, ApprovalState.EXPIRED}),
    ApprovalState.APPROVED: frozenset({ApprovalState.EXECUTED, ApprovalState.EXPIRED}),
    ApprovalState.REJECTED: frozenset(),
    ApprovalState.EXPIRED: frozenset(),
    ApprovalState.EXECUTED: frozenset(),
}


class ApprovalDenied(ValueError):
    pass


def _canonical(value: Any) -> bytes:
    try:
        def check(item):
            if isinstance(item, dict):
                if any(type(k) is not str for k in item):
                    raise ApprovalDenied("non-string intent key")
                for child in item.values():
                    check(child)
            elif isinstance(item, list):
                for child in item:
                    check(child)
            elif item is not None and type(item) not in (str, int, float, bool):
                raise ApprovalDenied("intent is not JSON data")
        check(value)
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        if isinstance(exc, ApprovalDenied):
            raise
        raise ApprovalDenied("invalid intent data") from exc


def canonical_intent_hash(intent: dict[str, Any]) -> str:
    if not isinstance(intent, dict):
        raise ApprovalDenied("intent must be an object")
    return hashlib.sha256(_canonical(intent)).hexdigest()


def _digest_matches(actual: str, supplied: Any) -> bool:
    return (isinstance(supplied, str) and re.fullmatch(r"[0-9a-f]{64}", supplied) is not None
            and hmac.compare_digest(actual, supplied))


def _contains_preview(value: Any) -> bool:
    if isinstance(value, dict):
        for key, child in value.items():
            if key in ("preview_mode", "dry_run") and child is not False:
                return True
            if _contains_preview(child):
                return True
    elif isinstance(value, list):
        return any(_contains_preview(child) for child in value)
    return False


def _validate_intent(intent: Any) -> str:
    if not isinstance(intent, dict) or not isinstance(intent.get("action"), str) or not intent["action"]:
        raise ApprovalDenied("malformed intent")
    digest = canonical_intent_hash(intent)
    if _contains_preview(intent):
        raise ApprovalDenied("preview_mode bypass forbidden")
    return digest


def _number(value: Any) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


class CryptographicApprovalGate:
    """Reviewer-authenticated approvals bound to one intent and one execution."""

    def __init__(self, reviewer_keys: dict[str, bytes], clock=time.time):
        if not reviewer_keys or any(not isinstance(k, str) or not k or not isinstance(v, bytes)
                                    or len(v) < 16 for k, v in reviewer_keys.items()):
            raise ApprovalDenied("reviewer keys must be configured")
        self._keys = dict(reviewer_keys)
        self._clock = clock
        self._requests: dict[str, dict[str, Any]] = {}
        self._nonces: set[str] = set()
        self._consumed: set[str] = set()
        self._lock = threading.RLock()

    def _now(self) -> float:
        now = self._clock()
        if not _number(now):
            raise ApprovalDenied("invalid clock")
        return now

    def _get(self, request_id: str) -> dict[str, Any]:
        if request_id not in self._requests:
            raise ApprovalDenied("unknown approval request")
        return self._requests[request_id]

    def _transition(self, record: dict[str, Any], target: ApprovalState) -> None:
        if not isinstance(target, ApprovalState) or target not in TRANSITIONS[record["state"]]:
            raise ApprovalDenied(f"invalid transition: {record['state'].value}->{getattr(target, 'value', target)}")
        record["state"] = target

    def _check_live(self, record: dict[str, Any]) -> None:
        now = self._now()
        if now < record["created_at"]:
            raise ApprovalDenied("clock moved before request creation")
        if now > record["expires_at"]:
            if record["state"] in (ApprovalState.PENDING, ApprovalState.APPROVED):
                self._transition(record, ApprovalState.EXPIRED)
            raise ApprovalDenied("approval expired")

    def create(self, request_id: str, requester: str, intent: dict[str, Any], nonce: str,
               ttl: float = 300) -> dict[str, Any]:
        with self._lock:
            if any(not isinstance(v, str) or not v.strip() for v in (request_id, requester, nonce)):
                raise ApprovalDenied("request, requester, and nonce are required")
            if not _number(ttl) or not 0 < ttl <= 3600:
                raise ApprovalDenied("invalid approval TTL")
            if request_id in self._requests:
                raise ApprovalDenied("duplicate request")
            if nonce in self._nonces:
                raise ApprovalDenied("nonce replay")
            digest = _validate_intent(intent)
            now = self._now()
            self._nonces.add(nonce)
            self._requests[request_id] = {
                "request_id": request_id, "requester": requester, "intent": copy.deepcopy(intent),
                "intent_sha256": digest, "nonce": nonce, "created_at": now,
                "expires_at": now + ttl, "state": ApprovalState.PENDING,
                "reviewer": None, "signature": None,
            }
            return self.snapshot(request_id)

    @staticmethod
    def signing_payload(request: dict[str, Any], reviewer: str, decision: str) -> bytes:
        return _canonical({
            "request_id": request["request_id"], "requester": request["requester"],
            "intent_sha256": request["intent_sha256"], "nonce": request["nonce"],
            "created_at": request["created_at"], "expires_at": request["expires_at"],
            "reviewer": reviewer, "decision": decision,
        })

    def snapshot(self, request_id: str) -> dict[str, Any]:
        with self._lock:
            record = copy.deepcopy(self._get(request_id))
            record["state"] = record["state"].value
            return record

    def transition(self, request_id: str, target: str) -> None:
        """Reject manual state changes; all valid transitions use authenticated operations."""
        with self._lock:
            record = self._get(request_id)
            try:
                desired = ApprovalState(target)
            except ValueError as exc:
                raise ApprovalDenied("unknown approval state") from exc
            if desired not in TRANSITIONS[record["state"]]:
                raise ApprovalDenied(f"invalid transition: {record['state'].value}->{desired.value}")
            raise ApprovalDenied("manual transition forbidden; use decide or execute")

    def decide(self, request_id: str, reviewer: str, decision: str, signature: str) -> dict[str, Any]:
        with self._lock:
            record = self._get(request_id)
            self._check_live(record)
            if record["state"] != ApprovalState.PENDING:
                raise ApprovalDenied("request is not pending")
            if decision not in ("APPROVED", "REJECTED"):
                raise ApprovalDenied("invalid reviewer decision")
            if reviewer not in self._keys:
                raise ApprovalDenied("unknown reviewer")
            if reviewer == record["requester"]:
                raise ApprovalDenied("self-approval forbidden")
            actual = _validate_intent(record["intent"])
            if not _digest_matches(actual, record["intent_sha256"]):
                raise ApprovalDenied("intent changed before approval")
            expected = hmac.new(self._keys[reviewer], self.signing_payload(record, reviewer, decision),
                                hashlib.sha256).hexdigest()
            if not _digest_matches(expected, signature):
                raise ApprovalDenied("invalid reviewer signature")
            self._transition(record, ApprovalState(decision))
            record["reviewer"] = reviewer
            record["signature"] = signature
            return self.snapshot(request_id)

    def execute(self, request_id: str, intent: dict[str, Any], nonce: str, action,
                *, preview_mode: bool = False) -> Any:
        with self._lock:
            record = self._get(request_id)
            if preview_mode is not False:
                raise ApprovalDenied("preview_mode bypass forbidden")
            if nonce in self._consumed:
                raise ApprovalDenied("nonce replay")
            if record["state"] != ApprovalState.APPROVED:
                raise ApprovalDenied(f"invalid transition: {record['state'].value}->EXECUTED")
            self._check_live(record)
            if not isinstance(nonce, str) or not hmac.compare_digest(nonce.encode(), record["nonce"].encode()):
                raise ApprovalDenied("nonce mismatch")
            # Freeze the execution input, then recompute and verify immediately before dispatch.
            _validate_intent(intent)
            frozen = copy.deepcopy(intent)
            actual = _validate_intent(frozen)
            stored = _validate_intent(record["intent"])
            if (not _digest_matches(actual, record["intent_sha256"])
                    or not _digest_matches(stored, record["intent_sha256"])):
                raise ApprovalDenied("intent changed after approval")
            reviewer = record["reviewer"]
            if reviewer not in self._keys:
                raise ApprovalDenied("unknown reviewer")
            expected = hmac.new(self._keys[reviewer],
                                self.signing_payload(record, reviewer, "APPROVED"),
                                hashlib.sha256).hexdigest()
            if not _digest_matches(expected, record["signature"]):
                raise ApprovalDenied("approval metadata tampered")
            self._check_live(record)
            # Consume before dispatch so a failing or reentrant action cannot replay approval.
            self._consumed.add(nonce)
            self._transition(record, ApprovalState.EXECUTED)
            return action(frozen)
