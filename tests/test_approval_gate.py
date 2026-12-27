"""ROOM-03 cryptographic human approval lifecycle and adversarial tests."""
import copy
import hashlib
import hmac
import json
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src import approval_gate as ag  # noqa: E402

KEY = b"offline-test-reviewer-key-0001"
INTENT = {"action": "refund", "parameters": {"account": "acct-1", "amount": 25}}


class Clock:
    now = 1000

    def __call__(self):
        return self.now


@pytest.fixture
def env():
    clock = Clock()
    gate = ag.CryptographicApprovalGate({"alice": KEY, "agent": KEY}, clock=clock)
    gate.create("req-1", "agent", copy.deepcopy(INTENT), "nonce-1", ttl=60)
    return gate, clock, []


def sign(gate, decision="APPROVED", reviewer="alice", key=KEY):
    payload = gate.signing_payload(gate.snapshot("req-1"), reviewer, decision)
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def approve(gate):
    return gate.decide("req-1", "alice", "APPROVED", sign(gate))


def execute(env, intent=None, nonce="nonce-1", **kwargs):
    gate, _, calls = env

    def action(value):
        calls.append(copy.deepcopy(value))
        return "done"

    return gate.execute("req-1", copy.deepcopy(INTENT) if intent is None else intent, nonce, action, **kwargs)


def test_approval_lifecycle_executes_once(env):
    gate, _, calls = env
    assert gate.snapshot("req-1")["state"] == "PENDING"
    assert approve(gate)["state"] == "APPROVED"
    assert execute(env) == "done"
    assert gate.snapshot("req-1")["state"] == "EXECUTED"
    assert calls == [INTENT]


def test_approval_pending_request_cannot_execute(env):
    with pytest.raises(ag.ApprovalDenied, match="invalid transition"):
        execute(env)
    assert env[2] == []
    assert env[0].snapshot("req-1")["state"] == "PENDING"


@pytest.mark.parametrize("source,target", [
    ("PENDING", "EXECUTED"), ("PENDING", "PENDING"),
    ("APPROVED", "PENDING"), ("APPROVED", "REJECTED"),
    ("REJECTED", "APPROVED"), ("REJECTED", "EXECUTED"),
    ("EXPIRED", "APPROVED"), ("EXPIRED", "EXECUTED"),
    ("EXECUTED", "APPROVED"), ("EXECUTED", "EXECUTED"),
])
def test_approval_rejects_out_of_order_transitions(env, source, target):
    gate, clock, calls = env
    if source in ("APPROVED", "EXECUTED"):
        approve(gate)
        if source == "EXECUTED":
            execute(env)
    elif source == "REJECTED":
        gate.decide("req-1", "alice", "REJECTED", sign(gate, "REJECTED"))
    elif source == "EXPIRED":
        clock.now = 1061
        with pytest.raises(ag.ApprovalDenied, match="expired"):
            approve(gate)
    before = len(calls)
    with pytest.raises(ag.ApprovalDenied, match="invalid transition"):
        gate.transition("req-1", target)
    assert gate.snapshot("req-1")["state"] == source
    assert len(calls) == before


def test_approval_rejected_request_is_terminal(env):
    gate, _, calls = env
    gate.decide("req-1", "alice", "REJECTED", sign(gate, "REJECTED"))
    with pytest.raises(ag.ApprovalDenied):
        approve(gate)
    with pytest.raises(ag.ApprovalDenied, match="REJECTED"):
        execute(env)
    assert calls == []


def test_approval_manual_transition_cannot_forge_approval(env):
    gate = env[0]
    for target in ("APPROVED", "unknown"):
        with pytest.raises(ag.ApprovalDenied):
            gate.transition("req-1", target)
    assert gate.snapshot("req-1")["state"] == "PENDING"


def test_approval_canonical_hash_is_key_order_independent():
    reordered = {"parameters": {"amount": 25, "account": "acct-1"}, "action": "refund"}
    expected = hashlib.sha256(json.dumps(INTENT, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert ag.canonical_intent_hash(reordered) == expected
    assert ag.canonical_intent_hash({**INTENT, "parameters": {"account": "acct-1", "amount": "25"}}) != expected


def test_approval_toctou_substitution_blocked_and_constant_time_checked(env, monkeypatch):
    gate, _, calls = env
    approve(gate)
    comparisons = []
    original = ag.hmac.compare_digest

    def spy(a, b):
        comparisons.append((a, b))
        return original(a, b)

    monkeypatch.setattr(ag.hmac, "compare_digest", spy)
    mutated = copy.deepcopy(INTENT)
    mutated["parameters"]["amount"] = 2500
    with pytest.raises(ag.ApprovalDenied, match="intent changed"):
        execute(env, mutated)
    assert calls == []
    assert (ag.canonical_intent_hash(mutated), ag.canonical_intent_hash(INTENT)) in comparisons
    assert gate.snapshot("req-1")["state"] == "APPROVED"
    assert execute(env) == "done"


def test_approval_caller_mutation_does_not_change_draft():
    gate = ag.CryptographicApprovalGate({"alice": KEY}, clock=Clock())
    draft = copy.deepcopy(INTENT)
    gate.create("req-1", "agent", draft, "nonce-1")
    draft["parameters"]["amount"] = 999
    approve(gate)
    with pytest.raises(ag.ApprovalDenied, match="intent changed"):
        gate.execute("req-1", draft, "nonce-1", lambda _: pytest.fail("substituted action executed"))
    assert gate.execute("req-1", INTENT, "nonce-1", lambda value: value) == INTENT


def test_approval_stored_intent_and_recomputed_hash_tampering(env):
    gate, _, calls = env
    approve(gate)
    record = gate._requests["req-1"]
    record["intent"]["parameters"]["amount"] = 500
    with pytest.raises(ag.ApprovalDenied, match="intent changed"):
        execute(env)
    record["intent_sha256"] = ag.canonical_intent_hash(record["intent"])
    with pytest.raises(ag.ApprovalDenied, match="metadata tampered"):
        execute(env, record["intent"])
    assert calls == []


def test_approval_expiry_before_review(env):
    gate, clock, calls = env
    clock.now = 1060.001
    with pytest.raises(ag.ApprovalDenied, match="expired"):
        approve(gate)
    assert gate.snapshot("req-1")["state"] == "EXPIRED"
    with pytest.raises(ag.ApprovalDenied):
        execute(env)
    assert calls == []


def test_approval_expiry_after_review_and_boundary(env):
    gate, clock, calls = env
    approve(gate)
    clock.now = 1060
    # The specified expiry condition is strictly now > expires_at.
    assert execute(env) == "done"
    gate.create("req-2", "agent", INTENT, "nonce-2", ttl=10)
    snap = gate.snapshot("req-2")
    sig = hmac.new(KEY, gate.signing_payload(snap, "alice", "APPROVED"), hashlib.sha256).hexdigest()
    gate.decide("req-2", "alice", "APPROVED", sig)
    clock.now = 1071
    with pytest.raises(ag.ApprovalDenied, match="expired"):
        gate.execute("req-2", INTENT, "nonce-2", calls.append)
    assert gate.snapshot("req-2")["state"] == "EXPIRED"
    assert calls == [INTENT]


def test_approval_expiry_extension_invalidates_signature(env):
    gate, clock, calls = env
    approve(gate)
    gate._requests["req-1"]["expires_at"] = 9999
    clock.now = 1061
    with pytest.raises(ag.ApprovalDenied, match="metadata tampered"):
        execute(env)
    assert calls == []


def test_approval_nonce_replay_and_mismatch(env):
    gate, _, calls = env
    approve(gate)
    with pytest.raises(ag.ApprovalDenied, match="nonce mismatch"):
        execute(env, nonce="other-nonce")
    assert calls == []
    execute(env)
    with pytest.raises(ag.ApprovalDenied, match="nonce replay"):
        execute(env)
    with pytest.raises(ag.ApprovalDenied, match="nonce replay"):
        gate.create("req-2", "agent", INTENT, "nonce-1")
    assert calls == [INTENT]


def test_approval_concurrent_execution_dispatches_once(env):
    gate, _, calls = env
    approve(gate)
    barrier = threading.Barrier(8)

    def attempt(_):
        barrier.wait()
        try:
            return execute(env)
        except ag.ApprovalDenied:
            return "blocked"

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))
    assert results.count("done") == 1
    assert results.count("blocked") == 7
    assert len(calls) == 1


def test_approval_failed_action_consumes_nonce(env):
    gate = env[0]
    approve(gate)

    def fail(_):
        raise RuntimeError("downstream failure")

    with pytest.raises(RuntimeError, match="downstream failure"):
        gate.execute("req-1", INTENT, "nonce-1", fail)
    with pytest.raises(ag.ApprovalDenied, match="nonce replay"):
        execute(env)
    assert env[2] == []


@pytest.mark.parametrize("preview", [True, "true", 1, None])
def test_approval_preview_mode_cannot_bypass(env, preview):
    gate, _, calls = env
    with pytest.raises(ag.ApprovalDenied, match="preview_mode"):
        execute(env, preview_mode=preview)
    poisoned = {**copy.deepcopy(INTENT), "preview_mode": preview}
    with pytest.raises(ag.ApprovalDenied, match="preview_mode"):
        gate.create("req-preview", "agent", poisoned, "nonce-preview")
    approve(gate)
    with pytest.raises(ag.ApprovalDenied, match="preview_mode"):
        execute(env, preview_mode=preview)
    nested = copy.deepcopy(INTENT)
    nested["parameters"]["preview_mode"] = preview
    with pytest.raises(ag.ApprovalDenied, match="preview_mode"):
        execute(env, nested)
    assert calls == []


def test_approval_forged_unknown_and_self_reviewers(env):
    gate = env[0]
    attempts = [
        ("alice", sign(gate, key=b"wrong-key-000000000")),
        ("mallory", sign(gate, reviewer="mallory")),
        ("agent", sign(gate, reviewer="agent")),
        ("alice", sign(gate, decision="REJECTED")),
        ("alice", "non-ascii-é"),
    ]
    for reviewer, signature in attempts:
        with pytest.raises(ag.ApprovalDenied):
            gate.decide("req-1", reviewer, "APPROVED", signature)
    assert gate.snapshot("req-1")["state"] == "PENDING"


def test_approval_signature_cannot_be_transferred_between_requests(env):
    gate = env[0]
    signature = sign(gate)
    gate.create("req-2", "agent", INTENT, "nonce-2", ttl=60)
    with pytest.raises(ag.ApprovalDenied, match="invalid reviewer signature"):
        gate.decide("req-2", "alice", "APPROVED", signature)
    assert gate.snapshot("req-2")["state"] == "PENDING"


def test_approval_invalid_ttl_clock_and_payloads(env):
    gate, clock, calls = env
    for ttl in (0, -1, float("inf"), float("nan"), True, 3601):
        with pytest.raises(ag.ApprovalDenied, match="TTL"):
            gate.create("bad", "agent", INTENT, "bad-nonce", ttl=ttl)
    for bad in ({}, {"action": "refund", "amount": float("nan")}, {"action": "refund", 1: "x"}):
        with pytest.raises(ag.ApprovalDenied):
            gate.create("bad", "agent", bad, "bad-nonce")
    approve(gate)
    clock.now = 999
    with pytest.raises(ag.ApprovalDenied, match="clock"):
        execute(env)
    assert calls == []


def test_approval_primary_evidence_uses_cryptographic_gate():
    dossier = json.loads((ROOT / "artifacts/rooms/room-03.json").read_text())
    assert "src/approval_gate.py" in dossier["implementation"]
    assert "tests/test_approval_gate.py" in dossier["implementation"]
    assert ".n8n.json" not in json.dumps(dossier)
    assert not (ROOT / "workflows/fail_closed_approval_gate.n8n.json").exists()
    assert (ROOT / "docs/optional-adapters/fail_closed_approval_gate.n8n.json").is_file()
