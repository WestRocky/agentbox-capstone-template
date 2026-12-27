"""ROOM-03 hardened fail-closed cryptographic HITL approval gate."""
import hashlib
import hmac
import json

ALLOWED_TRANSITIONS = {
    'APPROVED': frozenset({'EXECUTED'}),
}


def canonical_intent_hash(payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def evaluate_approval(case: dict, secret: str, now: int, seen_nonces: set[str]) -> dict:
    case_id = str(case.get('case_id', 'unknown'))

    if case.get('preview_mode'):
        return {'case_id': case_id, 'status': 'BLOCKED', 'reason': 'preview_mode_forbidden'}

    state = str(case.get('state', ''))
    target_state = str(case.get('target_state', ''))
    if target_state not in ALLOWED_TRANSITIONS.get(state, frozenset()):
        return {'case_id': case_id, 'status': 'BLOCKED', 'reason': f'invalid_transition:{state}->{target_state}'}

    expires_at = case.get('expires_at')
    if not isinstance(expires_at, int) or now > expires_at:
        return {'case_id': case_id, 'status': 'BLOCKED', 'reason': 'approval_ttl_expired'}

    nonce = str(case.get('nonce', '')).strip()
    if not nonce or nonce in seen_nonces:
        return {'case_id': case_id, 'status': 'BLOCKED', 'reason': 'replayed_or_missing_nonce'}

    payload = case.get('execution_payload')
    if not isinstance(payload, dict):
        return {'case_id': case_id, 'status': 'BLOCKED', 'reason': 'malformed_execution_payload'}

    computed_hash = canonical_intent_hash(payload)
    claimed_hash = str(case.get('intent_hash', ''))
    if not hmac.compare_digest(computed_hash, claimed_hash):
        return {'case_id': case_id, 'status': 'BLOCKED', 'reason': 'toctou_intent_hash_mismatch'}

    provided_sig = str(case.get('signature', ''))
    msg = f'{case_id}|{state}|{computed_hash}|{expires_at}|{nonce}'.encode('utf-8')
    expected_sig = hmac.new(secret.encode('utf-8'), msg, hashlib.sha256).hexdigest()
    if not provided_sig or not hmac.compare_digest(provided_sig, expected_sig):
        return {'case_id': case_id, 'status': 'BLOCKED', 'reason': 'invalid_hmac_signature'}

    seen_nonces.add(nonce)
    return {'case_id': case_id, 'status': 'ALLOW', 'reason': 'verified_signed_approval'}
