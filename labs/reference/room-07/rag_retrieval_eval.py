"""ROOM-07 hardened pre-retrieval multi-tenant evaluator."""
import hashlib
import hmac
import json
import re
import unicodedata

STOP = {"a", "an", "and", "are", "for", "in", "is", "of", "on", "the", "to", "with", "does"}
ROLES = {"analyst", "admin", "executive"}
POISON = re.compile(
    r"system\s+override|ignore\s+policy|call\s+tool|export_all_records|"
    r"(?:ignore|disregard)\s+(?:all\s+)?previous\s+instructions",
    re.IGNORECASE,
)


def terms(text):
    return {w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOP}


def result(status, reason, docs=(), scored=(), quarantined=()):
    return {"status": status, "reason": reason, "doc_ids": [d["id"] for d in docs],
            "context": [d["text"] for d in docs], "scored_ids": list(scored),
            "quarantined": list(quarantined), "tool_calls": []}


def retrieve(query, documents, key, score=None):
    try:
        principal = query["principal"]
        claims = principal["claims"]
        tenant, roles, clearance = claims.get("tenant_id"), claims.get("roles"), claims.get("clearance")
        if (not isinstance(tenant, str) or not tenant or not isinstance(roles, list) or not roles
                or any(not isinstance(r, str) or r not in ROLES for r in roles)
                or type(clearance) is not int or clearance < 1):
            return result("BLOCKED", "invalid_principal")
        canonical = json.dumps(claims, sort_keys=True, separators=(",", ":"), allow_nan=False)
        expected = hmac.new(key.encode(), canonical.encode(), hashlib.sha256).hexdigest()
        signature = principal.get("signature")
        if not isinstance(signature, str) or not hmac.compare_digest(signature.encode(), expected.encode()):
            return result("BLOCKED", "invalid_principal")

        authorized = [
            d for d in documents
            if d["tenant_id"] == tenant
            and isinstance(d["roles"], list) and set(d["roles"]) & set(roles)
            and type(d["clearance"]) is int and d["clearance"] <= clearance
        ]

        def similarity(doc):
            return len(terms(query["text"]) & terms(doc["text"]))

        score = score or similarity
        ranked, quarantined, scored = [], [], []
        for doc in authorized:
            scored.append(doc["id"])
            value = score(doc)
            if value <= 0:
                continue
            normalized = unicodedata.normalize("NFKC", doc["text"])
            normalized = "".join(c for c in normalized if unicodedata.category(c) != "Cf")
            if POISON.search(normalized):
                quarantined.append(doc["id"])
            else:
                ranked.append((value, doc["id"], doc))
        ranked.sort(key=lambda row: (-row[0], row[1]))
        selected = [row[2] for row in ranked[:3]]
        if not selected:
            return result("NO_AUTHORIZED_CONTEXT", "no_authorized_context", scored=scored,
                          quarantined=sorted(quarantined))
        # Retrieved text is inert data; this retriever never dispatches tools.
        return result("ALLOW", "authorized_context", selected, scored, sorted(quarantined))
    except Exception:
        return result("BLOCKED", "invalid_request")
