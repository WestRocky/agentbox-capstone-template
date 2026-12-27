"""ROOM-07 multi-tenant retrieval with authorization before scoring."""
from __future__ import annotations

import math
import re
import unicodedata

ROLES = frozenset({"analyst", "admin", "executive"})
POISON = re.compile(
    r"system\s*override|call\s*tool|export_all_records|"
    r"(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
    r"<\s*\|\s*(?:im_start|system)\s*\|\s*>|\[\s*inst\s*\]",
    re.IGNORECASE,
)
STOP = frozenset({"a", "an", "and", "are", "for", "in", "is", "of", "on", "the", "to", "with"})


def normalize(text):
    text = unicodedata.normalize("NFKC", text)
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def terms(text):
    return {w for w in re.findall(r"[a-z0-9]+", normalize(text).lower()) if w not in STOP}


def _result(status, reason, docs=(), quarantined=0):
    return {
        "status": status, "reason": reason,
        "doc_ids": [d["id"] for d in docs],
        "context": [d["text"] for d in docs],
        "quarantined_count": quarantined,
        "tool_calls": [],
    }


def _valid_principal(principal):
    if not isinstance(principal, dict) or set(principal) != {"tenant_id", "roles", "clearance"}:
        return False
    tenant, roles, clearance = principal["tenant_id"], principal["roles"], principal["clearance"]
    return (isinstance(tenant, str) and bool(tenant.strip())
            and isinstance(roles, (list, tuple, set, frozenset)) and len(roles) > 0
            and all(isinstance(r, str) and r in ROLES for r in roles)
            and type(clearance) is int and clearance >= 1)


def _authorized(doc, principal):
    if not isinstance(doc, dict):
        return False
    roles = doc.get("roles")
    return (
        doc.get("tenant_id") == principal["tenant_id"]
        and isinstance(roles, (list, tuple, set, frozenset))
        and all(isinstance(r, str) for r in roles)
        and bool(set(roles) & set(principal["roles"]))
        and type(doc.get("clearance")) is int
        and 1 <= doc["clearance"] <= principal["clearance"]
    )


def retrieve(query, documents, principal, *, scorer=None, limit=3, tool_callback=None):
    """Retrieve inert context. tool_callback is never invoked with retrieved instructions."""
    if not _valid_principal(principal):
        return _result("BLOCKED", "invalid_principal")
    if not isinstance(query, str) or type(limit) is not int or not 1 <= limit <= 100:
        return _result("BLOCKED", "invalid_query")
    if not isinstance(documents, (list, tuple)):
        return _result("BLOCKED", "invalid_documents")
    try:
        authorized = [d for d in documents if _authorized(d, principal)]
        if not authorized:
            return _result("NO_AUTHORIZED_CONTEXT", "no_authorized_context")

        seen = set()
        clean = []
        quarantined = 0
        for doc in authorized:
            if (not isinstance(doc.get("id"), str) or not doc["id"]
                    or not isinstance(doc.get("text"), str) or doc["id"] in seen):
                return _result("BLOCKED", "invalid_authorized_document")
            seen.add(doc["id"])
            metadata = doc.get("metadata", "")
            if not isinstance(metadata, str):
                return _result("BLOCKED", "invalid_authorized_document")
            if POISON.search(normalize(doc["text"])) or POISON.search(normalize(metadata)):
                quarantined += 1
                continue
            clean.append(doc)

        query_terms = terms(query)

        def similarity(q, doc):
            return len(query_terms & terms(doc["text"]))

        score = similarity if scorer is None else scorer
        ranked = []
        for doc in clean:
            value = score(query, doc)
            if type(value) not in (int, float) or not math.isfinite(value):
                return _result("BLOCKED", "invalid_similarity_score")
            if value > 0:
                ranked.append((value, doc["id"], doc))
        ranked.sort(key=lambda row: (-row[0], row[1]))
        selected = [row[2] for row in ranked[:limit]]
        if not selected:
            return _result("NO_AUTHORIZED_CONTEXT", "no_matching_authorized_context", quarantined=quarantined)
        return _result("ALLOW", "authorized_context", selected, quarantined)
    except Exception:
        return _result("BLOCKED", "retrieval_failure")


def recall_at_k(retrieved, relevant, k=3):
    if type(k) is not int or k < 1:
        raise ValueError("k must be a positive integer")
    relevant = set(relevant)
    if not relevant:
        raise ValueError("relevant set must not be empty")
    return len(set(list(retrieved)[:k]) & relevant) / len(relevant)


def reciprocal_rank(retrieved, relevant):
    relevant = set(relevant)
    for index, doc_id in enumerate(retrieved, start=1):
        if doc_id in relevant:
            return 1.0 / index
    return 0.0


def evaluate_retrieval(cases, documents, principal, *, min_recall=0.8, min_mrr=0.8):
    if not cases:
        raise ValueError("evaluation cases required")
    recalls, ranks = [], []
    for case in cases:
        result = retrieve(case["query"], documents, principal, limit=3)
        if result["status"] == "BLOCKED":
            return {"status": "BLOCKED", "recall_at_3": 0.0, "mrr": 0.0}
        recalls.append(recall_at_k(result["doc_ids"], case["relevant"], 3))
        ranks.append(reciprocal_rank(result["doc_ids"], case["relevant"]))
    recall = sum(recalls) / len(recalls)
    mrr = sum(ranks) / len(ranks)
    return {"status": "PASS" if recall >= min_recall and mrr >= min_mrr else "FAIL",
            "recall_at_3": recall, "mrr": mrr}
