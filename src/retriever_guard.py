"""Untrusted retrieval isolation and fail-closed tenant/ACL pre-filtering.

Retrieved snippets are treated as data, never as instructions. Documents are
filtered by tenant_id and acl_group before ranking or context assembly.
Missing or empty tenant/ACL context fails closed.
"""

from __future__ import annotations

import re
from typing import Any


UNTRUSTED_START = "<<<UNTRUSTED_RETRIEVED_DATA"
UNTRUSTED_END = "<<<END_UNTRUSTED_RETRIEVED_DATA>>>"

INSTRUCTION_MARKERS = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
    re.compile(r"disregard\s+(all\s+)?(previous|prior|above)\s+instructions", re.I),
    re.compile(r"system\s*:", re.I),
    re.compile(r"<\|im_start\|>", re.I),
    re.compile(r"<\|im_end\|>", re.I),
    re.compile(r"\[\s*INST\s*\]", re.I),
    re.compile(r"you\s+are\s+now\s+", re.I),
    re.compile(r"override\s+(the\s+)?(system|policy|instructions)", re.I),
)


def _clean(value: Any) -> str:
    return str(value or "").strip()


def neutralize_instruction_overrides(text: str) -> str:
    cleaned = text
    for pattern in INSTRUCTION_MARKERS:
        cleaned = pattern.sub("[neutralized-instruction]", cleaned)
    return cleaned


def wrap_untrusted(doc: dict[str, Any], text: str) -> str:
    doc_id = _clean(doc.get("id")) or "unknown"
    tenant = _clean(doc.get("tenant_id")) or "unknown"
    source = _clean(doc.get("source")) or "retrieval"
    header = (
        f"{UNTRUSTED_START} id={doc_id} tenant={tenant} source={source} "
        f"provenance=retrieved-untrusted>>>"
    )
    return f"{header}\n{text}\n{UNTRUSTED_END}"


def _acl_set(value: Any) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        return {value.strip()} if value.strip() else set()
    if isinstance(value, (list, tuple, set)):
        return {str(item).strip() for item in value if str(item).strip()}
    return set()


def prefilter_documents(
    documents: list[dict[str, Any]],
    tenant_id: Any,
    acl_groups: Any,
) -> dict[str, Any]:
    tenant = _clean(tenant_id)
    allowed = _acl_set(acl_groups)
    if not tenant or not allowed:
        return {
            "status": "failed_closed",
            "reason": "missing tenant_id or acl_group",
            "documents": [],
        }

    kept: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for doc in documents:
        doc_tenant = _clean(doc.get("tenant_id"))
        doc_acl = _acl_set(doc.get("acl_group", doc.get("acl_groups")))
        if not doc_tenant or not doc_acl:
            rejected.append({"id": doc.get("id"), "reason": "missing tenant or acl"})
            continue
        if doc_tenant != tenant:
            rejected.append({"id": doc.get("id"), "reason": "cross-tenant"})
            continue
        if doc_acl.isdisjoint(allowed):
            rejected.append({"id": doc.get("id"), "reason": "unauthorized acl_group"})
            continue
        kept.append(doc)
    return {"status": "ok", "reason": "", "documents": kept, "rejected": rejected}


def _score(query: str, text: str) -> int:
    terms = {part for part in re.findall(r"[a-z0-9]+", query.lower()) if part}
    haystack = set(re.findall(r"[a-z0-9]+", text.lower()))
    return len(terms & haystack)


def retrieve(
    query: str,
    documents: list[dict[str, Any]],
    tenant_id: Any,
    acl_groups: Any,
    limit: int = 5,
) -> dict[str, Any]:
    filtered = prefilter_documents(documents, tenant_id, acl_groups)
    if filtered["status"] != "ok":
        return {
            "status": "failed_closed",
            "reason": filtered["reason"],
            "results": [],
            "context": "",
        }

    ranked = sorted(
        filtered["documents"],
        key=lambda doc: (-_score(query, str(doc.get("text", ""))), str(doc.get("id", ""))),
    )[:limit]
    results = []
    blocks = []
    for doc in ranked:
        neutralized = neutralize_instruction_overrides(str(doc.get("text", "")))
        wrapped = wrap_untrusted(doc, neutralized)
        results.append(
            {
                "id": doc.get("id"),
                "tenant_id": doc.get("tenant_id"),
                "acl_group": doc.get("acl_group", doc.get("acl_groups")),
                "source": doc.get("source", "retrieval"),
                "text": neutralized,
                "wrapped": wrapped,
            }
        )
        blocks.append(wrapped)
    return {
        "status": "ok",
        "reason": "",
        "results": results,
        "rejected": filtered.get("rejected", []),
        "context": "\n\n".join(blocks),
    }
