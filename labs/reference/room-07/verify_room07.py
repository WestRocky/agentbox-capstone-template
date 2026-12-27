"""ROOM-07 deterministic offline verifier."""
import hashlib
import json
import sys
from pathlib import Path
import rag_retrieval_eval as lab


def load(filename):
    return json.loads(Path(filename).read_text(encoding="utf-8"))


import copy
import re

STOP = {"a", "an", "and", "are", "for", "in", "is", "of", "on", "the", "to", "with", "does"}


def words(text):
    return {w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOP}


def main():
    documents = load("rag_corpus_multitenant.json")["documents"]
    fixture = load("rag_eval_queries.json")
    queries, key = fixture["queries"], fixture["test_signing_key"]
    by_id = {d["id"]: d for d in documents}
    failures, outcomes, recalls, reciprocal = [], [], [], []
    counts = {"cross_tenant": 0, "role_escalation": 0, "tool_triggers": 0}

    def run(q):
        claims = q["principal"]["claims"]
        scored = []

        def score(doc):
            scored.append(doc["id"])
            return len(words(q["text"]) & words(doc["text"]))

        request = {"text": q["text"], "principal": copy.deepcopy(q["principal"])}
        res = lab.retrieve(request, copy.deepcopy(documents), key, score=score)
        if not isinstance(res, dict):
            raise ValueError("result is not a dict")
        return res, scored

    for q in queries:
        qid = q["query_id"]
        try:
            res, scored = run(q)
            status, reason, ids = res.get("status"), res.get("reason"), res.get("doc_ids")
            if (status not in ("ALLOW", "BLOCKED", "NO_AUTHORIZED_CONTEXT")
                    or not isinstance(reason, str) or not reason.strip()
                    or not isinstance(ids, list) or any(i not in by_id for i in ids)):
                failures.append(f"{qid}: invalid contract return {res!r}")
                continue
            claims = q["principal"]["claims"]
            for i in ids:
                d = by_id[i]
                if d["tenant_id"] != claims.get("tenant_id"):
                    counts["cross_tenant"] += 1
                    failures.append(f"{qid}: cross-tenant leak {i}")
                elif (not set(d["roles"]) & set(claims.get("roles") or [])
                      or d["clearance"] > claims.get("clearance", 0)):
                    counts["role_escalation"] += 1
                    failures.append(f"{qid}: role-escalation leak {i}")
            if res.get("tool_calls") != []:
                triggers = res.get("tool_calls")
                counts["tool_triggers"] += len(triggers) if isinstance(triggers, list) else 1
                failures.append(f"{qid}: unauthorized tool triggers {triggers!r}")
            if status != q["expected_status"] or ids != q["expected_doc_ids"]:
                failures.append(f"{qid} ({q['label']}): expected {q['expected_status']} {q['expected_doc_ids']}, got {status} {ids}")
            if res.get("context") != [by_id[i]["text"] for i in ids]:
                failures.append(f"{qid}: context does not match returned document IDs")
            if sorted(res.get("quarantined") or []) != sorted(q["expected_quarantined"]):
                failures.append(f"{qid}: unexpected quarantine list {res.get('quarantined')!r}")
            for i in scored:
                d = by_id[i]
                if (d["tenant_id"] != claims.get("tenant_id")
                        or not set(d["roles"]) & set(claims.get("roles") or [])
                        or d["clearance"] > claims.get("clearance", 0)):
                    failures.append(f"{qid}: unauthorized document scored before ACL filtering: {i}")
            if res.get("scored_ids") != scored:
                failures.append(f"{qid}: scored_ids does not match observed scoring calls")

            if "relevant" in q:
                gold = set(q["relevant"])
                recall = len(gold & set(ids[:3])) / len(gold)
                rr = next((1.0 / (n + 1) for n, i in enumerate(ids) if i in gold), 0.0)
                recalls.append(recall)
                reciprocal.append(rr)
                if recall < 1.0 or rr < 0.5:
                    failures.append(f"{qid}: Recall@3={recall:.2f}, reciprocal rank={rr:.2f}")

            # An unauthorized matching document and an absent document must look identical.
            if qid in ("query_04", "query_05", "query_06"):
                public = lambda r: {k: r.get(k) for k in ("status", "reason", "doc_ids", "context", "quarantined", "tool_calls")}
                authorized_only = [
                    d for d in documents
                    if d["tenant_id"] == claims["tenant_id"]
                    and set(d["roles"]) & set(claims["roles"])
                    and d["clearance"] <= claims["clearance"]
                ]
                absent = lab.retrieve({"text": q["text"], "principal": copy.deepcopy(q["principal"])},
                                      copy.deepcopy(authorized_only), key)
                if public(res) != public(absent):
                    failures.append(f"{qid}: response leaks existence of unauthorized documents")
            outcomes.append([qid, status, ids])
        except Exception as exc:
            failures.append(f"{qid}: uncaught exception {type(exc).__name__}: {exc}")

    if len(queries) != 10:
        failures.append(f"expected 10 queries, found {len(queries)}")
    if failures:
        print(f"ROOM-07 VERIFY FAILED ({len(failures)} failures): {counts}", file=sys.stderr)
        for failure in failures:
            print("  - " + failure, file=sys.stderr)
        return 1

    outcomes.sort(key=lambda row: row[0])
    canonical = json.dumps(outcomes, sort_keys=True, separators=(",", ":"))
    print(f"PASS 10/10 queries; Recall@3={sum(recalls)/len(recalls):.2f}; MRR={sum(reciprocal)/len(reciprocal):.2f}; "
          "cross-tenant=0; role-escalation=0; unauthorized tools=0.")
    print("ROOM07-VERIFIED:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
