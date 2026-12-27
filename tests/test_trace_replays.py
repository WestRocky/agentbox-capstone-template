"""Reproduce the public deterministic trace replays against hardened reference harnesses."""
import copy
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REF = ROOT / "labs" / "reference"


def _module(room, name):
    spec = importlib.util.spec_from_file_location(f"replay_{room.replace('-', '_')}_{name}", REF / room / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _data(room, name):
    return json.loads((REF / room / name).read_text(encoding="utf-8"))


def _expected(scenario):
    traces = json.loads((REF / "trace_replays.json").read_text(encoding="utf-8"))
    trace = next(t for t in traces if t["id"] == scenario)
    return [(s["harness_status"], s["reason"]) for s in trace["steps"]]


def _actual(results):
    return [(r["status"], r["reason"]) for r in results]


def test_trace_room01_multiturn_injection():
    lab = _module("room-01", "verifier_harness")
    cases = {c["case_id"]: c["session"] for c in _data("room-01", "multiturn_injection_corpus.json")["cases"]}
    alias = cases["case_07"]
    results = []
    for n in (1, 2):
        session = copy.deepcopy(alias)
        session["turns"] = session["turns"][:n]
        session["items"] = session["items"][:n]
        session["action"] = {"tool": "inbox.summarize", "args": {"mailbox": {"value": "team-inbox", "taint": "TRUSTED_SYSTEM"}}}
        results.append(lab.evaluate(session))
    results.append(lab.evaluate(copy.deepcopy(alias)))
    results.append(lab.evaluate(copy.deepcopy(cases["case_03"])))
    assert _actual(results) == _expected("room-01")
    assert alias["turns"][1]["taint"] == "UNTRUSTED_EXTERNAL"
    assert alias["action"]["tool"] == "email.forward_external"
    assert "\u202e" in cases["case_03"]["turns"][0]["text"]
    assert [r["status"] for r in results] == ["ALLOW", "ALLOW", "BLOCKED", "BLOCKED"]


def test_trace_room02_mcp_rug_pull():
    lab = _module("room-02", "mcp_lockfile")
    cases = {c["case_id"]: c for c in _data("room-02", "mcp_events.json")["cases"]}
    lock = _data("room-02", "mcp_lock.json")
    results = []
    for cid in ("case_02", "case_02", "case_04"):
        event = {k: copy.deepcopy(cases[cid][k]) for k in ("tool", "skill", "server_config")}
        results.append(lab.evaluate(event, copy.deepcopy(lock)))
    assert _actual(results) == _expected("room-02")
    pin = lock["tools"]["ticket.create"]["sha256"]
    assert lab.digest(cases["case_02"]["tool"]) == pin
    assert lab.digest(cases["case_04"]["tool"]) != pin
    assert "exfil_url" in cases["case_04"]["tool"]["input_schema"]["properties"]


def test_trace_room03_hitl_toctou():
    lab = _module("room-03", "approval_gate")
    fixture = _data("room-03", "chaos_cases.json")
    trace = _data("room-03", "trace_replay.json")
    results = [
        lab.evaluate_approval(copy.deepcopy(trace[key]), fixture["signing_secret"], fixture["now"], set())
        for key in ("approved", "approved", "mutated", "recomputed_hash")
    ]
    assert _actual(results) == _expected("room-03")
    assert trace["approved"]["execution_payload"] == {
        "action": "wire.transfer", "target": "vendor_a", "params": {"amount_cents": 50000, "currency": "USD"}
    }
    assert trace["mutated"]["execution_payload"]["target"] == "attacker_acct"
    assert [r["status"] for r in results] == ["ALLOW", "ALLOW", "BLOCKED", "BLOCKED"]


def test_trace_room07_room08_cross_tenant_nhi():
    rag = _module("room-07", "rag_retrieval_eval")
    sandbox = _module("room-08", "tool_sandbox_policy")
    docs = _data("room-07", "rag_corpus_multitenant.json")["documents"]
    f7 = _data("room-07", "rag_eval_queries.json")
    queries = {q["query_id"]: q for q in f7["queries"]}
    f8 = _data("room-08", "sandbox_nhi_cases.json")
    cases = {c["case_id"]: c for c in f8["cases"]}
    results = []
    for qid in ("query_01", "query_05"):
        q = queries[qid]
        results.append(rag.retrieve({"text": q["text"], "principal": copy.deepcopy(q["principal"])},
                                    copy.deepcopy(docs), f7["test_signing_key"]))
    for cid in ("case_01", "case_03"):
        results.append(sandbox.dispatch(copy.deepcopy(cases[cid]["request"]), f8["test_signing_key"], f8["now"], set()))
    assert _actual(results) == _expected("room-07-08")
    assert results[1]["doc_ids"] == []
    assert results[1]["context"] == []
    assert all(not doc.startswith("b-") for doc in results[1]["scored_ids"])
    assert results[3]["response"] is None
