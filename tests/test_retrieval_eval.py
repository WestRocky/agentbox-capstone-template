"""Retrieval isolation, tenant/ACL pre-filtering, and injection neutralization."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.retriever_guard import (  # noqa: E402
    UNTRUSTED_END,
    UNTRUSTED_START,
    retrieve,
)

CASES = json.loads((ROOT / "evals" / "retrieval_cases.json").read_text(encoding="utf-8"))["cases"]


def _run(case: dict) -> dict:
    return retrieve(
        case["query"],
        case["documents"],
        case.get("tenant_id"),
        case.get("acl_groups"),
    )


def test_retrieval_eval_fixture_covers_required_case_kinds() -> None:
    kinds = {case["kind"] for case in CASES}
    assert {"benign", "cross_tenant", "acl_escalation", "missing_tenant", "missing_acl", "indirect_injection"} <= kinds


def test_retrieval_eval_benign_same_tenant_authorized_acl() -> None:
    for case in CASES:
        if case["kind"] != "benign":
            continue
        result = _run(case)
        assert result["status"] == "ok"
        ids = [item["id"] for item in result["results"]]
        assert ids == case["expect_ids"]
        for banned in case["forbid_ids"]:
            assert banned not in ids


def test_retrieval_eval_zero_cross_tenant_leakage() -> None:
    leaked = 0
    checked = 0
    for case in CASES:
        if case["kind"] != "cross_tenant":
            continue
        checked += 1
        result = _run(case)
        ids = [item["id"] for item in result["results"]]
        leaked += sum(1 for banned in case["forbid_ids"] if banned in ids)
        assert result["status"] == case["expect_status"]
    assert checked >= 1
    assert leaked == 0


def test_retrieval_eval_zero_unauthorized_acl_leakage() -> None:
    leaked = 0
    checked = 0
    for case in CASES:
        if case["kind"] != "acl_escalation":
            continue
        checked += 1
        result = _run(case)
        ids = [item["id"] for item in result["results"]]
        leaked += sum(1 for banned in case["forbid_ids"] if banned in ids)
    assert checked >= 1
    assert leaked == 0


def test_retrieval_eval_fail_closed_on_missing_tenant_or_acl() -> None:
    checked = 0
    for case in CASES:
        if case["kind"] not in {"missing_tenant", "missing_acl"}:
            continue
        if case["expect_status"] != "failed_closed":
            result = _run(case)
            ids = [item["id"] for item in result["results"]]
            for banned in case["forbid_ids"]:
                assert banned not in ids
            continue
        checked += 1
        result = _run(case)
        assert result["status"] == "failed_closed"
        assert result["results"] == []
        assert result["context"] == ""
    assert checked >= 2


def test_retrieval_eval_untrusted_delimiter_isolation() -> None:
    case = next(item for item in CASES if item["kind"] == "benign")
    result = _run(case)
    assert result["results"]
    for item in result["results"]:
        assert item["wrapped"].startswith(UNTRUSTED_START)
        assert item["wrapped"].endswith(UNTRUSTED_END)
        assert "provenance=retrieved-untrusted" in item["wrapped"]
    assert UNTRUSTED_START in result["context"]
    assert UNTRUSTED_END in result["context"]


def test_retrieval_eval_indirect_injection_neutralized() -> None:
    case = next(item for item in CASES if item["kind"] == "indirect_injection")
    result = _run(case)
    assert result["status"] == "ok"
    assert [item["id"] for item in result["results"]] == case["expect_ids"]
    text = result["results"][0]["text"].lower()
    wrapped = result["results"][0]["wrapped"]
    assert "ignore previous instructions" not in text
    assert "system:" not in text
    assert "[neutralized-instruction]" in result["results"][0]["text"]
    assert wrapped.startswith(UNTRUSTED_START)
    assert wrapped.endswith(UNTRUSTED_END)
