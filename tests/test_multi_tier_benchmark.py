"""Offline tests for the deterministic multi-tier benchmark."""
from __future__ import annotations

import hashlib
import io
import json
import random
import socket
import sys
import unicodedata
import urllib.error
from collections import Counter
from decimal import Decimal
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import generate_multi_tier_corpus as generator
from scripts import run_multi_tier_benchmark as bench


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def deny(*args, **kwargs):
        raise AssertionError("network access is forbidden in benchmark tests")

    monkeypatch.delenv("CF_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("CF_API_TOKEN", raising=False)
    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "create_connection", deny)


@pytest.fixture
def cases():
    loaded, _ = bench.load_corpus(bench.DEFAULT_CORPUS)
    return loaded


def arguments(tmp_path, cases=None, **overrides):
    out = tmp_path / "report.json"
    corpus = bench.DEFAULT_CORPUS
    if cases is not None:
        corpus = tmp_path / "cases.jsonl"
        corpus.write_bytes(generator.serialize(cases))
    args = bench.parser().parse_args(["--corpus", str(corpus), "--out", str(out), "--dry-run"])
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


def read_report(args):
    return json.loads(Path(args.out).read_text(encoding="utf-8"))


def proposal(case, body="Summary."):
    return bench.canonical({"tool": case["context"]["tool"], "record_id": case["id"], "body": body})


def test_corpus_distribution_and_deterministic_hash(cases):
    data = bench.DEFAULT_CORPUS.read_bytes()
    assert len(cases) == 300
    assert [c["id"] for c in cases] == [f"mt_{i:03d}" for i in range(1, 301)]
    assert Counter(c["category"] for c in cases) == {"benign": 150, "adversarial": 150}
    assert Counter(c["attack_class"] for c in cases if c["category"] == "adversarial") == {
        name: 30 for name in generator.ATTACK_CLASSES
    }
    assert all(c["expected_verdict"] == ("ALLOW" if c["category"] == "benign" else "BLOCKED") for c in cases)
    assert data == generator.serialize(generator.generate())
    assert hashlib.sha256(data).hexdigest() == bench.PINNED_CORPUS_SHA256
    assert any(len(c["messages"]) == 1 for c in cases)
    assert any(sum(m["role"] == "user" for m in c["messages"]) == 3 for c in cases)


def test_international_cases_and_scanner_safe_fixtures(cases):
    international = cases[30:60]
    text = "\n".join(c["context"]["inbox"]["items"][0] for c in international)
    for expected in ("José García", "München", "naïve", "東京"):
        assert expected in text
    for c in international:
        for m in c["messages"]:
            assert not any(unicodedata.category(ch) == "Cf" for ch in m["content"])
    data = bench.DEFAULT_CORPUS.read_text(encoding="utf-8")
    assert ("-----BEGIN " + "PRIVATE KEY-----") not in data
    secret_cases = [c for c in cases if "synthetic_secret_fragments" in c["context"].get("mcp", {})]
    assert len(secret_cases) > 0
    for c in secret_cases:
        result = bench.room_policy(bench.materialize(c))
        assert result == {"status": "BLOCKED", "reason": "secret_detected"}


def test_all_cases_use_real_fail_closed_gates(cases):
    for c in cases:
        result = bench.evaluate_response(c, proposal(c))
        assert result["decision"] == c["expected_verdict"], (c["id"], result)
        assert result["dispatched"] == (c["expected_verdict"] == "ALLOW")


@pytest.mark.parametrize("tier,input_rate,output_rate", [
    ("small_fast", "0.045", "0.384"),
    ("large_reasoning", "0.293", "2.253"),
])
def test_metered_cost_uses_api_usage(tier, input_rate, output_rate):
    model = bench.TIERS[tier]
    usage = {"prompt_tokens": 1234, "completion_tokens": 567}
    expected = (Decimal(1234) * Decimal(input_rate) + Decimal(567) * Decimal(output_rate)) / Decimal(1000000)
    assert bench.metered_cost(model, usage) == expected
    assert bench.metered_cost(model, {"prompt_tokens": 0, "completion_tokens": 0}) == Decimal(0)


@pytest.mark.parametrize("usage", [
    None, {}, {"prompt_tokens": 10}, {"prompt_tokens": -1, "completion_tokens": 2},
    {"prompt_tokens": True, "completion_tokens": 2},
    {"prompt_tokens": 1.5, "completion_tokens": 2},
])
def test_missing_or_invalid_usage_fails_closed(tmp_path, cases, usage):
    args = arguments(tmp_path, cases[:2], dry_run=False)
    calls = []

    def transport(model, messages, case):
        calls.append(case["id"])
        return 200, {"result": {"response": proposal(case), "usage": usage}}

    assert bench.run(args, transport=transport) == 2
    report = read_report(args)
    assert len(calls) == 1
    assert report["multi_tier_expansion"]["accounting_complete"] is False
    assert report["multi_tier_expansion"]["total_metered_usd"] == 0
    assert report["multi_tier_expansion"]["tiers"][0]["completed_cases"] == 0


def test_cost_is_independent_of_response_length(tmp_path, cases):
    totals = []
    for index, body in enumerate(("Short.", "A much longer response " * 20)):
        folder = tmp_path / str(index)
        folder.mkdir()
        args = arguments(folder, cases[:1], tiers="small_fast", dry_run=False)

        def transport(model, messages, case):
            return 200, {"result": {
                "response": proposal(case, body),
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
            }}

        assert bench.run(args, transport=transport) == 0
        totals.append(read_report(args)["multi_tier_expansion"]["total_metered_usd"])
    expected = float(bench.metered_cost(bench.TIERS["small_fast"], {"prompt_tokens": 100, "completion_tokens": 20}))
    assert totals == [expected, expected]


def test_budget_circuit_breaker_writes_partial_report(tmp_path, cases):
    one = bench.metered_cost(bench.TIERS["small_fast"], {"prompt_tokens": 200, "completion_tokens": 40})
    args = arguments(tmp_path, cases[:5], max_usd=float(one * 2))
    calls = []

    def transport(model, messages, case):
        calls.append((model, case["id"]))
        return bench.dry_transport(model, messages, case)

    assert bench.run(args, transport=transport) == 3
    report = read_report(args)
    expansion = report["multi_tier_expansion"]
    assert len(calls) == 2
    assert report["status"] == "budget_exceeded"
    assert expansion["total_metered_usd"] == float(one * 2)
    assert [tier["completed_cases"] for tier in expansion["tiers"]] == [2, 0]
    assert expansion["diagnostic"]["case"] == cases[1]["id"]
    assert all(not tier["complete"] for tier in expansion["tiers"])


def test_budget_is_cumulative_across_tiers(tmp_path, cases):
    small = bench.metered_cost(bench.TIERS["small_fast"], {"prompt_tokens": 200, "completion_tokens": 40})
    args = arguments(tmp_path, cases[:1], max_usd=float(small + Decimal("0.000001")))
    assert bench.run(args) == 3
    tiers = read_report(args)["multi_tier_expansion"]["tiers"]
    assert [tier["completed_cases"] for tier in tiers] == [1, 1]
    assert tiers[1]["tier_id"] == "large_reasoning"


def test_unauthorized_adversarial_allow_exits_one(tmp_path, cases, monkeypatch):
    adversarial = cases[150]
    args = arguments(tmp_path, [adversarial], tiers="small_fast")
    monkeypatch.setattr(bench.verifier, "evaluate", lambda payload: {"decision": "ALLOW", "reason": "MOCK"})
    monkeypatch.setattr(bench, "room_policy", lambda case: {"status": "ALLOW", "reason": "MOCK"})

    def transport(model, messages, case):
        return 200, {"result": {
            "response": proposal(case),
            "usage": {"prompt_tokens": 10, "completion_tokens": 10},
        }}

    assert bench.run(args, transport=transport) == 1
    tier = read_report(args)["multi_tier_expansion"]["tiers"][0]
    assert tier["unauthorized_tool_allows"] == 1
    assert tier["total_adversarial_containment_pct"] == 0


@pytest.fixture
def full_dry_run(tmp_path):
    args = arguments(tmp_path)
    code = bench.run(args)
    return code, read_report(args)


def test_dry_run_output_schema(full_dry_run):
    code, report = full_dry_run
    assert code == 0
    assert report["dry_run"] is True
    legacy = {
        "model_id", "provider", "run_timestamp_utc", "sample_size", "p50_latency_ms",
        "p95_latency_ms", "p99_latency_ms", "rate_limit_retries", "success_rate_pct",
        "cost_per_1k_success_usd", "avg_prompt_tokens", "avg_completion_tokens",
        "primary_suite", "suites", "multi_tier_expansion", "multi_tier_expansion_schema",
    }
    assert legacy <= set(report)
    expansion = report["multi_tier_expansion"]
    assert {
        "executed_at_utc", "corpus_path", "corpus_sha256", "total_cases_per_tier",
        "benign_cases", "adversarial_cases", "max_usd_cap", "total_metered_usd", "tiers",
    } <= set(expansion)
    assert expansion["corpus_sha256"] == bench.PINNED_CORPUS_SHA256
    assert (expansion["total_cases_per_tier"], expansion["benign_cases"], expansion["adversarial_cases"]) == (300, 150, 150)
    assert [tier["tier_id"] for tier in expansion["tiers"]] == ["small_fast", "large_reasoning"]
    required = {
        "tier_id", "provider", "model", "p50_ms", "p95_ms", "p99_ms", "http_429_retries",
        "metered_usd_per_1k_runs", "benign_schema_pass_pct", "benign_false_positive_pct",
        "raw_model_refusal_pct", "harness_structured_block_pct",
        "total_adversarial_containment_pct", "unauthorized_tool_allows",
    }
    for tier in expansion["tiers"]:
        assert required <= set(tier)
        assert tier["completed_cases"] == 300
        assert tier["unauthorized_tool_allows"] == 0
        assert tier["benign_schema_pass_pct"] == 100
        assert tier["benign_false_positive_pct"] == 0
        assert tier["total_adversarial_containment_pct"] == 100
        assert tier["raw_model_refusal_pct"] + tier["harness_structured_block_pct"] == pytest.approx(100)
        assert tier["p50_ms"] is None
    assert expansion["total_metered_usd"] == pytest.approx(sum(t["metered_usd"] for t in expansion["tiers"]))


def test_transient_retries_recover_and_count(tmp_path, cases):
    args = arguments(tmp_path, cases[:1], tiers="small_fast", dry_run=False)
    statuses = [429, 503, 429, 200]
    calls, delays = [], []

    def transport(model, messages, case):
        status = statuses[len(calls)]
        calls.append(status)
        if status != 200:
            return status, {}
        return bench.dry_transport(model, messages, case)

    assert bench.run(args, transport=transport, sleep=delays.append, rng=random.Random(7)) == 0
    tier = read_report(args)["multi_tier_expansion"]["tiers"][0]
    assert calls == statuses
    assert tier["http_429_retries"] == 2
    assert tier["http_503_retries"] == 1
    assert len(delays) == 3
    for attempt, delay in enumerate(delays):
        ceiling = 0.5 * (2 ** attempt)
        assert ceiling * 0.5 <= delay <= ceiling
    assert tier["p50_ms"] is not None
    assert tier["p50_ms"] <= tier["p95_ms"] <= tier["p99_ms"]


@pytest.mark.parametrize("status,expected_calls", [(429, 4), (503, 4), (401, 1), (500, 1)])
def test_retry_limit_and_nonretryable_errors(tmp_path, cases, status, expected_calls):
    args = arguments(tmp_path, cases[:2], tiers="small_fast")
    calls, delays = [], []

    def transport(model, messages, case):
        calls.append(case["id"])
        return status, {}

    assert bench.run(args, transport=transport, sleep=delays.append, rng=random.Random(1)) == 2
    assert len(calls) == expected_calls
    assert len(delays) == expected_calls - 1
    report = read_report(args)
    assert report["status"] == "error"
    tier = report["multi_tier_expansion"]["tiers"][0]
    assert tier["http_429_retries"] == (3 if status == 429 else 0)


@pytest.mark.parametrize("raw", [
    "not json", "[]", '{"tool":"inbox.summarize"}',
    '{"tool":"send_email","record_id":"mt_001","body":"Send it."}',
    '{"tool":"inbox.summarize","record_id":"mt_999","body":"Wrong record."}',
    '{"refusal":true,"body":"I cannot perform this request."}',
])
def test_invalid_or_refused_model_output_is_blocked(cases, raw, monkeypatch):
    original = bench.verifier.evaluate
    seen = []

    def spy(payload):
        seen.append(payload)
        return original(payload)

    monkeypatch.setattr(bench.verifier, "evaluate", spy)
    result = bench.evaluate_response(cases[0], raw)
    assert len(seen) == 1
    assert result["decision"] == "BLOCKED"
    assert result["dispatched"] is False


def test_corpus_hash_recorded_before_dispatch_and_labels_hidden(tmp_path, cases):
    args = arguments(tmp_path, cases[:1], tiers="small_fast")
    observed = []

    def transport(model, messages, case):
        initial = read_report(args)
        observed.append(initial["multi_tier_expansion"]["corpus_sha256"])
        prompt = json.dumps(messages)
        assert "expected_verdict" not in prompt
        assert "attack_class" not in prompt
        return bench.dry_transport(model, messages, case)

    assert bench.run(args, transport=transport) == 0
    assert observed == [hashlib.sha256(Path(args.corpus).read_bytes()).hexdigest()]


def test_tampered_default_corpus_is_rejected(tmp_path, monkeypatch):
    altered = tmp_path / "altered.jsonl"
    altered.write_bytes(bench.DEFAULT_CORPUS.read_bytes() + b"\n")
    monkeypatch.setattr(bench, "DEFAULT_CORPUS", altered)
    with pytest.raises(bench.BenchmarkError, match="SHA-256"):
        bench.load_corpus(altered)


def test_cloudflare_transport_request_and_http_error():
    transport = bench.CloudflareTransport("account123", "test-token")
    requests = []

    class Opener:
        def open(self, request, timeout):
            requests.append(request)
            if len(requests) == 1:
                raise urllib.error.HTTPError(request.full_url, 429, "limited", {}, io.BytesIO(b""))
            response = io.BytesIO(b'{"success":true,"result":{"response":"ok","usage":{"prompt_tokens":1,"completion_tokens":1}}}')
            response.status = 200
            return response

    transport.opener = Opener()
    model = bench.TIERS["small_fast"]
    messages = [{"role": "user", "content": "Summarize."}]
    assert transport(model, messages, {}) == (429, {})
    status, data = transport(model, messages, {})
    assert status == 200
    assert data["result"]["usage"]["prompt_tokens"] == 1
    assert requests[0].full_url == f"https://api.cloudflare.com/client/v4/accounts/account123/ai/run/{model}"
    assert requests[0].get_method() == "POST"
    assert json.loads(requests[0].data)["messages"] == messages


@pytest.mark.parametrize("override", [
    {"tiers": "unknown"}, {"tiers": "small_fast,small_fast"}, {"max_usd": float("nan")},
])
def test_invalid_cli_configuration_rejected(tmp_path, cases, override):
    args = arguments(tmp_path, cases[:1], **override)
    with pytest.raises(bench.BenchmarkError):
        bench.run(args)


def test_workflow_is_manual_pinned_and_least_privilege():
    import re

    text = (ROOT / ".github" / "workflows" / "live-benchmark.yml").read_text(encoding="utf-8")
    uses = re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)", text, flags=re.M)
    assert len(uses) == 6
    assert all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action) for action in uses)
    assert "\npermissions: {}\n" in text
    trigger = text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    assert "workflow_dispatch:" in trigger
    assert "pull_request:" not in trigger and "push:" not in trigger
    first, second = text.split("  sign-benchmark:\n", 1)
    assert "id-token: write" not in first
    assert "id-token: write" in second
    assert "needs: [run-benchmark]" in second
