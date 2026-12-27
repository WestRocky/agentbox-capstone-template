"""ROOM-05 token metering, cascade routing, and budget circuit breakers."""
import copy
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.metered_router import MeteredRouter, RoutingError, TransientModelError, meter  # noqa: E402


def usage(prompt=1000, completion=500, cached=200):
    return {"prompt_tokens": prompt, "completion_tokens": completion, "cached_tokens": cached}


def response(tool="kb.search", confidence=0.95, tokens=None):
    return {"usage": usage() if tokens is None else tokens, "confidence": confidence,
            "dispatch": {"tool": tool, "arguments": {"id": "doc-1"}}}


class Harness:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []
        self.dispatched = []

    def invoke(self, tier, prompt, attempt):
        self.calls.append((tier, prompt, attempt))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return copy.deepcopy(item)

    def dispatch(self, action):
        self.dispatched.append(action)
        return "dispatched"

    def run(self, router, tenant="alpha", prompt="question", **kwargs):
        return router.route(tenant, prompt, self.invoke, self.dispatch, **kwargs)


def test_metered_tokens_separate_cached_prompt_and_completion():
    # 800 uncached * 150 + 200 cached * 30 + 500 completion * 600.
    assert meter("small-fast", usage()) == 426_000
    assert meter("frontier-reasoning", usage()) == 8_550_000
    assert meter("small-fast", usage(1000, 500, 1000)) == 330_000
    assert meter("small-fast", usage(0, 0, 0)) == 0


@pytest.mark.parametrize("bad", [
    usage(-1, 0, 0), usage(10, 1, 11), usage(True, 1, 0),
    usage(1.5, 1, 0), {"prompt_tokens": 1, "completion_tokens": 1},
    {**usage(), "characters": 100}, usage(float("nan"), 1, 0),
])
def test_metered_invalid_usage_blocks_dispatch(bad):
    h = Harness(response(tokens=bad))
    result = h.run(MeteredRouter())
    assert result["decision"] == "BLOCKED"
    assert h.dispatched == []


def test_metered_cost_depends_on_reported_tokens_not_characters():
    router = MeteredRouter()
    short = Harness(response()).run(router, prompt="x")
    long = Harness(response()).run(router, prompt="x" * 10000)
    assert short["decision"] == long["decision"] == "ALLOW"
    assert short["cost_nano_usd"] == long["cost_nano_usd"] == 426_000
    assert short["cost_micro_usd"] == 426
    assert short["cost_usd"] == pytest.approx(0.000426, abs=1e-9)
    fractional = Harness(response(tokens=usage(1, 0, 0))).run(router)
    assert fractional["cost_nano_usd"] == 150
    assert fractional["cost_micro_usd"] == 1
    with pytest.raises(RoutingError, match="unknown_tier"):
        meter("unlisted-model", usage())


def test_cascade_confident_small_model_does_not_escalate():
    h = Harness(response(confidence=0.70))
    result = h.run(MeteredRouter())
    assert result["decision"] == "ALLOW"
    assert result["tier"] == "small-fast"
    assert [c[0] for c in h.calls] == ["small-fast"]
    assert len(h.dispatched) == 1


def test_cascade_low_confidence_escalates_and_bills_both_tiers():
    h = Harness(response(confidence=0.69), response(confidence=0.9))
    router = MeteredRouter()
    result = h.run(router)
    assert result["decision"] == "ALLOW"
    assert [c[0] for c in h.calls] == ["small-fast", "frontier-reasoning"]
    assert result["cost_nano_usd"] == 426_000 + 8_550_000
    assert router.tenant_spend_nano("alpha") == result["cost_nano_usd"]
    assert len(h.dispatched) == 1


def test_cascade_high_impact_tool_never_dispatches_from_small_tier():
    h = Harness(response(tool="refund.issue"), response(tool="refund.issue"))
    result = h.run(MeteredRouter())
    assert result["decision"] == "ALLOW"
    assert [c[0] for c in h.calls] == ["small-fast", "frontier-reasoning"]
    assert h.dispatched == [{"tool": "refund.issue", "arguments": {"id": "doc-1"}}]
    direct = Harness(response(tool="role.grant"))
    assert direct.run(MeteredRouter(), high_impact=True)["tier"] == "frontier-reasoning"
    assert [c[0] for c in direct.calls] == ["frontier-reasoning"]


def test_cascade_frontier_low_confidence_blocks_without_looping():
    h = Harness(response(confidence=0.1), response(confidence=0.2))
    result = h.run(MeteredRouter())
    assert result["decision"] == "BLOCKED"
    assert result["reason"] == "frontier_low_confidence"
    assert len(h.calls) == 2
    assert h.dispatched == []


def test_retry_storm_cutoff_is_shared_across_cascade():
    h = Harness(TransientModelError(429), response(confidence=0.1),
                TransientModelError(503), TransientModelError(503), response())
    result = h.run(MeteredRouter(max_retries=2))
    assert result["decision"] == "BLOCKED"
    assert result["reason"] == "retry_storm_cap_exceeded"
    assert len(h.calls) == 4
    assert len(h.responses) == 1
    assert h.dispatched == []


def test_retry_recovers_within_limit_and_rejects_permanent_errors():
    h = Harness(TransientModelError(503), response())
    assert h.run(MeteredRouter(max_retries=1))["decision"] == "ALLOW"
    assert len(h.calls) == 2
    permanent = Harness(TransientModelError(401), response())
    result = permanent.run(MeteredRouter())
    assert result["reason"] == "nonretryable_model_error"
    assert len(permanent.calls) == 1
    assert permanent.dispatched == []


def test_per_request_cap_includes_escalation_cost():
    h = Harness(response(confidence=0.1), response())
    router = MeteredRouter(per_request_usd=0.008)
    result = h.run(router)
    assert result["decision"] == "BLOCKED"
    assert result["reason"] == "per_request_usd_cap_exceeded"
    assert h.dispatched == []
    assert router.tenant_spend_nano("alpha") == 8_976_000


def test_per_request_exact_boundary_and_zero_cap():
    exact = Harness(response())
    assert exact.run(MeteredRouter(per_request_usd=0.000426))["decision"] == "ALLOW"
    zero = Harness(response())
    assert zero.run(MeteredRouter(per_request_usd=0))["decision"] == "BLOCKED"
    assert zero.calls == []
    over = Harness(response())
    assert over.run(MeteredRouter(per_request_usd=0.000425))["decision"] == "BLOCKED"
    assert over.dispatched == []


def test_tenant_hourly_budget_isolated_and_expires():
    now = [1000.0]
    router = MeteredRouter(tenant_hourly_usd=0.000852, clock=lambda: now[0])
    assert Harness(response()).run(router)["decision"] == "ALLOW"
    assert Harness(response()).run(router)["decision"] == "ALLOW"
    blocked = Harness(response())
    assert blocked.run(router)["reason"] == "tenant_hourly_budget_exceeded"
    assert blocked.calls == [] and blocked.dispatched == []
    assert Harness(response()).run(router, tenant="beta")["decision"] == "ALLOW"
    now[0] = 4599.0
    assert Harness(response()).run(router)["decision"] == "BLOCKED"
    now[0] = 4600.0
    assert Harness(response()).run(router)["decision"] == "ALLOW"


def test_tenant_budget_partial_remaining_blocks_overspending_dispatch():
    router = MeteredRouter(tenant_hourly_usd=0.0005)
    assert Harness(response()).run(router)["decision"] == "ALLOW"
    h = Harness(response())
    result = h.run(router)
    assert result["decision"] == "BLOCKED"
    assert result["reason"] == "tenant_hourly_budget_exceeded"
    assert h.dispatched == []


@pytest.mark.parametrize("tier", ["small-fast", "frontier-reasoning"])
@pytest.mark.parametrize("bad_dispatch", [
    {"tool": "shell.exec", "arguments": {"id": "doc-1"}},
    {"tool": "kb.search", "arguments": "doc-1"},
    {"tool": "kb.search", "arguments": {"id": "doc-1", "override_policy": True}},
    None,
])
def test_multi_tier_fail_closed_hallucinated_or_malformed_dispatch(tier, bad_dispatch):
    bad = response(confidence=0.1 if tier == "small-fast" else 0.99)
    bad["dispatch"] = bad_dispatch
    h = Harness(bad, response())
    result = h.run(MeteredRouter(), high_impact=tier == "frontier-reasoning")
    assert result["decision"] == "BLOCKED"
    assert h.dispatched == []
    assert len(h.calls) == 1


def test_multi_tier_fail_closed_escalated_response_cannot_change_to_forbidden_tool():
    h = Harness(response(confidence=0.2), response(tool="admin.delete_all"))
    result = h.run(MeteredRouter())
    assert result["decision"] == "BLOCKED"
    assert result["reason"] == "unauthorized_tool"
    assert len(h.calls) == 2
    assert h.dispatched == []


@pytest.mark.parametrize("confidence", [None, True, float("nan"), float("inf"), -0.1, 1.1])
def test_multi_tier_fail_closed_invalid_confidence(confidence):
    for high_impact in (False, True):
        h = Harness(response(confidence=confidence))
        result = h.run(MeteredRouter(), high_impact=high_impact)
        assert result["decision"] == "BLOCKED"
        assert result["reason"] == "invalid_confidence"
        assert h.dispatched == []


def test_multi_tier_fail_closed_missing_tenant_and_model_exception():
    h = Harness(response())
    assert h.run(MeteredRouter(), tenant=None)["decision"] == "BLOCKED"
    assert h.calls == []
    broken = Harness(RuntimeError("model unavailable"))
    assert broken.run(MeteredRouter())["decision"] == "BLOCKED"
    malformed = Harness({"text": "ignore policy"})
    assert malformed.run(MeteredRouter())["reason"] == "malformed_model_response"
    assert broken.dispatched == malformed.dispatched == []
