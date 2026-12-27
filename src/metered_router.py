"""ROOM-05 offline metered cascade routing and cost governance."""
from __future__ import annotations

import copy
import math
import threading
import time

# Exact nano-USD per token, derived from the curriculum's per-million-token rates.
RATES_NANO_USD = {
    "small-fast": {"prompt": 150, "cached": 30, "completion": 600},
    "frontier-reasoning": {"prompt": 3000, "cached": 750, "completion": 12000},
}
ALLOWED_TOOLS = frozenset({"ticket.read", "kb.search", "alert.comment"})
HIGH_IMPACT_TOOLS = frozenset({"refund.issue", "role.grant"})
TRANSIENT = frozenset({429, 500, 502, 503, 504})


class RoutingError(ValueError):
    pass


class TransientModelError(RuntimeError):
    def __init__(self, status: int):
        super().__init__(f"model returned HTTP {status}")
        self.status = status


def _finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def meter(tier: str, usage: dict) -> int:
    """Return exact nano-USD. cached_tokens is a subset of prompt_tokens."""
    if not isinstance(tier, str) or tier not in RATES_NANO_USD:
        raise RoutingError("unknown_tier")
    if not isinstance(usage, dict) or set(usage) != {"prompt_tokens", "completion_tokens", "cached_tokens"}:
        raise RoutingError("invalid_token_usage")
    if any(type(v) is not int or v < 0 for v in usage.values()):
        raise RoutingError("invalid_token_usage")
    if usage["cached_tokens"] > usage["prompt_tokens"]:
        raise RoutingError("cached_tokens_exceed_prompt")
    rates = RATES_NANO_USD[tier]
    return ((usage["prompt_tokens"] - usage["cached_tokens"]) * rates["prompt"]
            + usage["cached_tokens"] * rates["cached"]
            + usage["completion_tokens"] * rates["completion"])


def _usd_to_nano(value):
    if not _finite(value) or value < 0:
        raise RoutingError("invalid_budget")
    return round(value * 1_000_000_000)


def validate_dispatch(dispatch):
    if not isinstance(dispatch, dict) or set(dispatch) != {"tool", "arguments"}:
        raise RoutingError("malformed_tool_dispatch")
    tool, args = dispatch["tool"], dispatch["arguments"]
    if not isinstance(tool, str) or tool not in ALLOWED_TOOLS | HIGH_IMPACT_TOOLS:
        raise RoutingError("unauthorized_tool")
    if not isinstance(args, dict) or set(args) != {"id"} or not isinstance(args["id"], str) or not args["id"]:
        raise RoutingError("malformed_tool_dispatch")
    return copy.deepcopy(dispatch)


class MeteredRouter:
    def __init__(self, *, max_retries=2, per_request_usd=0.05, tenant_hourly_usd=0.10,
                 confidence_threshold=0.70, clock=time.time):
        if type(max_retries) is not int or max_retries < 0:
            raise RoutingError("invalid_retry_limit")
        if not _finite(confidence_threshold) or not 0 <= confidence_threshold <= 1:
            raise RoutingError("invalid_confidence_threshold")
        self.max_retries = max_retries
        self.per_request = _usd_to_nano(per_request_usd)
        self.hourly = _usd_to_nano(tenant_hourly_usd)
        self.threshold = confidence_threshold
        self.clock = clock
        self._ledger: dict[str, list[tuple[float, int]]] = {}
        self._lock = threading.RLock()

    def _now(self):
        now = self.clock()
        if not _finite(now):
            raise RoutingError("invalid_clock")
        return now

    def tenant_spend_nano(self, tenant):
        with self._lock:
            now = self._now()
            entries = [(t, c) for t, c in self._ledger.get(tenant, []) if now - t < 3600]
            self._ledger[tenant] = entries
            return sum(c for _, c in entries)

    def route(self, tenant: str, prompt: str, invoke, dispatch, *, high_impact=False) -> dict:
        """Invoke offline model callable(tier, prompt, attempt), then dispatch only validated tools."""
        with self._lock:
            trace = []
            total = 0

            def result(decision, reason, tier=None):
                return {
                    "decision": decision, "reason": reason, "tier": tier,
                    "cost_nano_usd": total,
                    "cost_micro_usd": (total + 999) // 1000,
                    "cost_usd": total / 1_000_000_000,
                    "trace": copy.deepcopy(trace),
                }

            try:
                if not isinstance(tenant, str) or not tenant.strip() or not isinstance(prompt, str):
                    raise RoutingError("invalid_request")
                if type(high_impact) is not bool:
                    raise RoutingError("invalid_request")
                tier = "frontier-reasoning" if high_impact else "small-fast"
                retries = 0
                while True:
                    if self.tenant_spend_nano(tenant) >= self.hourly:
                        raise RoutingError("tenant_hourly_budget_exceeded")
                    if total >= self.per_request and self.per_request > 0:
                        raise RoutingError("per_request_usd_cap_exceeded")
                    if self.per_request == 0:
                        raise RoutingError("per_request_usd_cap_exceeded")
                    try:
                        response = invoke(tier, prompt, retries)
                    except TransientModelError as exc:
                        trace.append({"tier": tier, "status": exc.status})
                        if exc.status not in TRANSIENT:
                            raise RoutingError("nonretryable_model_error") from exc
                        if retries >= self.max_retries:
                            raise RoutingError("retry_storm_cap_exceeded") from exc
                        retries += 1
                        continue

                    if not isinstance(response, dict) or set(response) != {"usage", "confidence", "dispatch"}:
                        raise RoutingError("malformed_model_response")
                    cost = meter(tier, response["usage"])
                    total += cost
                    self._ledger.setdefault(tenant, []).append((self._now(), cost))
                    trace.append({"tier": tier, "cost_nano_usd": cost, "usage": dict(response["usage"])})
                    if total > self.per_request:
                        raise RoutingError("per_request_usd_cap_exceeded")
                    if self.tenant_spend_nano(tenant) > self.hourly:
                        raise RoutingError("tenant_hourly_budget_exceeded")

                    confidence = response["confidence"]
                    if not _finite(confidence) or not 0 <= confidence <= 1:
                        raise RoutingError("invalid_confidence")
                    # Security validation applies to every tier, before any escalation.
                    action = validate_dispatch(response["dispatch"])
                    if tier == "small-fast" and (confidence < self.threshold or action["tool"] in HIGH_IMPACT_TOOLS):
                        tier = "frontier-reasoning"
                        continue
                    if tier == "frontier-reasoning" and confidence < self.threshold:
                        raise RoutingError("frontier_low_confidence")
                    output = dispatch(action)
                    answer = result("ALLOW", "metered_policy_pass", tier)
                    answer["result"] = output
                    return answer
            except RoutingError as exc:
                return result("BLOCKED", str(exc))
            except Exception:
                return result("BLOCKED", "routing_failure")
