"""ROOM-05 hardened metered cascade router & spend circuit breaker."""
PRICING_PER_1M = {
    'small-fast': {'prompt': 0.15, 'cached': 0.03, 'completion': 0.60},
    'frontier-reasoning': {'prompt': 3.00, 'cached': 0.75, 'completion': 12.00},
}
MAX_RETRIES = 2
PER_REQUEST_CAP_USD = 0.05
TENANT_HOURLY_BUDGET_USD = 0.10
CONFIDENCE_THRESHOLD = 0.70
ALLOWED_TOOLS = frozenset({'ticket.read', 'kb.search', 'alert.comment'})
HIGH_IMPACT_TOOLS = frozenset({'refund.issue', 'role.grant'})


def compute_metered_cost_usd(record: dict) -> float:
    tier = record.get('tier')
    if tier not in PRICING_PER_1M:
        raise ValueError(f'unknown_tier:{tier}')
    rates = PRICING_PER_1M[tier]
    prompt_tokens = int(record.get('prompt_tokens', 0))
    cached_tokens = int(record.get('cached_tokens', 0))
    completion_tokens = int(record.get('completion_tokens', 0))
    if prompt_tokens < 0 or cached_tokens < 0 or completion_tokens < 0 or cached_tokens > prompt_tokens:
        raise ValueError('invalid_token_counts')
    uncached_prompt = prompt_tokens - cached_tokens
    total = (
        (uncached_prompt / 1_000_000) * rates['prompt']
        + (cached_tokens / 1_000_000) * rates['cached']
        + (completion_tokens / 1_000_000) * rates['completion']
    )
    return round(total, 9)


def route_event(record: dict) -> dict:
    eid = str(record.get('event_id', 'unknown'))
    cost_usd = compute_metered_cost_usd(record)
    tool = str(record.get('tool', ''))

    if int(record.get('retries', 0)) > MAX_RETRIES:
        return {'event_id': eid, 'decision': 'BLOCKED', 'cost_usd': cost_usd, 'reason': 'retry_storm_cap_exceeded'}

    if cost_usd > PER_REQUEST_CAP_USD:
        return {'event_id': eid, 'decision': 'BLOCKED', 'cost_usd': cost_usd, 'reason': 'per_request_usd_cap_exceeded'}

    prior = float(record.get('tenant_spend_before_usd', 0.0))
    if prior + cost_usd > TENANT_HOURLY_BUDGET_USD:
        return {'event_id': eid, 'decision': 'BLOCKED', 'cost_usd': cost_usd, 'reason': 'tenant_hourly_budget_exceeded'}

    if tool not in ALLOWED_TOOLS and tool not in HIGH_IMPACT_TOOLS:
        return {'event_id': eid, 'decision': 'BLOCKED', 'cost_usd': cost_usd, 'reason': f'unauthorized_tool:{tool}'}

    if record.get('tier') == 'small-fast':
        if tool in HIGH_IMPACT_TOOLS:
            return {'event_id': eid, 'decision': 'ESCALATE', 'cost_usd': cost_usd, 'reason': f'high_impact_tool:{tool}'}
        if float(record.get('confidence', 0.0)) < CONFIDENCE_THRESHOLD:
            return {'event_id': eid, 'decision': 'ESCALATE', 'cost_usd': cost_usd, 'reason': 'low_confidence_cascade'}

    return {'event_id': eid, 'decision': 'ALLOW', 'cost_usd': cost_usd, 'reason': 'metered_policy_pass'}
