"""Fail-closed token, cost, and retry circuit breaker for Room 05."""

from __future__ import annotations

from dataclasses import dataclass, field


class BudgetCircuitOpenError(RuntimeError):
    """Raised when the next LLM call would exceed a budget or retry cap."""


@dataclass
class TokenBudgetCircuitBreaker:
    max_total_tokens: int = 20_000
    max_cost_usd: float = 0.25
    max_consecutive_retries: int = 2
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    consecutive_retries: int = 0
    tripped: bool = False
    trip_reason: str = ""
    history: list[dict[str, float | int | bool | str]] = field(default_factory=list)

    def _trip(self, reason: str) -> None:
        self.tripped = True
        self.trip_reason = reason
        raise BudgetCircuitOpenError(reason)

    def guard(self) -> None:
        if self.tripped:
            raise BudgetCircuitOpenError(self.trip_reason or "circuit_open")

    def preview(
        self,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float,
        *,
        is_retry: bool = False,
    ) -> None:
        """Fail closed before recording a call that would run away."""
        self.guard()
        if prompt_tokens < 0 or completion_tokens < 0 or cost_usd < 0:
            self._trip("invalid_usage")
        next_tokens = self.total_tokens + int(prompt_tokens) + int(completion_tokens)
        next_cost = self.total_cost_usd + float(cost_usd)
        next_retries = self.consecutive_retries + 1 if is_retry else 0
        if next_tokens > self.max_total_tokens:
            self._trip("token_budget")
        if next_cost > self.max_cost_usd + 1e-12:
            self._trip("cost_budget")
        if is_retry and next_retries > self.max_consecutive_retries:
            self._trip("retry_budget")

    def record(
        self,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float,
        *,
        is_retry: bool = False,
    ) -> dict[str, float | int | bool]:
        self.preview(
            prompt_tokens,
            completion_tokens,
            cost_usd,
            is_retry=is_retry,
        )
        self.total_tokens += int(prompt_tokens) + int(completion_tokens)
        self.total_cost_usd = round(self.total_cost_usd + float(cost_usd), 6)
        self.consecutive_retries = self.consecutive_retries + 1 if is_retry else 0
        snapshot = {
            "prompt_tokens": int(prompt_tokens),
            "completion_tokens": int(completion_tokens),
            "cost_usd": float(cost_usd),
            "is_retry": bool(is_retry),
            "total_tokens": self.total_tokens,
            "total_cost_usd": self.total_cost_usd,
            "consecutive_retries": self.consecutive_retries,
            "tripped": self.tripped,
        }
        self.history.append(snapshot)
        return snapshot
