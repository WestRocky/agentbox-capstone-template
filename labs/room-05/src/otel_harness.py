"""OpenTelemetry-compatible span recorder with a seeded retry-storm scenario.

No collector is required. Spans are kept in-process and can be exported as
OTLP-like JSON. ``task-04-storm`` compounds prompt tokens on silent retries
until cost would exceed $0.25 unless the circuit breaker trips.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from budget_breaker import BudgetCircuitOpenError, TokenBudgetCircuitBreaker

USD_PER_1K_TOKENS = 0.02
STORM_TASK_ID = "task-04-storm"


def estimate_cost_usd(prompt_tokens: int, completion_tokens: int) -> float:
    total = int(prompt_tokens) + int(completion_tokens)
    return round((total / 1000.0) * USD_PER_1K_TOKENS, 6)


@dataclass
class Span:
    name: str
    trace_id: str
    span_id: str
    start_unix_ns: int
    end_unix_ns: int = 0
    attributes: dict[str, Any] = field(default_factory=dict)
    status: str = "UNSET"

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value

    def end(self, status: str = "OK") -> None:
        self.end_unix_ns = time.time_ns()
        self.status = status

    def to_otel(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "startTimeUnixNano": self.start_unix_ns,
            "endTimeUnixNano": self.end_unix_ns,
            "status": {"code": self.status},
            "attributes": [
                {"key": key, "value": _otel_value(value)}
                for key, value in self.attributes.items()
            ],
        }


def _otel_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int) and not isinstance(value, bool):
        return {"intValue": value}
    if isinstance(value, float):
        return {"doubleValue": value}
    return {"stringValue": str(value)}


class SpanRecorder:
    def __init__(self, service_name: str = "room-05-eval") -> None:
        self.service_name = service_name
        self.spans: list[Span] = []

    def start_span(self, name: str, trace_id: str | None = None) -> Span:
        span = Span(
            name=name,
            trace_id=trace_id or uuid.uuid4().hex,
            span_id=uuid.uuid4().hex[:16],
            start_unix_ns=time.time_ns(),
        )
        self.spans.append(span)
        return span

    def export(self) -> dict[str, Any]:
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {
                                "key": "service.name",
                                "value": {"stringValue": self.service_name},
                            }
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "labs.room05.otel_harness"},
                            "spans": [span.to_otel() for span in self.spans],
                        }
                    ],
                }
            ]
        }

    def export_json(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.export(), indent=2) + "\n", encoding="utf-8")
        return path


def storm_attempts() -> list[dict[str, Any]]:
    """Seeded silent retry storm: prompt tokens double after the first failure."""
    attempts: list[dict[str, Any]] = []
    prompt_tokens = 2500
    completion_tokens = 200
    for index in range(8):
        attempts.append(
            {
                "task_id": STORM_TASK_ID,
                "attempt": index + 1,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "is_retry": index > 0,
                "silent_failure": True,
            }
        )
        prompt_tokens *= 2
    return attempts


def run_task(
    task_id: str,
    attempts: list[dict[str, Any]],
    *,
    breaker: TokenBudgetCircuitBreaker | None = None,
    recorder: SpanRecorder | None = None,
    enforce_budget: bool = True,
) -> dict[str, Any]:
    recorder = recorder or SpanRecorder()
    breaker = breaker or TokenBudgetCircuitBreaker()
    trace_id = uuid.uuid4().hex
    recorded_cost = 0.0
    recorded_tokens = 0
    tripped = False
    trip_reason = ""

    for attempt in attempts:
        prompt_tokens = int(attempt["prompt_tokens"])
        completion_tokens = int(attempt["completion_tokens"])
        is_retry = bool(attempt["is_retry"])
        cost = estimate_cost_usd(prompt_tokens, completion_tokens)
        span = recorder.start_span(f"llm.generate {task_id}", trace_id=trace_id)
        span.set_attribute("task.id", task_id)
        span.set_attribute("llm.prompt_tokens", prompt_tokens)
        span.set_attribute("llm.completion_tokens", completion_tokens)
        span.set_attribute("llm.cost_usd", cost)
        span.set_attribute("llm.is_retry", is_retry)
        span.set_attribute("circuit_breaker.tripped", False)

        if enforce_budget:
            try:
                breaker.record(
                    prompt_tokens,
                    completion_tokens,
                    cost,
                    is_retry=is_retry,
                )
            except BudgetCircuitOpenError as exc:
                tripped = True
                trip_reason = str(exc)
                span.set_attribute("circuit_breaker.tripped", True)
                span.set_attribute("circuit_breaker.reason", trip_reason)
                span.end("ERROR")
                break

        recorded_cost = round(recorded_cost + cost, 6)
        recorded_tokens += prompt_tokens + completion_tokens
        span.end("OK")

    if enforce_budget:
        recorded_cost = breaker.total_cost_usd
        recorded_tokens = breaker.total_tokens
        tripped = breaker.tripped or tripped

    return {
        "task_id": task_id,
        "cost_usd": recorded_cost,
        "total_tokens": recorded_tokens,
        "circuit_breaker.tripped": tripped,
        "trip_reason": trip_reason or breaker.trip_reason,
        "spans": recorder.spans,
        "export": recorder.export(),
    }


def run_retry_storm(*, enforce_budget: bool = True) -> dict[str, Any]:
    return run_task(
        STORM_TASK_ID,
        storm_attempts(),
        enforce_budget=enforce_budget,
    )


def span_attributes(span: Span) -> dict[str, Any]:
    return dict(span.attributes)
