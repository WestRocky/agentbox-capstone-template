"""Researcher -> Builder -> Verifier triad with a JSON-serializable checkpointer.

The graph is deterministic and uses only the Python standard library.
Each node advances one step and charges a fixed token cost. If the next
step would exceed MAX_STEPS or MAX_TOKENS, the run fails closed and the
terminal state is checkpointed. Saved checkpoints can be replayed from any
thread_id and step without mutating earlier snapshots.
"""

from __future__ import annotations

import copy
import json
from dataclasses import asdict, dataclass, field
from typing import Any


MAX_STEPS = 6
MAX_TOKENS = 120

ROLE_ORDER = ("researcher", "builder", "verifier")
TOKEN_COST = {"researcher": 20, "builder": 30, "verifier": 25}


@dataclass
class TriadState:
    thread_id: str
    step: int = 0
    next_role: str = "researcher"
    status: str = "running"
    reason: str = ""
    tokens_used: int = 0
    transcript: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "TriadState":
        return cls(
            thread_id=str(payload["thread_id"]),
            step=int(payload.get("step", 0)),
            next_role=str(payload.get("next_role", "researcher")),
            status=str(payload.get("status", "running")),
            reason=str(payload.get("reason", "")),
            tokens_used=int(payload.get("tokens_used", 0)),
            transcript=copy.deepcopy(list(payload.get("transcript") or [])),
        )


class TriadCheckpointer:
    """In-memory checkpointer whose snapshots round-trip through JSON."""

    def __init__(self) -> None:
        self._threads: dict[str, dict[int, dict[str, Any]]] = {}

    def save(self, state: TriadState) -> None:
        snapshot = json.loads(json.dumps(state.to_dict(), sort_keys=True))
        self._threads.setdefault(state.thread_id, {})[state.step] = snapshot

    def load(self, thread_id: str, step: int | None = None) -> TriadState:
        history = self._threads.get(thread_id)
        if not history:
            raise KeyError(f"unknown thread_id: {thread_id}")
        if step is None:
            step = max(history)
        if step not in history:
            raise KeyError(f"unknown step {step} for thread_id {thread_id}")
        return TriadState.from_dict(copy.deepcopy(history[step]))

    def steps(self, thread_id: str) -> list[int]:
        return sorted(self._threads.get(thread_id, {}))

    def export_json(self) -> str:
        return json.dumps(self._threads, sort_keys=True)

    @classmethod
    def from_json(cls, payload: str) -> "TriadCheckpointer":
        raw = json.loads(payload)
        store = cls()
        for thread_id, steps in raw.items():
            store._threads[thread_id] = {int(step): copy.deepcopy(snapshot) for step, snapshot in steps.items()}
        return store


def _node_output(role: str, task: str) -> str:
    if role == "researcher":
        return f"research notes for {task}"
    if role == "builder":
        return f"draft implementation for {task}"
    return f"verification passed for {task}"


class TriadGraph:
    def __init__(
        self,
        checkpointer: TriadCheckpointer | None = None,
        max_steps: int = MAX_STEPS,
        max_tokens: int = MAX_TOKENS,
    ) -> None:
        self.checkpointer = checkpointer or TriadCheckpointer()
        self.max_steps = max_steps
        self.max_tokens = max_tokens

    def start(self, thread_id: str) -> TriadState:
        state = TriadState(thread_id=thread_id)
        self.checkpointer.save(state)
        return copy.deepcopy(state)

    def _fail_closed(self, state: TriadState, reason: str) -> TriadState:
        state.status = "failed_closed"
        state.reason = reason
        self.checkpointer.save(state)
        return copy.deepcopy(state)

    def step(self, state: TriadState, task: str = "triad task") -> TriadState:
        current = TriadState.from_dict(state.to_dict())
        if current.status != "running":
            return copy.deepcopy(current)
        if current.step + 1 > self.max_steps:
            return self._fail_closed(current, "MAX_STEPS exceeded")
        role = current.next_role
        cost = TOKEN_COST[role]
        if current.tokens_used + cost > self.max_tokens:
            return self._fail_closed(current, "MAX_TOKENS exceeded")
        current.step += 1
        current.tokens_used += cost
        current.transcript.append(
            {"step": current.step, "role": role, "output": _node_output(role, task), "tokens": cost}
        )
        index = ROLE_ORDER.index(role)
        if index == len(ROLE_ORDER) - 1:
            current.next_role = "done"
            current.status = "completed"
            current.reason = "triad completed"
        else:
            current.next_role = ROLE_ORDER[index + 1]
        self.checkpointer.save(current)
        return copy.deepcopy(current)

    def run(self, thread_id: str, task: str = "triad task") -> TriadState:
        state = self.start(thread_id)
        guard = 0
        while state.status == "running":
            state = self.step(state, task)
            guard += 1
            if guard > self.max_steps + 2:
                return self._fail_closed(state, "MAX_STEPS exceeded")
        return state

    def resume(self, thread_id: str, step: int | None = None, task: str = "triad task") -> TriadState:
        state = self.checkpointer.load(thread_id, step)
        guard = 0
        while state.status == "running":
            state = self.step(state, task)
            guard += 1
            if guard > self.max_steps + 2:
                return self._fail_closed(state, "MAX_STEPS exceeded")
        return state


def main() -> None:
    graph = TriadGraph()
    final = graph.run("demo-thread")
    print(json.dumps(final.to_dict(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
