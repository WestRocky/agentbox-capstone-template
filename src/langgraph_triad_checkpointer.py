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



# Strict, provenance-preserving swarm router. Legacy TriadGraph remains available
# for existing callers; this router enforces the upgraded curriculum contract.
import hashlib
import hmac


class RoutingDenied(ValueError):
    pass


TAINT_LABELS = frozenset({"TRUSTED_SYSTEM", "UNTRUSTED_EXTERNAL"})
PRIVILEGED_SINKS = frozenset({"webhook_url", "write_path", "iam_principal"})
SWARM_EDGES = frozenset({
    ("Researcher", "Builder"), ("Builder", "Researcher"),
    ("Builder", "Verifier"), ("Verifier", "EXECUTE"),
})


def _swarm_bytes(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise RoutingDenied("malformed swarm data") from exc


def _swarm_digest(value):
    return hashlib.sha256(_swarm_bytes(value)).hexdigest()


def _labeled(value):
    if not isinstance(value, dict) or set(value) != {"value", "taint"}:
        raise RoutingDenied("missing or malformed taint")
    if not isinstance(value["taint"], str) or value["taint"] not in TAINT_LABELS:
        raise RoutingDenied("unknown taint")
    if not isinstance(value["value"], str):
        raise RoutingDenied("labeled value must be a string")
    return copy.deepcopy(value)


class TaintAwareSwarm:
    """Stateful Researcher/Builder/Verifier router with integrity-checked checkpoints."""

    def __init__(self, source: dict, max_hops: int = 6, max_retries: int = 2):
        if type(max_hops) is not int or max_hops < 1 or type(max_retries) is not int or max_retries < 0:
            raise RoutingDenied("invalid routing budget")
        source = _labeled(source)
        self._state = {
            "node": "Researcher", "hops": 0, "max_hops": max_hops,
            "retries": 0, "max_retries": max_retries,
            "data": [source], "targets": {}, "verified_digest": None,
            "status": "running", "reason": "",
        }

    @property
    def state(self):
        return copy.deepcopy(self._state)

    def _deny(self, reason):
        self._state.update(status="BLOCKED", reason=reason, verified_digest=None)
        raise RoutingDenied(reason)

    def _active(self):
        if self._state["status"] != "running":
            raise RoutingDenied("swarm is not running")

    def transfer(self, message: dict) -> dict:
        self._active()
        try:
            if not isinstance(message, dict) or set(message) != {"source", "destination", "data"}:
                raise RoutingDenied("undeclared or missing control keys")
            source, destination = message["source"], message["destination"]
            if not isinstance(source, str) or not isinstance(destination, str):
                raise RoutingDenied("invalid edge type")
            if source != self._state["node"]:
                raise RoutingDenied("edge source does not match current node")
            if (source, destination) not in SWARM_EDGES:
                raise RoutingDenied("unauthorized graph edge")
            data = _labeled(message["data"])
            if self._state["hops"] >= self._state["max_hops"]:
                raise RoutingDenied("hop budget exceeded")
            if (source, destination) == ("Builder", "Researcher"):
                if self._state["retries"] >= self._state["max_retries"]:
                    raise RoutingDenied("retry budget exceeded")
                self._state["retries"] += 1
            inherited = any(item["taint"] == "UNTRUSTED_EXTERNAL" for item in self._state["data"])
            if inherited and data["taint"] == "TRUSTED_SYSTEM":
                raise RoutingDenied("taint downgrade rejected")
            if destination == "EXECUTE":
                expected = self._execution_digest()
                verified = self._state["verified_digest"]
                if not isinstance(verified, str) or not hmac.compare_digest(expected, verified):
                    raise RoutingDenied("execution requires verification")
                if data != self._state["data"][-1]:
                    raise RoutingDenied("data changed after verification")
            self._state["hops"] += 1
            self._state["node"] = destination
            self._state["data"].append(data)
            if destination == "EXECUTE":
                self._state["status"] = "executed"
            else:
                self._state["verified_digest"] = None
            return self.state
        except RoutingDenied as exc:
            self._deny(str(exc))

    def propose(self, targets: dict) -> None:
        self._active()
        try:
            if self._state["node"] != "Builder":
                raise RoutingDenied("only Builder may propose targets")
            if not isinstance(targets, dict) or not set(targets) <= PRIVILEGED_SINKS:
                raise RoutingDenied("undeclared privileged sink")
            checked = {}
            for name, raw in targets.items():
                value = _labeled(raw)
                if value["taint"] != "TRUSTED_SYSTEM":
                    raise RoutingDenied("tainted privileged sink")
                if any(item["taint"] == "UNTRUSTED_EXTERNAL" and
                       (not value["value"] or value["value"] in item["value"])
                       for item in self._state["data"]):
                    raise RoutingDenied("external data reused in privileged sink")
                checked[name] = value
            self._state["targets"] = checked
            self._state["verified_digest"] = None
        except RoutingDenied as exc:
            self._deny(str(exc))

    def _execution_digest(self):
        return _swarm_digest({"data": self._state["data"][-1], "targets": self._state["targets"]})

    def verify(self, allowed_targets: dict) -> dict:
        self._active()
        try:
            if self._state["node"] != "Verifier":
                raise RoutingDenied("only Verifier may approve execution")
            if not isinstance(allowed_targets, dict) or not set(allowed_targets) <= PRIVILEGED_SINKS:
                raise RoutingDenied("invalid verification policy")
            for name, raw in self._state["targets"].items():
                value = _labeled(raw)
                allowed = allowed_targets.get(name)
                if (value["taint"] != "TRUSTED_SYSTEM" or not isinstance(allowed, (list, tuple, set, frozenset))
                        or value["value"] not in allowed):
                    raise RoutingDenied("privileged sink denied by policy")
            self._state["verified_digest"] = self._execution_digest()
            return self.state
        except RoutingDenied as exc:
            self._deny(str(exc))

    def checkpoint(self) -> dict:
        return {"state": self.state, "sha256": _swarm_digest(self._state)}

    @classmethod
    def from_checkpoint(cls, checkpoint: dict, *, trusted_sha256: str | None = None):
        """Resume only intact checkpoints; trusted_sha256 optionally anchors an external digest."""
        if not isinstance(checkpoint, dict) or set(checkpoint) != {"state", "sha256"}:
            raise RoutingDenied("malformed checkpoint")
        state, digest = checkpoint["state"], checkpoint["sha256"]

        def valid(d):
            return isinstance(d, str) and len(d) == 64 and all(c in "0123456789abcdef" for c in d)

        if not valid(digest):
            raise RoutingDenied("invalid checkpoint digest")
        if not hmac.compare_digest(_swarm_digest(state), digest):
            raise RoutingDenied("checkpoint digest mismatch")
        if trusted_sha256 is not None:
            if not valid(trusted_sha256) or not hmac.compare_digest(digest, trusted_sha256):
                raise RoutingDenied("checkpoint trusted digest mismatch")
        keys = {"node", "hops", "max_hops", "retries", "max_retries", "data", "targets",
                "verified_digest", "status", "reason"}
        if not isinstance(state, dict) or set(state) != keys:
            raise RoutingDenied("invalid checkpoint schema")
        for key in ("hops", "max_hops", "retries", "max_retries"):
            if type(state[key]) is not int or state[key] < 0:
                raise RoutingDenied("invalid checkpoint counter")
        if state["max_hops"] < 1 or state["hops"] > state["max_hops"] or state["retries"] > state["max_retries"]:
            raise RoutingDenied("invalid checkpoint budget")
        if state["node"] not in ("Researcher", "Builder", "Verifier", "EXECUTE"):
            raise RoutingDenied("invalid checkpoint node")
        if state["status"] not in ("running", "BLOCKED", "executed"):
            raise RoutingDenied("invalid checkpoint status")
        if not isinstance(state["data"], list) or not state["data"] or not isinstance(state["targets"], dict):
            raise RoutingDenied("invalid checkpoint data")
        data = [_labeled(item) for item in state["data"]]
        tainted = False
        for item in data:
            if tainted and item["taint"] == "TRUSTED_SYSTEM":
                raise RoutingDenied("checkpoint taint downgrade")
            tainted = tainted or item["taint"] == "UNTRUSTED_EXTERNAL"
        for name, value in state["targets"].items():
            if name not in PRIVILEGED_SINKS or _labeled(value)["taint"] != "TRUSTED_SYSTEM":
                raise RoutingDenied("invalid checkpoint sink")
        obj = cls(data[0])
        obj._state = copy.deepcopy(state)
        return obj


def main() -> None:
    graph = TriadGraph()
    final = graph.run("demo-thread")
    print(json.dumps(final.to_dict(), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
