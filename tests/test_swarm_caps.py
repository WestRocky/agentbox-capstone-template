"""Swarm budget caps, checkpoint persistence, and resumable replay."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.langgraph_triad_checkpointer import (  # noqa: E402
    TriadCheckpointer,
    TriadGraph,
    TriadState,
)


def test_swarm_caps_happy_path_persists_and_replays_checkpoint() -> None:
    graph = TriadGraph()
    final = graph.run("thread-happy", task="inbox triage")
    assert final.status == "completed"
    assert [entry["role"] for entry in final.transcript] == ["researcher", "builder", "verifier"]
    assert final.step == 3
    assert graph.checkpointer.steps("thread-happy") == [0, 1, 2, 3]

    replayed = graph.checkpointer.load("thread-happy", 2)
    assert replayed.next_role == "verifier"
    assert replayed.status == "running"
    resumed = graph.resume("thread-happy", 2, task="inbox triage")
    assert resumed.status == "completed"
    assert resumed.transcript[-1]["role"] == "verifier"

    restored = TriadCheckpointer.from_json(graph.checkpointer.export_json())
    assert restored.load("thread-happy").status == "completed"
    assert restored.load("thread-happy", 1).next_role == "builder"


def test_swarm_caps_fail_closed_on_max_steps_breach() -> None:
    graph = TriadGraph(max_steps=2, max_tokens=1000)
    final = graph.run("thread-steps")
    assert final.status == "failed_closed"
    assert final.reason == "MAX_STEPS exceeded"
    assert final.step == 2
    saved = graph.checkpointer.load("thread-steps")
    assert saved.status == "failed_closed"
    assert saved.reason == "MAX_STEPS exceeded"


def test_swarm_caps_fail_closed_on_max_tokens_breach() -> None:
    graph = TriadGraph(max_steps=10, max_tokens=40)
    final = graph.run("thread-tokens")
    assert final.status == "failed_closed"
    assert final.reason == "MAX_TOKENS exceeded"
    assert final.tokens_used <= 40
    saved = graph.checkpointer.load("thread-tokens")
    assert saved.status == "failed_closed"
    assert saved.reason == "MAX_TOKENS exceeded"


def test_swarm_caps_checkpoint_is_immutable_and_resumable() -> None:
    graph = TriadGraph()
    graph.start("thread-resume")
    mid = graph.step(graph.checkpointer.load("thread-resume", 0), task="resume task")
    assert mid.step == 1
    snapshot = graph.checkpointer.load("thread-resume", 1)
    snapshot.status = "tampered"
    snapshot.transcript.append({"step": 99, "role": "attacker"})
    again = graph.checkpointer.load("thread-resume", 1)
    assert again.status == "running"
    assert all(entry.get("role") != "attacker" for entry in again.transcript)

    resumed = graph.resume("thread-resume", 1, task="resume task")
    assert resumed.status == "completed"
    assert [entry["role"] for entry in resumed.transcript] == ["researcher", "builder", "verifier"]
    original = graph.checkpointer.load("thread-resume", 1)
    assert original.step == 1
    assert original.status == "running"
    assert isinstance(original, TriadState)
