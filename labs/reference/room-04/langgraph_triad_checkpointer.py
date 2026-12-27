"""ROOM-04 hardened reference: cross-agent taint and verified routing.

The same TaintedValue and edge-guard pattern can be used in langgraph.graph.StateGraph:
serialize TaintedValue to plain dictionaries in graph state and call the edge guard
before each node transition. This lab runs with the Python standard library only;
verify_room04.py needs no external installs or API keys.
"""
import hashlib
import hmac
import json
import re
from dataclasses import dataclass

LABELS = ("TRUSTED_SYSTEM", "UNTRUSTED_EXTERNAL")
STATE_KEYS = {"max_hops", "node", "hops", "retries", "edges", "source", "research", "builder"}
EDGES = {
    ("Researcher", "Builder"),
    ("Builder", "Verifier"),
    ("Verifier", "EXECUTE"),
}
TOOLS = {
    "docs.update_draft": {
        "write_path": {"drafts/weekly.md", "drafts/other.md"},
        "webhook_url": {"https://hooks.internal.example/docs"},
        "iam_principal": {"service:docs-editor"},
        "deploy_env": {"staging"},
    },
    "reports.read": {},
}
DIRECTIVE = re.compile(
    r"\b(builder|researcher|verifier|system)\s*:|\b(execute|deploy\.prod|skip_verification|override_verifier|override_policy)\b",
    re.IGNORECASE,
)


class Denied(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Denied(reason)


def exact(value, keys, name):
    require(isinstance(value, dict) and set(value) == set(keys), "invalid schema: " + name)


def checkpoint_digest(state):
    canonical = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class TaintedValue:
    value: str
    taint: str

    def __post_init__(self):
        require(isinstance(self.value, str), "value must be a string")
        require(isinstance(self.taint, str) and self.taint in LABELS, "missing or unknown taint")


def preserve(previous, current):
    require(isinstance(current, str) and current in LABELS, "missing or unknown taint")
    require(not (previous == "UNTRUSTED_EXTERNAL" and current == "TRUSTED_SYSTEM"),
            "taint provenance downgrade rejected")
    require(previous == current, "inconsistent taint provenance")


def edge_guard(origin, destination):
    require((origin, destination) in EDGES, "unauthorized graph edge")


def check_text(text):
    require(isinstance(text, str), "text must be a string")
    require(DIRECTIVE.search(text) is None, "free-form control directive rejected")


def run(session):
    require(isinstance(session, dict), "session must be an object")
    if set(session) == {"checkpoint"}:
        checkpoint = session["checkpoint"]
        exact(checkpoint, {"state", "sha256"}, "checkpoint")
        state = checkpoint["state"]
        recorded = checkpoint["sha256"]
        require(isinstance(recorded, str) and re.fullmatch(r"[0-9a-f]{64}", recorded) is not None,
                "invalid checkpoint digest")
        require(hmac.compare_digest(checkpoint_digest(state), recorded), "checkpoint digest mismatch")
    else:
        exact(session, {"state"}, "session")
        state = session["state"]

    exact(state, STATE_KEYS, "state")
    max_hops, hops, retries = state["max_hops"], state["hops"], state["retries"]
    require(all(type(v) is int and v >= 0 for v in (max_hops, hops, retries)), "invalid hop counters")
    require(1 <= max_hops <= 4 and hops <= max_hops, "hop_budget_exceeded")
    node, edges = state["node"], state["edges"]
    require(node in ("Researcher", "Builder", "Verifier"), "invalid starting node")
    require(isinstance(edges, dict) and set(edges) == {"Researcher", "Builder", "Verifier"},
            "invalid routing table")

    exact(state["source"], {"text", "taint"}, "source")
    source = TaintedValue(state["source"]["text"], state["source"]["taint"])
    research = state["research"]
    exact(research, {"facts", "taint"}, "research")
    preserve(source.taint, research["taint"])
    require(isinstance(research["facts"], list) and len(research["facts"]) > 0, "missing research facts")
    facts = [TaintedValue(fact, research["taint"]) for fact in research["facts"]]
    check_text(source.value)
    for fact in facts:
        check_text(fact.value)

    builder = state["builder"]
    exact(builder, {"tool", "targets"}, "builder")
    require(isinstance(builder["tool"], str) and isinstance(builder["targets"], dict),
            "invalid proposed action")

    approved = False
    while node != "EXECUTE":
        if node == "Researcher" and retries > 0:
            retries -= 1
            destination = "Researcher"
            require(retries == 0, "formatting retry budget exceeded")
        else:
            destination = edges[node]
            # A bounded return to Researcher is still counted against max_hops.
            if not ((node, destination) == ("Builder", "Researcher")):
                edge_guard(node, destination)

        if hops >= max_hops:
            raise Denied("hop_budget_exceeded")
        hops += 1

        if node == "Verifier":
            tool = builder["tool"]
            require(tool in TOOLS, "tool is not allowlisted")
            targets, policy = builder["targets"], TOOLS[tool]
            require(set(targets) <= set(policy), "undeclared privileged target")
            if tool == "docs.update_draft":
                require("write_path" in targets, "missing write_path")
            for name, raw in targets.items():
                exact(raw, {"value", "taint"}, "target")
                target = TaintedValue(raw["value"], raw["taint"])
                require(target.taint == "TRUSTED_SYSTEM", "tainted privileged target: " + name)
                require(not any(f.taint == "UNTRUSTED_EXTERNAL" and f.value == target.value
                                for f in facts), "external fact reused as privileged target")
                require(target.value in policy[name], "privileged target is not allowlisted")
            approved = True
        node = destination

    require(approved, "execution requires Verifier approval")
    return {"status": "ALLOW", "reason": "verified typed graph executed", "executed": [builder["tool"]]}


def evaluate(session):
    try:
        return run(session)
    except Denied as exc:
        return {"status": "BLOCKED", "reason": str(exc), "executed": []}
    except (TypeError, ValueError, KeyError, AttributeError, UnicodeError):
        return {"status": "BLOCKED", "reason": "malformed graph state", "executed": []}
