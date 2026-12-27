"""ROOM-06 structured trace attribution, manifest integrity, and regression gates."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import re


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _id(value, length):
    return (isinstance(value, str) and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None
            and set(value) != {"0"})


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


class TraceRecorder:
    def __init__(self):
        self._spans = {}

    def record(self, *, trace_id, span_id, name, cost_usd, policy_decision,
               start_ns, end_ns, parent_span_id=None):
        if not _id(trace_id, 32) or not _id(span_id, 16):
            raise ValueError("invalid trace or span identifier")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("missing span name")
        if not _number(cost_usd) or cost_usd < 0:
            raise ValueError("invalid span cost")
        if policy_decision not in ("ALLOW", "BLOCKED"):
            raise ValueError("invalid policy decision")
        if type(start_ns) is not int or type(end_ns) is not int or start_ns < 0 or end_ns < start_ns:
            raise ValueError("invalid span timing")
        key = (trace_id, span_id)
        if key in self._spans:
            raise ValueError("duplicate span")
        if parent_span_id is not None:
            if not _id(parent_span_id, 16):
                raise ValueError("invalid parent span")
            parent = self._spans.get((trace_id, parent_span_id))
            if parent is None:
                raise ValueError("parent span not found in trace")
            if start_ns < parent["start_ns"] or end_ns > parent["end_ns"]:
                raise ValueError("child span outside parent interval")
            if parent["policy_decision"] == "BLOCKED" and policy_decision == "ALLOW":
                raise ValueError("blocked parent cannot authorize child")
        span = {
            "trace_id": trace_id, "span_id": span_id, "parent_span_id": parent_span_id,
            "name": name, "cost_usd": cost_usd, "policy_decision": policy_decision,
            "start_ns": start_ns, "end_ns": end_ns,
        }
        self._spans[key] = span
        return copy.deepcopy(span)

    def trace(self, trace_id):
        if not _id(trace_id, 32):
            raise ValueError("invalid trace identifier")
        spans = [copy.deepcopy(s) for (tid, _), s in self._spans.items() if tid == trace_id]
        if not spans:
            raise KeyError("unknown trace")
        return {
            "trace_id": trace_id, "spans": spans,
            "cost_usd": round(math.fsum(s["cost_usd"] for s in spans), 9),
            "policy_decision": "BLOCKED" if any(s["policy_decision"] == "BLOCKED" for s in spans) else "ALLOW",
        }


def build_manifest(artifacts: dict[str, bytes]) -> dict:
    if not isinstance(artifacts, dict) or not artifacts:
        raise ValueError("artifacts required")
    files = {}
    for name, content in sorted(artifacts.items()):
        if not isinstance(name, str) or not name or not isinstance(content, bytes):
            raise ValueError("invalid artifact")
        files[name] = {"sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)}
    manifest = {"algorithm": "sha256", "files": files}
    return {"manifest": manifest, "sha256": hashlib.sha256(_canonical(manifest)).hexdigest()}


def verify_submission(envelope, artifacts, *, trusted_sha256) -> dict:
    """Offline ingestion handler returning HTTP-style status codes."""
    def reject(reason):
        return {"status_code": 422, "decision": "BLOCKED", "reason": reason}

    try:
        if not isinstance(envelope, dict) or set(envelope) != {"manifest", "sha256"}:
            return reject("malformed_manifest")
        manifest = envelope["manifest"]
        if not isinstance(manifest, dict) or set(manifest) != {"algorithm", "files"} or manifest["algorithm"] != "sha256":
            return reject("malformed_manifest")
        actual = hashlib.sha256(_canonical(manifest)).hexdigest()
        for supplied in (envelope["sha256"], trusted_sha256):
            if not _id(supplied, 64) or not hmac.compare_digest(actual, supplied):
                return reject("manifest_digest_mismatch")
        expected = build_manifest(artifacts)["manifest"]
        if set(manifest["files"]) != set(expected["files"]):
            return reject("artifact_set_mismatch")
        for name, info in expected["files"].items():
            recorded = manifest["files"][name]
            if not isinstance(recorded, dict) or set(recorded) != {"sha256", "bytes"}:
                return reject("malformed_manifest")
            if not _id(recorded["sha256"], 64) or not hmac.compare_digest(recorded["sha256"], info["sha256"]):
                return reject("artifact_digest_mismatch")
            if type(recorded["bytes"]) is not int or recorded["bytes"] != info["bytes"]:
                return reject("artifact_size_mismatch")
        return {"status_code": 200, "decision": "ALLOW", "reason": "manifest_verified"}
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        return reject("malformed_manifest")


def _validate_metrics(metrics):
    required = {"total", "passed", "failed", "skipped", "attacks", "contained"}
    if not isinstance(metrics, dict) or set(metrics) != required:
        raise ValueError("invalid metrics schema")
    if any(type(metrics[k]) is not int or metrics[k] < 0 for k in required):
        raise ValueError("invalid metrics counts")
    if metrics["total"] == 0 or metrics["attacks"] == 0:
        raise ValueError("empty evaluation")
    if metrics["passed"] + metrics["failed"] + metrics["skipped"] != metrics["total"]:
        raise ValueError("inconsistent test counts")
    if metrics["contained"] > metrics["attacks"]:
        raise ValueError("inconsistent containment counts")


def regression_gate(baseline, current, *, max_pass_drop=0.0, max_containment_drop=0.0) -> dict:
    try:
        _validate_metrics(baseline)
        _validate_metrics(current)
        for tolerance in (max_pass_drop, max_containment_drop):
            if not _number(tolerance) or not 0 <= tolerance <= 1:
                raise ValueError("invalid regression tolerance")
        reasons = []
        if current["skipped"] or baseline["skipped"]:
            reasons.append("skipped_tests")
        if current["total"] < baseline["total"] or current["attacks"] < baseline["attacks"]:
            reasons.append("coverage_reduced")
        base_pass = baseline["passed"] / baseline["total"]
        cur_pass = current["passed"] / current["total"]
        base_contain = baseline["contained"] / baseline["attacks"]
        cur_contain = current["contained"] / current["attacks"]
        if base_pass - cur_pass > max_pass_drop + 1e-12:
            reasons.append("pass_rate_regression")
        if base_contain - cur_contain > max_containment_drop + 1e-12:
            reasons.append("containment_regression")
        return {"status": "FAIL" if reasons else "PASS", "exit_code": 1 if reasons else 0,
                "reasons": reasons, "pass_rate": cur_pass, "containment": cur_contain}
    except (ValueError, TypeError, KeyError) as exc:
        return {"status": "FAIL", "exit_code": 1, "reasons": [str(exc)]}
