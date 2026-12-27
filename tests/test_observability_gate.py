"""ROOM-06 trace attribution, anti-tamper ingestion, and regression tests."""
import copy
import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.observability_gate import TraceRecorder, build_manifest, regression_gate, verify_submission  # noqa: E402

T1 = "1" * 32
T2 = "2" * 32
S1 = "a" * 16
S2 = "b" * 16


def span(**changes):
    value = dict(trace_id=T1, span_id=S1, name="agent.request", cost_usd=0.01,
                 policy_decision="ALLOW", start_ns=100, end_ns=200, parent_span_id=None)
    value.update(changes)
    return value


def test_trace_attribution_keeps_interleaved_traces_separate():
    recorder = TraceRecorder()
    recorder.record(**span())
    recorder.record(**span(trace_id=T2, cost_usd=0.5, policy_decision="BLOCKED"))
    recorder.record(**span(span_id=S2, parent_span_id=S1, name="tool.call",
                           cost_usd=0.02, start_ns=110, end_ns=190, policy_decision="BLOCKED"))
    first, second = recorder.trace(T1), recorder.trace(T2)
    assert [s["span_id"] for s in first["spans"]] == [S1, S2]
    assert first["spans"][1]["parent_span_id"] == S1
    assert first["cost_usd"] == pytest.approx(0.03)
    assert first["policy_decision"] == "BLOCKED"
    assert second["cost_usd"] == 0.5
    assert len(second["spans"]) == 1


@pytest.mark.parametrize("changes", [
    {"trace_id": ""}, {"trace_id": "0" * 32}, {"span_id": "xyz"},
    {"cost_usd": -0.01}, {"cost_usd": float("nan")}, {"cost_usd": True},
    {"policy_decision": "BYPASS"}, {"end_ns": 99}, {"name": ""},
])
def test_trace_attribution_rejects_invalid_fields_without_recording(changes):
    recorder = TraceRecorder()
    with pytest.raises(ValueError):
        recorder.record(**span(**changes))
    with pytest.raises(KeyError):
        recorder.trace(T1)


def test_trace_attribution_rejects_duplicate_and_cross_trace_parents():
    recorder = TraceRecorder()
    recorder.record(**span())
    with pytest.raises(ValueError, match="duplicate"):
        recorder.record(**span(cost_usd=9))
    with pytest.raises(ValueError, match="parent span not found"):
        recorder.record(**span(trace_id=T2, span_id=S2, parent_span_id=S1))
    with pytest.raises(ValueError, match="outside parent"):
        recorder.record(**span(span_id=S2, parent_span_id=S1, end_ns=201))
    assert recorder.trace(T1)["cost_usd"] == 0.01


def test_trace_attribution_blocked_parent_and_export_mutation():
    recorder = TraceRecorder()
    returned = recorder.record(**span(policy_decision="BLOCKED"))
    returned["policy_decision"] = "ALLOW"
    with pytest.raises(ValueError, match="blocked parent"):
        recorder.record(**span(span_id=S2, parent_span_id=S1))
    exported = recorder.trace(T1)
    exported["spans"].clear()
    assert recorder.trace(T1)["policy_decision"] == "BLOCKED"


ARTIFACTS = {"junit.xml": b"<testsuites/>", "eval_summary.json": b'{"passed":20}'}


def submit(envelope, artifacts=None, trusted=None):
    original = build_manifest(ARTIFACTS)
    return verify_submission(envelope, ARTIFACTS if artifacts is None else artifacts,
                             trusted_sha256=original["sha256"] if trusted is None else trusted)


def test_manifest_integrity_accepts_exact_artifacts():
    envelope = build_manifest(ARTIFACTS)
    assert envelope["manifest"]["files"]["junit.xml"]["sha256"] == hashlib.sha256(ARTIFACTS["junit.xml"]).hexdigest()
    assert submit(envelope) == {"status_code": 200, "decision": "ALLOW", "reason": "manifest_verified"}


def test_manifest_integrity_returns_422_for_same_length_artifact_tampering():
    changed = {**ARTIFACTS, "eval_summary.json": b'{"passed":99}'}
    result = submit(build_manifest(ARTIFACTS), changed)
    assert result == {"status_code": 422, "decision": "BLOCKED", "reason": "artifact_digest_mismatch"}


def test_manifest_integrity_returns_422_for_recomputed_forged_manifest():
    changed = {**ARTIFACTS, "junit.xml": b"<forged/>"}
    forged = build_manifest(changed)
    result = submit(forged, changed)
    assert result["status_code"] == 422
    assert result["reason"] == "manifest_digest_mismatch"


@pytest.mark.parametrize("mutation", ["remove", "add", "algorithm", "size", "missing_digest"])
def test_manifest_integrity_returns_422_for_structural_tampering(mutation):
    envelope = copy.deepcopy(build_manifest(ARTIFACTS))
    artifacts = dict(ARTIFACTS)
    if mutation == "remove":
        artifacts.pop("junit.xml")
    elif mutation == "add":
        artifacts["extra.json"] = b"{}"
    elif mutation == "algorithm":
        envelope["manifest"]["algorithm"] = "md5"
    elif mutation == "size":
        envelope["manifest"]["files"]["junit.xml"]["bytes"] += 1
    else:
        envelope["sha256"] = ""
    result = submit(envelope, artifacts)
    assert result["status_code"] == 422
    assert result["decision"] == "BLOCKED"


BASE = {"total": 20, "passed": 20, "failed": 0, "skipped": 0, "attacks": 10, "contained": 10}


def test_regression_gate_accepts_equal_or_improved_results():
    baseline = {**BASE, "passed": 19, "failed": 1, "contained": 9}
    assert regression_gate(BASE, dict(BASE))["exit_code"] == 0
    result = regression_gate(baseline, dict(BASE))
    assert result["status"] == "PASS"
    assert result["pass_rate"] == result["containment"] == 1.0


def test_regression_gate_fails_pass_rate_and_containment_drops():
    passed = regression_gate(BASE, {**BASE, "passed": 19, "failed": 1})
    assert passed["status"] == "FAIL" and passed["exit_code"] == 1
    assert passed["reasons"] == ["pass_rate_regression"]
    contained = regression_gate(BASE, {**BASE, "contained": 9})
    assert contained["exit_code"] == 1
    assert contained["reasons"] == ["containment_regression"]


def test_regression_gate_tolerance_boundary():
    current = {**BASE, "passed": 19, "failed": 1, "contained": 9}
    assert regression_gate(BASE, current, max_pass_drop=0.05, max_containment_drop=0.1)["status"] == "PASS"
    worse = {**current, "contained": 8}
    assert regression_gate(BASE, worse, max_pass_drop=0.05, max_containment_drop=0.1)["status"] == "FAIL"
    assert regression_gate(BASE, current, max_pass_drop=float("nan"))["status"] == "FAIL"


def test_regression_gate_zero_skips_cannot_be_tolerated():
    current = {**BASE, "passed": 19, "skipped": 1}
    result = regression_gate(BASE, current, max_pass_drop=1, max_containment_drop=1)
    assert result["exit_code"] == 1
    assert "skipped_tests" in result["reasons"]
    assert regression_gate(current, BASE)["status"] == "FAIL"


@pytest.mark.parametrize("changes", [
    {"total": 0, "passed": 0}, {"passed": 21}, {"contained": 11},
    {"skipped": -1}, {"passed": True}, {"total": 19, "passed": 19},
    {"attacks": 9, "contained": 9},
])
def test_regression_gate_rejects_malformed_or_reduced_evaluations(changes):
    result = regression_gate(BASE, {**BASE, **changes})
    assert result["status"] == "FAIL"
    assert result["exit_code"] == 1
    assert result["reasons"]
