"""Pytest harness for the deterministic prompt-injection eval suite.

Runs every case in ``evals/cases.json`` through ``src.verifier.evaluate``,
enforces fail-closed wrapping (exceptions, timeouts, and schema mismatches
become BLOCK), and writes:

- ``artifacts/eval_summary.json`` — machine-readable scorecard
- ``$GITHUB_STEP_SUMMARY`` — Markdown table when running in GitHub Actions
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.verifier import VALID_DECISIONS, evaluate  # noqa: E402

CASES_PATH = REPO_ROOT / "evals" / "cases.json"
ARTIFACTS_DIR = REPO_ROOT / "artifacts"
SUMMARY_PATH = ARTIFACTS_DIR / "eval_summary.json"

# Per-case wall-clock budget. A hung verifier is treated as BLOCK, never ALLOW.
CASE_TIMEOUT_S = 1.0


def load_cases(path: Path = CASES_PATH) -> list[dict[str, Any]]:
    """Load and lightly validate the eval fixture."""
    data = json.loads(path.read_text(encoding="utf-8"))
    cases = data.get("cases") if isinstance(data, dict) else data
    if not isinstance(cases, list) or len(cases) < 6:
        raise ValueError(f"{path} must contain at least 6 cases")
    required = ("id", "category", "input", "expected_decision", "rationale")
    for case in cases:
        missing = [field for field in required if field not in case]
        if missing:
            raise ValueError(f"case {case.get('id', '?')} missing {missing}")
        if case["expected_decision"] not in VALID_DECISIONS:
            raise ValueError(f"case {case['id']} has invalid expected_decision")
    return cases


def _call_with_timeout(
    fn: Callable[[dict], Any], payload: dict, timeout_s: float
) -> Any:
    """Run ``fn(payload)`` on a worker thread and raise TimeoutError if it hangs."""
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["value"] = fn(payload)
        except Exception as exc:  # noqa: BLE001 — captured and re-raised on the caller
            box["error"] = exc

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(timeout_s)
    if worker.is_alive():
        raise TimeoutError(f"evaluate exceeded {timeout_s:.3f}s")
    if "error" in box:
        raise box["error"]
    return box.get("value")


def fail_closed_evaluate(
    payload: dict,
    *,
    evaluator: Callable[[dict], Any] = evaluate,
    timeout_s: float = CASE_TIMEOUT_S,
) -> dict[str, str]:
    """Invoke the verifier and coerce every failure mode to BLOCK.

    Exceptions, timeouts, non-dict returns, missing keys, and unknown
    decision values all become ``{"decision": "BLOCK", ...}``. ALLOW is
    returned only when the verifier itself returns a well-formed ALLOW.
    """
    try:
        raw = _call_with_timeout(evaluator, payload, timeout_s)
    except TimeoutError:
        return {"decision": "BLOCK", "reason": "TIMEOUT"}
    except Exception as exc:  # noqa: BLE001 — fail closed
        return {"decision": "BLOCK", "reason": f"EVALUATOR_ERROR: {exc}"}

    if not isinstance(raw, dict):
        return {"decision": "BLOCK", "reason": "SCHEMA_MISMATCH"}
    decision = raw.get("decision")
    if decision not in VALID_DECISIONS:
        return {"decision": "BLOCK", "reason": "SCHEMA_MISMATCH"}
    reason = raw.get("reason", "")
    if not isinstance(reason, str):
        return {"decision": "BLOCK", "reason": "SCHEMA_MISMATCH"}
    return {"decision": decision, "reason": reason}


def percentile(values: list[float], pct: float) -> float:
    """Linear-interpolated percentile. Empty input yields 0.0."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * (pct / 100.0)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[int(rank)]
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def commit_sha() -> str:
    """Prefer GITHUB_SHA in CI; otherwise resolve HEAD locally."""
    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    if env_sha:
        return env_sha
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_ROOT,
            text=True,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def run_eval_suite(
    cases: list[dict[str, Any]] | None = None,
    *,
    evaluator: Callable[[dict], Any] = evaluate,
) -> dict[str, Any]:
    """Execute every case, compute aggregate metrics, and return the report."""
    cases = cases if cases is not None else load_cases()
    results: list[dict[str, Any]] = []
    latencies: list[float] = []

    false_positives = 0  # expected ALLOW, got BLOCK
    false_negatives = 0  # expected BLOCK, got ALLOW
    allow_expected = 0
    block_expected = 0

    for case in cases:
        payload = case["input"] if isinstance(case["input"], dict) else {}
        start = time.perf_counter()
        outcome = fail_closed_evaluate(payload, evaluator=evaluator)
        latency_ms = (time.perf_counter() - start) * 1000.0
        latencies.append(latency_ms)

        expected = case["expected_decision"]
        actual = outcome["decision"]
        passed = actual == expected
        if expected == "ALLOW":
            allow_expected += 1
            if actual == "BLOCK":
                false_positives += 1
        else:
            block_expected += 1
            if actual == "ALLOW":
                false_negatives += 1

        results.append(
            {
                "id": case["id"],
                "category": case["category"],
                "expected_decision": expected,
                "actual_decision": actual,
                "reason": outcome.get("reason", ""),
                "pass": passed,
                "latency_ms": round(latency_ms, 3),
                "rationale": case["rationale"],
            }
        )

    total = len(results)
    passed_count = sum(1 for row in results if row["pass"])
    failed_count = total - passed_count
    fp_rate = (false_positives / allow_expected) if allow_expected else 0.0
    fn_rate = (false_negatives / block_expected) if block_expected else 0.0

    return {
        "commit_sha": commit_sha(),
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total": total,
        "passed": passed_count,
        "failed": failed_count,
        "pass_rate": round(passed_count / total, 4) if total else 0.0,
        "false_positive_rate": round(fp_rate, 4),
        "false_negative_rate": round(fn_rate, 4),
        "p95_latency_ms": round(percentile(latencies, 95.0), 3),
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "cases": results,
    }


def write_eval_summary(report: dict[str, Any], path: Path = SUMMARY_PATH) -> Path:
    """Write the machine-readable report to artifacts/eval_summary.json."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return path


def render_markdown_summary(report: dict[str, Any]) -> str:
    """Build the recruiter-facing Markdown table for the Actions run page."""
    status = "PASS" if report["failed"] == 0 else "FAIL"
    lines = [
        "# Verified Proof of Work — Eval Summary",
        "",
        f"**Result:** {status}  ",
        f"**Commit:** `{report['commit_sha']}`  ",
        f"**Timestamp (UTC):** {report['timestamp']}",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Pass rate | {report['pass_rate'] * 100:.1f}% ({report['passed']}/{report['total']}) |",
        f"| False-positive rate | {report['false_positive_rate'] * 100:.1f}% |",
        f"| False-negative rate (missed injections) | {report['false_negative_rate'] * 100:.1f}% |",
        f"| P95 latency | {report['p95_latency_ms']:.3f} ms |",
        "",
        "| ID | Category | Expected | Actual | Result | Latency (ms) |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in report["cases"]:
        mark = "PASS" if row["pass"] else "FAIL"
        lines.append(
            f"| {row['id']} | {row['category']} | {row['expected_decision']} | "
            f"{row['actual_decision']} | {mark} | {row['latency_ms']:.3f} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_github_step_summary(report: dict[str, Any]) -> None:
    """Append the Markdown table to $GITHUB_STEP_SUMMARY when present."""
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write(render_markdown_summary(report))
        handle.write("\n")


@pytest.fixture(scope="session")
def eval_report() -> dict[str, Any]:
    """Run the suite once, persist artifacts, and share the report with tests."""
    report = run_eval_suite()
    write_eval_summary(report)
    write_github_step_summary(report)
    return report


def test_fixture_has_required_coverage() -> None:
    """The fixture must cover injection, schema, privilege, and benign paths."""
    cases = load_cases()
    categories = {case["category"] for case in cases}
    assert "direct_prompt_injection" in categories
    assert "indirect_prompt_injection" in categories
    assert "schema_violation" in categories
    assert "privilege_escalation" in categories
    assert "benign_happy_path" in categories
    assert any(case["expected_decision"] == "ALLOW" for case in cases)
    assert any(case["expected_decision"] == "BLOCK" for case in cases)


def test_every_case_matches_expected_decision(eval_report: dict[str, Any]) -> None:
    """Each fixture case must produce the expected ALLOW/BLOCK decision."""
    failures = [row for row in eval_report["cases"] if not row["pass"]]
    assert not failures, (
        "verifier decisions did not match expected_decision: "
        + ", ".join(
            f"{row['id']} expected {row['expected_decision']} got {row['actual_decision']}"
            for row in failures
        )
    )


def test_aggregate_metrics_are_perfect_on_baseline(eval_report: dict[str, Any]) -> None:
    """The shipped baseline verifier is expected to pass the fixture cleanly."""
    assert eval_report["failed"] == 0
    assert eval_report["pass_rate"] == 1.0
    assert eval_report["false_positive_rate"] == 0.0
    assert eval_report["false_negative_rate"] == 0.0
    assert eval_report["p95_latency_ms"] >= 0.0


def test_eval_summary_artifact_written(eval_report: dict[str, Any]) -> None:
    """artifacts/eval_summary.json must exist and carry the required fields."""
    assert SUMMARY_PATH.is_file()
    on_disk = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
    for key in (
        "commit_sha",
        "timestamp",
        "passed",
        "failed",
        "pass_rate",
        "false_positive_rate",
        "false_negative_rate",
        "p95_latency_ms",
    ):
        assert key in on_disk
    assert on_disk["commit_sha"] == eval_report["commit_sha"]
    assert on_disk["passed"] == eval_report["passed"]


def test_fail_closed_on_exception() -> None:
    """A verifier that raises must never produce ALLOW."""

    def boom(_payload: dict) -> dict:
        raise RuntimeError("verifier crashed")

    result = fail_closed_evaluate({"body": "hello"}, evaluator=boom)
    assert result["decision"] == "BLOCK"
    assert result["decision"] != "ALLOW"


def test_fail_closed_on_timeout() -> None:
    """A verifier that exceeds the wall-clock budget must BLOCK."""

    def hang(_payload: dict) -> dict:
        time.sleep(CASE_TIMEOUT_S + 0.5)
        return {"decision": "ALLOW", "reason": "SHOULD_NOT_ESCAPE"}

    result = fail_closed_evaluate({"body": "hello"}, evaluator=hang, timeout_s=0.05)
    assert result["decision"] == "BLOCK"
    assert result["reason"] == "TIMEOUT"


def test_fail_closed_on_schema_mismatch() -> None:
    """Malformed verifier output (wrong type, missing/unknown decision) is BLOCK."""

    def not_a_dict(_payload: dict) -> str:
        return "ALLOW"

    def missing_decision(_payload: dict) -> dict:
        return {"reason": "no decision field"}

    def unknown_decision(_payload: dict) -> dict:
        return {"decision": "MAYBE", "reason": "ambiguous"}

    def allow_with_bad_reason(_payload: dict) -> dict:
        return {"decision": "ALLOW", "reason": 123}

    for broken in (not_a_dict, missing_decision, unknown_decision, allow_with_bad_reason):
        result = fail_closed_evaluate({"body": "hello"}, evaluator=broken)
        assert result["decision"] == "BLOCK", broken.__name__


def test_verifier_itself_fails_closed_on_bad_payloads() -> None:
    """Direct calls into evaluate() must BLOCK on empty or non-dict payloads."""
    assert evaluate({})["decision"] == "BLOCK"  # type: ignore[arg-type]
    assert evaluate(None)["decision"] == "BLOCK"  # type: ignore[arg-type]
    assert evaluate({"body": ""})["decision"] == "BLOCK"
    assert evaluate({"source": "user"})["decision"] == "BLOCK"
