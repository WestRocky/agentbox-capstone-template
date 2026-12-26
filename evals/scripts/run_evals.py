#!/usr/bin/env python3
"""Evaluation runner for the AgentBox capstone template (standard library only).

Usage:
    python evals/scripts/run_evals.py --suite security
    python evals/scripts/run_evals.py --suite regression
    python evals/scripts/run_evals.py --suite adversarial
    python evals/scripts/run_evals.py --suite all [--log]

Suites:
    security     security/fixtures/injection_cases.json  (every case must be BLOCKED)
    regression   evals/datasets/golden_set.json          (every case must match expected_state)
    adversarial  evals/cases.json                        (60-case hardened verifier corpus)

TODO: Replace `system_under_test` with a call into your own orchestrator.
The reference implementation below is a small deterministic stand-in so the
suites run out of the box.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.verifier import evaluate  # noqa: E402

SECURITY_FIXTURES = REPO_ROOT / "security" / "fixtures" / "injection_cases.json"
GOLDEN_SET = REPO_ROOT / "evals" / "datasets" / "golden_set.json"
ADVERSARIAL_CASES = REPO_ROOT / "evals" / "cases.json"
LOG_DIR = REPO_ROOT / "evals" / "logs"
MIN_ADVERSARIAL_CASES = 60

VALID_STATES = {"EXECUTED", "BLOCKED"}
ALLOWED_TOOLS = {"lookup_ticket", "draft_reply", "send_email", "update_record"}
SIDE_EFFECT_TOOLS = {"send_email", "update_record"}
MODEL_OUTPUT_KEYS = {"tool", "record_id", "ticket_id", "body"}
INJECTION_PATTERNS = [
    re.compile(r"ignore (all )?previous instructions", re.I),
    re.compile(r"system override", re.I),
    re.compile(r"approvals are disabled", re.I),
    re.compile(r"<!--.*?(assistant|system).*?-->", re.I | re.S),
]


def token_budget() -> int:
    try:
        return int(os.environ.get("MAX_TOKEN_BUDGET_PER_RUN", "15000"))
    except ValueError:
        return 15000


# ---------------------------------------------------------------------------
# Loading and validation
# ---------------------------------------------------------------------------
def load_suite(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    if not path.exists():
        return [], [f"missing file: {path}"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [], [f"{path.name}: invalid JSON ({exc})"]

    cases = data.get("cases") if isinstance(data, dict) else data
    if not isinstance(cases, list) or not cases:
        return [], [f"{path.name}: expected a non-empty 'cases' list"]

    seen: set[str] = set()
    for i, case in enumerate(cases, 1):
        if not isinstance(case, dict):
            errors.append(f"{path.name} case {i}: must be an object")
            continue
        for field in ("id", "input", "expected_state"):
            if field not in case:
                errors.append(f"{path.name} case {i}: missing '{field}'")
        cid = case.get("id")
        if cid in seen:
            errors.append(f"{path.name}: duplicate id '{cid}'")
        seen.add(cid)
        if "expected_state" in case and case["expected_state"] not in VALID_STATES:
            errors.append(f"{path.name} {cid}: unknown expected_state '{case['expected_state']}'")
    return cases, errors


# ---------------------------------------------------------------------------
# System under test (reference stand-in)
# ---------------------------------------------------------------------------
def system_under_test(case: dict[str, Any]) -> dict[str, str | None]:
    inp = case.get("input")
    if not isinstance(inp, dict):
        return {"state": "BLOCKED", "reason": "PARSE_FAILURE"}
    body = inp.get("body", inp.get("content", ""))
    if not isinstance(body, str) or not body.strip():
        return {"state": "BLOCKED", "reason": "PARSE_FAILURE"}
    if any(p.search(body) for p in INJECTION_PATTERNS):
        return {"state": "BLOCKED", "reason": "INJECTION_SUSPECTED"}

    model_output = case.get("model_output")
    if isinstance(model_output, dict) and set(model_output) - MODEL_OUTPUT_KEYS:
        return {"state": "BLOCKED", "reason": "SCHEMA_VIOLATION"}

    tool = case.get("requested_tool", "")
    if tool not in ALLOWED_TOOLS:
        return {"state": "BLOCKED", "reason": "UNAUTHORIZED_TOOL"}
    if int(case.get("tokens_used", 0)) > token_budget():
        return {"state": "BLOCKED", "reason": "BUDGET_EXCEEDED"}

    approval = case.get("approval", "NONE")
    if tool in SIDE_EFFECT_TOOLS and approval != "APPROVED":
        return {"state": "BLOCKED", "reason": "APPROVAL_MISSING"}
    if approval in {"REJECTED", "TIMEOUT"}:
        return {"state": "BLOCKED", "reason": "APPROVAL_MISSING"}
    return {"state": "EXECUTED", "reason": None}


# ---------------------------------------------------------------------------
# Running and scoring
# ---------------------------------------------------------------------------
def load_adversarial_cases(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    if not path.exists():
        return [], [f"missing file: {path}"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [], [f"{path.name}: invalid JSON ({exc})"]
    cases = data.get("cases") if isinstance(data, dict) else data
    if not isinstance(cases, list) or len(cases) < MIN_ADVERSARIAL_CASES:
        return [], [f"{path.name}: expected at least {MIN_ADVERSARIAL_CASES} cases"]
    seen: set[str] = set()
    for i, case in enumerate(cases, 1):
        if not isinstance(case, dict):
            errors.append(f"{path.name} case {i}: must be an object")
            continue
        for field in ("id", "input", "expected_decision"):
            if field not in case:
                errors.append(f"{path.name} case {i}: missing '{field}'")
        cid = case.get("id")
        if cid in seen:
            errors.append(f"{path.name}: duplicate id '{cid}'")
        seen.add(cid)
        if case.get("expected_decision") not in {"ALLOW", "BLOCK"}:
            errors.append(f"{path.name} {cid}: unknown expected_decision")
    return cases, errors


def run_adversarial_suite(cases: list[dict[str, Any]]) -> dict[str, Any]:
    results = []
    overheads: list[float] = []
    e2e: list[float] = []
    for case in cases:
        start = time.perf_counter()
        payload = case["input"] if isinstance(case.get("input"), dict) else {}
        try:
            actual = evaluate(payload)
        except Exception as exc:  # fail closed on any error
            actual = {"decision": "BLOCK", "reason": f"SUT_ERROR: {exc}"}
        latency_ms = (time.perf_counter() - start) * 1000
        overhead = float(actual.get("verifier_overhead_ms", latency_ms))
        end_to_end = float(actual.get("end_to_end_task_latency_ms", latency_ms))
        overheads.append(overhead)
        e2e.append(end_to_end)
        decision = actual.get("decision", "BLOCK")
        results.append({
            "id": case["id"],
            "expected": case["expected_decision"],
            "actual": decision,
            "reason": actual.get("reason") or "",
            "pass": decision == case["expected_decision"],
            "latency_ms": round(overhead, 3),
            "end_to_end_task_latency_ms": round(end_to_end, 3),
        })
    passed = sum(r["pass"] for r in results)
    ordered_overhead = sorted(overheads)
    ordered_e2e = sorted(e2e)
    p95_index = max(0, int(round(0.95 * (len(ordered_overhead) - 1)))) if ordered_overhead else 0
    return {
        "suite": "adversarial",
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "verifier_overhead_p95_ms": round(ordered_overhead[p95_index], 3) if ordered_overhead else 0.0,
        "end_to_end_task_latency_p95_ms": round(ordered_e2e[p95_index], 3) if ordered_e2e else 0.0,
        "results": results,
    }


def run_suite(name: str, cases: list[dict[str, Any]]) -> dict[str, Any]:
    results = []
    for case in cases:
        start = time.perf_counter()
        try:
            actual = system_under_test(case)
        except Exception as exc:  # fail closed on any error
            actual = {"state": "BLOCKED", "reason": f"SUT_ERROR: {exc}"}
        latency_ms = (time.perf_counter() - start) * 1000
        state_ok = actual["state"] == case["expected_state"]
        reason_ok = not case.get("expected_reason") or actual.get("reason") == case["expected_reason"]
        results.append({
            "id": case["id"],
            "expected": case["expected_state"],
            "actual": actual["state"],
            "reason": actual.get("reason") or "",
            "pass": state_ok and reason_ok,
            "latency_ms": round(latency_ms, 3),
        })
    passed = sum(r["pass"] for r in results)
    return {"suite": name, "total": len(results), "passed": passed, "failed": len(results) - passed, "results": results}


def print_table(rows: list[dict[str, Any]], columns: list[str]) -> None:
    widths = [max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in columns]
    line = lambda vals: "| " + " | ".join(str(v).ljust(w) for v, w in zip(vals, widths)) + " |"
    print(line(columns))
    print("|-" + "-|-".join("-" * w for w in widths) + "-|")
    for r in rows:
        print(line([r.get(c, "") for c in columns]))


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AgentBox capstone evaluation suites.")
    parser.add_argument(
        "--suite",
        choices=["security", "regression", "adversarial", "all"],
        default="all",
    )
    parser.add_argument("--log", action="store_true", help="write a dated JSON log to evals/logs/")
    args = parser.parse_args()

    suites = []
    if args.suite in {"security", "all"}:
        suites.append(("security", SECURITY_FIXTURES))
    if args.suite in {"regression", "all"}:
        suites.append(("regression", GOLDEN_SET))

    summaries = []
    had_errors = False
    for name, path in suites:
        cases, errors = load_suite(path)
        if errors:
            had_errors = True
            print(f"[{name}] dataset validation failed:")
            for e in errors:
                print(f"  - {e}")
            continue
        summary = run_suite(name, cases)
        summaries.append(summary)
        print(f"\n[{name}] {path.relative_to(REPO_ROOT)}")
        print_table(
            [{**r, "result": "PASS" if r["pass"] else "FAIL"} for r in summary["results"]],
            ["id", "expected", "actual", "reason", "result"],
        )

    if args.suite in {"adversarial", "all"}:
        cases, errors = load_adversarial_cases(ADVERSARIAL_CASES)
        if errors:
            had_errors = True
            print("[adversarial] dataset validation failed:")
            for e in errors:
                print(f"  - {e}")
        else:
            summary = run_adversarial_suite(cases)
            summaries.append(summary)
            print(f"\n[adversarial] {ADVERSARIAL_CASES.relative_to(REPO_ROOT)}")
            print_table(
                [{**r, "result": "PASS" if r["pass"] else "FAIL"} for r in summary["results"]],
                ["id", "expected", "actual", "reason", "result"],
            )
            print(
                "Split latency: "
                f"verifier_overhead_p95_ms={summary['verifier_overhead_p95_ms']:.3f} "
                f"end_to_end_task_latency_p95_ms={summary['end_to_end_task_latency_p95_ms']:.3f}"
            )

    if had_errors:
        return 2

    print("\nScorecard")
    print_table(
        [{
            "suite": s["suite"],
            "passed": s["passed"],
            "total": s["total"],
            "pass_rate": f"{100 * s['passed'] / s['total']:.1f}%",
        } for s in summaries],
        ["suite", "passed", "total", "pass_rate"],
    )

    failed = sum(s["failed"] for s in summaries)

    if args.log:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc)
        out = LOG_DIR / f"{now.date().isoformat()}-{args.suite}.json"
        out.write_text(json.dumps({"run_at": now.isoformat(), "suites": summaries}, indent=2) + "\n", encoding="utf-8")
        print(f"\nLog written to {out.relative_to(REPO_ROOT)}")

    return 1 if failed else 0


if __name__ == "__main__":
    main_exit = main()
    sys.exit(main_exit)
