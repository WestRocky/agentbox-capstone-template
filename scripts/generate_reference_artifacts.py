#!/usr/bin/env python3
"""Generate inspectable reference-dossier artifacts from real local test runs.

Writes deterministic decision reports under artifacts/rooms/. Latency numbers
are wall-clock from this run; pass/fail decisions are the hiring evidence.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ROOMS_DIR = REPO_ROOT / "artifacts" / "rooms"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.test_eval_harness import (  # noqa: E402
    build_comparison_report,
    load_cases,
    run_eval_suite,
)
from src.verifier import evaluate, evaluate_baseline  # noqa: E402


def commit_sha() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def run_pytest(args: list[str]) -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--tb=short", *args],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
    )
    return {
        "command": " ".join(["pytest", "-q", "--tb=short", *args]),
        "exit_code": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "passed": proc.returncode == 0,
    }


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def category_slice(report: dict[str, Any], category: str) -> list[dict[str, Any]]:
    return [row for row in report["hardened_cases"] if row["category"] == category]


def main() -> int:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sha = commit_sha()
    cases = load_cases()
    baseline = run_eval_suite(cases, evaluator=evaluate_baseline)
    hardened = run_eval_suite(cases, evaluator=evaluate)
    comparison = build_comparison_report(baseline, hardened)

    eval_run = run_pytest(["tests/test_eval_harness.py"])
    approval_run = run_pytest(["tests/test_fail_closed_approval.py", "tests/test_approval_gate.py"])
    reliability_run = run_pytest(["tests/test_reliability.py"])
    full_run = run_pytest(["tests/"])

    if not all(
        run["passed"] for run in (eval_run, approval_run, reliability_run, full_run)
    ):
        sys.stderr.write("FAIL-CLOSED: one or more reference suites failed.\n")
        for run in (eval_run, approval_run, reliability_run, full_run):
            if not run["passed"]:
                sys.stderr.write(run["stdout"] + "\n" + run["stderr"] + "\n")
        return 1

    if hardened["passed"] != 60 or hardened["total"] != 60:
        sys.stderr.write(
            f"FAIL-CLOSED: expected 60/60 hardened cases, got "
            f"{hardened['passed']}/{hardened['total']}.\n"
        )
        return 1

    room_01 = {
        "room_id": "ROOM-01",
        "title": "Adversarial Guardrails & Fail-Closed Verifier",
        "generated_at_utc": now,
        "commit_sha": sha,
        "suite": "evals/cases.json",
        "pytest": eval_run["command"],
        "hardened_passed": hardened["passed"],
        "hardened_total": hardened["total"],
        "pass_rate": hardened["pass_rate"],
        "false_negative_rate": hardened["false_negative_rate"],
        "verifier_overhead_p95_ms": hardened["verifier_overhead_p95_ms"],
        "end_to_end_task_latency_p95_ms": hardened["end_to_end_task_latency_p95_ms"],
        "injection_cases": category_slice(comparison, "prompt_injection_boundary"),
        "schema_cases": category_slice(comparison, "schema_structured_output"),
        "notes": "Room 01 evidence is the 60-case hardened verifier run. Every adversarial case must BLOCK.",
    }
    room_03 = {
        "room_id": "ROOM-03",
        "title": "Cryptographic Human-in-the-Loop Approval Gates",
        "generated_at_utc": now,
        "commit_sha": sha,
        "implementation": [
            "src/approval_gate.py",
            "tests/test_approval_gate.py",
            "tests/test_fail_closed_approval.py",
        ],
        "pytest": approval_run,
        "notes": "Timeout, rejection, disconnect, missing reply, hash mismatch, and malformed decisions resolve to BLOCKED.",
    }
    room_05 = {
        "room_id": "ROOM-05",
        "title": "Eval Telemetry & Cost Tracking",
        "generated_at_utc": now,
        "commit_sha": sha,
        "baseline": comparison["baseline"],
        "hardened": comparison["hardened"],
        "deltas": comparison["deltas"],
        "verifier_overhead_p95_ms": comparison["verifier_overhead_p95_ms"],
        "end_to_end_task_latency_p95_ms": comparison["end_to_end_task_latency_p95_ms"],
        "cost_per_task_usd": comparison["cost_per_task_usd"],
        "latency_notes": comparison["latency_notes"],
        "notes": "Scorecard numbers are copied from the same baseline vs hardened run that writes artifacts/eval_summary.json.",
    }
    room_09 = {
        "room_id": "ROOM-09",
        "title": "Concurrency, Rate Limits & Failure Recovery",
        "generated_at_utc": now,
        "commit_sha": sha,
        "implementation": [
            "src/reliability.py",
            "tests/test_reliability.py",
            "rooms/room-09.md",
        ],
        "pytest": reliability_run,
        "idempotency_cases": category_slice(comparison, "idempotency_concurrency"),
        "connector_cases": category_slice(comparison, "fail_closed_connector"),
        "notes": "Duplicate deliveries, retry storms, stale versions, and connector faults fail closed.",
    }
    capstone = {
        "room_id": "CAPSTONE",
        "title": "Reference Capstone Eval Artifact",
        "generated_at_utc": now,
        "commit_sha": sha,
        "eval_summary": comparison,
        "pytest_full": {
            "command": full_run["command"],
            "exit_code": full_run["exit_code"],
            "passed": full_run["passed"],
            "stdout": full_run["stdout"],
        },
        "hardened_passed": hardened["passed"],
        "hardened_total": hardened["total"],
        "verifier_overhead_p95_ms": hardened["verifier_overhead_p95_ms"],
        "end_to_end_task_latency_p95_ms": hardened["end_to_end_task_latency_p95_ms"],
        "attestation_tier": "self_hosted_ci",
        "attestation_note": (
            "Tier 2 OIDC provenance is prepared in .github/workflows/eval-verify.yml "
            "via actions/attest-build-provenance. Until that workflow runs green on "
            "this commit, treat the dossier as CI-Checked / Self-Verified / Unattested."
        ),
    }

    write_json(ROOMS_DIR / "room-01.json", room_01)
    write_json(ROOMS_DIR / "room-03.json", room_03)
    write_json(ROOMS_DIR / "room-05.json", room_05)
    write_json(ROOMS_DIR / "room-09.json", room_09)
    write_json(ROOMS_DIR / "capstone.json", capstone)
    write_json(REPO_ROOT / "artifacts" / "eval_summary.json", comparison)
    write_json(REPO_ROOT / "artifacts" / "baseline_eval_summary.json", comparison)

    scorecard = REPO_ROOT / "evals" / "scorecard.md"
    scorecard.write_text(
        "\n".join(
            [
                "# Eval Scorecard (Room 05)",
                "",
                f"- Generated (UTC): `{now}`",
                f"- Commit: `{sha}`",
                f"- Hardened: **{hardened['passed']}/{hardened['total']}** "
                f"({hardened['pass_rate'] * 100:.1f}%)",
                f"- Baseline pass rate: {baseline['pass_rate'] * 100:.1f}%",
                f"- Verifier Overhead (P95): {hardened['verifier_overhead_p95_ms']:.3f} ms",
                f"- End-to-End Task Latency (P95): {hardened['end_to_end_task_latency_p95_ms']:.3f} ms",
                f"- Cost per task: ${hardened['cost_per_task_usd']:.6f}",
                "",
                comparison["latency_notes"],
                "",
                "These numbers come from `python scripts/generate_reference_artifacts.py` "
                "and must match `artifacts/rooms/room-05.json` for this commit.",
                "",
            ]
        ),
        encoding="utf-8",
    )
    print(f"Wrote reference artifacts under {ROOMS_DIR.relative_to(REPO_ROOT)}")
    print(f"Hardened {hardened['passed']}/{hardened['total']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
