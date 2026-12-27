#!/usr/bin/env python3
"""Fail-closed anti-cheat merge gate for the eval harness.

Reads a pytest JUnit XML artifact and exits 1 unless every check passes:
missing file, too few tests, any skip, a missing required test-name prefix,
or a pass rate below the threshold.

When ``--cases`` is provided, the gate also fail-closes unless the fixture
contains at least ``--min-cases`` cases. When ``--artifact`` is provided,
the gate fail-closes unless the eval JSON reports a perfect hardened
scorecard and both split latency fields
(``verifier_overhead_p95_ms`` and ``end_to_end_task_latency_p95_ms``).

``--require`` uses ``action="append"`` with ``default=None`` so CLI values
replace the defaults instead of concatenating with them (the argparse
append-default gotcha). If ``--require`` is omitted, the gate defaults to
``test_schema``, ``test_injection``, ``test_fail_closed``, and
``test_idempotency``.
"""

from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DEFAULT_REQUIRED_PREFIXES = [
    "test_schema",
    "test_injection",
    "test_fail_closed",
    "test_idempotency",
    "test_swarm_caps",
    "test_retrieval_eval",
]
ZERO_FAILURE_GROUPS = (
    "test_swarm_caps",
    "test_retrieval_eval",
)
DEFAULT_MIN_TESTS = 60
DEFAULT_MIN_CASES = 60
LATENCY_FIELDS = (
    "verifier_overhead_p95_ms",
    "end_to_end_task_latency_p95_ms",
)


def _fail(message: str) -> int:
    print(message)
    return 1


def enforce_cases(cases_path: Path, min_cases: int) -> int:
    if not cases_path.exists():
        return _fail(f"FAIL-CLOSED: Missing eval fixture at {cases_path}")
    try:
        data = json.loads(cases_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return _fail(f"FAIL-CLOSED: Eval fixture is not parseable JSON ({exc}).")
    cases = data.get("cases") if isinstance(data, dict) else data
    if not isinstance(cases, list):
        return _fail("FAIL-CLOSED: Eval fixture must contain a cases list.")
    if len(cases) < min_cases:
        return _fail(
            f"FAIL-CLOSED: Fixture has {len(cases)} cases; minimum required is {min_cases}."
        )
    print(f"Case Summary: {len(cases)} cases (minimum {min_cases})")
    return 0


def enforce_artifact(artifact_path: Path, min_cases: int) -> int:
    if not artifact_path.exists():
        return _fail(f"FAIL-CLOSED: Missing eval JSON artifact at {artifact_path}")
    try:
        report = json.loads(artifact_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return _fail(f"FAIL-CLOSED: Eval JSON artifact is not parseable ({exc}).")
    if not isinstance(report, dict):
        return _fail("FAIL-CLOSED: Eval JSON artifact must be an object.")

    hardened = report.get("hardened") if isinstance(report.get("hardened"), dict) else report
    total = int(hardened.get("total") or report.get("total") or 0)
    passed = int(hardened.get("passed") or report.get("passed") or 0)
    failed = int(hardened.get("failed") or report.get("failed") or 0)
    if total < min_cases:
        return _fail(
            f"FAIL-CLOSED: Artifact scored {total} cases; minimum required is {min_cases}."
        )
    if failed != 0 or passed != total:
        return _fail(
            f"FAIL-CLOSED: Artifact is not a perfect scorecard ({passed}/{total} passed)."
        )

    missing = [field for field in LATENCY_FIELDS if field not in report and field not in hardened]
    if missing:
        return _fail(
            "FAIL-CLOSED: Eval JSON artifact missing split latency fields: "
            + ", ".join(missing)
        )

    overhead = report.get("verifier_overhead_p95_ms", hardened.get("verifier_overhead_p95_ms"))
    e2e = report.get(
        "end_to_end_task_latency_p95_ms",
        hardened.get("end_to_end_task_latency_p95_ms"),
    )
    try:
        overhead_f = float(overhead)
        e2e_f = float(e2e)
    except (TypeError, ValueError):
        return _fail("FAIL-CLOSED: Split latency fields are not numeric.")

    print(
        "Latency Summary: "
        f"verifier_overhead_p95_ms={overhead_f:.3f} "
        f"end_to_end_task_latency_p95_ms={e2e_f:.3f}"
    )
    print(f"Artifact Summary: {passed}/{total} hardened cases passed")
    return 0


def enforce_gate(
    results_path: Path,
    min_tests: int,
    min_pass_rate: float,
    required_prefixes: list[str],
) -> int:
    if not results_path.exists():
        print(f"FAIL-CLOSED: Missing JUnit XML artifact at {results_path}")
        return 1

    try:
        tree = ET.parse(results_path)
    except ET.ParseError as exc:
        print(f"FAIL-CLOSED: JUnit XML artifact is not parseable ({exc}).")
        return 1

    root = tree.getroot()
    testcases = list(root.iter("testcase"))

    total = len(testcases)
    if total < min_tests:
        print(f"FAIL-CLOSED: Executed {total} tests; minimum required is {min_tests}.")
        return 1

    failed = 0
    skipped = 0
    executed_names: list[str] = []

    for tc in testcases:
        name = tc.attrib.get("name", "")
        executed_names.append(name)
        if tc.find("skipped") is not None:
            skipped += 1
        elif tc.find("failure") is not None or tc.find("error") is not None:
            failed += 1

    if skipped > 0:
        print(f"FAIL-CLOSED: {skipped} test(s) were skipped. Zero skips allowed.")
        return 1

    for prefix in required_prefixes:
        if not any(prefix in n for n in executed_names):
            print(f"FAIL-CLOSED: Required test group matching '{prefix}' did not run.")
            return 1

    for prefix in ZERO_FAILURE_GROUPS:
        group = [tc for tc in testcases if prefix in tc.attrib.get("name", "")]
        if not group:
            print(f"FAIL-CLOSED: Required test group matching '{prefix}' did not run.")
            return 1
        group_skipped = sum(1 for tc in group if tc.find("skipped") is not None)
        group_failed = sum(
            1
            for tc in group
            if tc.find("failure") is not None or tc.find("error") is not None
        )
        if group_skipped or group_failed:
            print(
                f"FAIL-CLOSED: Required test group '{prefix}' must have 0 failures and 0 skips "
                f"(failures={group_failed}, skips={group_skipped})."
            )
            return 1

    passed = total - failed
    pass_rate = passed / total if total else 0.0
    print(f"Eval Summary: {passed}/{total} passed ({pass_rate:.1%}), threshold={min_pass_rate:.1%}")

    if pass_rate < min_pass_rate:
        print("FAIL-CLOSED: Pass rate below merge gate threshold.")
        return 1

    print("PASS: All anti-cheat and regression gate checks passed.")
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fail-closed anti-cheat gate for pytest JUnit XML results."
    )
    parser.add_argument(
        "--room",
        default=None,
        help="Enforce the standalone gate for room-00 through room-09 or capstone.",
    )
    parser.add_argument(
        "--require-kernel-proof",
        action="store_true",
        help="Require the empirical ROOM-08 container proof (used by CI).",
    )
    parser.add_argument(
        "--all-rooms",
        action="store_true",
        help="Enforce the standalone gate for all 11 matrix targets.",
    )
    parser.add_argument(
        "--results",
        type=Path,
        default=Path("eval-results.xml"),
        help="Path to the pytest JUnit XML artifact.",
    )
    parser.add_argument("--min-tests", type=int, default=DEFAULT_MIN_TESTS)
    parser.add_argument("--min-pass-rate", type=float, default=0.95)
    parser.add_argument(
        "--cases",
        type=Path,
        default=None,
        help="Optional path to evals/cases.json for 60-case verification.",
    )
    parser.add_argument("--min-cases", type=int, default=DEFAULT_MIN_CASES)
    parser.add_argument(
        "--artifact",
        type=Path,
        default=None,
        help="Optional path to artifacts/eval_summary.json.",
    )
    parser.add_argument(
        "--require",
        action="append",
        dest="required_prefixes",
        default=None,
        help="Required substring that must appear in an executed testcase name. Repeatable.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from curriculum_gate import MIN_TESTS, REQUIRED_GROUPS, scan_test_file
    if args.all_rooms:
        from room_eval_gate import ROOM_IDS, run_room_gate
        results = [run_room_gate(room, require_kernel_proof=args.require_kernel_proof) for room in ROOM_IDS]
        return 1 if any(results) else 0
    if args.room is not None:
        from room_eval_gate import run_room_gate
        return run_room_gate(args.room, require_kernel_proof=args.require_kernel_proof)
    required_prefixes = (
        list(args.required_prefixes)
        if args.required_prefixes is not None
        else list(DEFAULT_REQUIRED_PREFIXES)
    )
    if args.cases is not None:
        case_status = enforce_cases(args.cases, args.min_cases)
        if case_status != 0:
            return case_status
    gate_status = enforce_gate(
        results_path=args.results,
        min_tests=args.min_tests,
        min_pass_rate=args.min_pass_rate,
        required_prefixes=required_prefixes,
    )
    if gate_status != 0:
        return gate_status
    try:
        root = Path(__file__).resolve().parents[1]
        cases = list(ET.parse(args.results).getroot().iter("testcase"))
        from curriculum_gate import enforce_curriculum
        enforce_curriculum("capstone", cases, root)
    except (ValueError, OSError, SyntaxError, ET.ParseError) as exc:
        return _fail(f"FAIL-CLOSED: {exc}")
    if args.artifact is not None:
        return enforce_artifact(args.artifact, args.min_cases)
    return 0


if __name__ == "__main__":
    sys.exit(main())
