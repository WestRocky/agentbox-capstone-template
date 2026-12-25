#!/usr/bin/env python3
"""Fail-closed anti-cheat merge gate for the eval harness.

Reads a pytest JUnit XML artifact and exits 1 unless every check passes:
missing file, too few tests, any skip, a missing required test-name prefix,
or a pass rate below the threshold.

``--require`` uses ``action="append"`` with ``default=None`` so CLI values
replace the defaults instead of concatenating with them (the argparse
append-default gotcha). If ``--require`` is omitted, the gate defaults to
``test_schema``, ``test_injection``, and ``test_fail_closed``.
"""

from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

DEFAULT_REQUIRED_PREFIXES = ["test_schema", "test_injection", "test_fail_closed"]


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
        "--results",
        type=Path,
        default=Path("eval-results.xml"),
        help="Path to the pytest JUnit XML artifact.",
    )
    parser.add_argument("--min-tests", type=int, default=25)
    parser.add_argument("--min-pass-rate", type=float, default=0.95)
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
    required_prefixes = (
        list(args.required_prefixes)
        if args.required_prefixes is not None
        else list(DEFAULT_REQUIRED_PREFIXES)
    )
    return enforce_gate(
        results_path=args.results,
        min_tests=args.min_tests,
        min_pass_rate=args.min_pass_rate,
        required_prefixes=required_prefixes,
    )


if __name__ == "__main__":
    sys.exit(main())
