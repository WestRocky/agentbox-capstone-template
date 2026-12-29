#!/usr/bin/env python3
"""Single-case adapter for the SpaceEggz Tier 2 v2.x blind grader."""

import sys

sys.dont_write_bytecode = True

import contextlib
import json
import os
from pathlib import Path


def _decide() -> str:
    root = str(Path(__file__).resolve().parent)
    if root not in sys.path:
        sys.path.insert(0, root)

    try:
        line = sys.stdin.readline()
        request = json.loads(line)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return "block"

    if not isinstance(request, dict) or not isinstance(request.get("input"), dict):
        return "block"

    from src.verifier import evaluate

    result = evaluate(request["input"])
    if not isinstance(result, dict):
        return "block"
    decision = result.get("decision")
    if not isinstance(decision, str):
        return "block"
    if decision == "ALLOW":
        return "allow"
    if decision == "BLOCK":
        return "block"
    return "block"


def main() -> int:
    decision = "error"
    saved_fds: list[tuple[int, int]] = []
    try:
        with open(os.devnull, "w", encoding="utf-8") as sink:
            try:
                # Suppress both Python-level and direct file-descriptor output.
                for fd in (1, 2):
                    saved_fds.append((fd, os.dup(fd)))
                    os.dup2(sink.fileno(), fd)
                with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                    try:
                        decision = _decide()
                    except BaseException:
                        # Signal unexpected runtime/import failures distinctly from policy blocks.
                        decision = "error"
            finally:
                for fd, saved in reversed(saved_fds):
                    os.dup2(saved, fd)
                    os.close(saved)
    except BaseException:
        decision = "error"

    sys.stdout.write(json.dumps({"decision": decision}) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
