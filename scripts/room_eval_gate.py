#!/usr/bin/env python3
"""Fail-closed per-room evaluation gate for the standalone 11-target CI matrix."""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _curriculum(n: str) -> str:
    return f"tests/test_reference_curriculum.py::test_reference_curriculum_corpus[room-{n}]"


ROOMS = {
    "room-00": ["tests/test_room00_policy_gate.py"],
    "room-01": [
        "tests/test_eval_harness.py", "tests/test_verifier_attack_classes.py",
        "tests/test_verifier_hardening.py", _curriculum("01"),
        "tests/test_trace_replays.py::test_trace_room01_multiturn_injection",
    ],
    "room-02": [
        "tests/test_mcp_lockfile.py",
        "tests/test_room02_git_hygiene.py", _curriculum("02"),
        "tests/test_trace_replays.py::test_trace_room02_mcp_rug_pull",
    ],
    "room-03": [
        "tests/test_approval_gate.py",
        "tests/test_fail_closed_approval.py", "tests/test_fail_closed_gaps.py",
        _curriculum("03"), "tests/test_trace_replays.py::test_trace_room03_hitl_toctou",
    ],
    "room-04": ["tests/test_triad_taint.py", "tests/test_swarm_caps.py", _curriculum("04")],
    "room-05": ["tests/test_metered_router.py", "tests/test_room05_otel_eval.py", _curriculum("05")],
    "room-06": ["tests/test_room06_eval_gates.py", "tests/test_observability_gate.py", "tests/test_curriculum_provenance.py"],
    "room-07": [
        "tests/test_rag_retrieval_eval.py",
        "tests/test_retrieval_eval.py", _curriculum("07"),
        "tests/test_trace_replays.py::test_trace_room07_room08_cross_tenant_nhi",
    ],
    "room-08": [
        "tests/test_tool_sandbox_policy.py",
        "tests/test_ws3_gauntlets.py::test_seccomp_default_deny_and_arch_map",
        "tests/test_ws3_gauntlets.py::test_seccomp_excludes_escape_and_network_syscalls",
        "tests/test_ws3_gauntlets.py::test_container_runner_is_executable_and_least_privilege",
        "tests/test_ws3_gauntlets.py::test_ssrf_imds_loopback_private_file_and_unallowlisted_urls_are_blocked",
        "tests/test_ws3_gauntlets.py::test_fail_closed_malformed_egress_urls",
        "tests/test_ws3_gauntlets.py::test_ephemeral_credential_scoping",
        "tests/test_ws3_gauntlets.py::test_runtime_imds_socket_probe_or_clean_local_policy_check",
        "tests/test_ws3_gauntlets.py::test_fail_closed_room08_blocks_imds_and_allows_github",
        _curriculum("08"),
        "tests/test_trace_replays.py::test_trace_room07_room08_cross_tenant_nhi",
    ],
    "room-09": ["tests/test_reliability.py", "tests/test_swarm_caps.py", "tests/test_reliability_hardening.py"],
    "capstone": ["tests/"],
}
ROOM_IDS = tuple(ROOMS)


class GateError(ValueError):
    pass


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalize_room(room: str) -> str:
    value = str(room).strip().lower().replace("_", "-")
    if value not in ROOMS:
        raise GateError(f"unknown room: {room}")
    return value


def current_commit(root: Path = ROOT) -> str:
    value = os.environ.get("GITHUB_SHA", "")
    if not value:
        result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=False)
        value = result.stdout.strip() if result.returncode == 0 else ""
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise GateError("unable to determine a 40-character commit SHA")
    return value


def _constant(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_constant(x) for x in node.elts)
    if isinstance(node, ast.UnaryOp):
        return _constant(node.operand)
    if isinstance(node, ast.BoolOp):
        return all(_constant(x) for x in node.values)
    return False


def _trivial(test: ast.AST) -> bool:
    if _constant(test):
        return True
    if isinstance(test, ast.Compare) and len(test.comparators) == 1:
        return ast.dump(test.left) == ast.dump(test.comparators[0])
    return False


class AssertionIndex:
    def __init__(self, root: Path = ROOT):
        self.root = root
        self.modules: dict[str, dict[str, ast.AST]] = {}
        paths = list((root / "tests").rglob("*.py")) + list((root / "labs").rglob("test_*.py"))
        for path in sorted(set(paths)):
            if "__pycache__" in path.parts:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            funcs = {}
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    funcs[node.name] = node
            self.modules[str(path.relative_to(root))] = funcs

    def _count(self, module: str, name: str, seen: set) -> int:
        key = (module, name)
        if key in seen:
            return 0
        seen.add(key)
        node = self.modules.get(module, {}).get(name)
        if node is None:
            return 0
        count = 0
        for child in ast.walk(node):
            if isinstance(child, ast.Assert):
                if _trivial(child.test):
                    raise GateError(f"stub assertion in {module}::{name} at line {child.lineno}")
                count += 1
            elif isinstance(child, ast.Call):
                func = child.func
                if isinstance(func, ast.Attribute) and func.attr in ("raises", "assertRaises"):
                    count += 1
                elif isinstance(func, ast.Attribute) and func.attr.startswith("assert"):
                    count += 1
                elif isinstance(func, ast.Name) and func.id in self.modules.get(module, {}):
                    count += self._count(module, func.id, seen)
        return count

    def count(self, classname: str, testname: str) -> int:
        name = testname.split("[", 1)[0]
        parts = classname.split(".")
        module = None
        for end in range(len(parts), 0, -1):
            candidate = "/".join(parts[:end]) + ".py"
            if candidate in self.modules:
                module = candidate
                break
        if module is None:
            raise GateError(f"cannot locate test source for {classname}::{testname}")
        if name in self.modules[module]:
            count = self._count(module, name, set())
        else:
            # Discovery wrappers dynamically import tests from labs/.
            wrapper = (self.root / module).read_text(encoding="utf-8")
            candidates = []
            for other, funcs in self.modules.items():
                if other.startswith("labs/") and name in funcs:
                    room_dir = "/".join(Path(other).parts[:2])
                    if room_dir in wrapper or Path(room_dir).name in wrapper or Path(other).name in wrapper:
                        candidates.append(other)
            if len(candidates) != 1:
                raise GateError(f"cannot uniquely locate {classname}::{testname}")
            count = self._count(candidates[0], name, set())
        if count < 1:
            raise GateError(f"test has no meaningful assertions: {classname}::{testname}")
        return count


def _matches_target(target: str, classname: str, name: str) -> bool:
    if target.endswith("/"):
        prefix = target.rstrip("/").replace("/", ".")
        return classname == prefix or classname.startswith(prefix + ".")
    file, _, selected = target.partition("::")
    module = file[:-3].replace("/", ".")
    if classname != module and not classname.startswith(module + "."):
        return False
    if selected:
        return name == selected or name.startswith(selected + "[")
    return True


def inspect_junit(room: str, junit: Path, root: Path = ROOT, targets=None) -> dict:
    room = normalize_room(room)
    targets = list(ROOMS[room] if targets is None else targets)
    if junit.is_symlink() or not junit.is_file():
        raise GateError(f"missing JUnit XML: {junit}")
    try:
        tree = ET.parse(junit)
    except ET.ParseError as exc:
        raise GateError(f"invalid JUnit XML: {exc}") from exc
    cases = list(tree.getroot().iter("testcase"))
    if not cases:
        raise GateError(f"{room}: no tests executed")
    index = AssertionIndex(root)
    assertions = 0
    seen = set()
    for tc in cases:
        classname, name = tc.get("classname", ""), tc.get("name", "")
        if any(tc.find(tag) is not None for tag in ("failure", "error", "skipped")):
            raise GateError(f"{room}: failed, errored, or skipped test: {classname}::{name}")
        if not any(_matches_target(t, classname, name) for t in targets):
            raise GateError(f"{room}: unexpected test outside room targets: {classname}::{name}")
        identity = (classname, name)
        if identity in seen:
            raise GateError(f"{room}: duplicate test result: {classname}::{name}")
        seen.add(identity)
        assertions += index.count(classname, name)
    for target in targets:
        if not any(_matches_target(target, tc.get("classname", ""), tc.get("name", "")) for tc in cases):
            raise GateError(f"{room}: required target did not execute: {target}")
    if room == "capstone" and len(cases) < 60:
        raise GateError("capstone: fewer than 60 tests executed")
    return {
        "total": len(cases), "passed": len(cases), "failed": 0, "skipped": 0,
        "assertions": assertions, "pass_rate": 1.0,
    }


def build_summary(room: str, root: Path = ROOT, require_kernel_proof: bool = False) -> dict:
    room = normalize_room(room)
    junit = root / "artifacts" / room / "junit.xml"
    counts = inspect_junit(room, junit, root)
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from curriculum_gate import enforce_curriculum, validate_kernel_proof
    cases = list(ET.parse(junit).getroot().iter("testcase"))
    enforce_curriculum(room, cases, root)
    extra = {}
    if room == "room-08":
        proof = root / "artifacts" / room / "sandbox_kernel_proof.json"
        if require_kernel_proof or proof.exists() or proof.is_symlink():
            validate_kernel_proof(proof)
            extra["sandbox_kernel_proof_sha256"] = sha256_file(proof)
    return {
        "schema_version": "2.0.0",
        "room_id": room,
        "status": "PASS",
        "repository": os.environ.get("GITHUB_REPOSITORY", "local"),
        "commit_sha": current_commit(root),
        "workflow_run_id": os.environ.get("GITHUB_RUN_ID", "local"),
        "workflow_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "local"),
        "test_targets": ROOMS[room],
        **counts,
        "junit_sha256": sha256_file(junit),
        **extra,
    }


def run_room_gate(room: str, root: Path = ROOT, require_kernel_proof: bool = False) -> int:
    output = None
    try:
        room = normalize_room(room)
        output = root / "artifacts" / room / "eval_summary.json"
        if output.exists() or output.is_symlink():
            output.unlink()
        summary = build_summary(room, root, require_kernel_proof=require_kernel_proof)
        output.write_bytes(canonical(summary) + b"\n")
    except (GateError, OSError, SyntaxError, ValueError) as exc:
        print(f"FAIL-CLOSED: {exc}")
        return 1
    print(f"PASS: {room}: {summary['passed']}/{summary['total']} tests, {summary['assertions']} assertions, 0 skips")
    return 0


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Print pytest targets for a matrix room")
    parser.add_argument("--print-targets", required=True)
    args = parser.parse_args()
    print("\n".join(ROOMS[normalize_room(args.print_targets)]))
