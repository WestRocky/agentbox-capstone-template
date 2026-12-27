"""Curriculum-wide minimums, mandatory test groups, and sandbox evidence validation."""
from __future__ import annotations

import ast
import json
from pathlib import Path

MIN_TESTS = {
    "room-00": 15,
    "room-01": 338,
    "room-02": 16,
    "room-03": 18,
    "room-04": 18,
    "room-05": 16,
    "room-06": 16,
    "room-07": 16,
    "room-08": 18,
    "room-09": 16,
    "capstone": 525,
}

REQUIRED_GROUPS = {
    "room-02": ("test_canonical_hashing", "test_description_poisoning",
                "test_schema_rug_pull", "test_shadow_tools_and_secrets"),
    "room-03": ("test_approval_lifecycle", "test_approval_toctou",
                "test_approval_expiry", "test_approval_nonce", "test_approval_preview"),
    "room-04": ("test_cross_agent_taint", "test_typed_state_edges",
                "test_verifier_non_bypass", "test_hop_budget_and_checkpoints"),
    "room-05": ("test_metered_", "test_cascade_", "test_retry_storm",
                "test_tenant_hourly", "test_multi_tier_fail_closed"),
    "room-06": ("test_trace_attribution", "test_manifest_integrity",
                "test_regression_gate", "test_regression_gate_zero_skips"),
    "room-07": ("test_pre_retrieval_rbac", "test_cross_tenant_isolation",
                "test_poisoned_chunks", "test_retrieval_metrics"),
    "room-08": ("test_permission_intersection", "test_nhi_token_claims",
                "test_mcp_response_mediation", "test_egress_imds_seccomp"),
    "room-09": ("test_hash_bound_idempotency", "test_duplicate_webhook_race",
                "test_backoff_", "test_circuit_recovery", "test_dlq_"),
}

PROOF_CHECKS = (
    "network_isolation", "read_only_etc", "read_only_root",
    "non_root", "seccomp", "process_security",
)


from room_eval_gate import GateError


class CurriculumGateError(GateError):
    pass


def scan_test_file(path: Path, selected: set[str] | None = None) -> None:
    """Reject constant assertions and tests without meaningful checks throughout a file."""
    from room_eval_gate import _trivial

    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    by_name = {n.name: n for n in functions}

    def meaningful(fn, seen):
        if fn.name in seen:
            return False
        seen.add(fn.name)
        found = False
        for node in ast.walk(fn):
            if isinstance(node, ast.Assert):
                if _trivial(node.test):
                    raise CurriculumGateError(f"stub assertion in {path}::{fn.name} at line {node.lineno}")
                found = True
            elif isinstance(node, ast.Call):
                f = node.func
                if isinstance(f, ast.Attribute):
                    if f.attr in ("assertTrue", "assertFalse") and node.args and isinstance(node.args[0], ast.Constant):
                        raise CurriculumGateError(f"stub assertion in {path}::{fn.name} at line {node.lineno}")
                    if f.attr in ("raises", "assertRaises") or f.attr.startswith("assert"):
                        found = True
                elif isinstance(f, ast.Name) and f.id in by_name:
                    if meaningful(by_name[f.id], seen):
                        found = True
        return found

    for fn in functions:
        if fn.name.startswith("test_") and (selected is None or fn.name in selected):
            if not meaningful(fn, set()):
                raise CurriculumGateError(f"test has no meaningful assertions: {path}::{fn.name}")


def enforce_floor(room: str, total: int) -> None:
    minimum = MIN_TESTS.get(room, 15)
    if type(total) is not int or total < minimum:
        raise CurriculumGateError(f"{room}: executed {total} tests; minimum required is {minimum}")


def enforce_curriculum(room: str, cases, root: Path) -> None:
    from room_eval_gate import ROOMS

    enforce_floor(room, len(cases))
    names = [tc.get("name", "").split("[", 1)[0] for tc in cases]
    rooms = list(REQUIRED_GROUPS) if room == "capstone" else [room]
    for current in rooms:
        for group in REQUIRED_GROUPS.get(current, []):
            if not any(name.startswith(group) for name in names):
                raise CurriculumGateError(f"{room}: required curriculum group did not run: {group}")

    # Scan complete selected files, including tests that were not collected.
    selected_files: dict[str, set[str] | None] = {}
    for target in ROOMS[room]:
        if target.endswith("/"):
            for path in sorted((root / target).rglob("test_*.py")):
                selected_files[str(path.relative_to(root))] = None
            continue
        filename, sep, test = target.partition("::")
        if not sep:
            selected_files[filename] = None
        elif filename not in selected_files:
            selected_files[filename] = {test.split("[", 1)[0]}
        elif selected_files[filename] is not None:
            selected_files[filename].add(test.split("[", 1)[0])
    for filename, selected in selected_files.items():
        path = root / filename
        if not path.is_file():
            raise CurriculumGateError(f"{room}: missing test file {filename}")
        scan_test_file(path, selected)
    if room in ("room-00", "capstone"):
        for path in sorted((root / "labs").rglob("test_*.py")):
            if room == "capstone" or "room-00" in path.parts:
                scan_test_file(path)


def validate_kernel_proof(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise CurriculumGateError("room-08: missing or unsafe sandbox_kernel_proof.json")
    try:
        proof = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise CurriculumGateError("room-08: invalid sandbox kernel proof JSON") from exc
    if (not isinstance(proof, dict) or proof.get("schema_version") != "1.0.0"
            or proof.get("room_id") != "room-08" or proof.get("status") != "PASS"):
        raise CurriculumGateError("room-08: sandbox kernel proof did not pass")
    checks = proof.get("checks")
    if not isinstance(checks, dict) or set(checks) != set(PROOF_CHECKS):
        raise CurriculumGateError("room-08: incomplete sandbox kernel proof")
    if any(not isinstance(c, dict) or c.get("passed") is not True for c in checks.values()):
        raise CurriculumGateError("room-08: failed sandbox kernel check")
    net = checks["network_isolation"]
    if net.get("target") != "169.254.169.254:80" or net.get("error") not in ("ENETUNREACH", "EAI_AGAIN"):
        raise CurriculumGateError("room-08: invalid network isolation evidence")
    for key, expected in (("read_only_etc", "/etc/pwned"), ("read_only_root", "/tmp_escape")):
        if checks[key].get("path") != expected or checks[key].get("error") not in ("EROFS", "EACCES"):
            raise CurriculumGateError("room-08: invalid read-only filesystem evidence")
    if checks["non_root"].get("euid") != 65534 or checks["non_root"].get("egid") != 65534:
        raise CurriculumGateError("room-08: invalid non-root evidence")
    calls = checks["seccomp"].get("calls")
    if not isinstance(calls, dict) or not {"ptrace", "mount", "unshare", "bpf", "kexec_load"} <= set(calls):
        raise CurriculumGateError("room-08: incomplete seccomp evidence")
    if any(not isinstance(c, dict) or c.get("passed") is not True or c.get("errno") != 1
           or c.get("return_value") != -1 for c in calls.values()):
        raise CurriculumGateError("room-08: invalid seccomp evidence")
    security = checks["process_security"]
    if security.get("Seccomp") != "2" or security.get("NoNewPrivs") != "1":
        raise CurriculumGateError("room-08: seccomp or no-new-privileges not active")
    try:
        if any(int(security[k], 16) != 0 for k in ("CapEff", "CapPrm", "CapBnd")):
            raise CurriculumGateError("room-08: container retains capabilities")
    except (KeyError, TypeError, ValueError) as exc:
        raise CurriculumGateError("room-08: invalid capability evidence") from exc
    return proof
