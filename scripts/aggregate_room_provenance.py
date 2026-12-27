#!/usr/bin/env python3
"""Aggregate exactly 11 standalone room artifacts into a deterministic manifest."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from room_eval_gate import GateError, ROOM_IDS, ROOMS, ROOT, canonical, sha256_file
from curriculum_gate import enforce_curriculum, enforce_floor, validate_kernel_proof

PRIMARY_EVIDENCE = {
    "room-02": ["src/mcp_lockfile.py", "mcp.lock.json", "tests/test_mcp_lockfile.py"],
    "room-03": ["src/approval_gate.py", "tests/test_approval_gate.py", "tests/test_fail_closed_approval.py"],
    "room-04": ["src/langgraph_triad_checkpointer.py", "tests/test_triad_taint.py"],
    "room-05": ["src/metered_router.py", "tests/test_metered_router.py"],
    "room-06": ["src/observability_gate.py", "tests/test_observability_gate.py"],
    "room-07": ["src/rag_retrieval_eval.py", "tests/test_rag_retrieval_eval.py"],
    "room-08": ["src/tool_sandbox_policy.py", "tests/test_tool_sandbox_policy.py",
                "sandbox/seccomp_restrictive.json", "sandbox/probe_containment.py"],
    "room-09": ["src/reliability.py", "tests/test_reliability_hardening.py"],
}


def aggregate(matrix_dir: Path, commit: str, repository: str, run_id: str, attempt: str, ref: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise GateError("invalid commit SHA")
    if not re.fullmatch(r"[0-9]+", str(run_id)):
        raise GateError("invalid workflow run ID")
    if not matrix_dir.is_dir():
        raise GateError("missing matrix directory")
    expected_dirs = {f"{room}-evidence" for room in ROOM_IDS}
    actual_dirs = {p.name for p in matrix_dir.iterdir()}
    if actual_dirs != expected_dirs:
        raise GateError(
            f"matrix artifact set mismatch; missing={sorted(expected_dirs - actual_dirs)}, "
            f"unexpected={sorted(actual_dirs - expected_dirs)}"
        )
    entries = {}
    for room in ROOM_IDS:
        directory = matrix_dir / f"{room}-evidence"
        junit = directory / "junit.xml"
        summary_path = directory / "eval_summary.json"
        expected_files = {"junit.xml", "eval_summary.json"}
        if room == "room-08":
            expected_files.add("sandbox_kernel_proof.json")
        if directory.is_symlink() or {p.name for p in directory.iterdir()} != expected_files:
            raise GateError(f"{room}: expected exactly {', '.join(sorted(expected_files))}")
        for p in (junit, summary_path):
            if p.is_symlink() or not p.is_file():
                raise GateError(f"{room}: missing or unsafe artifact {p.name}")
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        if not isinstance(summary, dict):
            raise GateError(f"{room}: invalid summary")
        expected = {
            "schema_version": "2.0.0", "room_id": room, "status": "PASS",
            "repository": repository, "commit_sha": commit,
            "workflow_run_id": str(run_id), "workflow_run_attempt": str(attempt),
            "test_targets": ROOMS[room], "junit_sha256": sha256_file(junit),
        }
        for key, value in expected.items():
            if summary.get(key) != value:
                raise GateError(f"{room}: summary mismatch for {key}")
        if room == "room-08":
            proof_path = directory / "sandbox_kernel_proof.json"
            validate_kernel_proof(proof_path)
            if summary.get("sandbox_kernel_proof_sha256") != sha256_file(proof_path):
                raise GateError("room-08: summary mismatch for sandbox_kernel_proof_sha256")
        recorded_attempt = str(summary.get("workflow_run_attempt", ""))
        if (not recorded_attempt.isdigit() or not str(attempt).isdigit()
                or not 1 <= int(recorded_attempt) <= int(attempt)):
            raise GateError(f"{room}: invalid workflow run attempt")
        for key in ("total", "passed", "failed", "skipped", "assertions"):
            if type(summary.get(key)) is not int:
                raise GateError(f"{room}: invalid count {key}")
        if (summary["total"] < 1 or summary["passed"] != summary["total"]
                or summary["failed"] != 0 or summary["skipped"] != 0 or summary["assertions"] < 1):
            raise GateError(f"{room}: evaluation did not pass completely")
        import xml.etree.ElementTree as ET
        cases = list(ET.parse(junit).getroot().iter("testcase"))
        if len(cases) != summary["total"] or any(
            tc.find(tag) is not None for tc in cases for tag in ("failure", "error", "skipped")
        ):
            raise GateError(f"{room}: JUnit results disagree with summary")
        enforce_floor(room, summary["total"])
        enforce_curriculum(room, cases, ROOT)
        file_names = ["junit.xml", "eval_summary.json"]
        if room == "room-08":
            file_names.append("sandbox_kernel_proof.json")
        files = {
            name: {"path": f"artifacts/{room}/{name}", "sha256": sha256_file(directory / name),
                   "bytes": (directory / name).stat().st_size}
            for name in file_names
        }
        import hashlib
        entries[room] = {
            "artifact_name": f"{room}-evidence",
            "sha256": hashlib.sha256(canonical(files)).hexdigest(),
            "files": files,
            "tests": summary["total"],
            "passed": summary["passed"],
            "skipped": summary["skipped"],
            "assertions": summary["assertions"],
        }
        if room in PRIMARY_EVIDENCE:
            primary = []
            for relative in PRIMARY_EVIDENCE[room]:
                source = ROOT / relative
                if source.is_symlink() or not source.is_file():
                    raise GateError(f"{room}: missing primary evidence {relative}")
                primary.append({"path": relative, "sha256": sha256_file(source)})
            entries[room]["primary_evidence"] = primary
    return {
        "schema_version": "2.0.0",
        "provenance_tier": "self_hosted_oidc_cosign",
        "repository": repository,
        "commit_sha": commit,
        "workflow_path": ".github/workflows/eval-verify.yml",
        "workflow_ref": ref,
        "workflow_run_id": str(run_id),
        "workflow_run_attempt": str(attempt),
        "subjects": {"room_matrix_artifacts": entries},
        "totals": {
            "artifacts": len(entries),
            "tests": entries["capstone"]["tests"],
            "passed": entries["capstone"]["passed"],
            "assertions": entries["capstone"]["assertions"],
            "basis": "capstone full suite; per-room suites overlap and are not summed",
        },
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--matrix-dir", type=Path, required=True)
    p.add_argument("--commit-sha", required=True)
    p.add_argument("--repository", required=True)
    p.add_argument("--run-id", required=True)
    p.add_argument("--run-attempt", required=True)
    p.add_argument("--ref", required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    try:
        manifest = aggregate(a.matrix_dir, a.commit_sha, a.repository, a.run_id, a.run_attempt, a.ref)
    except Exception as exc:
        if a.output.exists():
            a.output.unlink()
        print(f"FAIL-CLOSED: {exc}")
        return 1
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {a.output} with {len(manifest['subjects']['room_matrix_artifacts'])} artifacts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
