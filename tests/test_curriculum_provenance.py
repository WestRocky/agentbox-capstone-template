"""Tests for stricter curriculum gates and signed sandbox evidence."""
import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from aggregate_room_provenance import aggregate  # noqa: E402
from curriculum_gate import MIN_TESTS, enforce_floor, scan_test_file, validate_kernel_proof  # noqa: E402
from room_eval_gate import GateError, build_summary  # noqa: E402
from tests.test_room06_eval_gates import COMMIT, _matrix  # noqa: E402


def test_curriculum_gate_rejects_each_room_below_minimum():
    for room, minimum in MIN_TESTS.items():
        enforce_floor(room, minimum)
        with pytest.raises(GateError, match="minimum required"):
            enforce_floor(room, minimum - 1)


def test_curriculum_gate_scans_unexecuted_stub_tests(tmp_path):
    path = tmp_path / "test_hidden.py"
    path.write_text('\n'.join(["def test_real():", "    assert len([1]) == 1", "", "def test_hidden():", "    assert True", ""]))
    with pytest.raises(GateError, match="stub assertion"):
        scan_test_file(path)
    path.write_text('\n'.join(["import unittest", "class T(unittest.TestCase):", "    def test_hidden(self):", "        self.assertTrue(True)", ""]))
    with pytest.raises(GateError, match="stub assertion"):
        scan_test_file(path)
    path.write_text('\n'.join(["def test_empty():", "    pass", ""]))
    with pytest.raises(GateError, match="no meaningful assertions"):
        scan_test_file(path)

def test_curriculum_gate_requires_kernel_proof_in_ci(tmp_path, monkeypatch):
    import shutil
    import xml.etree.ElementTree as ET
    import room_eval_gate

    base = _matrix(tmp_path)
    room = tmp_path / "artifacts" / "room-08"
    room.mkdir(parents=True)
    content = (base / "room-08-evidence" / "junit.xml").read_text()
    content = content.replace("tests.test_sample", "tests.test_tool_sandbox_policy")
    (room / "junit.xml").write_text(content)
    (tmp_path / "tests").mkdir()
    cases = ET.fromstring(content).iter("testcase")
    (tmp_path / "tests" / "test_tool_sandbox_policy.py").write_text(
        "".join("def " + case.get("name") + "():" + chr(10) + "    assert len([1, 2]) == 2" + chr(10)
                for case in cases)
    )
    monkeypatch.setitem(room_eval_gate.ROOMS, "room-08", ["tests/test_tool_sandbox_policy.py"])
    monkeypatch.setenv("GITHUB_SHA", COMMIT)
    with pytest.raises(GateError, match="sandbox_kernel_proof"):
        build_summary("room-08", tmp_path, require_kernel_proof=True)
    shutil.copyfile(base / "room-08-evidence" / "sandbox_kernel_proof.json",
                    room / "sandbox_kernel_proof.json")
    summary = build_summary("room-08", tmp_path, require_kernel_proof=True)
    assert summary["sandbox_kernel_proof_sha256"] == room_eval_gate.sha256_file(room / "sandbox_kernel_proof.json")


@pytest.mark.parametrize("mutation", ["missing", "failed", "tampered", "root"])
def test_curriculum_provenance_rejects_invalid_kernel_proof(tmp_path, mutation):
    base = _matrix(tmp_path)
    path = base / "room-08-evidence" / "sandbox_kernel_proof.json"
    if mutation == "missing":
        path.unlink()
    else:
        proof = json.loads(path.read_text())
        if mutation == "failed":
            proof["status"] = "FAIL"
        elif mutation == "root":
            proof["checks"]["non_root"]["euid"] = 0
        else:
            proof["extra"] = "changed after room gate"
        path.write_text(json.dumps(proof))
    with pytest.raises(GateError):
        aggregate(base, COMMIT, "example/repo", "1", "1", "refs/heads/main")


def test_curriculum_provenance_binds_kernel_proof_and_primary_evidence(tmp_path):
    import hashlib
    base = _matrix(tmp_path)
    manifest = aggregate(base, COMMIT, "example/repo", "1", "1", "refs/heads/main")
    rooms = manifest["subjects"]["room_matrix_artifacts"]
    proof = base / "room-08-evidence" / "sandbox_kernel_proof.json"
    recorded = rooms["room-08"]["files"]["sandbox_kernel_proof.json"]
    assert recorded["path"] == "artifacts/room-08/sandbox_kernel_proof.json"
    assert recorded["sha256"] == hashlib.sha256(proof.read_bytes()).hexdigest()
    room03 = [item["path"] for item in rooms["room-03"]["primary_evidence"]]
    assert "src/approval_gate.py" in room03
    assert all(not path.endswith(".n8n.json") for path in room03)


def test_curriculum_provenance_rejects_missing_required_group(tmp_path):
    import xml.etree.ElementTree as ET
    from room_eval_gate import sha256_file
    base = _matrix(tmp_path)
    directory = base / "room-04-evidence"
    tree = ET.parse(directory / "junit.xml")
    for case in tree.getroot().iter("testcase"):
        if case.get("name", "").startswith("test_cross_agent_taint"):
            case.set("name", "test_unrelated")
    tree.write(directory / "junit.xml")
    summary_path = directory / "eval_summary.json"
    summary = json.loads(summary_path.read_text())
    summary["junit_sha256"] = sha256_file(directory / "junit.xml")
    summary_path.write_text(json.dumps(summary))
    with pytest.raises(GateError, match="required curriculum group"):
        aggregate(base, COMMIT, "example/repo", "1", "1", "refs/heads/main")


def test_curriculum_sandbox_profile_denies_dangerous_syscalls():
    profile = json.loads((ROOT / "sandbox/seccomp_restrictive.json").read_text())
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    assert profile["defaultErrnoRet"] == 1
    allowed = {name for rule in profile["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW"
               for name in rule["names"]}
    dangerous = {"ptrace", "mount", "bpf", "kexec_load", "unshare", "setns"}
    assert not allowed & dangerous
    assert {"read", "write", "openat", "socket", "connect"} <= allowed
