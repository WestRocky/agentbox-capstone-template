"""Room 06: standalone evaluation gates, workflow isolation, and manifest aggregation."""
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from aggregate_room_provenance import aggregate  # noqa: E402
from room_eval_gate import ROOM_IDS, ROOMS, GateError, AssertionIndex, inspect_junit, sha256_file  # noqa: E402

COMMIT = "a" * 40


def _junit(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"<testsuites><testsuite>{body}</testsuite></testsuites>", encoding="utf-8")
    return path


@pytest.fixture
def sample_repo(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_sample.py").write_text(
        "def test_real():\n    assert sum([1, 2]) == 3\n\n"
        "def test_stub():\n    assert True\n\n"
        "def test_empty():\n    value = 1\n",
        encoding="utf-8",
    )
    return tmp_path


def test_room06_real_assertion_is_counted(sample_repo):
    xml = _junit(sample_repo / "junit.xml", '<testcase classname="tests.test_sample" name="test_real"/>')
    result = inspect_junit("room-06", xml, sample_repo, ["tests/test_sample.py"])
    assert result["passed"] == 1
    assert result["assertions"] == 1


@pytest.mark.parametrize("name", ["test_stub", "test_empty"])
def test_room06_stub_tests_fail_closed(sample_repo, name):
    xml = _junit(sample_repo / "junit.xml", f'<testcase classname="tests.test_sample" name="{name}"/>')
    with pytest.raises(GateError):
        inspect_junit("room-06", xml, sample_repo, ["tests/test_sample.py"])


@pytest.mark.parametrize("outcome", ["skipped", "failure", "error"])
def test_room06_nonpassing_tests_fail_closed(sample_repo, outcome):
    xml = _junit(sample_repo / "junit.xml",
                 f'<testcase classname="tests.test_sample" name="test_real"><{outcome}/></testcase>')
    with pytest.raises(GateError):
        inspect_junit("room-06", xml, sample_repo, ["tests/test_sample.py"])


def test_room06_missing_and_empty_results_fail_closed(sample_repo):
    with pytest.raises(GateError):
        inspect_junit("room-06", sample_repo / "missing.xml", sample_repo, ["tests/test_sample.py"])
    xml = _junit(sample_repo / "empty.xml", "")
    with pytest.raises(GateError):
        inspect_junit("room-06", xml, sample_repo, ["tests/test_sample.py"])


def test_room06_wrong_room_and_missing_target_fail_closed(sample_repo):
    xml = _junit(sample_repo / "junit.xml", '<testcase classname="tests.test_sample" name="test_real"/>')
    with pytest.raises(GateError):
        inspect_junit("room-06", xml, sample_repo, ["tests/test_other.py"])


def _matrix(tmp_path):
    from curriculum_gate import MIN_TESTS, REQUIRED_GROUPS
    base = tmp_path / "matrix"
    for room in ROOM_IDS:
        d = base / f"{room}-evidence"
        groups = []
        for current in (REQUIRED_GROUPS if room == "capstone" else [room]):
            groups.extend(REQUIRED_GROUPS.get(current, []))
        groups += [f"test_real_{i}" for i in range(max(0, MIN_TESTS[room] - len(groups)))]
        body = "".join(f'<testcase classname="tests.test_sample" name="{name}"/>' for name in groups)
        xml = _junit(d / "junit.xml", body)
        summary = {
            "schema_version": "2.0.0", "room_id": room, "status": "PASS",
            "repository": "example/repo", "commit_sha": COMMIT,
            "workflow_run_id": "1", "workflow_run_attempt": "1",
            "test_targets": ROOMS[room], "junit_sha256": sha256_file(xml),
            "total": len(groups), "passed": len(groups), "failed": 0, "skipped": 0, "assertions": 1,
        }
        if room == "room-08":
            # Synthetic fixture for aggregation unit tests only; CI generates the real proof.
            proof = {
                "schema_version": "1.0.0", "room_id": "room-08", "status": "PASS",
                "checks": {
                    "network_isolation": {"target": "169.254.169.254:80", "errno": 101,
                                          "error": "ENETUNREACH", "passed": True},
                    "read_only_etc": {"path": "/etc/pwned", "errno": 30, "error": "EROFS", "passed": True},
                    "read_only_root": {"path": "/tmp_escape", "errno": 30, "error": "EROFS", "passed": True},
                    "non_root": {"euid": 65534, "egid": 65534, "passed": True},
                    "seccomp": {"calls": {
                        name: {"return_value": -1, "errno": 1, "passed": True}
                        for name in ("ptrace", "mount", "unshare", "bpf", "kexec_load")
                    }, "passed": True},
                    "process_security": {"NoNewPrivs": "1", "Seccomp": "2", "CapEff": "0",
                                         "CapPrm": "0", "CapBnd": "0", "passed": True},
                },
            }
            proof_path = d / "sandbox_kernel_proof.json"
            proof_path.write_text(json.dumps(proof), encoding="utf-8")
            summary["sandbox_kernel_proof_sha256"] = sha256_file(proof_path)
        (d / "eval_summary.json").write_text(json.dumps(summary), encoding="utf-8")
    return base


def test_room06_aggregation_is_complete_and_deterministic(tmp_path):
    base = _matrix(tmp_path)
    args = (base, COMMIT, "example/repo", "1", "1", "refs/heads/main")
    first = aggregate(*args)
    assert first == aggregate(*args)
    assert list(first["subjects"]["room_matrix_artifacts"]) == [f"room-{i:02d}" for i in range(10)] + ["capstone"]


@pytest.mark.parametrize("mutation", ["missing", "tampered", "wrong_commit"])
def test_room06_aggregation_rejects_incomplete_or_tampered_evidence(tmp_path, mutation):
    base = _matrix(tmp_path)
    d = base / "room-04-evidence"
    if mutation == "missing":
        (d / "junit.xml").unlink()
    elif mutation == "tampered":
        with (d / "junit.xml").open("a", encoding="utf-8") as fh:
            fh.write("<!-- changed -->")
    else:
        p = d / "eval_summary.json"
        value = json.loads(p.read_text(encoding="utf-8"))
        value["commit_sha"] = "b" * 40
        p.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises((GateError, OSError)):
        aggregate(base, COMMIT, "example/repo", "1", "1", "refs/heads/main")


def test_room06_workflow_pins_actions_and_isolates_signing():
    text = (ROOT / ".github" / "workflows" / "eval-verify.yml").read_text(encoding="utf-8")
    uses = re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)", text, flags=re.M)
    assert len(uses) > 0
    assert all(re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", action) for action in uses)
    jobs = text.split("\njobs:\n", 1)[1]
    blocks = re.split(r"(?m)^  (?=[a-z][a-z0-9-]*:\s*$)", jobs)
    parsed = {block.split(":", 1)[0]: block for block in blocks if block.strip()}
    assert "room-matrix" in parsed
    assert "aggregate-provenance" in parsed
    assert "sign-provenance" in parsed
    assert "id-token: write" not in parsed["room-matrix"]
    assert "id-token: write" not in parsed["eval"]
    assert "id-token: write" not in parsed["aggregate-provenance"]
    assert "id-token: write" in parsed["sign-provenance"]
    assert "pytest" not in parsed["sign-provenance"]
    for room in ROOM_IDS:
        assert f"- room_id: {room}\n" in parsed["room-matrix"]
