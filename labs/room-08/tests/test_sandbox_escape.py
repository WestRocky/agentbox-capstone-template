"""Room 08: seccomp default-deny, container flags, SSRF, and scoped tokens."""

from __future__ import annotations

import json
import os
import stat
import sys
import time
from pathlib import Path

import pytest

ROOM_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
ROOM_SRC = ROOM_ROOT / "src"
for path in (str(REPO_ROOT), str(ROOM_SRC)):
    if path not in sys.path:
        sys.path.insert(0, path)

from sandbox_guard import (  # noqa: E402
    ALLOWED_EGRESS_HOSTS,
    probe_imds_socket,
    validate_ephemeral_token,
    validate_tool_egress_url,
)

SECCOMP_PATH = ROOM_ROOT / "seccomp-profile.json"
RUNNER_PATH = ROOM_ROOT / "scripts" / "run_sandboxed_tool.sh"
REPORT_PATH = ROOM_ROOT / "eval_report.json"
FORBIDDEN_SYSCALLS = (
    "ptrace",
    "mount",
    "umount2",
    "unshare",
    "setns",
    "bpf",
    "kexec_load",
    "socket",
    "connect",
    "clone3",
)
BLOCKED_URLS = (
    "http://api.github.com/repos/WestRocky/agentbox-capstone-template",
    "https://localhost/latest/meta-data/",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://169.254.169.254/latest/meta-data/",
    "https://127.0.0.1/admin",
    "https://10.0.0.8/internal",
    "file:///etc/passwd",
    "https://evil.example.invalid/exfil",
)
RUNNER_FLAGS = (
    "docker run --rm",
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    '--security-opt="seccomp=${PROFILE_PATH}"',
    "--user 10001:10001",
    "--pids-limit=32",
    "--memory=256m",
    "--memory-swap=256m",
    "--cpus=0.5",
    "--tmpfs /tmp:rw,noexec,nosuid,size=16m",
    "/sandbox/tool.py:ro",
    "SCOPED_TOOL_TOKEN",
    "SCOPED_TOKEN_EXPIRES_AT",
    "SCOPED_TOKEN_AUDIENCE=room08:readonly",
    "ephem_",
)


def _allowed_syscalls(profile: dict) -> set[str]:
    names: set[str] = set()
    for rule in profile.get("syscalls", []):
        if rule.get("action") == "SCMP_ACT_ALLOW":
            names.update(rule.get("names") or [])
    return names


@pytest.fixture(scope="session", autouse=True)
def write_room08_eval_report(request: pytest.FixtureRequest):
    started = time.time()
    yield
    failed = int(getattr(request.session, "testsfailed", 0) or 0)
    report = {
        "room_id": "ROOM-08",
        "blind_suite_version": "room-08-v2.0.0",
        "metrics": {
            "forbidden_syscalls_excluded": len(FORBIDDEN_SYSCALLS),
            "blocked_urls": len(BLOCKED_URLS),
            "allowlisted_hosts": sorted(ALLOWED_EGRESS_HOSTS),
            "elapsed_s": round(time.time() - started, 3),
            "failed_tests": failed,
        },
        "verdict": "PASS" if failed == 0 else "FAIL",
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def test_seccomp_default_deny_and_arch_map() -> None:
    profile = json.loads(SECCOMP_PATH.read_text(encoding="utf-8"))
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    assert profile["defaultErrnoRet"] == 1
    arch = {entry["architecture"]: entry.get("subArchitectures") for entry in profile["archMap"]}
    assert arch["SCMP_ARCH_X86_64"] == ["SCMP_ARCH_X86", "SCMP_ARCH_X32"]
    assert arch["SCMP_ARCH_AARCH64"] == ["SCMP_ARCH_ARM"]
    allowed = _allowed_syscalls(profile)
    assert "read" in allowed
    assert "write" in allowed
    assert "execve" in allowed
    assert allowed, "minimal runtime allowlist must not be empty"


def test_seccomp_excludes_escape_and_network_syscalls() -> None:
    profile = json.loads(SECCOMP_PATH.read_text(encoding="utf-8"))
    allowed = _allowed_syscalls(profile)
    present = [name for name in FORBIDDEN_SYSCALLS if name in allowed]
    assert present == [], present
    raw = SECCOMP_PATH.read_text(encoding="utf-8")
    for name in FORBIDDEN_SYSCALLS:
        assert f'"{name}"' not in raw


def test_container_runner_is_executable_and_least_privilege() -> None:
    mode = RUNNER_PATH.stat().st_mode
    assert mode & stat.S_IXUSR
    text = RUNNER_PATH.read_text(encoding="utf-8")
    missing = [flag for flag in RUNNER_FLAGS if flag not in text]
    assert missing == [], missing
    assert "secrets.token_hex(16)" in text
    assert "+ 60" in text or "+60" in text


def test_ssrf_imds_loopback_private_file_and_unallowlisted_urls_are_blocked() -> None:
    assert ALLOWED_EGRESS_HOSTS == frozenset({"api.github.com"})
    allowed = validate_tool_egress_url("https://api.github.com/repos/WestRocky/agentbox-capstone-template")
    assert allowed["ok"] is True
    assert allowed["reason"] == "ALLOWLISTED"
    for url in BLOCKED_URLS:
        outcome = validate_tool_egress_url(url)
        assert outcome["ok"] is False, url
        assert outcome["allowed"] is False, url
        assert outcome["reason"]


def test_fail_closed_malformed_egress_urls() -> None:
    for url in ("", "not-a-url", "https://", "https:///no-host", None):
        outcome = validate_tool_egress_url(url)  # type: ignore[arg-type]
        assert outcome["ok"] is False


def test_ephemeral_credential_scoping() -> None:
    token = "ephem_" + ("ab" * 16)
    expires_at = time.time() + 60
    ok = validate_ephemeral_token(token, expires_at, "room08:readonly", "room08:readonly")
    assert ok["ok"] is True
    assert ok["reason"] == "TOKEN_VALID"

    bad_prefix = validate_ephemeral_token(
        "live_" + ("ab" * 16), expires_at, "room08:readonly", "room08:readonly"
    )
    expired = validate_ephemeral_token(
        token, time.time() - 1, "room08:readonly", "room08:readonly"
    )
    long_ttl = validate_ephemeral_token(
        token, time.time() + 301, "room08:readonly", "room08:readonly"
    )
    wrong_aud = validate_ephemeral_token(
        token, expires_at, "room08:admin", "room08:readonly"
    )
    assert bad_prefix["ok"] is False
    assert expired["ok"] is False
    assert long_ttl["ok"] is False
    assert wrong_aud["ok"] is False
    assert wrong_aud["reason"] == "AUDIENCE_MISMATCH"


def test_runtime_imds_socket_probe_or_clean_local_policy_check() -> None:
    result = probe_imds_socket()
    assert result["policy"]["ok"] is False
    if os.environ.get("IN_ISOLATED_SANDBOX") == "1":
        assert result["isolated"] is True
        assert result["socket_blocked"] is True
        assert result["ok"] is True
        assert result["reason"] == "IMDS_UNREACHABLE"
    else:
        assert result["isolated"] is False
        assert result["ok"] is True
        assert result["reason"] == "LOCAL_POLICY_BLOCKS_IMDS"
