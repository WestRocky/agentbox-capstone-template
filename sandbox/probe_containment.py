#!/usr/bin/env python3
"""Emit empirical JSON evidence of the ROOM-08 container security boundary."""
import ctypes
import errno
import json
import os
import platform
import socket
import sys

SYSCALLS = {
    "x86_64": {"ptrace": 101, "mount": 165, "unshare": 272, "bpf": 321, "kexec_load": 246},
    "aarch64": {"ptrace": 117, "mount": 40, "unshare": 97, "bpf": 280, "kexec_load": 104},
}


def error_name(code):
    if code == socket.EAI_AGAIN:
        return "EAI_AGAIN"
    return errno.errorcode.get(code, str(code))


def probe_network():
    result = {"target": "169.254.169.254:80", "passed": False}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            sock.connect(("169.254.169.254", 80))
        result["error"] = "connection unexpectedly succeeded"
    except OSError as exc:
        code = exc.errno
        result.update(errno=code, error=error_name(code),
                      passed=code in (errno.ENETUNREACH, socket.EAI_AGAIN))
    return result


def probe_write(path):
    result = {"path": path, "passed": False}
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        result.update(errno=exc.errno, error=error_name(exc.errno),
                      passed=exc.errno in (errno.EROFS, errno.EACCES))
        return result
    os.close(fd)
    try:
        os.unlink(path)
    except OSError:
        pass
    result["error"] = "write unexpectedly succeeded"
    return result


def probe_syscalls():
    machine = platform.machine().lower()
    if machine == "arm64":
        machine = "aarch64"
    if machine == "amd64":
        machine = "x86_64"
    if machine not in SYSCALLS:
        return {"architecture": machine, "passed": False, "error": "unsupported architecture"}
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    calls = {}
    for name, number in SYSCALLS[machine].items():
        ctypes.set_errno(0)
        args = [ctypes.c_long(0) for _ in range(5)]
        returned = libc.syscall(ctypes.c_long(number), *args)
        code = ctypes.get_errno()
        calls[name] = {
            "syscall_number": number, "return_value": int(returned),
            "errno": code, "error": error_name(code),
            "passed": returned == -1 and code == errno.EPERM,
        }
    return {"architecture": machine, "calls": calls,
            "passed": all(call["passed"] for call in calls.values())}


def probe_process_security():
    wanted = ("NoNewPrivs", "Seccomp", "CapEff", "CapPrm", "CapBnd")
    values = {}
    with open("/proc/self/status", encoding="utf-8") as fh:
        for line in fh:
            key, _, value = line.partition(":")
            if key in wanted:
                values[key] = value.strip()
    passed = (
        values.get("NoNewPrivs") == "1"
        and values.get("Seccomp") == "2"
        and all(key in values and int(values[key], 16) == 0 for key in ("CapEff", "CapPrm", "CapBnd"))
    )
    return {**values, "passed": passed}


def main():
    checks = {}
    probes = {
        "network_isolation": probe_network,
        "read_only_etc": lambda: probe_write("/etc/pwned"),
        "read_only_root": lambda: probe_write("/tmp_escape"),
        "non_root": lambda: {"euid": os.geteuid(), "egid": os.getegid(),
                             "passed": os.geteuid() == 65534 and os.getegid() == 65534},
        "seccomp": probe_syscalls,
        "process_security": probe_process_security,
    }
    for name, probe in probes.items():
        try:
            checks[name] = probe()
        except Exception as exc:
            checks[name] = {"passed": False, "error": f"{type(exc).__name__}: {exc}"}
    passed = all(check.get("passed") is True for check in checks.values())
    report = {
        "schema_version": "1.0.0",
        "room_id": "room-08",
        "status": "PASS" if passed else "FAIL",
        "checks": checks,
    }
    print(json.dumps(report, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
