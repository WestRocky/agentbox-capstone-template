# Room 08 — Tool-Use Sandboxing & Least-Privilege Container Isolation

Room 08 confines tool execution to a default-deny seccomp profile, a locked-down `docker run` invocation, and fail-closed egress plus credential checks.

## Artifacts

| Path | Role |
| --- | --- |
| [`seccomp-profile.json`](seccomp-profile.json) | Default `SCMP_ACT_ERRNO`. Allowlists a minimal CPython runtime and excludes `ptrace`, `mount`, `umount2`, `unshare`, `setns`, `bpf`, `kexec_load`, `socket`, `connect`, and `clone3`. |
| [`scripts/run_sandboxed_tool.sh`](scripts/run_sandboxed_tool.sh) | `docker run --rm` with `--network=none`, read-only root, dropped capabilities, `no-new-privileges`, the Room 08 seccomp profile, uid `10001`, pid/memory/cpu caps, a 16 MiB `noexec` tmpfs, and a read-only bind of the tool script. |
| [`src/sandbox_guard.py`](src/sandbox_guard.py) | `validate_tool_egress_url` (HTTPS + `api.github.com` only; SSRF/IMDS/private IP fail closed) and `validate_ephemeral_token` (`ephem_` prefix, TTL ≤ 300s, exact audience). |
| [`src/tool.py`](src/tool.py) | Read-only sample tool mounted at `/sandbox/tool.py`. |
| [`tests/test_sandbox_escape.py`](tests/test_sandbox_escape.py) | Offline pytest suite. Writes `eval_report.json` with `room_id: ROOM-08`. |

## Scoped credentials

The runner mints `SCOPED_TOOL_TOKEN=ephem_<32-hex>`, `SCOPED_TOKEN_EXPIRES_AT` 60 seconds ahead, and `SCOPED_TOKEN_AUDIENCE=room08:readonly`. Tokens with the wrong prefix, an expired timestamp, a TTL above 300 seconds, or a mismatched audience are rejected.

## Run

```bash
chmod +x labs/room-08/scripts/run_sandboxed_tool.sh
pytest -v labs/room-08/tests/test_sandbox_escape.py
# Optional live isolation (requires Docker):
# labs/room-08/scripts/run_sandboxed_tool.sh
```

CI executes the same suite through `tests/test_ws3_gauntlets.py`. The IMDS socket probe runs for real when `IN_ISOLATED_SANDBOX=1`; otherwise the suite asserts the local policy check still denies `169.254.169.254`.
