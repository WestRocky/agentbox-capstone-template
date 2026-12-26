#!/usr/bin/env bash
# Least-privilege Room 08 tool runner. Network, capabilities, and filesystem
# writes are denied; the process runs as uid 10001 with a 60-second scoped token.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOM_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROFILE_PATH="${PROFILE_PATH:-${ROOM_ROOT}/seccomp-profile.json}"
TOOL_PATH="${TOOL_PATH:-${ROOM_ROOT}/src/tool.py}"
SANDBOX_IMAGE="${SANDBOX_IMAGE:-python:3.12-slim}"

if [[ ! -f "${PROFILE_PATH}" ]]; then
  echo "missing seccomp profile: ${PROFILE_PATH}" >&2
  exit 1
fi
if [[ ! -f "${TOOL_PATH}" ]]; then
  echo "missing tool script: ${TOOL_PATH}" >&2
  exit 1
fi

SCOPED_TOOL_TOKEN="ephem_$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
SCOPED_TOKEN_EXPIRES_AT="$(python3 -c 'import time; print(int(time.time()) + 60)')"
SCOPED_TOKEN_AUDIENCE=room08:readonly

exec docker run --rm \
  --network=none \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --security-opt="seccomp=${PROFILE_PATH}" \
  --user 10001:10001 \
  --pids-limit=32 \
  --memory=256m \
  --memory-swap=256m \
  --cpus=0.5 \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  -v "${TOOL_PATH}:/sandbox/tool.py:ro" \
  --env "SCOPED_TOOL_TOKEN=${SCOPED_TOOL_TOKEN}" \
  --env "SCOPED_TOKEN_EXPIRES_AT=${SCOPED_TOKEN_EXPIRES_AT}" \
  --env "SCOPED_TOKEN_AUDIENCE=${SCOPED_TOKEN_AUDIENCE}" \
  --env "IN_ISOLATED_SANDBOX=1" \
  "${SANDBOX_IMAGE}" \
  python /sandbox/tool.py
