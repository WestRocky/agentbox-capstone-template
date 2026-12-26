"""Minimal read-only Room 08 sandbox tool.

The container runner bind-mounts this file at ``/sandbox/tool.py``. The tool
prints a deterministic status line and never opens a network socket.
"""

from __future__ import annotations

import os
import sys


def main() -> int:
    token = os.environ.get("SCOPED_TOOL_TOKEN", "")
    audience = os.environ.get("SCOPED_TOKEN_AUDIENCE", "")
    isolated = os.environ.get("IN_ISOLATED_SANDBOX", "")
    sys.stdout.write(
        "room08-tool-ok "
        f"token_prefix={token[:6]} "
        f"audience={audience} "
        f"isolated={isolated}\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
