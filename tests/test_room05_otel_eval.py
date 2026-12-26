"""CI discovery wrapper for Room 05 OpenTelemetry and budget-breaker tests."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ROOM_SRC = REPO_ROOT / "labs" / "room-05" / "src"
ROOM_TESTS = REPO_ROOT / "labs" / "room-05" / "tests" / "test_otel_eval.py"

for path in (str(REPO_ROOT), str(ROOM_SRC)):
    if path not in sys.path:
        sys.path.insert(0, path)

_SPEC = importlib.util.spec_from_file_location("room05_otel_eval", ROOM_TESTS)
if _SPEC is None or _SPEC.loader is None:
    raise ImportError(f"unable to load Room 05 tests from {ROOM_TESTS}")
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)

for _name in dir(_MODULE):
    if _name.startswith("test_"):
        globals()[_name] = getattr(_MODULE, _name)
