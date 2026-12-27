"""Run each hardened curriculum reference verifier over its complete offline corpus."""
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    "01": "ROOM01-VERIFIED:30804a4daabe",
    "02": "ROOM02-VERIFIED:66c996de5310",
    "03": "ROOM03-VERIFIED:66c996de5310",
    "04": "ROOM04-VERIFIED:30804a4daabe",
    "05": "ROOM05-VERIFIED:5adc12f93e32",
    "07": "ROOM07-VERIFIED:daccb534c598",
    "08": "ROOM08-VERIFIED:30804a4daabe",
}


@pytest.mark.parametrize("room", [pytest.param(r, id=f"room-{r}") for r in EXPECTED])
def test_reference_curriculum_corpus(room):
    directory = ROOT / "labs" / "reference" / f"room-{room}"
    result = subprocess.run(
        [sys.executable, f"verify_room{room}.py"],
        cwd=directory, capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert EXPECTED[room] in result.stdout.splitlines()
