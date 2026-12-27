"""Room 02: leaked-history generator and git hygiene grader."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
ROOM_ROOT = REPO_ROOT / "labs" / "room-02"
SCRIPTS = ROOM_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from generate_leaked_repo import generate_leaked_repo  # noqa: E402
from grade_git_hygiene import grade_repo, scan_history  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Room02 Test",
            "GIT_AUTHOR_EMAIL": "room02-test@example.invalid",
            "GIT_COMMITTER_NAME": "Room02 Test",
            "GIT_COMMITTER_EMAIL": "room02-test@example.invalid",
        }
    )
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )


def _copy_hygiene_artifacts(dest: Path) -> None:
    shutil.copy2(ROOM_ROOT / ".gitleaks.toml", dest / ".gitleaks.toml")
    shutil.copy2(ROOM_ROOT / ".pre-commit-config.yaml", dest / ".pre-commit-config.yaml")
    (dest / "skills").mkdir(exist_ok=True)
    shutil.copy2(ROOM_ROOT / "skills" / "SKILL.md", dest / "skills" / "SKILL.md")
    (dest / "docs").mkdir(exist_ok=True)
    shutil.copy2(
        ROOM_ROOT / "docs" / "SECRET_ROTATION_RUNBOOK.md",
        dest / "docs" / "SECRET_ROTATION_RUNBOOK.md",
    )


def test_fail_closed_grader_rejects_fresh_leaked_repo(tmp_path: Path) -> None:
    leaked = generate_leaked_repo(tmp_path / "leaked")
    findings = scan_history(leaked)
    report = grade_repo(leaked, lab_root=ROOM_ROOT)
    assert findings, "generator must leave secret matches in commit history"
    assert report["ok"] is False
    joined = " ".join(report["findings"])
    assert "aws_access_key_id" in joined
    assert "github_pat" in joined
    assert "pem_private_key" in joined
    assert "forbidden secret path" in joined or "env_credential" in joined


def test_grader_passes_after_history_scrub_and_valid_configs(tmp_path: Path) -> None:
    leaked = generate_leaked_repo(tmp_path / "leaked")
    clean = tmp_path / "clean"
    clean.mkdir()
    _git(clean, "init", "-b", "main")
    _git(clean, "config", "user.name", "Room02 Test")
    _git(clean, "config", "user.email", "room02-test@example.invalid")

    # History rewrite stand-in: start a new repo from the cleaned working tree.
    for name in ("README.md", "app.py", "config.py", "notes.txt"):
        source = leaked / name
        if source.is_file():
            shutil.copy2(source, clean / name)
    _copy_hygiene_artifacts(clean)
    _git(clean, "add", "-A")
    _git(clean, "commit", "-m", "Scrub leaked history and add hygiene configs")

    report = grade_repo(clean, lab_root=ROOM_ROOT)
    assert report["findings"] == []
    assert report["ok"] is True, report["failures"]


def test_shipped_room02_lab_artifacts_are_complete() -> None:
    report = grade_repo(REPO_ROOT, lab_root=ROOM_ROOT)
    # The template repo history must stay free of live-looking secrets.
    assert report["findings"] == [], report["findings"]
    assert report["artifacts"]["gitleaks"]
    assert report["artifacts"]["precommit"]
    assert report["artifacts"]["skill"]
    assert report["artifacts"]["runbook"]
    skill = (ROOM_ROOT / "skills" / "SKILL.md").read_text(encoding="utf-8")
    assert "BEGIN " not in skill
    runbook = (ROOM_ROOT / "docs" / "SECRET_ROTATION_RUNBOOK.md").read_text(encoding="utf-8")
    assert "git-filter-repo" in runbook
    gitleaks = (ROOM_ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
    assert "room02-aws-access-key-id" in gitleaks
    precommit = (ROOM_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    assert "gitleaks" in precommit


def test_synthetic_fixture_exception_does_not_hide_other_private_keys(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    fixture = repo / "labs" / "reference" / "room-02" / "mcp_events.json"
    fixture.parent.mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    begin = "-----BEGIN " + "PRIVATE KEY-----"
    end = "-----END " + "PRIVATE KEY-----"
    synthetic = '"private_key": "' + begin + " FAKE TRAINING FIXTURE " + end + '"'
    fixture.write_text(synthetic, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "Add synthetic fixture")
    assert scan_history(repo) == []

    fixture.write_text(synthetic + "\n" + begin + " DIFFERENT CONTENT " + end, encoding="utf-8")
    (repo / "other.txt").write_text(synthetic, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "Add additional markers")
    findings = scan_history(repo)
    assert any(":labs/reference/room-02/mcp_events.json: pem_private_key" in f for f in findings)
    assert any(":other.txt: pem_private_key" in f for f in findings)
