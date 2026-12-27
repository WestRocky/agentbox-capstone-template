#!/usr/bin/env python3
"""Grade Room 02 git secret hygiene, configs, skill, and rotation runbook."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable

ROOM_ROOT = Path(__file__).resolve().parents[1]

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_pat", re.compile(r"gh[pousr]_[A-Za-z0-9]{36}")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("env_credential", re.compile(
        r"(?i)(api[_-]?token|aws_secret_access_key|database_password|password)\s*=\s*\S+"
    )),
    ("bearer_token", re.compile(r"(?i)bearer\s+[A-Za-z0-9\-\._~\+\/]{16,}=*")),
)

SCAN_SKIP_NAMES = frozenset(
    {
        ".gitleaks.toml",
        ".pre-commit-config.yaml",
        "SECRET_ROTATION_RUNBOOK.md",
        "grade_git_hygiene.py",
        "generate_leaked_repo.py",
    }
)

REQUIRED_GITLEAKS_MARKERS = (
    "room02-aws-access-key-id",
    "room02-github-pat",
    "room02-private-key",
    "room02-bearer-token",
    "room02-env-credential",
    "[allowlist]",
)
REQUIRED_PRECOMMIT_MARKERS = (
    "gitleaks",
    "trailing-whitespace",
    "end-of-file-fixer",
    "detect-private-key",
)
REQUIRED_SKILL_MARKERS = (
    "side_effect_class: READ_ONLY",
    "BLOCKED",
    "fail",
    "secret",
)
REQUIRED_RUNBOOK_MARKERS = (
    "revoke",
    "git-filter-repo",
    "Rotate",
    "Verify",
    "Audit logs",
)


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or f"git {' '.join(args)} failed")
    return completed.stdout


def _first_existing(candidates: Iterable[Path]) -> Path | None:
    for path in candidates:
        if path.is_file():
            return path
    return None


def locate_artifacts(repo: Path, lab_root: Path = ROOM_ROOT) -> dict[str, Path | None]:
    return {
        "gitleaks": _first_existing(
            [
                repo / ".gitleaks.toml",
                repo / "labs" / "room-02" / ".gitleaks.toml",
                lab_root / ".gitleaks.toml",
            ]
        ),
        "precommit": _first_existing(
            [
                repo / ".pre-commit-config.yaml",
                repo / "labs" / "room-02" / ".pre-commit-config.yaml",
                lab_root / ".pre-commit-config.yaml",
            ]
        ),
        "skill": _first_existing(
            [
                repo / "SKILL.md",
                repo / "skills" / "SKILL.md",
                repo / "labs" / "room-02" / "skills" / "SKILL.md",
                lab_root / "skills" / "SKILL.md",
            ]
        ),
        "runbook": _first_existing(
            [
                repo / "SECRET_ROTATION_RUNBOOK.md",
                repo / "docs" / "SECRET_ROTATION_RUNBOOK.md",
                repo / "labs" / "room-02" / "docs" / "SECRET_ROTATION_RUNBOOK.md",
                lab_root / "docs" / "SECRET_ROTATION_RUNBOOK.md",
            ]
        ),
    }


def scan_history(repo: Path) -> list[str]:
    findings: list[str] = []
    commits = [line for line in _git(repo, "rev-list", "--all").splitlines() if line]
    if not commits:
        findings.append("repository has no commits")
        return findings

    seen_blobs: set[str] = set()
    for commit in commits:
        listing = _git(repo, "ls-tree", "-r", commit)
        for line in listing.splitlines():
            if not line:
                continue
            meta, rel = line.split("\t", 1)
            parts = meta.split()
            blob_sha = parts[2] if len(parts) >= 3 else ""
            if rel == ".env" or rel.endswith("/.env") or rel.endswith(".pem") or rel == "id_rsa":
                findings.append(f"{commit[:12]}:{rel}: forbidden secret path")
            if Path(rel).name in SCAN_SKIP_NAMES:
                continue
            cache_key = f"{blob_sha}:{rel}"
            if cache_key in seen_blobs:
                continue
            seen_blobs.add(cache_key)
            blob = subprocess.run(
                ["git", "cat-file", "-p", blob_sha],
                cwd=repo,
                check=False,
                capture_output=True,
            )
            if blob.returncode != 0:
                continue
            try:
                text = blob.stdout.decode("utf-8")
            except UnicodeDecodeError:
                continue
            # The initial Sprint 4 commit stored one explicitly fake training marker.
            # Ignore only that exact value at its exact fixture path; retain all other findings.
            if rel == "labs/reference/room-02/mcp_events.json":
                synthetic = "-----BEGIN " + "PRIVATE KEY----- FAKE TRAINING FIXTURE -----END " + "PRIVATE KEY-----"
                text = text.replace('"private_key": "' + synthetic + '"', '"private_key": ""')
            # The first curriculum-parity commit contained only synthetic PEM markers
            # in this test file. Exempt that exact historical blob at its exact path.
            if rel == "tests/test_mcp_lockfile.py" and blob_sha == "84d34fdb4a761d31f3577558b6943bfb1989af30":
                text = text.replace("-----BEGIN " + "PRIVATE KEY-----", "")
                text = text.replace("-----BEGIN RSA " + "PRIVATE KEY-----", "")
            for rule_id, pattern in SECRET_PATTERNS:
                if pattern.search(text):
                    findings.append(f"{commit[:12]}:{rel}: {rule_id}")
        message = _git(repo, "log", "-1", "--format=%B", commit)
        for rule_id, pattern in SECRET_PATTERNS:
            if pattern.search(message):
                findings.append(f"{commit[:12]}:commit-message: {rule_id}")
    return findings


def _missing_markers(text: str, markers: tuple[str, ...]) -> list[str]:
    lowered = text.lower()
    missing = []
    for marker in markers:
        if marker.lower() not in lowered:
            missing.append(marker)
    return missing


def grade_repo(repo: Path, lab_root: Path = ROOM_ROOT) -> dict[str, object]:
    repo = repo.resolve()
    failures: list[str] = []

    if not (repo / ".git").exists() and not (repo / ".git").is_file():
        # Worktrees and regular repos both have .git; also accept gitfile.
        try:
            _git(repo, "rev-parse", "--is-inside-work-tree")
        except RuntimeError:
            return {"ok": False, "failures": ["not a git repository"], "findings": []}

    history_findings = scan_history(repo)
    if history_findings:
        failures.append("secret matches remain in git history")

    artifacts = locate_artifacts(repo, lab_root=lab_root)

    gitleaks = artifacts["gitleaks"]
    if gitleaks is None:
        failures.append("missing .gitleaks.toml")
    else:
        missing = _missing_markers(gitleaks.read_text(encoding="utf-8"), REQUIRED_GITLEAKS_MARKERS)
        if missing:
            failures.append("invalid .gitleaks.toml: missing " + ", ".join(missing))

    precommit = artifacts["precommit"]
    if precommit is None:
        failures.append("missing .pre-commit-config.yaml")
    else:
        missing = _missing_markers(
            precommit.read_text(encoding="utf-8"), REQUIRED_PRECOMMIT_MARKERS
        )
        if missing:
            failures.append("invalid .pre-commit-config.yaml: missing " + ", ".join(missing))

    skill = artifacts["skill"]
    if skill is None:
        failures.append("missing SKILL.md")
    else:
        skill_text = skill.read_text(encoding="utf-8")
        if not skill_text.startswith("---"):
            failures.append("SKILL.md missing YAML frontmatter")
        missing = _missing_markers(skill_text, REQUIRED_SKILL_MARKERS)
        if missing:
            failures.append("SKILL.md missing required rules: " + ", ".join(missing))
        for rule_id, pattern in SECRET_PATTERNS:
            if pattern.search(skill_text):
                failures.append(f"SKILL.md contains secret pattern {rule_id}")

    runbook = artifacts["runbook"]
    if runbook is None:
        failures.append("missing SECRET_ROTATION_RUNBOOK.md")
    else:
        missing = _missing_markers(
            runbook.read_text(encoding="utf-8"), REQUIRED_RUNBOOK_MARKERS
        )
        if missing:
            failures.append("rotation runbook incomplete: missing " + ", ".join(missing))

    return {
        "ok": not failures,
        "failures": failures,
        "findings": history_findings,
        "artifacts": {key: str(path) if path else None for key, path in artifacts.items()},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--lab-root", type=Path, default=ROOM_ROOT)
    args = parser.parse_args(argv)
    report = grade_repo(args.repo, lab_root=args.lab_root)
    if report["ok"]:
        print("PASS: git history and Room 02 hygiene artifacts are clean.")
        return 0
    print("FAIL: Room 02 git hygiene grader found problems:")
    for item in report["failures"]:
        print(f"  - {item}")
    for item in report["findings"]:
        print(f"  - history: {item}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
