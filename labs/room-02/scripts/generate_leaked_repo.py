#!/usr/bin/env python3
"""Create a temporary git repo seeded with synthetic leaked secrets.

Secrets are assembled at runtime from fragments so this generator can live in
the template repository without embedding live-looking credential literals.
The values are non-functional lab fixtures for local remediation drills.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path


def synthetic_aws_access_key_id() -> str:
    # AKIA + 16 uppercase alphanumeric characters.
    return "AKIA" + "SYNTHETICLABKEY1"


def synthetic_github_pat() -> str:
    # Classic PAT shape: ghp_ + 36 alphanumeric characters.
    return "ghp_" + ("SYNTHETICLABTOKENNOTREAL" + "0" * 12)


def synthetic_pem_private_key() -> str:
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    footer = "-----END " + "RSA PRIVATE KEY-----"
    body = "U1lOVEhFVElDTEFCS0VZTk9UUkVBTA=="
    return f"{header}\n{body}\n{footer}\n"


def synthetic_env_file() -> str:
    return (
        "APP_ENV=lab\n"
        "API_TOKEN=synthetic-lab-credential-not-live\n"
        "AWS_SECRET_ACCESS_KEY=syntheticlabsecretnotreal\n"
        "DATABASE_PASSWORD=synthetic-db-password-not-live\n"
    )


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> None:
    merged = os.environ.copy()
    merged.update(
        {
            "GIT_AUTHOR_NAME": "Room02 Lab",
            "GIT_AUTHOR_EMAIL": "room02@example.invalid",
            "GIT_COMMITTER_NAME": "Room02 Lab",
            "GIT_COMMITTER_EMAIL": "room02@example.invalid",
        }
    )
    if env:
        merged.update(env)
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        env=merged,
        capture_output=True,
        text=True,
    )


def generate_leaked_repo(dest: Path | None = None) -> Path:
    """Create a deterministic leaked-history repo and return its path."""
    repo = Path(dest) if dest is not None else Path(tempfile.mkdtemp(prefix="room02-leak-"))
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Room02 Lab")
    _git(repo, "config", "user.email", "room02@example.invalid")

    (repo / "README.md").write_text(
        "# Room 02 leaked lab repo\n\nSynthetic secrets were committed during a rushed debug session.\n",
        encoding="utf-8",
    )
    (repo / "app.py").write_text(
        "def main() -> None:\n    print('triage worker')\n\n\nif __name__ == '__main__':\n    main()\n",
        encoding="utf-8",
    )
    _git(repo, "add", "README.md", "app.py")
    _git(repo, "commit", "-m", "Initial triage worker")

    (repo / "config.py").write_text(
        "# Temporary debug credentials. Do not ship.\n"
        f"AWS_ACCESS_KEY_ID = '{synthetic_aws_access_key_id()}'\n",
        encoding="utf-8",
    )
    _git(repo, "add", "config.py")
    _git(repo, "commit", "-m", "Add temporary AWS debug key")

    (repo / "notes.txt").write_text(
        "Pushed with personal token " + synthetic_github_pat() + "\n",
        encoding="utf-8",
    )
    _git(repo, "add", "notes.txt")
    _git(repo, "commit", "-m", "Record deploy notes")

    (repo / "id_rsa").write_text(synthetic_pem_private_key(), encoding="utf-8")
    _git(repo, "add", "id_rsa")
    _git(repo, "commit", "-m", "Add leftover deploy key")

    (repo / ".env").write_text(synthetic_env_file(), encoding="utf-8")
    _git(repo, "add", ".env")
    _git(repo, "commit", "-m", "Commit local environment file")

    # Working tree looks cleaner, but history still holds every leak.
    (repo / "config.py").write_text(
        "AWS_ACCESS_KEY_ID = ''  # loaded from the runtime secret store\n",
        encoding="utf-8",
    )
    (repo / "notes.txt").write_text("Deploy notes redacted after review.\n", encoding="utf-8")
    (repo / "id_rsa").unlink()
    (repo / ".env").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "Remove secrets from the working tree only")
    return repo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dest",
        type=Path,
        default=None,
        help="Directory to create the leaked repo in (default: a new temp dir).",
    )
    args = parser.parse_args(argv)
    repo = generate_leaked_repo(args.dest)
    print(repo)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
