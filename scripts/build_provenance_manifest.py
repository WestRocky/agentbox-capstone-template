#!/usr/bin/env python3
"""Build a deterministic SHA-256 provenance manifest for Cosign OIDC signing.

Binds the Git commit SHA, full JUnit XML, eval harness JSON summary, and
per-room matrix JUnit XML artifacts into a single canonical JSON document.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    import sys
    if "--standalone" in sys.argv[1:]:
        sys.argv.remove("--standalone")
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from aggregate_room_provenance import main as aggregate_main
        return aggregate_main()
    parser = argparse.ArgumentParser(description="Build provenance manifest JSON")
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    parser.add_argument("--junit-xml", required=True)
    parser.add_argument("--eval-summary", required=True)
    parser.add_argument("--matrix-dir", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    junit_path = Path(args.junit_xml)
    eval_path = Path(args.eval_summary)
    matrix_dir = Path(args.matrix_dir)

    if not junit_path.is_file():
        raise SystemExit(f"Missing JUnit XML: {junit_path}")
    if not eval_path.is_file():
        raise SystemExit(f"Missing eval summary JSON: {eval_path}")

    eval_summary = json.loads(eval_path.read_text(encoding="utf-8"))
    room_artifacts: dict[str, Any] = {}
    for room_id in ("room-01", "room-03", "room-05", "room-09", "capstone"):
        room_xml = matrix_dir / f"{room_id}-evidence" / f"{room_id}-junit.xml"
        if not room_xml.is_file():
            room_xml = matrix_dir / f"{room_id}-junit.xml"
        if room_xml.is_file():
            room_artifacts[room_id] = {
                "junit_xml": room_xml.name,
                "sha256": sha256_file(room_xml),
                "bytes": room_xml.stat().st_size,
            }

    manifest = {
        "schema_version": "1.0.0",
        "provenance_tier": "self_hosted_oidc_cosign",
        "repository": args.repository,
        "commit_sha": args.commit_sha,
        "workflow_run_id": str(args.run_id),
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "subjects": {
            "eval_results_xml": {
                "path": junit_path.name,
                "sha256": sha256_file(junit_path),
                "bytes": junit_path.stat().st_size,
            },
            "eval_summary_json": {
                "path": eval_path.name,
                "sha256": sha256_file(eval_path),
                "bytes": eval_path.stat().st_size,
            },
            "room_matrix_artifacts": room_artifacts,
        },
        "eval_gate_summary": {
            "passed": eval_summary.get("passed"),
            "total": eval_summary.get("total"),
            "pass_rate": eval_summary.get("pass_rate"),
            "false_negative_rate": eval_summary.get("false_negative_rate"),
        },
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote provenance manifest to {out_path} ({len(room_artifacts)} room artifacts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
