#!/usr/bin/env python3
"""Verify the 24-hour live failure drill submission.

Checks architecture length, post-mortem headings and placeholders, and the
SHA-256 hash chain in ``artifacts/drill_audit.jsonl``.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REQUIRED_HEADINGS = (
    "## 1. Executive Summary",
    "## 2. Chronological Timeline",
    "## 3. Root Cause",
    "## 4. Quantitative Before vs. After",
    "## 5. Action Items",
)
PLACEHOLDER_RE = re.compile(r"<[^>\n]+>")
GENESIS_HASH = "0" * 64
MIN_ARCHITECTURE_CHARS = 200
MIN_AUDIT_ENTRIES = 4
REQUIRED_WAVES = {1, 2, 3, 4}


def canonical_json(event: dict[str, Any]) -> str:
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def event_payload(entry: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in entry.items() if key not in {"prev_hash", "entry_hash"}}


def compute_entry_hash(prev_hash: str, event: dict[str, Any]) -> str:
    material = prev_hash + canonical_json(event)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _fail(errors: list[str], **extra: Any) -> dict[str, Any]:
    payload = {"ok": False, "errors": errors}
    payload.update(extra)
    return payload


def verify_architecture(root: Path) -> list[str]:
    path = root / "docs" / "ARCHITECTURE.md"
    if not path.is_file():
        return ["docs/ARCHITECTURE.md is missing"]
    text = path.read_text(encoding="utf-8")
    if len(text) < MIN_ARCHITECTURE_CHARS:
        return [f"docs/ARCHITECTURE.md is shorter than {MIN_ARCHITECTURE_CHARS} characters"]
    return []


def verify_postmortem(root: Path) -> list[str]:
    path = root / "docs" / "POSTMORTEM.md"
    if not path.is_file():
        return ["docs/POSTMORTEM.md is missing"]
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    for heading in REQUIRED_HEADINGS:
        if heading not in text:
            errors.append(f"missing heading: {heading}")
    placeholders = PLACEHOLDER_RE.findall(text)
    if placeholders:
        errors.append("unfilled placeholders: " + ", ".join(placeholders))
    if "<40-char-sha>" in text or "<One-sentence" in text:
        errors.append("template placeholders remain in docs/POSTMORTEM.md")
    return errors


def verify_audit_chain(root: Path) -> tuple[list[str], dict[str, Any]]:
    path = root / "artifacts" / "drill_audit.jsonl"
    meta: dict[str, Any] = {"entries": 0, "waves": []}
    if not path.is_file():
        return ["artifacts/drill_audit.jsonl is missing"], meta

    errors: list[str] = []
    entries: list[dict[str, Any]] = []
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"line {line_no} is not valid JSON")
            continue
        if not isinstance(parsed, dict):
            errors.append(f"line {line_no} is not a JSON object")
            continue
        entries.append(parsed)

    meta["entries"] = len(entries)
    if len(entries) < MIN_AUDIT_ENTRIES:
        errors.append(f"audit log has {len(entries)} entries; minimum is {MIN_AUDIT_ENTRIES}")

    expected_prev = GENESIS_HASH
    waves: set[int] = set()
    for index, entry in enumerate(entries):
        prev_hash = entry.get("prev_hash")
        entry_hash = entry.get("entry_hash")
        if prev_hash != expected_prev:
            errors.append(f"entry {index} prev_hash mismatch")
        event = event_payload(entry)
        computed = compute_entry_hash(str(prev_hash or ""), event)
        if entry_hash != computed:
            errors.append(f"entry {index} entry_hash mismatch")
        wave = entry.get("wave")
        if isinstance(wave, int):
            waves.add(wave)
        expected_prev = str(entry_hash or "")

    meta["waves"] = sorted(waves)
    missing_waves = sorted(REQUIRED_WAVES - waves)
    if missing_waves:
        errors.append(f"audit log missing waves: {missing_waves}")
    return errors, meta


def verify_submission(root: Path) -> dict[str, Any]:
    errors: list[str] = []
    errors.extend(verify_architecture(root))
    errors.extend(verify_postmortem(root))
    chain_errors, chain_meta = verify_audit_chain(root)
    errors.extend(chain_errors)
    return {
        "ok": not errors,
        "errors": errors,
        "architecture": "docs/ARCHITECTURE.md",
        "postmortem": "docs/POSTMORTEM.md",
        "audit_log": "artifacts/drill_audit.jsonl",
        "audit": chain_meta,
    }


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    root = Path(args[0] if args else ".").resolve()
    result = verify_submission(root)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
