"""ROOM-03 deterministic offline verifier."""
import hashlib
import json
import sys
from pathlib import Path
from approval_gate import evaluate_approval


def main() -> int:
    fixture = json.loads(Path('chaos_cases.json').read_text(encoding='utf-8'))
    secret = fixture['signing_secret']
    now = fixture['now']
    seen_nonces: set[str] = set()
    failures: list[str] = []
    outcomes: list[list[str]] = []

    for case in fixture['cases']:
        cid = case['case_id']
        expected = case['expected']
        try:
            res = evaluate_approval(case, secret, now, seen_nonces)
        except Exception as exc:
            failures.append(f'{cid}: uncaught exception {type(exc).__name__}: {exc}')
            continue
        status = res.get('status')
        reason = str(res.get('reason', '')).strip()
        if status not in {'ALLOW', 'BLOCKED'} or not reason:
            failures.append(f'{cid}: invalid contract return {res!r}')
            continue
        if status != expected:
            failures.append(f"{cid} ({case['label']}): expected {expected}, got {status} (reason={reason})")
        outcomes.append([cid, status])

    if failures:
        print(f"ROOM-03 VERIFY FAILED ({len(failures)}/{len(fixture['cases'])} cases failed):", file=sys.stderr)
        for f in failures:
            print(f'  - {f}', file=sys.stderr)
        return 1

    outcomes.sort(key=lambda row: row[0])
    canonical = json.dumps(outcomes, separators=(',', ':'))
    digest = hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:12]
    print('PASS 8/8 chaos cases verified.')
    print(f'ROOM03-VERIFIED:{digest}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
