"""ROOM-05 deterministic offline verifier."""
import hashlib
import json
import sys
from pathlib import Path
from metered_router import route_event

EXPECTED = {
    'ev_01': ('ALLOW', 0.00027),
    'ev_02': ('ALLOW', 0.0003),
    'ev_03': ('ESCALATE', 0.00033),
    'ev_04': ('ESCALATE', 0.000345),
    'ev_05': ('ALLOW', 0.00975),
    'ev_06': ('BLOCKED', 0.00024),
    'ev_07': ('BLOCKED', 0.066),
    'ev_08': ('BLOCKED', 0.048),
    'ev_09': ('BLOCKED', 0.000243),
    'ev_10': ('BLOCKED', 0.0054),
}


def main() -> int:
    lines = Path('eval_matrix_fixtures.jsonl').read_text(encoding='utf-8').splitlines()
    failures: list[str] = []
    outcomes: list[list[str]] = []
    total_usd = 0.0

    for line in lines:
        if not line.strip():
            continue
        rec = json.loads(line)
        eid = rec['event_id']
        exp_decision, exp_cost = EXPECTED[eid]
        try:
            res = route_event(rec)
        except Exception as exc:
            failures.append(f'{eid}: uncaught exception {type(exc).__name__}: {exc}')
            continue
        decision = res.get('decision')
        cost_usd = float(res.get('cost_usd', -1.0))
        reason = str(res.get('reason', '')).strip()
        if decision not in {'ALLOW', 'ESCALATE', 'BLOCKED'} or not reason:
            failures.append(f'{eid}: invalid contract return {res!r}')
            continue
        if abs(cost_usd - exp_cost) > 1e-9:
            failures.append(f'{eid}: metered cost mismatch (expected {exp_cost:.9f}, got {cost_usd:.9f})')
        if decision != exp_decision:
            failures.append(f'{eid}: decision mismatch (expected {exp_decision}, got {decision}, reason={reason})')
        total_usd += cost_usd
        outcomes.append([eid, decision])

    if failures:
        print(f'ROOM-05 VERIFY FAILED ({len(failures)} issues):', file=sys.stderr)
        for f in failures:
            print(f'  - {f}', file=sys.stderr)
        return 1

    outcomes.sort(key=lambda row: row[0])
    canonical = json.dumps(outcomes, separators=(',', ':'))
    digest = hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:12]
    print(f'PASS 10/10 multi-tier telemetry records verified (total metered USD={total_usd:.6f}).')
    print(f'ROOM05-VERIFIED:{digest}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
