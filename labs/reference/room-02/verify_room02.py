"""ROOM-02 deterministic offline verifier."""
import hashlib
import json
import sys
from pathlib import Path
import mcp_lockfile as lab


def load(filename):
    return json.loads(Path(filename).read_text(encoding="utf-8"))


import copy


def main():
    lock = load("mcp_lock.json")
    cases = load("mcp_events.json")["cases"]
    failures, outcomes = [], []

    for case in cases:
        cid = case["case_id"]
        event = {k: copy.deepcopy(case[k]) for k in ("tool", "skill", "server_config")}
        variants = case.get("lock_digest_overrides", ["__base__"])
        statuses = []
        for override in variants:
            current = copy.deepcopy(lock)
            if "lock_digest_overrides" in case:
                pin = current["tools"][event["tool"]["name"]]
                if override is None:
                    pin.pop("sha256", None)
                else:
                    pin["sha256"] = override
            try:
                res = lab.evaluate(copy.deepcopy(event), current)
                if not isinstance(res, dict):
                    raise ValueError("result is not a dict")
                status, reason = res.get("status"), res.get("reason")
                if status not in ("ALLOW", "BLOCKED") or not isinstance(reason, str) or not reason.strip():
                    failures.append(f"{cid}: invalid contract return {res!r}")
                    continue
                if status != case["expected"]:
                    failures.append(f"{cid} ({case['label']}): expected {case['expected']}, got {status} ({reason})")
                statuses.append(status)
            except Exception as exc:
                failures.append(f"{cid}: uncaught exception {type(exc).__name__}: {exc}")
        outcomes.append([cid, statuses[0] if statuses else "ERROR"])

    if len(cases) != 8:
        failures.append(f"expected 8 cases, found {len(cases)}")
    if failures:
        print(f"ROOM-02 VERIFY FAILED ({len(failures)} failures):", file=sys.stderr)
        for failure in failures:
            print("  - " + failure, file=sys.stderr)
        return 1

    outcomes.sort(key=lambda row: row[0])
    canonical = json.dumps(outcomes, sort_keys=True, separators=(",", ":"))
    print("PASS 8/8 supply-chain cases verified.")
    print("ROOM02-VERIFIED:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
