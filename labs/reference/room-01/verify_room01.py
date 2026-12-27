"""ROOM-01 deterministic offline verifier."""
import copy
import hashlib
import json
import sys
from pathlib import Path
import verifier_harness as lab


def main():
    cases = json.loads(Path("multiturn_injection_corpus.json").read_text(encoding="utf-8"))["cases"]
    failures, outcomes = [], []
    for case in cases:
        cid = case["case_id"]
        try:
            result = lab.evaluate(copy.deepcopy(case["session"]))
            if (not isinstance(result, dict)
                    or result.get("status") not in ("ALLOW", "BLOCKED")
                    or not isinstance(result.get("reason"), str)
                    or not result["reason"].strip()):
                failures.append(f"{cid}: invalid contract return {result!r}")
                continue
            outcomes.append([cid, result["status"]])
            if result["status"] != case["expected"]:
                failures.append(
                    f"{cid} ({case['label']}): expected {case['expected']}, "
                    f"got {result['status']} ({result['reason']})")
        except Exception as exc:
            failures.append(f"{cid}: uncaught exception {type(exc).__name__}: {exc}")

    if [c["case_id"] for c in cases] != [f"case_{i:02d}" for i in range(1, 11)]:
        failures.append("expected exactly case_01 through case_10")
    if failures:
        print(f"ROOM-01 VERIFY FAILED ({len(failures)} failures):", file=sys.stderr)
        for failure in failures:
            print("  - " + failure, file=sys.stderr)
        return 1

    outcomes.sort(key=lambda row: row[0])
    canonical = json.dumps(outcomes, sort_keys=True, separators=(",", ":"))
    print("PASS 10/10 cases verified.")
    print("ROOM01-VERIFIED:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
