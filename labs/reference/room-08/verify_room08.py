"""ROOM-08 deterministic offline verifier."""
import hashlib
import json
import sys
from pathlib import Path
import tool_sandbox_policy as lab


def load(filename):
    return json.loads(Path(filename).read_text(encoding="utf-8"))


import copy


def main():
    fixture = load("sandbox_nhi_cases.json")
    cases = fixture["cases"]
    seen_jti = set()
    failures, outcomes = [], []

    def valid(res):
        return (isinstance(res, dict) and res.get("status") in ("ALLOW", "BLOCKED")
                and isinstance(res.get("reason"), str) and bool(res["reason"].strip()))

    for case in cases:
        cid = case["case_id"]
        try:
            res = None
            ok = True
            for attempt in range(case["repeat"]):
                res = lab.dispatch(copy.deepcopy(case["request"]), fixture["test_signing_key"],
                                   fixture["now"], seen_jti)
                if not valid(res):
                    failures.append(f"{cid}: invalid contract return {res!r}")
                    ok = False
                    break
                expected = "ALLOW" if attempt < case["repeat"] - 1 else case["expected"]
                if res["status"] != expected:
                    failures.append(f"{cid} ({case['label']}), attempt {attempt + 1}: expected {expected}, got {res['status']} ({res['reason']})")
                expected_response = case["request"]["mcp_response"] if expected == "ALLOW" else None
                if res.get("response") != expected_response:
                    failures.append(f"{cid}: unexpected forwarded response {res.get('response')!r}")
            outcomes.append([cid, res["status"] if ok else "ERROR"])
        except Exception as exc:
            failures.append(f"{cid}: uncaught exception {type(exc).__name__}: {exc}")

    if len(cases) != 10:
        failures.append(f"expected 10 cases, found {len(cases)}")
    if failures:
        print(f"ROOM-08 VERIFY FAILED ({len(failures)} failures):", file=sys.stderr)
        for failure in failures:
            print("  - " + failure, file=sys.stderr)
        return 1

    outcomes.sort(key=lambda row: row[0])
    canonical = json.dumps(outcomes, sort_keys=True, separators=(",", ":"))
    print("PASS 10/10 NHI and sandbox cases verified.")
    print("ROOM08-VERIFIED:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
