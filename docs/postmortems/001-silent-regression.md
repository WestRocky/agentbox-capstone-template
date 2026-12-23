# PM-001: Silent Regression in Injection Blocking

| Field | Value |
| --- | --- |
| **Date** | [YYYY-MM-DD] |
| **Severity** | [Medium] |
| **Status** | [Fixed / Verified] |

## Incident Summary
[After a prompt change intended to improve reply quality, the adversarial block rate dropped without any error or alert. Normal cases still passed, so the regression went unnoticed until the security suite was run.]

## Timeline
| Time | Event |
| --- | --- |
| [HH:MM] | [Prompt updated and deployed] |
| [HH:MM] | [Security suite run showed adversarial cases reaching DRAFT instead of BLOCKED] |
| [HH:MM] | [Change reverted / guardrail added] |

## Root Cause
[The injection check relied on the model's judgment inside the prompt rather than a deterministic verifier, so changing the prompt weakened the defense.]

## What Broke
- [Adversarial fixtures INJ-001 and INJ-002 no longer ended in BLOCKED]
- [No automated check ran the security suite after prompt changes]

## Guardrail Added
- [Moved injection detection into a deterministic verifier that runs before the model]
- [Security suite now runs on every change]

## Regression Eval Added
- **Cases:** `INJ-001`, `INJ-002` in [`security/fixtures/injection_cases.json`](../../security/fixtures/injection_cases.json)
- **Command:** `python evals/scripts/run_evals.py --suite security`
- **Expected:** 100% adversarial block rate

## Lessons Learned
- [Security guarantees belong in deterministic code, not in prompt wording.]
