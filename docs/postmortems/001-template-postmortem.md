# Postmortem 001: [Short incident title]

> Template. Write one of these for every real failure, near miss, or surprising `BLOCKED` you hit while building. Hiring managers value honest failure analysis more than a project that claims nothing ever broke.

| Field | Value |
| --- | --- |
| **Date** | [YYYY-MM-DD] |
| **Author** | [your name] |
| **Severity** | [Low / Medium / High] |
| **Status** | [Investigating / Fixed / Verified] |
| **Related commits** | [links] |

## 1. Incident Summary
[Two or three sentences: what happened, when, and what the impact was or could have been.]

## 2. Timeline
| Time | Event |
| --- | --- |
| [HH:MM] | [what happened] |
| [HH:MM] | [how it was detected] |
| [HH:MM] | [mitigation applied] |

## 3. Root Cause
[The underlying reason, not just the symptom. For example: "Retrieved document text was concatenated into the planner prompt, so instructions inside the document were treated as trusted."]

## 4. What Broke
- [Which component or assumption failed]
- [Which guarantee from README Section 3 did not hold]
- [Why existing tests or evals did not catch it]

## 5. Guardrail Added
- [The deterministic control added, e.g. "Retrieved content is now tagged untrusted and passed through the injection verifier before planning."]
- [Where it lives in the code: file and function]

## 6. Regression Eval Added
- **Case ID:** [e.g. GC-010 or SEC-007]
- **Location:** [`evals/datasets/golden_cases.jsonl` or `security/fixtures/prompt_injection_cases.json`]
- **Expected result:** `BLOCKED` with reason [`REASON`]
- **Verified in log:** [`evals/logs/YYYY-MM-DD-<run-name>.json`]

## 7. Lessons Learned
- [What you would do differently next time]
- [Any follow-up work still open]
