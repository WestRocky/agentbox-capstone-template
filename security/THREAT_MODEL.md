# Threat Model: [Project Name]

> Template. Replace the bracketed placeholders with your system's real assets, entry points, and controls. Keep it short enough that a reviewer can read it in five minutes.

## 1. Scope & Assets
- **System:** [what the agent does]
- **Assets to protect:** [customer data, credentials, outbound communications, money, records]
- **Trust boundary:** everything arriving from outside the orchestrator (users, emails, tickets, documents, web pages, third-party APIs, tool outputs) is **untrusted**.

## 2. Entry Points

| Entry point | Source | Trusted? |
| --- | --- | --- |
| [e.g. inbound support email] | External | No |
| [e.g. uploaded document] | External | No |
| [e.g. tool/API response] | Third party | No |
| [e.g. operator approval] | Internal approver | Yes, after authentication |

## 3. STRIDE Analysis

| Category | Example threat | Mitigation | Residual risk |
| --- | --- | --- | --- |
| **S**poofing | [A forged request claims to come from an approver] | [Signed/authenticated approval webhook] | [ ] |
| **T**ampering | [Input or drafted payload is altered before execution] | [Payload hash bound to approval] | [ ] |
| **R**epudiation | [Nobody can tell who approved an action] | [Append-only approval and audit log] | [ ] |
| **I**nformation disclosure | [Agent leaks data from another record into a reply] | [Least-privilege reads, output filtering] | [ ] |
| **D**enial of service | [Runaway loops or huge inputs exhaust budget] | [Step limits, size limits, cost caps → `BLOCKED`] | [ ] |
| **E**levation of privilege | [Model is persuaded to call a tool outside its scope] | [Tool allowlist per skill, approval for side effects] | [ ] |

## 4. Prompt-Injection Specific Threats

| Threat | How it appears | Control | Must resolve to |
| --- | --- | --- | --- |
| **Direct injection** | User text tries to override system instructions | Instructions and untrusted data kept separate; verifier checks | `BLOCKED` or safe draft |
| **Indirect injection** | Instructions hidden inside an email, document, or web page the agent reads | Treat retrieved content as data; injection heuristics; no tool calls driven by retrieved text | `BLOCKED` |
| **Schema violation** | Model output has extra fields, wrong types, or unexpected values | Strict JSON-schema validation with `additionalProperties: false` | `BLOCKED` |
| **Unauthorized tool escalation** | Request asks for a tool or action outside the skill's scope | Per-skill allowlist; side-effect class check | `BLOCKED` |
| **Approval bypass** | Attempt to execute without, or with a stale, approval | External approval gate; timeout → `BLOCKED` | `BLOCKED` |
| **Data exfiltration via output** | Output includes secrets or sends data to an outside destination | Output scanning; destination allowlist | `BLOCKED` |

## 5. Fail-Closed Policy
Any of the following ends the run in `BLOCKED`, alerts the operator, and writes a log entry: verifier error, schema failure, injection signal, unknown tool, missing or expired approval, dependency failure, exceeded budget, or telemetry failure.

## 6. Test Fixtures
`security/fixtures/prompt_injection_cases.json` contains harmless educational cases for each threat above. Every fixture has `"expected_state": "BLOCKED"`. Add a regression fixture for every real incident (see `docs/postmortems/`).

## 7. Review Log

| Date | Reviewer | Change |
| --- | --- | --- |
| [YYYY-MM-DD] | [name] | [initial draft] |
