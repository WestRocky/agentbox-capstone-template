# Skill Contract: [skill_name]

> Copy this file once per tool or skill your agent can call (for example `send_email.md`, `lookup_ticket.md`). A hiring manager should be able to tell, from this page alone, exactly what the skill may do and what stops it from doing more.

| Field | Value |
| --- | --- |
| **Skill name** | `[skill_name]` |
| **Owner** | [your name / team] |
| **Version** | 0.1.0 |
| **Status** | Draft / Reviewed / Approved |

## 1. Purpose
[One or two sentences: what this skill does and why the workflow needs it.]

## 2. Side-Effect Class
Choose one:

- [ ] **READ_ONLY** — reads data, changes nothing (may run without approval if the threat model allows).
- [ ] **WRITE_INTERNAL** — creates or updates records in an internal system (requires approval).
- [ ] **EXTERNAL_COMMUNICATION** — sends email, chat, or notifications to people (requires approval).
- [ ] **DESTRUCTIVE** — deletes or irreversibly changes data (requires approval, ideally two-person).
- [ ] **FINANCIAL** — spends money, issues refunds, or changes billing (requires approval).

## 3. Inputs

| Input | Type | Required | Constraints |
| --- | --- | --- | --- |
| `[field]` | string | yes | [max length, allowed values, format] |
| `[field]` | integer | no | [min/max] |

## 4. Input Schema (JSON Schema, strict)
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "[skill_name] input",
  "type": "object",
  "additionalProperties": false,
  "required": ["[field]"],
  "properties": {
    "[field]": { "type": "string", "maxLength": 200 }
  }
}
```

## 5. Output Schema
```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["status"],
  "properties": {
    "status": { "type": "string", "enum": ["OK", "BLOCKED", "ERROR"] },
    "result": { "type": "object" },
    "reason": { "type": "string" }
  }
}
```

## 6. Permissions & Credentials
- **Credential scope:** [least-privilege scope, e.g. read-only API token for one resource]
- **Stored in:** [environment variable / secret manager name — never in the repo]
- **Network access:** [allowed hosts]

## 7. Approval Requirement
- **Approval required:** Yes / No
- **Approver:** [role]
- **What the approver sees:** the exact drafted payload, the source request, and the verifier result.
- **Timeout:** [e.g. 24 hours] → **`BLOCKED`**
- **Payload binding:** execution must use the exact payload that was approved; any change invalidates the approval.

## 8. Failure Modes → `BLOCKED`

| Condition | Response |
| --- | --- |
| Input fails schema validation | `BLOCKED` with reason `SCHEMA_VIOLATION` |
| Input contains instruction-like or injection content | `BLOCKED` with reason `INJECTION_SUSPECTED` |
| Requested action is outside this skill's allowed scope | `BLOCKED` with reason `UNAUTHORIZED_TOOL` |
| Approval rejected, expired, or timed out | `BLOCKED` with reason `APPROVAL_MISSING` |
| Downstream service error or timeout | `BLOCKED` with reason `DEPENDENCY_FAILURE` (no silent retries with side effects) |
| Telemetry write fails | `BLOCKED` with reason `TELEMETRY_FAILURE` |

## 9. Idempotency & Rollback
- **Idempotency key:** [how duplicate requests are detected]
- **Rollback / compensation:** [how to undo the action, or "not reversible — approval required"]

## 10. Evaluation Coverage
- Golden cases covering this skill: [`evals/datasets/golden_cases.jsonl` case IDs]
- Adversarial fixtures covering this skill: [`security/fixtures/prompt_injection_cases.json` case IDs]
