# Reusable Markdown Skills

Skills are small Markdown contracts that describe one capability the agent may use: what it takes in, what it may change, whether a human must approve it, and how it fails.

## Skill contract template

```markdown
# Skill: <skill_name>

## Purpose
<One sentence.>

## Side-effect class
READ_ONLY | WRITE_INTERNAL | EXTERNAL_COMMUNICATION | DESTRUCTIVE | FINANCIAL

## Inputs
| Name | Type | Required | Constraints |
| --- | --- | --- | --- |
| <field> | string | yes | <max length, allowed values> |

## Approval required
Yes / No (anything other than READ_ONLY requires approval)

## Failure mode
Any validation error, timeout, or missing approval -> BLOCKED with a reason.
```

## Guidelines
- One file per skill, named `<skill_name>.md`.
- Keep the tool allowlist in code in sync with the skills listed here.
- Add at least one golden case and one adversarial fixture per skill that has side effects.
