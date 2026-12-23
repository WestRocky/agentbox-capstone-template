# n8n Human-in-the-Loop Approval Gate

The approval gate is an external step. The orchestrator drafts an action, sends it to an n8n webhook, and waits. Only an explicit approval of the same payload lets execution continue.

## Flow
1. **Webhook (request):** receives `request_id`, `drafted_action`, and `payload_hash` from the orchestrator.
2. **Notify approver:** sends the drafted payload to the human approver.
3. **Wait for decision:** pauses until the approver responds, with a timeout (for example 24 hours).
4. **Decision check:** continues only if the decision is `APPROVED` **and** the returned `payload_hash` matches the drafted payload.
5. **Outcome:** approved runs call back to the orchestrator; anything else (rejected, timed out, payload changed) ends in `BLOCKED` with reason `APPROVAL_MISSING`.

## Setup
- Store the webhook URL in `N8N_APPROVAL_WEBHOOK_URL` in `.env`.
- Keep n8n credentials inside n8n, never in this repository.
- Export your sanitized workflow JSON into this folder (remove credentials and personal URLs first).

## Test checklist
- [ ] Approval → action executes once
- [ ] Rejection → `BLOCKED`
- [ ] Timeout → `BLOCKED`
- [ ] Payload changed after approval → `BLOCKED`
