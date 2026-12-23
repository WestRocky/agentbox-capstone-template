# Resume Entry

Copy, tailor, and quantify with your real scorecard numbers.

**[Project Name] — Fail-Closed Agentic Triage & Orchestration Engine** | [GitHub link] | [YYYY]

- Designed and built a fail-closed agentic workflow that treats LLM output as untrusted, routing malformed, low-confidence, or unauthorized actions to a deterministic `BLOCKED` state instead of executing them.
- Implemented strict schema validation and a deterministic prompt-injection verifier, raising the adversarial block rate from [e.g., 10%] to [e.g., 100%] on a curated fixture set.
- Added an external human-in-the-loop approval gate (n8n webhook) so every side-effecting action requires explicit approval of the exact drafted payload, with rejection or timeout defaulting to `BLOCKED`.
- Built a repeatable evaluation harness (security and regression suites) tracking task success rate, cost per successful run, adversarial block rate, HITL intervention rate, and median latency.
- Documented failures as engineering postmortems and converted each one into a regression test, cutting cost per successful run from [e.g., $0.084] to [e.g., $0.041].

## Interview talking points
- Why fail-closed beats best-effort for agents that can take actions.
- How you separated untrusted input parsing from privileged tool execution.
- One real failure, its root cause, and the guardrail and regression test you added.
