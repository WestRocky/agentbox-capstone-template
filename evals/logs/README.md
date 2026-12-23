# Evaluation Logs

Dated evaluation run outputs are stored in this folder so reviewers can see how the system performed over time.

## Naming
```text
evals/logs/YYYY-MM-DD-<run-name>.json
```
Examples: `2027-01-15-baseline.json`, `2027-01-20-after-injection-guardrail.json`.

## Suggested log format
```json
{
  "run_at": "YYYY-MM-DDTHH:MM:SSZ",
  "commit": "<git sha>",
  "dataset": "evals/datasets/golden_cases.jsonl",
  "system_under_test": "<version or description>",
  "totals": { "cases": 0, "passed": 0, "failed": 0 },
  "metrics": {
    "task_pass_rate": 0.0,
    "prompt_injection_block_rate": 0.0,
    "false_positive_rate": 0.0,
    "p95_latency_ms": 0,
    "cost_per_run_usd": 0.0
  },
  "failures": []
}
```

## Guidelines
- Commit a log for every meaningful change, especially after adding a guardrail or fixing an incident.
- Link the latest log from the **Evaluation Telemetry & Benchmarks** table in the root `README.md`, and replace the placeholder numbers there with real results.
- When a postmortem adds a regression eval, note the case ID in the log's `failures` or notes.
- Never commit logs that contain real customer data, secrets, or credentials. Redact first.
