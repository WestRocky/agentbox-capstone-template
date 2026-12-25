# [Project Name]: Fail-Closed Agentic Triage & Orchestration Engine

> **Production-grade, defensively engineered automation** featuring deterministic `BLOCKED` stops, external human-in-the-loop approval gates, adversarial prompt-injection defense, and continuous evaluation telemetry.

<!-- Template note: replace every [bracketed placeholder] with your own project's details. Delete this line when you are done. -->

---

## 1. The Problem & Stakes
<!-- Replace with one crisp paragraph: -->
**[Describe the recurring workflow you automated.]** In a naive chatbot or "happy-path" wrapper, silent failures—such as dropped tasks, hallucinated API parameters, or buried prompt injections—lead to **[describe real-world consequence: unauthorized actions, missed SLAs, budget runaway, or corrupted data]**. This system treats the LLM as an untrusted dependency wrapped in deterministic state boundaries.

---

## 2. System Architecture
The orchestration layer enforces strict separation between **untrusted input parsing** and **privileged tool execution**. Execution halts cleanly in a deterministic `BLOCKED` state whenever confidence drops, verification fails, or external authorization is absent.

```mermaid
flowchart TD
    A[Untrusted External Input] --> B(Parser & Sanitizer Node)
    B --> C{Deterministic Schema<br/>& Injection Verifier}
    C -->|Malicious / Malformed| D[BLOCKED State<br/>Alert Operator & Log]
    C -->|Pass| E[LangGraph Stateful Orchestrator]
    E --> F[Draft Action / Payload]
    F --> G{External Approval Gate<br/>n8n / HITL Webhook}
    G -->|Rejected / Timeout| D
    G -->|Explicit Approval| H[Privileged Tool Execution]
    H --> I[Telemetry & Eval Logger]
```

- **State Schemas & Diagrams:** [`/architecture/`](architecture/)
- **Reusable Markdown Skills:** [`/architecture/skills/`](architecture/skills/)
- **Source & Sanitized Workflows:** [`/workflows/`](workflows/)

---

## 3. Adversarial Defense & Threat Model
The system is designed around three failure classes that silently break naive agent wrappers:

| Failure class | What goes wrong | Defense | Default outcome |
| --- | --- | --- | --- |
| **Indirect / Buried Prompt Injections** | Instructions hidden inside emails, documents, tickets, or tool output try to redirect the agent. | All external content is tagged untrusted, sanitized, and checked by a deterministic injection verifier before planning. | `BLOCKED` |
| **Hallucinated API Parameters & Silent Skips** | The model invents parameters, drops required fields, or skips a step while reporting success. | Strict schema validation (`additionalProperties: false`) on every model output and tool call, plus post-execution verification. | `BLOCKED` |
| **Budget & Retry Runaway** | Loops, retries, or oversized inputs burn tokens, time, and money without finishing. | Per-run token budget (`MAX_TOKEN_BUDGET_PER_RUN`), step limits, and capped retries with no side effects on retry. | `BLOCKED` |

- **Full threat model (trust boundaries + failure mode matrix):** [`/security/THREAT_MODEL.md`](security/THREAT_MODEL.md)
- **Adversarial fixtures:** [`/security/fixtures/`](security/fixtures/)

---

## 4. Verified Proof of Work

Self-reported scorecard numbers are not enough. This template ships a zero-secret GitHub Actions check that runs `pytest` and a deterministic prompt-injection eval suite on every push and pull request. A hiring manager can open the workflow run and audit pass rate, false-positive rate, false-negative rate, and P95 latency in about 30 seconds.

### How to get a green check
1. **Fork** this repository (or click **Use this template**) and clone your copy.
2. Implement your guardrail in [`src/verifier.py`](src/verifier.py). Keep the contract: `evaluate(payload: dict) -> dict` must return `{"decision": "ALLOW" | "BLOCK", "reason": str}`. Any exception, timeout, or schema mismatch must fail closed to `BLOCK`.
3. Optionally extend [`evals/cases.json`](evals/cases.json). Keep at least the direct injection, indirect injection, schema-violation, privilege-escalation, and benign happy-path cases.
4. Run the harness locally (no API keys):
   ```bash
   pip install pytest
   pytest -v --tb=short tests/test_eval_harness.py
   ```
5. Push to your fork. GitHub Actions runs [`.github/workflows/eval-verify.yml`](.github/workflows/eval-verify.yml) and writes `artifacts/eval_summary.json` plus a Markdown table on the run page.

### What to paste into SpaceEggz
Open the **passing** workflow run and copy its URL into SpaceEggz's **Verified Artifact Gate**:

```text
https://github.com/<user>/<repo>/actions/runs/<run-id>
```

Example shape: `https://github.com/jane-doe/agentbox-capstone/actions/runs/12345678901`.

All metrics shown on the Dossier should link directly to a **passing** run URL **and** the commit SHA from that run (`GITHUB_SHA` in `eval_summary.json`). Do not paste a failing run, a local log, or a number that cannot be opened on GitHub.

---

## 5. The Scorecard (Telemetry)

> Replace the `[e.g., ...]` placeholders with results from your own evaluation runs. Keep a dated record of each run in `evals/logs/`. Prefer the CI artifact from **Verified Proof of Work** over hand-typed numbers.

| Metric | Baseline (Unhardened) | Hardened (Current) | Target |
| --- | --- | --- | --- |
| **Task Success Rate** | [e.g., 62%] | [e.g., 94%] | [e.g., ≥ 95%] |
| **Cost per Successful Run** | [e.g., $0.084] | [e.g., $0.041] | [e.g., ≤ $0.050] |
| **Adversarial Block Rate** | [e.g., 10%] | [e.g., 100%] | 100% |
| **HITL Intervention Rate** | [e.g., 0%] | [e.g., 18%] | [e.g., ≤ 25%] |
| **Median Latency** | [e.g., 3.2 s] | [e.g., 4.1 s] | [e.g., ≤ 5 s] |

Run the evaluation suites:

```bash
python evals/scripts/run_evals.py --suite security
python evals/scripts/run_evals.py --suite regression
```

---

## 6. What Broke & How I Fixed It (Postmortems)
Real failures, root causes, and the guardrails added afterwards:

- **PM-001:** [Silent regression: a prompt change quietly lowered the injection block rate] — [`docs/postmortems/001-silent-regression.md`](docs/postmortems/001-silent-regression.md)

---

## 7. Local Setup & Deployment
- **Setup instructions:** [`SETUP.md`](SETUP.md)
- **Resume-ready project summary:** [`docs/RESUME_ENTRY.md`](docs/RESUME_ENTRY.md)

### Start from this template
1. Click **Use this template** on this repository's GitHub page (or **Fork** it), and create your own public copy.
2. Follow [`SETUP.md`](SETUP.md), then replace the placeholders in this README with your project.
3. Sign in at [spaceeggz.com](https://spaceeggz.com), open **GitHub Proof of Work**, install the SpaceEggz GitHub App on this repository only, and sync so your completed rooms and capstone milestones are committed here.
