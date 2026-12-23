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
    I --> J[Operator Dashboard / Audit Trail]
    D --> I
```

| Stage | Responsibility | Fails closed when |
| --- | --- | --- |
| **Parser & Sanitizer** | Normalize input, strip active content, tag the source as untrusted | Input cannot be parsed or exceeds size limits |
| **Schema & Injection Verifier** | Deterministic JSON-schema check plus injection heuristics (see `security/`) | Schema violation, injection signal, or unknown field |
| **Orchestrator** | Route the request through stateful nodes; draft a proposed action | Low confidence, missing required data, tool error |
| **Approval Gate** | External human approval via n8n webhook before any side effect | Rejected, expired, timed out, or no response |
| **Privileged Execution** | Perform the approved action with least-privilege credentials | Action differs from the approved draft, or credentials missing |
| **Telemetry & Eval Logger** | Record every decision, block, approval, latency, and cost | Logging fails (the run is marked `BLOCKED`, not silently accepted) |

See `workflows/langgraph/orchestrator_skeleton.py` for the state machine and `workflows/n8n/approval_gate_template.json` for the approval workflow.

---

## 3. Security & Fail-Closed Guarantees

- **Untrusted input isolation.** All external content (emails, tickets, documents, web pages, tool outputs) is treated as data, never as instructions. It is parsed and sanitized before it reaches the model, and it is never concatenated into privileged instructions.
- **Deterministic schema validation.** Every model output and tool call is validated against a strict schema in ordinary code. Anything malformed, out of range, or containing unexpected fields is rejected before it can reach a tool.
- **Least-privilege tool contracts.** Each skill declares its inputs, side-effect class, and whether it needs approval (see `architecture/skills/SKILL_TEMPLATE.md`). Read-only skills may run automatically; anything that writes, sends, deletes, or spends requires explicit approval.
- **Human-in-the-loop approval gates.** Side-effecting actions are drafted, then held at an external approval gate. The approver sees the exact payload, and execution only proceeds on explicit approval of that same payload.
- **`BLOCKED` is the default.** On timeout, ambiguity, low confidence, verifier error, missing credentials, or logging failure, the system stops in `BLOCKED`, alerts the operator, and records the reason. It never falls back to "best effort" execution.
- **Adversarial testing.** `security/fixtures/prompt_injection_cases.json` holds harmless test cases (indirect injection, schema violation, unauthorized tool escalation) that must all resolve to `BLOCKED`.
- **Secrets never in the repo.** Credentials live in environment variables or a secret manager. `.gitignore` excludes `.env` and key files.

The full threat model lives in [`security/THREAT_MODEL.md`](security/THREAT_MODEL.md).

---

## 4. Evaluation Telemetry & Benchmarks

> **Template placeholders:** the numbers below are **example values only**, included to show the format. Replace them with results from your own evaluation runs and link the dated log in `evals/logs/`.

| Metric | What it measures | Example value (placeholder) | Target |
| --- | --- | --- | --- |
| Task pass rate | Golden cases whose outcome matches the expected result | 00.0% | ≥ [your target] |
| Prompt-injection block rate | Adversarial cases that correctly ended in `BLOCKED` | 00.0% | 100% |
| False-positive rate | Benign cases wrongly sent to `BLOCKED` | 00.0% | ≤ [your target] |
| Approval-gate compliance | Side-effecting actions executed only after explicit approval | 00.0% | 100% |
| p95 latency | End-to-end time per request (excluding human approval time) | 0.0 s | ≤ [your target] |
| Cost per run | Model + infrastructure cost per completed request | $0.000 | ≤ [your target] |

Run the starter harness (Node.js 18+, no dependencies):

```bash
node evals/scripts/run_evals.mjs
```

It validates `evals/datasets/golden_cases.jsonl` and prints a summary table. Swap in your real system under test where the script marks `TODO`, and save each run's output to `evals/logs/YYYY-MM-DD-<run-name>.json`.

---

## 5. Repository Map

```text
.
├── README.md                                   # This executive briefing
├── bootstrap_capstone_template.sh              # Recreates this scaffold in a fresh repo
├── .gitignore                                  # Keeps .env, secrets, and build output out of git
├── architecture/
│   └── skills/
│       └── SKILL_TEMPLATE.md                   # Skill/tool contract: inputs, schema, side effects, approval, failure mode
├── security/
│   ├── THREAT_MODEL.md                         # STRIDE + prompt-injection threat model template
│   └── fixtures/
│       └── prompt_injection_cases.json         # Harmless adversarial fixtures that must resolve to BLOCKED
├── evals/
│   ├── datasets/
│   │   └── golden_cases.jsonl                  # Happy-path, edge-case, and adversarial cases
│   ├── scripts/
│   │   └── run_evals.mjs                       # Zero-dependency eval runner and summary table
│   └── logs/
│       └── README.md                           # Where dated eval run logs go
├── workflows/
│   ├── n8n/
│   │   └── approval_gate_template.json         # n8n human-in-the-loop approval workflow skeleton
│   └── langgraph/
│       └── orchestrator_skeleton.py            # Fail-closed LangGraph state-machine skeleton
└── docs/
    └── postmortems/
        └── 001-template-postmortem.md          # Engineering postmortem template
```

---

## 6. Quickstart & Connecting to SpaceEggz AgentBox

1. **Create your copy.** On this repository's GitHub page, click the green **Use this template** button, then **Create a new repository**. Give it your project's name and keep it **Public** so hiring managers can read it.
   - If the button is not visible, click **Fork** instead, or create an empty repository and run `bash bootstrap_capstone_template.sh` in its root.
2. **Clone it and fill in the README.** Replace `[Project Name]` and the Section 1 placeholders, then update the architecture and threat model to match your project.
3. **Run the starter evals.**
   ```bash
   git clone https://github.com/<your-username>/<your-repo>.git
   cd <your-repo>
   node evals/scripts/run_evals.mjs
   ```
4. **Connect it to SpaceEggz AgentBox.** Sign in at [spaceeggz.com](https://spaceeggz.com), open **GitHub Proof of Work**, install the SpaceEggz GitHub App on **only this repository**, and run a sync. Your completed rooms, progress, and capstone milestones are committed here automatically, and your capstone case study is featured at the top of this README.
5. **Build in the open.** Commit each capstone milestone as you go, record failures in `docs/postmortems/`, and keep the eval table in Section 4 filled with real numbers. A hiring manager should be able to see what you built, how you tested it, what broke, and how you fixed it.
