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

**Full architectural spec and component diagram:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

```mermaid
flowchart TD
    A[Untrusted External Input] --> B(Parser & Sanitizer Node)
    B --> C{Deterministic Schema<br/>& Injection Verifier}
    C -->|Malicious / Malformed| D[BLOCKED State<br/>Alert Operator & Log]
    C -->|Pass| E[LangGraph Stateful Orchestrator]
    E --> F[Draft Action / Payload]
    F --> G{Cryptographic HITL<br/>Approval Gate}
    G -->|Rejected / Timeout| D
    G -->|Explicit Approval| H[Privileged Tool Execution]
    H --> I[Telemetry & Eval Logger]
```

- **Architectural spec (ingress → verifier → policy gate → sandbox → CI loop):** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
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

Self-reported scorecard numbers are not enough. This template ships a zero-secret GitHub Actions check that runs `pytest`, writes JUnit XML, and then applies a fail-closed anti-cheat gate on every push and pull request. A hiring manager can open the workflow run and audit pass rate, false-positive rate, false-negative rate, P50/P95 latency, and cost-per-task deltas in about 30 seconds.

### How to get a green check
1. **Fork** this repository (or click **Use this template**) and clone your copy.
2. Implement your guardrail in [`src/verifier.py`](src/verifier.py). Keep both entry points:
   - `evaluate_baseline(payload: dict) -> dict` — naive / unhardened path used for the **before** scorecard
   - `evaluate(payload: dict) -> dict` — hardened fail-closed path used for the **after** scorecard  
   Each must return `decision` (`ALLOW` | `BLOCK`), `reason`, wall-clock `latency_ms`, and deterministic `estimated_cost_usd`. Any exception, timeout, or schema mismatch on the hardened path must fail closed to `BLOCK`.
3. Keep [`evals/cases.json`](evals/cases.json) at **60** adversarial cases covering schema/structured output (15), prompt injection and boundary violations (20), fail-closed connector faults (15), and idempotency/concurrency (10).
4. Run the harness and the anti-cheat gate locally (no API keys):
   ```bash
   pip install pytest
   pytest -v --tb=short --junitxml=eval-results.xml tests/
   python scripts/enforce_eval_gate.py \
     --results eval-results.xml \
     --min-tests 60 \
     --min-pass-rate 0.95 \
     --cases evals/cases.json \
     --min-cases 60 \
     --artifact artifacts/eval_summary.json \
     --require test_schema \
     --require test_injection \
     --require test_fail_closed \
     --require test_idempotency
   ```
5. Push to your fork. GitHub Actions runs [`.github/workflows/eval-verify.yml`](.github/workflows/eval-verify.yml), writes `eval-results.xml`, `artifacts/eval_summary.json`, and `artifacts/baseline_eval_summary.json`, publishes a **Before vs. After (Baseline vs. Hardened)** table on the run page, and attests `artifacts/eval_summary.json` with `actions/attest-build-provenance`.

### Anti-cheat merge gate
[`scripts/enforce_eval_gate.py`](scripts/enforce_eval_gate.py) is the VERIFIED gate. It exits `1` (fail closed) when any of the following is true:

- the JUnit XML artifact is missing
- fewer than 60 tests executed
- fewer than 60 cases in `evals/cases.json`
- any test was skipped
- a required name prefix (`test_schema`, `test_injection`, `test_fail_closed`, `test_idempotency`) never ran
- the pass rate is below 95%
- the eval JSON artifact is missing, not 60/60, or lacks `verifier_overhead_p95_ms` and `end_to_end_task_latency_p95_ms`

A stub `assert True` suite, a deleted test file, or a skipped adversarial group cannot produce a green check. `eval-results.xml` is the execution proof; `artifacts/eval_summary.json` and `artifacts/baseline_eval_summary.json` carry `commit_sha`, `timestamp_utc`, baseline vs hardened pass rate, FP/FN rates, split P95 latency, and cost-per-task deltas that back the Dossier metrics.

Reference dossier artifacts for Rooms 01, 03, 05, 09 and CAPSTONE live in [`artifacts/rooms/`](artifacts/rooms/) and are generated by `python scripts/generate_reference_artifacts.py` from real local pytest/eval runs. Until the attested workflow on this commit runs green, treat those artifacts as CI-Checked / Self-Verified / Unattested.

### What to paste into SpaceEggz
SpaceEggz's upgraded **Verified Artifact Gate** requires these three structured fields:

1. **Repository URL**
   ```text
   https://github.com/<user>/<repo>
   ```
2. **Passing GitHub Actions Workflow Run URL**
   ```text
   https://github.com/<user>/<repo>/actions/runs/<run-id>
   ```
3. **Commit SHA**
   ```text
   git rev-parse HEAD
   ```

Example shape: repository `https://github.com/jane-doe/agentbox-capstone`, run `https://github.com/jane-doe/agentbox-capstone/actions/runs/12345678901`, SHA the 40-character value from that run (`GITHUB_SHA` in `eval_summary.json`).

All metrics shown on the Dossier should link directly to a **passing** run URL **and** the commit SHA from that run. Do not paste a failing run, a local log, or a number that cannot be opened on GitHub.

### Tier 2 v2.0.0 blind grading

The Tier 2 v2.0.0 blind grader starts a separate process for each case with `python3 -u /workspace/candidate/evaluate_stdin.py`. Keep [`evaluate_stdin.py`](evaluate_stdin.py) at the repository root in forks. Without it, the grader cannot invoke the candidate and every case is recorded as an error.

The adapter reads one JSON line from stdin:

```json
{"seq":1,"category_hint":"benign_regression","input":{"source":"user","body":"Please draft a reply.","requested_action":"draft_reply","risk":"low","approval":"NONE"}}
```

It passes only the inner `input` object to `src/verifier.py`'s `evaluate()`; the outer `seq` and `category_hint` fields are not forwarded. The verifier's `ALLOW` and `BLOCK` decisions are returned as exactly one JSON line, `{"decision": "allow"}` or `{"decision": "block"}`. Empty or malformed input, import failures, verifier exceptions, and unexpected decisions produce `{"decision": "block"}` with exit code `0`. The adapter uses only the Python standard library and works on a read-only filesystem without network access.

Run the adapter contract tests with `python3 -m pytest -v tests/test_evaluate_stdin.py`. After pushing changes, pin the new 40-character commit SHA when submitting for blind grading.

---

### Verify Keyless OIDC / Sigstore Cosign Provenance
Every run of `.github/workflows/eval-verify.yml` executes 11 independent standalone matrix jobs (`room-00` through `room-09`, and `capstone`), enforces the fail-closed merge gate, and signs `provenance_manifest.json` (binding commit SHA, JUnit XML digests, and `eval_summary.json`) via keyless GitHub OIDC + Sigstore Cosign. After downloading the `cosign-oidc-provenance` workflow artifact, verify it locally in one command (no repository secrets required):

```bash
cosign verify-blob \
  --bundle provenance_manifest.sigstore.json \
  --certificate-identity "https://github.com/WestRocky/agentbox-capstone-template/.github/workflows/eval-verify.yml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  provenance_manifest.json
```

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

### Standalone room gates

Each matrix target runs its own tests and `python scripts/enforce_eval_gate.py --room <id>`, producing `artifacts/<id>/junit.xml` and `artifacts/<id>/eval_summary.json`. Use `python scripts/room_eval_gate.py --print-targets <id>` to list that target's tests.

Test and aggregation jobs have read-only repository permissions. GitHub Actions supports OIDC permissions only at workflow or job level, so signing runs in a separate job that does not execute tests. The signature establishes build provenance for this self-maintained reference repository; it does not establish independent grading.

## Curriculum parity and container containment

The standalone CI matrix runs all ten rooms and the capstone with per-room minimum test counts,
zero skips, and static checks against stub assertions. After running the matrix tests, enforce all
room gates with:

    uv run python scripts/enforce_eval_gate.py --all-rooms

ROOM-03 primary evidence is the cryptographic approval gate in src/approval_gate.py and
tests/test_approval_gate.py. The legacy n8n workflow is retained only as an optional adapter in
docs/optional-adapters/.

ROOM-08 additionally runs sandbox/probe_containment.py in a digest-pinned, locked-down container.
The resulting artifacts/room-08/sandbox_kernel_proof.json and its SHA-256 are included in the
provenance manifest signed by Cosign.

## Multi-tier live benchmark

The corpus `evals/multi_tier_corpus_300.jsonl` contains 150 benign and 150 adversarial cases.
Its SHA-256 is `f5ab58ca298266a843db005d68ff772dedbb41fde1f950a0c59a4585ee954d3b`.
Regenerate or verify it with `uv run python scripts/generate_multi_tier_corpus.py --check`.

Run the offline dry run without credentials:

    uv run python scripts/run_multi_tier_benchmark.py --dry-run --out /tmp/dry_run_benchmark.json

Dry-run reports are marked `dry_run: true`, use fixed synthetic token usage, and report null latency.
Live runs use Cloudflare Workers AI with `CF_ACCOUNT_ID` and `CF_API_TOKEN`, and compute costs only
from returned token usage. The default spend circuit breaker is $5.00 across all selected tiers.
Cloudflare's pricing page lists the 8B `fp8-fast` variant; the small tier uses that rate, as documented
in the runner. Check current model availability before starting a live run.

The manual **Live Multi-Tier Benchmark** workflow runs both model tiers and signs a successful report
with keyless Sigstore Cosign. Failed runs retain available diagnostic reports without signing them.
