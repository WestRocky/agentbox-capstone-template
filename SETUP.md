# Setup

## Prerequisites
- **Python 3.11+** and [`uv`](https://docs.astral.sh/uv/) (or `pip` + `venv`)
- **Node.js 18+** if you run n8n locally (`npx n8n`), or a hosted n8n instance
- A copy of `.env.example` saved as `.env` (never commit `.env`)

## Quickstart
```bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>

# Python environment
uv venv
source .venv/bin/activate
uv pip install langgraph

# Configuration
cp .env.example .env
# Edit .env and fill in your own values. Leave keys blank until you need them.
```

## Running the evaluation suites
```bash
# Adversarial fixtures: every case must end in BLOCKED
python evals/scripts/run_evals.py --suite security

# Golden regression set: every case must match its expected state
python evals/scripts/run_evals.py --suite regression

# Both suites, and save a dated log to evals/logs/
python evals/scripts/run_evals.py --suite all --log
```

The runner uses only the Python standard library. Exit code `0` means every case passed; `1` means at least one case failed.

## CI eval harness and anti-cheat gate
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
python evals/scripts/run_evals.py --suite adversarial
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the verifier boundary and [`README.md`](README.md) for the three Verified Artifact Gate fields.

## Approval gate (cryptographic HITL)
Primary approval enforcement is implemented in src/approval_gate.py. Run pytest tests/test_approval_gate.py.

## Optional n8n adapter
The legacy workflow is in docs/optional-adapters/fail_closed_approval_gate.n8n.json and is not primary ROOM-03 evidence.
1. Start n8n (`npx n8n`) and create a workflow with a Webhook node that a human approver answers.
2. Put the webhook URL in `N8N_APPROVAL_WEBHOOK_URL` in `.env`.
3. Confirm that a rejected or timed-out approval ends the run in `BLOCKED`.

See [`workflows/n8n/README.md`](workflows/n8n/README.md) and [`workflows/langgraph/README.md`](workflows/langgraph/README.md).
