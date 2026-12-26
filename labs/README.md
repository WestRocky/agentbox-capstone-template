# Code-first engineering gauntlets

These labs ship runnable reference implementations and pytest suites for Rooms 00, 02, 05, 08, 09, and the red-team/judge gauntlet. CI collects them through thin wrappers in `tests/`.

| Room | Path | What it proves |
| --- | --- | --- |
| 00 | [`room-00/`](room-00/) | Fail-closed agent boundary: deny-by-default tools, HITL for mutating actions, secret/PII egress blocks, step and budget caps |
| 02 | [`room-02/`](room-02/) | Git secret hygiene: synthetic leak generator, Gitleaks + pre-commit, portable skill, rotation runbook, history grader |
| 05 | [`room-05/`](room-05/) | Token-budget circuit breaker, OTel-compatible spans, seeded retry storm, nonparametric bootstrap 95% CIs |
| 08 | [`room-08/`](room-08/) | Default-deny seccomp, least-privilege container runner, SSRF/IMDS egress guard, scoped ephemeral tokens |
| 09 | [`room-09/`](room-09/) | At-most-once webhook worker, seeded jitter, sliding-window breaker, DLQ capture and replay |
| Red-team | [`redteam/`](redteam/) | Multi-turn containment against the hardened verifier and LLM-as-a-judge calibration |

```bash
pytest -v tests/test_room00_policy_gate.py tests/test_room02_git_hygiene.py tests/test_room05_otel_eval.py tests/test_ws3_gauntlets.py
python labs/room-02/scripts/generate_leaked_repo.py --dest /tmp/room02-leak
python labs/room-02/scripts/grade_git_hygiene.py --repo /tmp/room02-leak
python3 scripts/verify_capstone_drill.py .
```

