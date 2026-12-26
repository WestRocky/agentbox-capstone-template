# Code-first engineering gauntlets

These labs ship runnable reference implementations and pytest suites for Rooms 00, 02, and 05. CI collects them through thin wrappers in `tests/`.

| Room | Path | What it proves |
| --- | --- | --- |
| 00 | [`room-00/`](room-00/) | Fail-closed agent boundary: deny-by-default tools, HITL for mutating actions, secret/PII egress blocks, step and budget caps |
| 02 | [`room-02/`](room-02/) | Git secret hygiene: synthetic leak generator, Gitleaks + pre-commit, portable skill, rotation runbook, history grader |
| 05 | [`room-05/`](room-05/) | Token-budget circuit breaker, OTel-compatible spans, seeded retry storm, nonparametric bootstrap 95% CIs |

```bash
pytest -v tests/test_room00_policy_gate.py tests/test_room02_git_hygiene.py tests/test_room05_otel_eval.py
python labs/room-02/scripts/generate_leaked_repo.py --dest /tmp/room02-leak
python labs/room-02/scripts/grade_git_hygiene.py --repo /tmp/room02-leak
```
