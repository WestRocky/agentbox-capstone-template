"""Replay pending Room 09 dead-letter entries without dropping idempotency keys."""

from __future__ import annotations

from typing import Any

from worker import DLQEntry, ResilientWebhookWorker


def replay_dlq(worker: ResilientWebhookWorker) -> dict[str, int]:
    """Replay every pending DLQ entry, preserving each ``idempotency_key``.

    Returns ``input_count``, ``replayed_ok``, ``replayed_deduped``, and
    ``still_failed``. Failed replays are written back onto ``worker.dlq``.
    """
    pending = list(worker.dlq)
    worker.dlq.clear()
    replayed_ok = 0
    replayed_deduped = 0
    still_failed = 0

    for entry in pending:
        event = dict(entry.event)
        event["idempotency_key"] = entry.idempotency_key
        outcome = worker.handle(event)
        status = outcome.get("status")
        if status == "APPLIED":
            replayed_ok += 1
        elif status == "DUPLICATE":
            replayed_deduped += 1
        else:
            still_failed += 1
            if status != "DLQ":
                worker.dlq.append(
                    DLQEntry(
                        idempotency_key=entry.idempotency_key,
                        event=event,
                        error=str(outcome.get("reason") or status or "replay_failed"),
                        attempts=int(outcome.get("attempts") or entry.attempts),
                    )
                )

    return {
        "input_count": len(pending),
        "replayed_ok": replayed_ok,
        "replayed_deduped": replayed_deduped,
        "still_failed": still_failed,
    }
