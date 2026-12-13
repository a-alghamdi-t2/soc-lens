"""The investigation agent on its own (step 4e; docs/architecture.md, "Agent 1").

`agent_step` runs from the collector loop (`collect --every 60 --agent`), on the same database
wake-up as the collector, so Neon isn't woken just for the agent. It reviews the **alert queue**:
every open alert whose event type has "Send to agent" on (Settings -> Event types) that has no good
review yet, or got more events since its last good review (then at most once an hour). The review also proposes memory changes
for the device and says when another open alert looks resolved. (Sweeps were removed on 12/10.)

A failed or rejected review is tried again after `retry_minutes`, and after `max_tries` failures in a
row it is left for a person (logged; a good manual run resets it). At most `max_runs_per_cycle` runs
per step, so Groq use stays bounded.
"""

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import psycopg

from soc_core.agent_settings import AgentSettings, load_agent_settings
from soc_core.llm import ChatModel
from source_kaspersky.agent import run_agent
from source_kaspersky.agent_context import context_for_alert
from source_kaspersky.parse import SOURCE

log = logging.getLogger("soc_lens.agent")


@dataclass
class StepSummary:
    alert_runs: int = 0
    failed: int = 0
    pending: bool = False  # something is waiting: a retry, or reviews left over when the cap was reached

    @property
    def runs(self) -> int:
        return self.alert_runs


# ---------- retries ----------

def _may_try(conn, where: str, params: tuple, settings: AgentSettings, now: datetime) -> tuple[bool, str | None]:
    """Look at the runs since the last good one (matching `where`): try now, or wait / leave it."""
    rows = conn.execute(
        f"SELECT status, started_at FROM agent_runs WHERE {where} AND id > COALESCE("
        f"(SELECT max(id) FROM agent_runs WHERE {where} AND status = 'ok'), 0) "
        f"AND status IN ('failed', 'rejected') ORDER BY id DESC", params + params).fetchall()
    if len(rows) >= settings.max_tries:
        return False, f"{len(rows)} failures in a row: left for a person"
    if rows and rows[0][1] > now - timedelta(minutes=settings.retry_minutes):
        return False, "waiting to retry"
    return True, None


# ---------- 1. alert queue ----------

REREVIEW_MINUTES = 60  # an alert that keeps growing is reviewed again at most once an hour (12/13)


def alerts_to_review(conn, instance: str, now: datetime | None = None) -> list[int]:
    """Open alerts whose event type has "Send to agent" on, with no good review yet, or with more events than at
    their last good review that was at least an hour ago. Waiting re-reviews come out as pending in agent_step."""
    rows = conn.execute(
        "SELECT i.id FROM alerts i JOIN event_types t ON t.source = i.source AND t.source_instance = i.source_instance "
        "AND t.type_key = i.type_key AND t.send_agent "
        "LEFT JOIN LATERAL (SELECT r.event_count, r.started_at FROM agent_runs r WHERE r.alert_id = i.id "
        "AND r.trigger = 'alert' AND r.status = 'ok' ORDER BY r.id DESC LIMIT 1) last ON true "
        "WHERE i.source = %s AND i.source_instance = %s AND i.status = 'open' "
        "AND (last.event_count IS NULL OR (i.event_count > last.event_count AND last.started_at <= %s)) "
        "ORDER BY i.first_seen, i.id",
        (SOURCE, instance, (now or datetime.now(timezone.utc)) - timedelta(minutes=REREVIEW_MINUTES))).fetchall()
    return [r[0] for r in rows]


def rereview_waiting(conn, instance: str) -> bool:
    """Is a grown alert waiting for its hour to pass? (keeps the collector checking)"""
    return conn.execute(
        "SELECT 1 FROM alerts i JOIN event_types t ON t.source = i.source AND t.source_instance = i.source_instance "
        "AND t.type_key = i.type_key AND t.send_agent "
        "JOIN LATERAL (SELECT r.event_count FROM agent_runs r WHERE r.alert_id = i.id AND r.trigger = 'alert' "
        "AND r.status = 'ok' ORDER BY r.id DESC LIMIT 1) last ON true "
        "WHERE i.source = %s AND i.source_instance = %s AND i.status = 'open' AND i.event_count > last.event_count "
        "LIMIT 1", (SOURCE, instance)).fetchone() is not None


# ---------- the step ----------

def agent_step(conn: psycopg.Connection, model: ChatModel, instance: str, now: datetime) -> StepSummary:
    settings = load_agent_settings(conn)
    summary = StepSummary()

    for alert_id in alerts_to_review(conn, instance, now):
        if summary.runs >= settings.max_runs_per_cycle:
            summary.pending = True
            break
        ok, why = _may_try(conn, "alert_id = %s AND trigger = 'alert'", (alert_id,), settings, now)
        if not ok:
            summary.pending = summary.pending or why == "waiting to retry"
            log.info("alert #%s not reviewed: %s", alert_id, why)
            continue
        ctx = context_for_alert(conn, instance, alert_id, settings, now)
        result = run_agent(conn, model, instance, ctx, settings, now)
        summary.alert_runs += 1
        log.info("alert #%s -> run %s %s%s", alert_id, result.run_id, result.status,
                 f" ({result.error})" if result.error else "")
        if result.status != "ok":
            summary.failed += 1
            summary.pending = True

    if not summary.pending and rereview_waiting(conn, instance):
        summary.pending = True
    conn.commit()
    return summary
