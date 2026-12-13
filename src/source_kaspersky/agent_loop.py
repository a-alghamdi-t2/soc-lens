"""The investigation agent on its own (step 4e; docs/architecture.md, "Agent 1").

`agent_step` runs from the collector loop (`collect --every 60 --agent`), on the same database
wake-up as the collector, so Neon isn't woken just for the agent. It reviews the **incident queue**:
every open rule incident (entry B or C; not spread incidents, which span devices) that has no good
review yet, or got more events since its last good review. The review also proposes memory changes
for the device and says when another open incident looks resolved. (Sweeps were removed on 12/10.)

A failed or rejected review is tried again after `retry_minutes`, and after `max_tries` failures in a
row it is left for a person (logged; a good manual run resets it). At most `max_runs_per_cycle` runs
per step, so Groq use stays bounded.
"""

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta

import psycopg

from soc_core.agent_settings import AgentSettings, load_agent_settings
from soc_core.llm import ChatModel
from source_kaspersky.agent import run_agent
from source_kaspersky.agent_context import context_for_incident
from source_kaspersky.parse import SOURCE

log = logging.getLogger("soc_lens.agent")


@dataclass
class StepSummary:
    incident_runs: int = 0
    failed: int = 0
    pending: bool = False  # something is waiting: a retry, or reviews left over when the cap was reached

    @property
    def runs(self) -> int:
        return self.incident_runs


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


# ---------- 1. incident queue ----------

def incidents_to_review(conn, instance: str) -> list[int]:
    """Open rule incidents with no good review, or more events than at their last good review."""
    rows = conn.execute(
        "SELECT i.id FROM incidents i WHERE i.source = %s AND i.source_instance = %s AND i.status = 'open' "
        "AND i.entry_point IN ('B', 'C') AND i.rule_id NOT LIKE '%%\\_spread' AND i.event_count > COALESCE(("
        "SELECT r.event_count FROM agent_runs r WHERE r.incident_id = i.id AND r.trigger = 'incident' "
        "AND r.status = 'ok' ORDER BY r.id DESC LIMIT 1), 0) ORDER BY i.first_seen, i.id",
        (SOURCE, instance)).fetchall()
    return [r[0] for r in rows]


# ---------- the step ----------

def agent_step(conn: psycopg.Connection, model: ChatModel, instance: str, now: datetime) -> StepSummary:
    settings = load_agent_settings(conn)
    summary = StepSummary()

    for incident_id in incidents_to_review(conn, instance):
        if summary.runs >= settings.max_runs_per_cycle:
            summary.pending = True
            break
        ok, why = _may_try(conn, "incident_id = %s AND trigger = 'incident'", (incident_id,), settings, now)
        if not ok:
            summary.pending = summary.pending or why == "waiting to retry"
            log.info("incident #%s not reviewed: %s", incident_id, why)
            continue
        ctx = context_for_incident(conn, instance, incident_id, settings, now)
        result = run_agent(conn, model, instance, ctx, settings, now)
        summary.incident_runs += 1
        log.info("incident #%s -> run %s %s%s", incident_id, result.run_id, result.status,
                 f" ({result.error})" if result.error else "")
        if result.status != "ok":
            summary.failed += 1
            summary.pending = True

    conn.commit()
    return summary
