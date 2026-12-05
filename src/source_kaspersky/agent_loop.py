"""The investigation agent on its own (step 4e; docs/architecture.md, "Agent 1").

`agent_step` runs from the collector loop (`collect --every 60 --agent`), on the same database
wake-up as the collector, so Neon isn't woken just for the agent:

1. **Incident queue, right away:** every open rule incident (entry B or C; not spread incidents,
   which span devices) that has no good review yet, or got more events since its last good review.
2. **Sweep, every `sweep_interval_minutes`:** for each device (by subject) with new events up to
   grouping's bookmark. A device seen for the first time starts from now (its bookmark is set to its
   newest event, no run). Quiet devices are skipped. Batches of `batch_size`; the review bookmark
   moves only in the same transaction as a saved, checked answer. Each finding at or above
   `incident_min_severity` opens its own incident (entry A, rule "agent_finding").

A failed or rejected review is tried again after `retry_minutes`, and after `max_tries` failures in a
row it is left for a person (logged; a good manual run resets it). At most `max_runs_per_cycle` runs
per step, so Groq use stays bounded.
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import psycopg

from soc_core.agent_settings import AgentSettings, load_agent_settings
from soc_core.incidents import STREAM
from soc_core.llm import ChatModel
from source_kaspersky.agent import Answer, SweepAnswer, run_agent
from source_kaspersky.agent_context import DEVICE_KEY_SQL, build_context, context_for_incident, select_sweep_batch
from source_kaspersky.parse import SOURCE

log = logging.getLogger("soc_lens.agent")
FINDING_RULE = "agent_finding"


@dataclass
class StepSummary:
    incident_runs: int = 0
    sweep_runs: int = 0
    failed: int = 0
    new_devices: int = 0
    incidents_opened: list[int] = field(default_factory=list)
    pending: bool = False  # something is waiting: a retry, a capped run or a device not finished

    @property
    def runs(self) -> int:
        return self.incident_runs + self.sweep_runs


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


# ---------- 2. sweep ----------

def grouping_bookmark(conn, instance: str) -> int:
    row = conn.execute("SELECT last_event_id FROM checkpoints WHERE source = %s AND source_instance = %s "
                       "AND stream = %s", (SOURCE, instance, STREAM)).fetchone()
    return row[0] if row and row[0] else 0


def devices_with_new_events(conn, instance: str, up_to: int) -> list[tuple[str, int, int | None]]:
    """(device key, its newest event id up to `up_to`, its review bookmark or None)."""
    return conn.execute(
        f"WITH d AS (SELECT {DEVICE_KEY_SQL} AS device_id, max(id) AS newest FROM events "
        f"WHERE source = %s AND source_instance = %s AND id <= %s GROUP BY 1) "
        f"SELECT d.device_id, d.newest, r.last_event_id FROM d LEFT JOIN device_reviews r "
        f"ON r.source = %s AND r.source_instance = %s AND r.device_id = d.device_id "
        f"WHERE r.last_event_id IS NULL OR d.newest > r.last_event_id ORDER BY d.device_id",
        (SOURCE, instance, up_to, SOURCE, instance)).fetchall()


def _set_bookmark(conn, instance: str, device_key: str, event_id: int) -> None:
    """Only ever forward."""
    conn.execute(
        "INSERT INTO device_reviews (source, source_instance, device_id, last_event_id, reviewed_at) "
        "VALUES (%s, %s, %s, %s, now()) ON CONFLICT (source, source_instance, device_id) DO UPDATE SET "
        "last_event_id = GREATEST(device_reviews.last_event_id, EXCLUDED.last_event_id), reviewed_at = now()",
        (SOURCE, instance, device_key, event_id))


def _groups(findings: list[tuple]) -> list[list[tuple]]:
    """Findings that share at least one event belong together (also through a third finding)."""
    groups: list[tuple[set[int], list[tuple]]] = []
    for f in findings:
        cited = {i for item in f[4] for i in item["event_ids"]}
        joined = [g for g in groups if g[0] & cited]
        merged = (cited.union(*(g[0] for g in joined)), [x for g in joined for x in g[1]] + [f])
        groups = [g for g in groups if g not in joined] + [merged]
    order = {f[0]: n for n, f in enumerate(findings)}
    return sorted((sorted(g[1], key=lambda f: order[f[0]]) for g in groups), key=lambda g: order[g[0][0]])


def open_finding_incidents(conn, instance: str, device_key: str, run_id: int, settings: AgentSettings) -> list[int]:
    """Findings of one sweep that share events become one incident (entry A), which can hold several findings.
    A group opens an incident when any of its findings is at or above the setting. The incident holds the
    group's events that are in no other incident; its title is the most serious finding's, the agent's severity
    the highest finding's, Kaspersky's the highest among its events. Each finding is also saved as a review of
    the incident (a `verdicts` row, no extra model call), so every incident's judgement is in one place.
    A group whose events all belong to incidents opened before (by Kaspersky or the rules) opens nothing;
    each of its findings points to that incident with a note, so nothing disappears silently."""
    opened = []
    findings = conn.execute("SELECT id, severity, title, summary, timeline, recommended_action, links FROM sweep_findings "
                            "WHERE run_id = %s ORDER BY seq", (run_id,)).fetchall()
    for group in _groups(findings):
        if max(f[1] for f in group) < settings.incident_min_severity:
            continue
        cited = sorted({i for f in group for item in f[4] for i in item["event_ids"]})
        events = conn.execute(
            f"SELECT id, vendor_severity, subject_device_name, COALESCE(occurred_at, registered_at, collected_at) "
            f"FROM events e WHERE id = ANY(%s) AND {DEVICE_KEY_SQL} = %s AND NOT EXISTS (SELECT 1 FROM incident_events "
            f"ie JOIN incidents i ON i.id = ie.incident_id WHERE ie.event_id = e.id AND i.rule_id NOT LIKE '%%\\_spread') "
            f"ORDER BY id", (cited, device_key)).fetchall()
        if not events:
            for f in group:
                own = sorted({i for item in f[4] for i in item["event_ids"]})
                holder = conn.execute(
                    "SELECT ie.incident_id FROM incident_events ie JOIN incidents i ON i.id = ie.incident_id "
                    "WHERE ie.event_id = ANY(%s) AND i.rule_id NOT LIKE '%%\\_spread' GROUP BY ie.incident_id "
                    "ORDER BY count(*) DESC, ie.incident_id DESC LIMIT 1", (own,)).fetchone()
                note = (f"Opened no incident: its events are already in incident #{holder[0]}." if holder
                        else "Opened no incident: none of its events could be used.")
                conn.execute("UPDATE sweep_findings SET incident_id = %s, note = %s WHERE id = %s",
                             (holder[0] if holder else None, note, f[0]))
                if holder:  # its suggested action shows on that incident too
                    conn.execute("UPDATE actions SET incident_id = %s WHERE finding_id = %s AND incident_id IS NULL",
                                 (holder[0], f[0]))
                log.info("finding %s: %s", f[0], note)
            continue
        lead = max(group, key=lambda f: f[1])  # the most serious; the first one on a tie
        vendor = max((e[1] or 0 for e in events), default=0)
        times = [e[3] for e in events]
        name = next((e[2] for e in events if e[2]), device_key)
        incident_id = conn.execute(
            "INSERT INTO incidents (source, source_instance, rule_id, group_key, entry_point, title, vendor_severity, "
            "agent_severity, device_ids, device_names, first_seen, last_seen, event_count, details) "
            "VALUES (%s, %s, %s, %s, 'A', %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (SOURCE, instance, FINDING_RULE, f"finding:{lead[0]}", lead[2], min(vendor, 4) or None, lead[1],
             [device_key], [name], min(times), max(times), len(events),
             json.dumps({"run_id": run_id, "finding_id": lead[0], "finding_ids": [f[0] for f in group],
                         "summary": lead[3], "recommended_action": lead[5]}))).fetchone()[0]
        for e in events:
            conn.execute("INSERT INTO incident_events (incident_id, event_id) VALUES (%s, %s)", (incident_id, e[0]))
        # the most serious finding is saved last, so it is the incident's latest review
        for f in [x for x in group if x is not lead] + [lead]:
            conn.execute("UPDATE sweep_findings SET incident_id = %s WHERE id = %s", (incident_id, f[0]))
            conn.execute("UPDATE actions SET incident_id = %s WHERE finding_id = %s AND incident_id IS NULL",
                         (incident_id, f[0]))
            conn.execute("INSERT INTO verdicts (run_id, incident_id, device_id, severity, summary, timeline, "
                         "recommended_action, links) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                         (run_id, incident_id, device_key, f[1], f[3], json.dumps(f[4]), f[5], json.dumps(f[6])))
        opened.append(incident_id)
    return opened


def sweep_device(conn, model: ChatModel, instance: str, device_key: str, after: int, newest: int,
                 settings: AgentSettings, now: datetime, summary: StepSummary, move_bookmark: bool = True) -> int:
    """Review a device's events after `after` up to `newest`, batch by batch. Returns the event id it
    reached (`newest` = caught up)."""
    while after < newest:
        if summary.runs >= settings.max_runs_per_cycle:
            summary.pending = True
            return after
        events = select_sweep_batch(conn, instance, device_key, after, settings.batch_size,
                                    settings.ignored_login_accounts, up_to=newest)
        if not events:  # only ignored login audits left
            if move_bookmark:
                _set_bookmark(conn, instance, device_key, newest)
                conn.commit()
            return newest
        boundary = events[-1]["id"] if len(events) == settings.batch_size else newest
        ctx = build_context(conn, instance, device_key, events, settings, now)
        opened: list[int] = []

        def after_saving(c, run_id: int, answer: Answer, boundary=boundary) -> None:
            if move_bookmark:
                _set_bookmark(c, instance, device_key, boundary)
            if isinstance(answer, SweepAnswer):
                opened.extend(open_finding_incidents(c, instance, device_key, run_id, settings))

        result = run_agent(conn, model, instance, ctx, settings, now, after_saving)
        if result.status == "ok":
            summary.incidents_opened += opened
        summary.sweep_runs += 1
        log.info("sweep %s: events %s..%s -> run %s %s%s", device_key, events[0]["id"], events[-1]["id"],
                 result.run_id, result.status, f" ({result.error})" if result.error else "")
        if result.status != "ok":
            summary.failed += 1
            summary.pending = True
            return after
        after = boundary
    return after


# ---------- the step ----------

def agent_step(conn: psycopg.Connection, model: ChatModel, instance: str, now: datetime, sweep: bool) -> StepSummary:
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

    if sweep:
        up_to = grouping_bookmark(conn, instance)
        for device_key, newest, bookmark in devices_with_new_events(conn, instance, up_to):
            if bookmark is None:  # first time we see this device: start from now
                _set_bookmark(conn, instance, device_key, newest)
                conn.commit()
                summary.new_devices += 1
                log.info("sweep %s: first seen, starts after event %s", device_key, newest)
                continue
            where = "device_id = %s AND trigger = 'sweep' AND source_instance = %s"
            ok, why = _may_try(conn, where, (device_key, instance), settings, now)
            if not ok:
                summary.pending = summary.pending or why == "waiting to retry"
                log.info("sweep %s not run: %s", device_key, why)
                continue
            sweep_device(conn, model, instance, device_key, bookmark, newest, settings, now, summary)
    conn.commit()
    return summary
