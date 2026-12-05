"""Grouping: turn new events into incidents (docs/architecture.md, "Grouping").

This file knows nothing about Kaspersky. The rules (source_kaspersky/rules.py) say, for each
event, whether it matters and what it shares with others (a group key). This file:
- reads the events saved since its bookmark (stored in `checkpoints`, stream "grouping",
  last_event_id = our events.id),
- puts each matching event into the open incident with the same rule and group key whose events
  are within the rule's time window, or opens a new incident,
- opens a "spread" incident when the same spread key (e.g. a SHA256) shows up on several devices
  within its window; it links the events, it never merges the device incidents,
- asks the rules for each touched incident's title and details, ONCE all new events are attached,
  and stores the vendor's highest severity among its events. Incidents have no severity of our own
  (Decided 11/29): the vendor's, and the agent's own judgement once it has reviewed the incident.

Some rules make notifications instead (Match.notify, decided 12/03): grouped the same way, but kept in
`rule_notifications` / `notification_events`, with no agent review and no emails. Their events stay free, so an
agent sweep can still open an incident about them.

Strict by design: when in doubt, don't merge. An event belongs to at most one incident (plus a
spread incident). Each page of events and the bookmark are saved in one transaction.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

log = logging.getLogger("soc_lens.grouping")

STREAM = "grouping"
SPREAD_SUFFIX = "_spread"

EVENT_FIELDS = (
    "id, occurred_at, registered_at, collected_at, subject_device_id, subject_device_name, "
    "event_type, event_name, vendor_severity, description, task_name, task_id, "
    "sha256, md5, object_name, threat_name, user_name"
)


@dataclass(frozen=True)
class Match:
    """What a rule says about one event."""

    rule_id: str
    group_key: str
    entry_point: str  # "B" our rule, "C" Kaspersky's own alert
    window: timedelta  # events further apart than this start a new incident
    spread_key: str | None = None
    spread_window: timedelta | None = None
    notify: bool = False  # a notification, not an incident (no agent review, no emails)


@dataclass(frozen=True)
class Verdict:
    """What the rules say about a whole incident."""

    title: str
    details: dict[str, Any]
    recheck: bool = False  # true = title or details may change with time alone (re-evaluated each run)


class Rules(Protocol):
    def match(self, event: dict[str, Any]) -> Match | None: ...

    def judge(self, rule_id: str, events: list[dict[str, Any]], now: datetime) -> Verdict: ...


@dataclass
class GroupingSummary:
    events_checked: int = 0
    events_grouped: int = 0
    incidents_opened: list[int] = field(default_factory=list)
    incidents_updated: set[int] = field(default_factory=set)
    notifications_opened: list[int] = field(default_factory=list)
    notifications_updated: set[int] = field(default_factory=set)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def when(event: dict[str, Any]) -> datetime:
    return event["occurred_at"] or event["registered_at"] or event["collected_at"]


# ---------- database helpers ----------

def _bookmark(cur, source: str, instance: str) -> int:
    cur.execute(
        "SELECT last_event_id FROM checkpoints WHERE source = %s AND source_instance = %s AND stream = %s",
        (source, instance, STREAM),
    )
    row = cur.fetchone()
    return (row["last_event_id"] or 0) if row else 0


def _save_bookmark(cur, source: str, instance: str, last_id: int, now: datetime) -> None:
    cur.execute(
        "INSERT INTO checkpoints (source, source_instance, stream, last_event_id, updated_at) VALUES (%s, %s, %s, %s, %s) "
        "ON CONFLICT (source, source_instance, stream) DO UPDATE "
        "SET last_event_id = GREATEST(checkpoints.last_event_id, EXCLUDED.last_event_id), updated_at = EXCLUDED.updated_at",
        (source, instance, STREAM, last_id, now),
    )


def _find_open(cur, source, instance, rule_id, group_key, at: datetime, window: timedelta) -> int | None:
    cur.execute(
        "SELECT id FROM incidents WHERE source = %s AND source_instance = %s AND rule_id = %s AND group_key = %s "
        "AND status = 'open' AND last_seen >= %s AND first_seen <= %s ORDER BY last_seen DESC LIMIT 1",
        (source, instance, rule_id, group_key, at - window, at + window),
    )
    row = cur.fetchone()
    return row["id"] if row else None


def _open(cur, source, instance, rule_id, group_key, entry_point, at: datetime, spread_key=None) -> int:
    cur.execute(
        "INSERT INTO incidents (source, source_instance, rule_id, group_key, entry_point, title, "
        "first_seen, last_seen, spread_key) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (source, instance, rule_id, group_key, entry_point, "(new)", at, at, spread_key),
    )
    return cur.fetchone()["id"]


def _attach(cur, incident_id: int, event_ids: list[int]) -> None:
    cur.executemany(
        "INSERT INTO incident_events (incident_id, event_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
        [(incident_id, e) for e in event_ids],
    )


# ---------- notifications: the same grouping, their own tables ----------

def _find_new_notification(cur, source, instance, rule_id, group_key, at: datetime, window: timedelta) -> int | None:
    """A notification nobody handled yet, with events near this one. A handled one is never reopened."""
    cur.execute(
        "SELECT id FROM rule_notifications WHERE source = %s AND source_instance = %s AND rule_id = %s AND group_key = %s "
        "AND status = 'new' AND last_seen >= %s AND first_seen <= %s ORDER BY last_seen DESC LIMIT 1",
        (source, instance, rule_id, group_key, at - window, at + window),
    )
    row = cur.fetchone()
    return row["id"] if row else None


def _open_notification(cur, source, instance, rule_id, group_key, at: datetime) -> int:
    cur.execute(
        "INSERT INTO rule_notifications (source, source_instance, rule_id, group_key, title, first_seen, last_seen) "
        "VALUES (%s, %s, %s, %s, '(new)', %s, %s) RETURNING id",
        (source, instance, rule_id, group_key, at, at),
    )
    return cur.fetchone()["id"]


def _refresh_notification(cur, rules: Rules, notification_id: int, now: datetime) -> None:
    cur.execute("SELECT rule_id FROM rule_notifications WHERE id = %s", (notification_id,))
    rule_id = cur.fetchone()["rule_id"]
    cur.execute(
        f"SELECT {', '.join('e.' + c.strip() for c in EVENT_FIELDS.split(','))} FROM events e "
        "JOIN notification_events ne ON ne.event_id = e.id WHERE ne.notification_id = %s ORDER BY e.id",
        (notification_id,),
    )
    events = cur.fetchall()
    times = [when(e) for e in events]
    devices: dict[str, str] = {}
    for e in events:
        key = e["subject_device_id"] or (f"name:{e['subject_device_name']}" if e["subject_device_name"] else "unknown")
        devices.setdefault(key, e["subject_device_name"] or "")
    verdict = rules.judge(rule_id, events, now)
    vendor = min(max((e["vendor_severity"] or 0 for e in events), default=0), 4)
    cur.execute(
        "UPDATE rule_notifications SET title = %s, vendor_severity = %s, details = %s, first_seen = %s, last_seen = %s, "
        "event_count = %s, device_ids = %s, device_names = %s, updated_at = %s WHERE id = %s",
        (verdict.title, vendor or None, Jsonb(dict(verdict.details)), min(times), max(times), len(events),
         list(devices), list(devices.values()), now, notification_id),
    )


def _in_notification(cur, event_id: int) -> bool:
    cur.execute("SELECT 1 FROM notification_events WHERE event_id = %s LIMIT 1", (event_id,))
    return cur.fetchone() is not None


def _already_grouped(cur, event_id: int) -> bool:
    cur.execute(
        "SELECT 1 FROM incident_events ie JOIN incidents i ON i.id = ie.incident_id "
        "WHERE ie.event_id = %s AND i.rule_id NOT LIKE %s LIMIT 1",
        (event_id, "%" + SPREAD_SUFFIX),
    )
    return cur.fetchone() is not None


def _touch(cur, incident_id: int) -> None:
    """Dates, devices and count only (no judging), so the spread check sees this incident."""
    cur.execute(
        "UPDATE incidents i SET first_seen = s.first_seen, last_seen = s.last_seen, event_count = s.n, "
        "device_ids = s.ids FROM ("
        "  SELECT min(COALESCE(e.occurred_at, e.registered_at, e.collected_at)) AS first_seen, "
        "         max(COALESCE(e.occurred_at, e.registered_at, e.collected_at)) AS last_seen, count(*) AS n, "
        "         array_agg(DISTINCT COALESCE(e.subject_device_id, 'name:' || e.subject_device_name, 'unknown')) AS ids "
        "  FROM incident_events ie JOIN events e ON e.id = ie.event_id WHERE ie.incident_id = %s) s "
        "WHERE i.id = %s",
        (incident_id, incident_id),
    )


def _refresh(cur, rules: Rules, incident_id: int, now: datetime) -> None:
    """Recompute dates, devices, count, title, details and the vendor's severity from all its events."""
    cur.execute("SELECT rule_id FROM incidents WHERE id = %s", (incident_id,))
    rule_id = cur.fetchone()["rule_id"]
    cur.execute(
        f"SELECT {', '.join('e.' + c.strip() for c in EVENT_FIELDS.split(','))} FROM events e "
        "JOIN incident_events ie ON ie.event_id = e.id WHERE ie.incident_id = %s ORDER BY e.id",
        (incident_id,),
    )
    events = cur.fetchall()
    times = [when(e) for e in events]
    devices: dict[str, str] = {}
    for e in events:
        key = e["subject_device_id"] or (f"name:{e['subject_device_name']}" if e["subject_device_name"] else "unknown")
        devices.setdefault(key, e["subject_device_name"] or "")
    verdict = rules.judge(rule_id, events, now)
    vendor = min(max((e["vendor_severity"] or 0 for e in events), default=0), 4)
    details = dict(verdict.details)
    if verdict.recheck:
        details["recheck"] = True
    cur.execute(
        "UPDATE incidents SET title = %s, vendor_severity = %s, details = %s, first_seen = %s, "
        "last_seen = %s, event_count = %s, device_ids = %s, device_names = %s, updated_at = %s WHERE id = %s",
        (verdict.title, vendor or None,
         Jsonb(details), min(times), max(times), len(events), list(devices), list(devices.values()), now, incident_id),
    )


def _spread(cur, source, instance, m: Match, at: datetime) -> int | None:
    """Several devices with the same spread key within the window: open or update a spread incident
    holding their events. Returns its id, or None when only one device has it."""
    cur.execute(
        "SELECT id, device_ids FROM incidents WHERE source = %s AND source_instance = %s AND rule_id = %s "
        "AND spread_key = %s AND last_seen >= %s AND first_seen <= %s",
        (source, instance, m.rule_id, m.spread_key, at - m.spread_window, at + m.spread_window),
    )
    rows = cur.fetchall()
    devices = {d for r in rows for d in r["device_ids"]}
    if len(devices) < 2:
        return None
    spread_rule = m.rule_id + SPREAD_SUFFIX
    group_key = f"spread|{m.spread_key}"
    spread_id = _find_open(cur, source, instance, spread_rule, group_key, at, m.spread_window)
    if spread_id is None:
        # built from Kaspersky's own threat detections, so a Kaspersky alert (12/03; it was "B" before)
        spread_id = _open(cur, source, instance, spread_rule, group_key, "C", at, m.spread_key)
    cur.execute("SELECT event_id FROM incident_events WHERE incident_id = ANY(%s)", ([r["id"] for r in rows],))
    _attach(cur, spread_id, [r["event_id"] for r in cur.fetchall()])
    return spread_id


def reset_grouping(conn: psycopg.Connection, source: str, instance: str) -> int:
    """Delete this instance's rule incidents and the grouping bookmark, so the next run groups all events
    again. Incidents the agent's sweep opened (entry A) are kept. Lab use only: analyst decisions on
    rule incidents would be lost."""
    with conn.transaction():
        n = conn.execute("DELETE FROM incidents WHERE source = %s AND source_instance = %s AND entry_point <> 'A'",
                         (source, instance)).rowcount
        n += conn.execute("DELETE FROM rule_notifications WHERE source = %s AND source_instance = %s",
                          (source, instance)).rowcount
        conn.execute("DELETE FROM checkpoints WHERE source = %s AND source_instance = %s AND stream = %s",
                     (source, instance, STREAM))
    return n


def rejudge(conn: psycopg.Connection, rules: Rules, source: str, instance: str, now: datetime | None = None) -> int:
    """Recompute every incident's title, severities and details with the current rules, keeping the
    incidents and their events (for rule or title changes). Incidents the agent opened (entry A) have no
    rule and are left as they are."""
    now = now or utc_now()
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT id FROM incidents WHERE source = %s AND source_instance = %s AND entry_point <> 'A'",
                    (source, instance))
        ids = [r["id"] for r in cur.fetchall()]
        for incident_id in ids:
            _refresh(cur, rules, incident_id, now)
        cur.execute("SELECT id FROM rule_notifications WHERE source = %s AND source_instance = %s", (source, instance))
        notes = [r["id"] for r in cur.fetchall()]
        for notification_id in notes:
            _refresh_notification(cur, rules, notification_id, now)
    return len(ids) + len(notes)


# ---------- the run ----------

def group_new_events(
    conn: psycopg.Connection, rules: Rules, source: str, instance: str, *, now: datetime | None = None, page: int = 1000
) -> GroupingSummary:
    summary = GroupingSummary()
    now = now or utc_now()
    while True:
        with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            after = _bookmark(cur, source, instance)
            cur.execute(
                f"SELECT {EVENT_FIELDS} FROM events WHERE source = %s AND source_instance = %s AND id > %s ORDER BY id LIMIT %s",
                (source, instance, after, page),
            )
            events = cur.fetchall()
            if not events:
                break
            summary.events_checked += len(events)
            touched: set[int] = set()
            for e in sorted(events, key=lambda e: (when(e), e["id"])):
                m = rules.match(e)
                if m is None or _already_grouped(cur, e["id"]):
                    continue
                at = when(e)
                if m.notify:
                    if _in_notification(cur, e["id"]):
                        continue
                    note = _find_new_notification(cur, source, instance, m.rule_id, m.group_key, at, m.window)
                    if note is None:
                        note = _open_notification(cur, source, instance, m.rule_id, m.group_key, at)
                        summary.notifications_opened.append(note)
                    cur.execute("INSERT INTO notification_events (notification_id, event_id) VALUES (%s, %s) "
                                "ON CONFLICT DO NOTHING", (note, e["id"]))
                    cur.execute("UPDATE rule_notifications n SET first_seen = LEAST(n.first_seen, %s), "
                                "last_seen = GREATEST(n.last_seen, %s) WHERE id = %s", (at, at, note))
                    summary.notifications_updated.add(note)
                    summary.events_grouped += 1
                    continue
                incident = _find_open(cur, source, instance, m.rule_id, m.group_key, at, m.window)
                if incident is None:
                    incident = _open(cur, source, instance, m.rule_id, m.group_key, m.entry_point, at, m.spread_key)
                    summary.incidents_opened.append(incident)
                _attach(cur, incident, [e["id"]])
                _touch(cur, incident)
                touched.add(incident)
                summary.events_grouped += 1
                if m.spread_key and m.spread_window:
                    spread = _spread(cur, source, instance, m, at)
                    if spread is not None:
                        _touch(cur, spread)
                        touched.add(spread)
            summary.incidents_updated |= touched
            _save_bookmark(cur, source, instance, max(e["id"] for e in events), now)
        if len(events) < page:
            break

    # Judge, once every new event is attached: the incidents touched now, those not judged yet
    # (title "(new)", e.g. after a crash) and those whose title or details can change with time alone.
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT id FROM incidents WHERE source = %s AND source_instance = %s "
            "AND (id = ANY(%s) OR title = '(new)' OR (status = 'open' AND details ? 'recheck'))",
            (source, instance, list(summary.incidents_updated)),
        )
        for row in cur.fetchall():
            _refresh(cur, rules, row["id"], now)
            summary.incidents_updated.add(row["id"])
        cur.execute("SELECT id FROM rule_notifications WHERE source = %s AND source_instance = %s "
                    "AND (id = ANY(%s) OR title = '(new)')", (source, instance, list(summary.notifications_updated)))
        for row in cur.fetchall():
            _refresh_notification(cur, rules, row["id"], now)
            summary.notifications_updated.add(row["id"])
    return summary
