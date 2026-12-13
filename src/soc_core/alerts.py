"""Grouping: turn new events into ALERTS (batch 5, 12/13; docs/architecture.md, "Alerts").

This file knows nothing about Kaspersky. The source's rules (source_kaspersky/rules.py) say what type an event
is, the starting switches of a type seen for the first time, and what an event groups by. This file:
- reads the events saved since its bookmark (`checkpoints`, stream "grouping", last_event_id = our events.id),
- keeps `event_types` up to date: one row per type with its count, KSC's highest severity, the latest example,
  and the two switches people set in Settings -> Event types ("Show in Alerts", "Send to agent"),
- for an event whose type has "Show in Alerts" on (and is not ignored on that device), puts it in the OPEN alert
  with the same rule and group key (one device + one type; threats: + the threat), or opens a new one. No time
  window (agreed 12/13): an open alert takes every later match; once closed, the next match opens a new alert,
- when events join an alert the agent said "looks resolved", that suggestion is set aside (the problem is back),
- asks the rules for each touched alert's title and details, ONCE all new events are attached, and stores
  Kaspersky's highest severity among its events. The agent's own severity comes from its review.

Each page of events and the bookmark are saved in one transaction.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

log = logging.getLogger("soc_lens.grouping")

STREAM = "grouping"

EVENT_FIELDS = (
    "id, occurred_at, registered_at, collected_at, subject_device_id, subject_device_name, "
    "event_type, event_name, vendor_severity, description, task_name, task_id, "
    "sha256, md5, object_name, threat_name, user_name"
)


@dataclass(frozen=True)
class EventType:
    """What the rules say an event's type is."""

    key: str          # e.g. "KLPRCI_TaskState|Failed"
    event_type: str   # the source's code
    name: str         # as shown


@dataclass(frozen=True)
class Match:
    """What a rule says about one event whose type is shown in Alerts."""

    rule_id: str      # "threat" or "event"
    group_key: str    # what its events share: device + type, or device + threat


@dataclass(frozen=True)
class Verdict:
    """What the rules say about a whole alert."""

    title: str
    details: dict[str, Any]


class Rules(Protocol):
    def event_type(self, event: dict[str, Any]) -> EventType: ...

    def defaults(self, t: EventType, severity: int | None) -> tuple[bool, bool]: ...  # (show_alert, send_agent)

    def match(self, event: dict[str, Any], t: EventType) -> Match | None: ...

    def judge(self, rule_id: str, events: list[dict[str, Any]], now: datetime) -> Verdict: ...


@dataclass
class GroupingSummary:
    events_checked: int = 0
    events_grouped: int = 0
    alerts_opened: list[int] = field(default_factory=list)
    alerts_updated: set[int] = field(default_factory=set)
    new_types: list[str] = field(default_factory=list)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def when(event: dict[str, Any]) -> datetime:
    return event["occurred_at"] or event["registered_at"] or event["collected_at"]


def device_key(e: dict[str, Any]) -> str:
    """The subject device, as stored in alerts.device_ids."""
    if e["subject_device_id"]:
        return e["subject_device_id"]
    return f"name:{e['subject_device_name']}" if e["subject_device_name"] else "unknown"


# ---------- database helpers ----------

def _bookmark(cur, source: str, instance: str) -> int:
    cur.execute("SELECT last_event_id FROM checkpoints WHERE source = %s AND source_instance = %s AND stream = %s",
                (source, instance, STREAM))
    row = cur.fetchone()
    return (row["last_event_id"] or 0) if row else 0


def _save_bookmark(cur, source: str, instance: str, last_id: int, now: datetime) -> None:
    cur.execute(
        "INSERT INTO checkpoints (source, source_instance, stream, last_event_id, updated_at) VALUES (%s, %s, %s, %s, %s) "
        "ON CONFLICT (source, source_instance, stream) DO UPDATE "
        "SET last_event_id = GREATEST(checkpoints.last_event_id, EXCLUDED.last_event_id), updated_at = EXCLUDED.updated_at",
        (source, instance, STREAM, last_id, now))


def _count_types(cur, rules: Rules, source: str, instance: str, events: list[dict[str, Any]],
                 summary: GroupingSummary) -> dict[str, dict[str, Any]]:
    """Add these events to `event_types` (a new type gets the rules' starting switches) and return the switches
    of every type in them."""
    seen: dict[str, dict[str, Any]] = {}
    for e in events:
        t = rules.event_type(e)
        s = seen.setdefault(t.key, {"t": t, "n": 0, "sev": None, "first": when(e), "last": when(e), "sample": e["id"]})
        s["n"] += 1
        if e["vendor_severity"] is not None:
            s["sev"] = max(s["sev"] or 0, min(e["vendor_severity"], 4))
        s["first"], s["last"] = min(s["first"], when(e)), max(s["last"], when(e))
        s["sample"] = max(s["sample"], e["id"])
    for key, s in seen.items():
        show, send = rules.defaults(s["t"], s["sev"])
        cur.execute(
            "INSERT INTO event_types (source, source_instance, type_key, event_type, name, ksc_severity, show_alert, "
            "send_agent, event_count, first_seen, last_seen, sample_event_id) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
            "ON CONFLICT (source, source_instance, type_key) DO UPDATE SET "
            "event_count = event_types.event_count + EXCLUDED.event_count, "
            "ksc_severity = GREATEST(event_types.ksc_severity, EXCLUDED.ksc_severity), "
            "first_seen = LEAST(event_types.first_seen, EXCLUDED.first_seen), "
            "last_seen = GREATEST(event_types.last_seen, EXCLUDED.last_seen), "
            "sample_event_id = GREATEST(event_types.sample_event_id, EXCLUDED.sample_event_id) "
            "RETURNING show_alert, send_agent, (xmax = 0) AS inserted",
            (source, instance, key, s["t"].event_type, s["t"].name, s["sev"], show, send, s["n"], s["first"], s["last"],
             s["sample"]))
        row = cur.fetchone()
        s["show"] = row["show_alert"]
        if row["inserted"]:
            summary.new_types.append(key)
    return seen


def _ignored(cur, source: str, instance: str, keys: list[str]) -> set[tuple[str, str]]:
    cur.execute("SELECT type_key, device_id FROM event_type_ignores WHERE source = %s AND source_instance = %s "
                "AND type_key = ANY(%s)", (source, instance, keys))
    return {(r["type_key"], r["device_id"]) for r in cur.fetchall()}


def _find_open(cur, source, instance, rule_id, group_key) -> int | None:
    cur.execute("SELECT id FROM alerts WHERE source = %s AND source_instance = %s AND rule_id = %s AND group_key = %s "
                "AND status = 'open' ORDER BY id DESC LIMIT 1", (source, instance, rule_id, group_key))
    row = cur.fetchone()
    return row["id"] if row else None


def _open(cur, source, instance, m: Match, t: EventType, at: datetime) -> int:
    cur.execute(
        "INSERT INTO alerts (source, source_instance, rule_id, group_key, type_key, type_name, title, first_seen, last_seen) "
        "VALUES (%s, %s, %s, %s, %s, %s, '(new)', %s, %s) RETURNING id",
        (source, instance, m.rule_id, m.group_key, t.key, t.name, at, at))
    return cur.fetchone()["id"]


def _refresh(cur, rules: Rules, alert_id: int, now: datetime) -> None:
    """Recompute dates, devices, count, title, details and Kaspersky's severity from all its events."""
    cur.execute("SELECT rule_id FROM alerts WHERE id = %s", (alert_id,))
    rule_id = cur.fetchone()["rule_id"]
    cur.execute(f"SELECT {', '.join('e.' + c.strip() for c in EVENT_FIELDS.split(','))} FROM events e "
                "JOIN alert_events ae ON ae.event_id = e.id WHERE ae.alert_id = %s ORDER BY e.id", (alert_id,))
    events = cur.fetchall()
    if not events:
        return
    times = [when(e) for e in events]
    devices: dict[str, str] = {}
    for e in events:
        devices.setdefault(device_key(e), e["subject_device_name"] or "")
    verdict = rules.judge(rule_id, events, now)
    vendor = min(max((e["vendor_severity"] or 0 for e in events), default=0), 4)
    cur.execute(
        "UPDATE alerts SET title = %s, vendor_severity = %s, details = %s, first_seen = %s, last_seen = %s, "
        "event_count = %s, device_ids = %s, device_names = %s, updated_at = %s WHERE id = %s",
        (verdict.title, vendor or None, Jsonb(dict(verdict.details)), min(times), max(times), len(events),
         list(devices), list(devices.values()), now, alert_id))


def reset_grouping(conn: psycopg.Connection, source: str, instance: str) -> int:
    """Delete this instance's alerts and the grouping bookmark, so the next run groups all events again
    (event type counts start over too). Lab use only: analyst decisions on alerts would be lost."""
    with conn.transaction():
        n = conn.execute("DELETE FROM alerts WHERE source = %s AND source_instance = %s", (source, instance)).rowcount
        conn.execute("DELETE FROM event_types WHERE source = %s AND source_instance = %s", (source, instance))
        conn.execute("DELETE FROM checkpoints WHERE source = %s AND source_instance = %s AND stream = %s",
                     (source, instance, STREAM))
    return n


def rejudge(conn: psycopg.Connection, rules: Rules, source: str, instance: str, now: datetime | None = None) -> int:
    """Recompute every alert's title, severity and details with the current rules, keeping the alerts."""
    now = now or utc_now()
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT id FROM alerts WHERE source = %s AND source_instance = %s", (source, instance))
        ids = [r["id"] for r in cur.fetchall()]
        for alert_id in ids:
            _refresh(cur, rules, alert_id, now)
    return len(ids)


def backfill_event_types(conn: psycopg.Connection, rules: Rules, source: str, instance: str) -> int:
    """The first run after migration 0005: list the types of the events already saved (with their counts and
    starting switches), so Settings -> Event types shows them all, though alerts start from new events only."""
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT 1 FROM event_types WHERE source = %s AND source_instance = %s LIMIT 1", (source, instance))
        if cur.fetchone():
            return 0
        upto = _bookmark(cur, source, instance)  # the rest are counted by the run, as they are grouped
        cur.execute(
            "SELECT event_type, event_name, max(vendor_severity) AS sev, count(*) AS n, "
            "min(COALESCE(occurred_at, registered_at, collected_at)) AS first, "
            "max(COALESCE(occurred_at, registered_at, collected_at)) AS last, max(id) AS sample "
            "FROM events WHERE source = %s AND source_instance = %s AND id <= %s GROUP BY 1, 2", (source, instance, upto))
        merged: dict[str, dict[str, Any]] = {}
        for r in cur.fetchall():
            t = rules.event_type({"event_type": r["event_type"], "event_name": r["event_name"]})
            m = merged.setdefault(t.key, {"t": t, "n": 0, "sev": None, "first": r["first"], "last": r["last"],
                                          "sample": r["sample"]})
            m["n"] += r["n"]
            if r["sev"] is not None:
                m["sev"] = max(m["sev"] or 0, min(r["sev"], 4))
            m["first"], m["last"] = min(m["first"], r["first"]), max(m["last"], r["last"])
            m["sample"] = max(m["sample"], r["sample"])
        for key, m in merged.items():
            show, send = rules.defaults(m["t"], m["sev"])
            cur.execute(
                "INSERT INTO event_types (source, source_instance, type_key, event_type, name, ksc_severity, show_alert, "
                "send_agent, seen, event_count, first_seen, last_seen, sample_event_id) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (source, instance, key, m["t"].event_type, m["t"].name, m["sev"], show, send, m["n"], m["first"],
                 m["last"], m["sample"]))
    return len(merged)


# ---------- the run ----------

def group_new_events(conn: psycopg.Connection, rules: Rules, source: str, instance: str, *,
                     now: datetime | None = None, page: int = 1000) -> GroupingSummary:
    summary = GroupingSummary()
    now = now or utc_now()
    backfill_event_types(conn, rules, source, instance)
    while True:
        with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
            after = _bookmark(cur, source, instance)
            cur.execute(f"SELECT {EVENT_FIELDS} FROM events WHERE source = %s AND source_instance = %s AND id > %s "
                        "ORDER BY id LIMIT %s", (source, instance, after, page))
            events = cur.fetchall()
            if not events:
                break
            summary.events_checked += len(events)
            types = _count_types(cur, rules, source, instance, events, summary)
            ignored = _ignored(cur, source, instance, list(types))
            touched: set[int] = set()
            for e in sorted(events, key=lambda e: (when(e), e["id"])):
                t = rules.event_type(e)
                if not types[t.key]["show"] or (t.key, device_key(e)) in ignored:
                    continue
                m = rules.match(e, t)
                if m is None:
                    continue
                alert = _find_open(cur, source, instance, m.rule_id, m.group_key)
                if alert is None:
                    alert = _open(cur, source, instance, m, t, when(e))
                    summary.alerts_opened.append(alert)
                cur.execute("INSERT INTO alert_events (alert_id, event_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                            (alert, e["id"]))
                touched.add(alert)
                summary.events_grouped += 1
            if touched:
                # The problem came back: an open "looks resolved" no longer holds (decided 12/10).
                cur.execute("UPDATE resolve_suggestions SET status = 'dismissed', decided_by = 'soc-lens: new events', "
                            "decided_at = %s WHERE status = 'open' AND alert_id = ANY(%s)", (now, list(touched)))
            summary.alerts_updated |= touched
            _save_bookmark(cur, source, instance, max(e["id"] for e in events), now)
        if len(events) < page:
            break

    # Judge, once every new event is attached: the alerts touched now, and any not judged yet (after a crash).
    with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT id FROM alerts WHERE source = %s AND source_instance = %s AND (id = ANY(%s) OR title = '(new)')",
                    (source, instance, list(summary.alerts_updated)))
        for row in cur.fetchall():
            _refresh(cur, rules, row["id"], now)
            summary.alerts_updated.add(row["id"])
    return summary
