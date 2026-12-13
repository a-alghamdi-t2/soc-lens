"""Incidents (batch 6, 12/13; docs/architecture.md, "Incidents").

An incident is a group of alerts that together are a real security problem. The incident agent (the alert
review) opens one, adds an alert to an open one (the same threat on several devices is one incident), or, in
"suggest" mode, leaves a suggestion for an analyst. An analyst can also move an alert to an incident, take it
out, change the level, close and reopen. An alert is in at most one incident.

This file knows nothing about Kaspersky and does not write the change log (the web app does, for people).
"""

from typing import Any

import psycopg

AGENT = "agent"


def incident_of(conn: psycopg.Connection, alert_id: int) -> tuple[int, str] | None:
    """The incident an alert is in, and its status."""
    row = conn.execute("SELECT i.id, i.status FROM incident_alerts ia JOIN incidents i ON i.id = ia.incident_id "
                       "WHERE ia.alert_id = %s", (alert_id,)).fetchone()
    return (row[0], row[1]) if row else None


def refresh(conn: psycopg.Connection, incident_id: int) -> None:
    """Devices, dates and count from its alerts."""
    conn.execute(
        "WITH d AS (SELECT DISTINCT x.id, x.name FROM incident_alerts ia JOIN alerts a ON a.id = ia.alert_id, "
        "           unnest(a.device_ids, a.device_names) AS x(id, name) WHERE ia.incident_id = %(i)s), "
        "     t AS (SELECT min(a.first_seen) AS first, max(a.last_seen) AS last, count(*) AS n FROM incident_alerts ia "
        "           JOIN alerts a ON a.id = ia.alert_id WHERE ia.incident_id = %(i)s) "
        "UPDATE incidents SET device_ids = COALESCE((SELECT array_agg(id ORDER BY name, id) FROM d), '{}'), "
        "device_names = COALESCE((SELECT array_agg(name ORDER BY name, id) FROM d), '{}'), "
        "first_seen = (SELECT first FROM t), last_seen = (SELECT last FROM t), alert_count = (SELECT n FROM t), "
        "updated_at = now() WHERE id = %(i)s", {"i": incident_id})


def open_incident(conn: psycopg.Connection, source: str, instance: str, alert_id: int, title: str, level: int,
                  reason: str, by: str, run_id: int | None = None) -> int:
    """A new incident holding this alert (taken out of any other incident first)."""
    with conn.transaction():
        incident_id = conn.execute(
            "INSERT INTO incidents (source, source_instance, title, level, level_by, reason, created_by) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id",
            (source, instance, title.strip()[:300], level, by, reason.strip()[:2000], by)).fetchone()[0]
        add_alert(conn, incident_id, alert_id, by, reason, run_id)
    return incident_id


def add_alert(conn: psycopg.Connection, incident_id: int, alert_id: int, by: str, reason: str = "",
              run_id: int | None = None, level: int | None = None) -> None:
    """Put the alert in this incident (moving it from another). A closed incident is reopened: its problem is
    back. A level from the agent is the incident's level from now on, higher or lower, also over a person's
    (decided 12/13); people can change it again."""
    with conn.transaction():
        old = incident_of(conn, alert_id)
        if old and old[0] != incident_id:
            conn.execute("DELETE FROM incident_alerts WHERE alert_id = %s", (alert_id,))
            refresh(conn, old[0])
        conn.execute("INSERT INTO incident_alerts (incident_id, alert_id, added_by, reason, run_id) "
                     "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (alert_id) DO NOTHING",
                     (incident_id, alert_id, by, reason.strip()[:2000], run_id))
        conn.execute("UPDATE incidents SET status = 'open', closed_at = NULL, closed_by = NULL, close_note = NULL "
                     "WHERE id = %s AND status = 'closed'", (incident_id,))
        if level is not None:
            conn.execute("UPDATE incidents SET level = %s, level_by = %s WHERE id = %s", (level, by, incident_id))
        refresh(conn, incident_id)


def remove_alert(conn: psycopg.Connection, incident_id: int, alert_id: int) -> bool:
    with conn.transaction():
        n = conn.execute("DELETE FROM incident_alerts WHERE incident_id = %s AND alert_id = %s",
                         (incident_id, alert_id)).rowcount
        refresh(conn, incident_id)
    return bool(n)


def set_status(conn: psycopg.Connection, incident_id: int, close: bool, by: str, note: str = "",
               close_alerts: bool = False) -> list[int]:
    """Close (optionally with its open alerts) or reopen. Returns the alerts it closed."""
    closed: list[int] = []
    with conn.transaction():
        if close:
            conn.execute("UPDATE incidents SET status = 'closed', closed_at = now(), closed_by = %s, close_note = %s, "
                         "updated_at = now() WHERE id = %s", (by, note.strip()[:1000] or None, incident_id))
            if close_alerts:
                closed = [r[0] for r in conn.execute(
                    "UPDATE alerts SET status = 'closed', closed_at = now(), closed_by = %s, close_note = %s, "
                    "updated_at = now() WHERE status = 'open' AND id IN (SELECT alert_id FROM incident_alerts "
                    "WHERE incident_id = %s) RETURNING id", (by, f"Closed with INC-{incident_id}", incident_id))]
        else:
            conn.execute("UPDATE incidents SET status = 'open', closed_at = NULL, closed_by = NULL, close_note = NULL, "
                         "updated_at = now() WHERE id = %s", (incident_id,))
    return closed


def set_level(conn: psycopg.Connection, incident_id: int, level: int, by: str) -> None:
    """A person's level. The agent's next review of one of its alerts can change it again."""
    conn.execute("UPDATE incidents SET level = %s, level_by = %s, updated_at = now() WHERE id = %s",
                 (level, by, incident_id))


# ---------- the agent's decision ----------

def apply_agent_decision(conn: psycopg.Connection, source: str, instance: str, alert_id: int, run_id: int,
                         decision: dict[str, Any], mode: str) -> None:
    """What the agent said about one alert: {is_incident, reason, level, join_incident, title}. In "open" mode it
    is done; in "suggest" mode it waits as a suggestion. Not an incident: nothing changes (an alert already in an
    incident stays there; only a person takes it out)."""
    if not decision.get("is_incident"):
        return
    join, level, reason = decision.get("join_incident"), decision["level"], decision.get("reason") or ""
    current = incident_of(conn, alert_id)
    if current and join == current[0] and current[1] == "open" and mode == "suggest":
        return  # already where the agent would put it
    if mode == "open":
        if join:
            add_alert(conn, join, alert_id, AGENT, reason, run_id, level)
        else:
            open_incident(conn, source, instance, alert_id, decision.get("title") or "Incident", level, reason,
                          AGENT, run_id)
        return
    with conn.transaction():
        conn.execute("UPDATE incident_suggestions SET status = 'dismissed', decided_by = 'soc-lens: a newer review', "
                     "decided_at = now() WHERE alert_id = %s AND status = 'pending'", (alert_id,))
        conn.execute("INSERT INTO incident_suggestions (run_id, alert_id, incident_id, title, level, reason) "
                     "VALUES (%s, %s, %s, %s, %s, %s)",
                     (run_id, alert_id, join, (decision.get("title") or "").strip()[:300] or None, level, reason))


def decide_suggestion(conn: psycopg.Connection, source: str, instance: str, suggestion_id: int, accept: bool,
                      by: str) -> int | None:
    """Accept (do what the agent suggested, as the person) or dismiss. Returns the incident on accept."""
    row = conn.execute("SELECT alert_id, incident_id, title, level, reason, run_id, status FROM incident_suggestions "
                       "WHERE id = %s", (suggestion_id,)).fetchone()
    if not row or row[6] != "pending":
        raise ValueError("This suggestion is no longer waiting.")
    alert_id, join, title, level, reason, run_id, _ = row
    incident_id = None
    with conn.transaction():
        if accept:
            if join:
                add_alert(conn, join, alert_id, by, reason, run_id, None)
                incident_id = join
            else:
                incident_id = open_incident(conn, source, instance, alert_id, title or "Incident", level, reason, by,
                                            run_id)
        conn.execute("UPDATE incident_suggestions SET status = %s, decided_by = %s, decided_at = now() WHERE id = %s",
                     ("accepted" if accept else "dismissed", by, suggestion_id))
    return incident_id
