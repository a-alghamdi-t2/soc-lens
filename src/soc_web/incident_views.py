"""The Incidents page and "Move to incident" (batch 6, 12/13; docs/architecture.md, "Incidents").

Lists, one incident with its alerts, and what people do: move an alert into an incident (a new one or an
open one), take it out, change the title or level, close (optionally with its open alerts) and reopen, and
accept or dismiss the agent's suggestions ("suggest" mode). Every change by a person goes to the change log.
"""

import re
from typing import Any

from soc_core import incidents as I
from soc_core.incident_settings import load_incident_settings
from source_kaspersky.parse import SOURCE

from .users import UserError, log_change, show_names
from .views import PAGE_SIZE, _ALERT_COLS, _alert, _jsonable, _paging, _rows

_COLS = ("id, title, level, level_by, status, reason, created_by, device_ids, device_names, first_seen, last_seen, "
         "alert_count, closed_at, closed_by, close_note, created_at, updated_at")
_SUGGESTION_COLS = ("s.id, s.run_id, s.alert_id, s.incident_id, s.title, s.level, s.reason, s.created_at, "
                    "a.title AS alert_title, a.device_names, i.title AS incident_title")


def _get(conn, instance: str, incident_id: int) -> dict[str, Any]:
    rows = _rows(conn, f"SELECT {_COLS} FROM incidents WHERE id = %s AND source = %s AND source_instance = %s",
                 (incident_id, SOURCE, instance))
    if not rows:
        raise UserError("No such incident.")
    return rows[0]


def _alert_row(conn, instance: str, alert_id: int) -> dict[str, Any]:
    rows = _rows(conn, "SELECT id, title FROM alerts WHERE id = %s AND source = %s AND source_instance = %s",
                 (alert_id, SOURCE, instance))
    if not rows:
        raise UserError("No such alert.")
    return rows[0]


def _level(level: int) -> int:
    if level not in (1, 2, 3, 4):
        raise UserError("The level must be 1 to 4.")
    return level


def levels(conn) -> list[dict[str, Any]]:
    return [{"n": n, **lv.model_dump()} for n, lv in enumerate(load_incident_settings(conn).levels, 1)]


def incidents_list(conn, instance: str, status: str = "open", level: int | None = None, device_id: str = "",
                   q: str = "", page: int = 1, size: int = PAGE_SIZE) -> dict[str, Any]:
    base, args = ["source = %s", "source_instance = %s"], [SOURCE, instance]
    if status in ("open", "closed"):
        base.append("status = %s")
        args.append(status)
    if device_id:
        base.append("%s = ANY(device_ids)")
        args.append(device_id)
    if q:
        base.append("(title ILIKE %s OR array_to_string(device_names, ' ') ILIKE %s OR id::text = %s)")
        args += [f"%{q}%", f"%{q}%", re.sub(r"^(#|inc-?)", "", q.strip(), flags=re.I)]
    by_level = dict(conn.execute(f"SELECT level, count(*) FROM incidents WHERE {' AND '.join(base)} GROUP BY 1",
                                 args).fetchall())
    devices = conn.execute(
        "SELECT d.id, d.name, count(*) FROM incidents, unnest(device_ids, device_names) AS d(id, name) "
        f"WHERE source = %s AND source_instance = %s{' AND status = %s' if status in ('open', 'closed') else ''} "
        "GROUP BY 1, 2 ORDER BY 3 DESC, 2", [SOURCE, instance] + ([status] if status in ("open", "closed") else [])
    ).fetchall()
    where = list(base)
    if level:
        where.append("level = %s")
        args.append(level)
    total = conn.execute(f"SELECT count(*) FROM incidents WHERE {' AND '.join(where)}", args).fetchone()[0]
    offset, paging = _paging(page, total, size)
    rows = _rows(conn, f"SELECT {_COLS} FROM incidents WHERE {' AND '.join(where)} "
                       "ORDER BY status = 'open' DESC, level DESC, last_seen DESC NULLS LAST, id DESC LIMIT %s OFFSET %s",
                 (*args, size, offset))
    return {"items": [_jsonable(r) for r in rows], "by_level": {str(k): by_level.get(k, 0) for k in (1, 2, 3, 4)},
            "devices": [{"id": d[0], "name": d[1], "count": d[2]} for d in devices], "levels": levels(conn),
            "suggestions": pending_count(conn, instance), **paging}


def incident_detail(conn, instance: str, incident_id: int) -> dict[str, Any]:
    out = _jsonable(_get(conn, instance, incident_id))
    alerts = _rows(conn, f"SELECT {_ALERT_COLS}, ia.added_by, ia.reason AS added_reason, ia.added_at FROM alerts "
                         "JOIN incident_alerts ia ON ia.alert_id = alerts.id WHERE ia.incident_id = %s "
                         "ORDER BY alerts.first_seen, alerts.id", (incident_id,))
    out["alerts"] = [{**_alert(a), "added_by": a["added_by"], "added_reason": a["added_reason"],
                      "added_at": _jsonable(a)["added_at"]} for a in alerts]
    # Each alert's latest agent review, for the story of the incident.
    reviews = _rows(conn, "SELECT DISTINCT ON (v.alert_id) v.alert_id, v.summary, v.timeline, v.created_at FROM verdicts v "
                          "WHERE v.alert_id IN (SELECT alert_id FROM incident_alerts WHERE incident_id = %s) "
                          "ORDER BY v.alert_id, v.id DESC", (incident_id,))
    out["reviews"] = [_jsonable(r) for r in reviews]
    out["suggestions"] = [_jsonable(s) for s in _rows(
        conn, f"SELECT {_SUGGESTION_COLS} FROM incident_suggestions s JOIN alerts a ON a.id = s.alert_id "
              "LEFT JOIN incidents i ON i.id = s.incident_id WHERE s.incident_id = %s AND s.status = 'pending' "
              "ORDER BY s.id", (incident_id,))]
    out["levels"] = levels(conn)
    show_names(conn, [out], ("created_by", "level_by", "closed_by"))
    show_names(conn, out["alerts"], ("added_by", "closed_by"))
    return out


def alert_incident(conn, instance: str, alert_id: int) -> dict[str, Any]:
    """For the alert page: its incident, the agent's latest decision, a waiting suggestion, the open incidents
    to move it to."""
    current = _rows(conn, "SELECT i.id, i.title, i.level, i.status FROM incident_alerts ia JOIN incidents i "
                          "ON i.id = ia.incident_id WHERE ia.alert_id = %s", (alert_id,))
    decision = conn.execute("SELECT incident FROM verdicts WHERE alert_id = %s AND incident IS NOT NULL "
                            "ORDER BY id DESC LIMIT 1", (alert_id,)).fetchone()
    suggestion = _rows(conn, f"SELECT {_SUGGESTION_COLS} FROM incident_suggestions s JOIN alerts a ON a.id = s.alert_id "
                             "LEFT JOIN incidents i ON i.id = s.incident_id WHERE s.alert_id = %s AND s.status = 'pending' "
                             "ORDER BY s.id DESC LIMIT 1", (alert_id,))
    choices = _rows(conn, "SELECT id, title, level, device_names FROM incidents WHERE source = %s AND source_instance = %s "
                          "AND status = 'open' ORDER BY last_seen DESC NULLS LAST, id DESC LIMIT 100", (SOURCE, instance))
    return {"current": _jsonable(current[0]) if current else None, "decision": decision[0] if decision else None,
            "suggestion": _jsonable(suggestion[0]) if suggestion else None,
            "choices": [_jsonable(c) for c in choices], "levels": levels(conn)}


# ---------- what people do ----------

def move_alert(conn, instance: str, alert_id: int, by: str, incident_id: int | None = None, title: str = "",
               level: int | None = None, reason: str = "") -> dict[str, Any]:
    """Move an alert into an open incident, or into a new one (title and level needed)."""
    alert = _alert_row(conn, instance, alert_id)
    with conn.transaction():
        if incident_id:
            target = _get(conn, instance, incident_id)
            if target["status"] != "open":
                raise UserError("That incident is closed. Reopen it first, or pick another.")
            I.add_alert(conn, incident_id, alert_id, by, reason)
        else:
            if not title.strip():
                raise UserError("Give the new incident a title.")
            incident_id = I.open_incident(conn, SOURCE, instance, alert_id, title, _level(level or 0), reason, by)
            log_change(conn, f"incident:{incident_id}", None,
                       {"opened": title.strip()[:300], "level": level, "alert": f"ALR-{alert_id}"}, by)
        log_change(conn, f"alert:{alert_id}", None, {"incident": f"INC-{incident_id}", **({"why": reason.strip()}
                                                    if reason.strip() else {}), "title": alert["title"]}, by)
    return incident_detail(conn, instance, incident_id)


def remove_alert(conn, instance: str, incident_id: int, alert_id: int, by: str) -> dict[str, Any]:
    _get(conn, instance, incident_id)
    with conn.transaction():
        if not I.remove_alert(conn, incident_id, alert_id):
            raise UserError("That alert is not in this incident.")
        log_change(conn, f"incident:{incident_id}", {"alert": f"ALR-{alert_id}"}, {"alert": None}, by)
    return incident_detail(conn, instance, incident_id)


def update_incident(conn, instance: str, incident_id: int, by: str, title: str | None = None,
                    level: int | None = None) -> dict[str, Any]:
    old = _get(conn, instance, incident_id)
    changes_old, changes_new = {}, {}
    with conn.transaction():
        if title is not None and title.strip() and title.strip() != old["title"]:
            conn.execute("UPDATE incidents SET title = %s, updated_at = now() WHERE id = %s",
                         (title.strip()[:300], incident_id))
            changes_old["title"], changes_new["title"] = old["title"], title.strip()[:300]
        if level is not None and level != old["level"]:
            I.set_level(conn, incident_id, _level(level), by)
            changes_old["level"], changes_new["level"] = old["level"], level
        if changes_new:
            log_change(conn, f"incident:{incident_id}", changes_old, changes_new, by)
    return incident_detail(conn, instance, incident_id)


def set_incident_status(conn, instance: str, incident_id: int, close: bool, by: str, note: str = "",
                        close_alerts: bool = False) -> dict[str, Any]:
    old = _get(conn, instance, incident_id)
    if close == (old["status"] == "closed"):
        raise UserError(f"This incident is already {old['status']}.")
    with conn.transaction():
        closed = I.set_status(conn, incident_id, close, by, note, close_alerts)
        log_change(conn, f"incident:{incident_id}", {"status": old["status"]},
                   {"status": "closed" if close else "open", **({"note": note.strip()[:1000]} if close and note.strip() else {}),
                    **({"alerts_closed": [f"ALR-{a}" for a in closed]} if closed else {})}, by)
        for a in closed:
            log_change(conn, f"alert:{a}", {"status": "open"}, {"status": "closed", "note": f"Closed with INC-{incident_id}"}, by)
    return incident_detail(conn, instance, incident_id)


# ---------- the agent's suggestions ("suggest" mode) ----------

def pending_count(conn, instance: str) -> int:
    return conn.execute("SELECT count(*) FROM incident_suggestions s JOIN alerts a ON a.id = s.alert_id "
                        "WHERE s.status = 'pending' AND a.source = %s AND a.source_instance = %s",
                        (SOURCE, instance)).fetchone()[0]


def suggestions(conn, instance: str) -> list[dict[str, Any]]:
    return [_jsonable(s) for s in _rows(
        conn, f"SELECT {_SUGGESTION_COLS} FROM incident_suggestions s JOIN alerts a ON a.id = s.alert_id "
              "LEFT JOIN incidents i ON i.id = s.incident_id WHERE s.status = 'pending' AND a.source = %s "
              "AND a.source_instance = %s ORDER BY s.level DESC, s.id DESC LIMIT 200", (SOURCE, instance))]


def decide_suggestion(conn, instance: str, suggestion_id: int, accept: bool, by: str) -> dict[str, Any]:
    row = conn.execute("SELECT s.alert_id FROM incident_suggestions s JOIN alerts a ON a.id = s.alert_id "
                       "WHERE s.id = %s AND a.source = %s AND a.source_instance = %s",
                       (suggestion_id, SOURCE, instance)).fetchone()
    if not row:
        raise UserError("No such suggestion.")
    with conn.transaction():
        try:
            incident_id = I.decide_suggestion(conn, SOURCE, instance, suggestion_id, accept, by)
        except ValueError as exc:
            raise UserError(str(exc)) from None
        log_change(conn, f"alert:{row[0]}", None,
                   {"agent_suggestion": "accepted" if accept else "dismissed",
                    **({"incident": f"INC-{incident_id}"} if incident_id else {})}, by)
    return {"incident_id": incident_id}
