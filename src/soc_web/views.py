"""What the web pages show, read from the database (step 8b). Read only, except closing incidents.

Every function takes the connection, the KSC instance and "now", and returns plain dicts and lists
that become JSON. Times are returned in UTC (ISO); the browser shows them in Asia/Riyadh.
Day and hour buckets (charts) are made here in the display time zone.
"""

import re
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

import psycopg
from psycopg.rows import dict_row

from soc_core.agent_settings import load_agent_settings
from soc_core.memory import FactError, analyst_update, change_fact, decide_proposal, retire_fact, waiting_proposals
from source_kaspersky import ksc_status
from source_kaspersky.health import BY_ID, CHECKS, evaluate, load_settings as load_health_settings
from source_kaspersky.parse import SOURCE
from source_kaspersky.store import load_devices

from .users import UserError, log_change

ENTRY = {"A": "agent", "B": "rules", "C": "kaspersky"}
TABS = {v: k for k, v in ENTRY.items()}
DEVICE_KEY = "COALESCE(subject_device_id, 'name:' || subject_device_name, 'unknown')"


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _rows(conn: psycopg.Connection, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(sql, args)
        return cur.fetchall()


def _tz(conn) -> ZoneInfo:
    return ZoneInfo(load_agent_settings(conn).display_timezone)


def _jsonable(row: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for k, v in row.items():
        if isinstance(v, datetime):
            v = v.isoformat()
        elif v is not None and not isinstance(v, (str, int, float, bool, list, dict)):
            v = str(v)  # inet, Decimal
        out[k] = v
    return out


# ---------- devices and health ----------

def _healths(conn, instance: str, now: datetime):
    settings = load_health_settings(conn)
    devices = load_devices(conn, instance)
    limit = settings.checks.get("agent_in_contact")
    contact_days = (limit.params.get("agent_contact_max_age_days", 3) if limit else 3)
    return settings, [(d, evaluate(d, settings, now)) for d in devices], contact_days


def _not_reporting(device, now: datetime, contact_days: float) -> bool:
    contact = device.last_agent_contact
    return contact is None or (now - contact).total_seconds() > contact_days * 86400


def _device_summary(d, h, now, contact_days, open_counts: dict[str, int]) -> dict[str, Any]:
    return {
        "device_id": d.device_id, "name": d.device_name or d.device_id, "group": d.group_name,
        "score": h.score, "critical": h.critical,
        "failed": [r.label for r in h.failed], "failed_ids": [r.id for r in h.failed],
        "ksc_status": ksc_status.status(d.status_id), "ksc_reasons": ksc_status.reasons(d.status_mask),
        "os": d.os_name, "protection_version": d.protection_version, "agent_version": d.agent_version,
        "ip": str(d.ip) if d.ip else None,
        "last_agent_contact": _iso(d.last_agent_contact), "not_reporting": _not_reporting(d, now, contact_days),
        "open_incidents": open_counts.get(d.device_id, 0),
    }


def _open_by_device(conn, instance: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for (ids,) in conn.execute("SELECT device_ids FROM incidents WHERE source = %s AND source_instance = %s AND status = 'open'",
                               (SOURCE, instance)):
        for i in ids:
            out[i] = out.get(i, 0) + 1
    return out


def devices_list(conn, instance: str, now: datetime) -> dict[str, Any]:
    """Every device, with the numbers for the rings at the top of the Devices page (batch 3): the average health,
    KSC's own statuses, and how many devices pass each check that is on."""
    settings, pairs, contact_days = _healths(conn, instance, now)
    open_counts = _open_by_device(conn, instance)
    items = [_device_summary(d, h, now, contact_days, open_counts) for d, h in pairs]
    items.sort(key=lambda x: (not x["critical"], x["score"], x["name"].lower()))
    groups = sorted({x["group"] for x in items if x["group"]})
    n = len(items)
    ksc = {k: sum(1 for x in items if x["ksc_status"] == k) for k in ("ok", "warning", "critical")}
    ksc["unknown"] = n - sum(ksc.values())
    checks = []
    for c in CHECKS:
        s = settings.checks.get(c.id)
        if not s or not s.enabled:
            continue
        failing = sum(1 for x in items if c.id in x["failed_ids"])
        checks.append({"id": c.id, "label": c.label, "critical": s.critical, "failing": failing, "passing": n - failing,
                       "percent": round(100 * (n - failing) / n, 1) if n else None})
    summary = {"devices": n, "average_health": round(sum(x["score"] for x in items) / n, 1) if n else None,
               "ksc": ksc, "checks": checks}
    return {"items": items, "groups": groups, "contact_days": contact_days, "summary": summary}


def device_detail(conn, instance: str, device_id: str, now: datetime) -> dict[str, Any]:
    settings, pairs, contact_days = _healths(conn, instance, now)
    match = next(((d, h) for d, h in pairs if d.device_id == device_id), None)
    if not match:
        raise UserError("No such device.")
    d, h = match
    summary = _device_summary(d, h, now, contact_days, _open_by_device(conn, instance))
    summary.update({
        "fqdn": d.fqdn, "domain": d.windows_domain, "group_path": d.group_path,
        "last_update": _iso(d.last_update), "bases_time": _iso(d.bases_time), "last_full_scan": _iso(d.last_full_scan),
        "reboot_required": d.reboot_required,
        "checks": [{"id": r.id, "label": r.label, "passed": r.passed, "reason": r.reason, "weight": r.weight,
                    "critical": r.critical} for r in h.results],
    })
    incidents = _rows(conn, f"SELECT {_INCIDENT_COLS} FROM incidents WHERE source = %s AND source_instance = %s "
                            "AND %s = ANY(device_ids) ORDER BY status = 'open' DESC, last_seen DESC LIMIT 20",
                      (SOURCE, instance, device_id))
    events = _rows(conn, f"SELECT {_EVENT_COLS} FROM events WHERE source = %s AND source_instance = %s "
                         f"AND {DEVICE_KEY} = %s ORDER BY COALESCE(occurred_at, registered_at, collected_at) DESC, id DESC LIMIT 40", (SOURCE, instance, device_id))
    sweeps = _rows(conn, f"SELECT {_RUN_COLS} FROM agent_runs r WHERE r.source = %s AND r.source_instance = %s "
                         "AND r.device_id = %s AND r.trigger = 'sweep' ORDER BY r.id DESC LIMIT 5",
                   (SOURCE, instance, device_id))
    summary.update(device_memory(conn, instance, device_id, now))
    summary.update({"incidents": [_incident(i) for i in incidents],
                    "events": [_event(e) for e in events], "sweeps": [_run(r) for r in sweeps]})
    return summary


# ---------- incidents ----------

_INCIDENT_COLS = ("id, rule_id, entry_point, title, vendor_severity, agent_severity, status, device_ids, device_names, "
                  "first_seen, last_seen, event_count, details, closed_at, closed_by, close_note, "
                  "EXISTS (SELECT 1 FROM resolve_suggestions s WHERE s.incident_id = incidents.id AND s.status = 'open') "
                  "AND status = 'open' AS looks_resolved")
_EVENT_COLS = ("id, source_event_id, occurred_at, registered_at, event_type, event_name, vendor_severity, description, "
               "subject_device_id, subject_device_name, object_name, threat_name, sha256, task_name, user_name")


def _incident(row: dict[str, Any]) -> dict[str, Any]:
    out = _jsonable(row)
    out["tab"] = ENTRY.get(row["entry_point"])
    details = row.get("details") or {}
    out["finding_summary"] = details.get("summary") if row["entry_point"] == "A" else None
    out.pop("details", None)
    return out


def _event(row: dict[str, Any]) -> dict[str, Any]:
    out = _jsonable(row)
    out["time"] = out.get("occurred_at") or out.get("registered_at")
    return out


def menu_counts(conn, instance: str | None, incidents: bool, actions: bool, notifications: bool = False) -> dict[str, int | None]:
    if not instance:
        return {"incidents_open": None, "actions_waiting": None, "notifications_new": None, "last_event_saved": None}
    new = conn.execute("SELECT count(*) FROM rule_notifications WHERE source = %s AND source_instance = %s AND status = 'new'",
                       (SOURCE, instance)).fetchone()[0] if notifications else None
    inc = conn.execute("SELECT count(*) FROM incidents WHERE source = %s AND source_instance = %s AND status = 'open'",
                       (SOURCE, instance)).fetchone()[0] if incidents else None
    act = conn.execute("SELECT count(*) FROM actions WHERE source = %s AND source_instance = %s AND status = 'pending'",
                       (SOURCE, instance)).fetchone()[0] if actions else None
    saved = conn.execute("SELECT updated_at FROM checkpoints WHERE source = %s AND source_instance = %s AND stream = 'events'",
                         (SOURCE, instance)).fetchone()
    return {"incidents_open": inc, "actions_waiting": act, "notifications_new": new,
            "last_event_saved": _iso(saved[0]) if saved else None}


# ---------- paging (12/10): every long list shows 50 per page ----------

PAGE_SIZE = 50


def _paging(page: int, total: int, size: int = PAGE_SIZE) -> tuple[int, dict[str, int]]:
    """The OFFSET for this page, and what the page shows about itself (page, pages, total, size)."""
    pages = max(1, -(-total // size))
    page = min(max(1, page), pages)
    return (page - 1) * size, {"page": page, "pages": pages, "total": total, "size": size}


# ---------- notifications (our own rules, 12/03) ----------

_NOTE_COLS = ("id, rule_id, title, vendor_severity, status, device_ids, device_names, first_seen, last_seen, event_count, "
              "details, handled_at, handled_by")


def notifications_list(conn, instance: str, status: str = "new", q: str = "", page: int = 1) -> dict[str, Any]:
    where, args = ["source = %s", "source_instance = %s"], [SOURCE, instance]
    if status in ("new", "handled"):
        where.append("status = %s")
        args.append(status)
    if q:
        where.append("(title ILIKE %s OR array_to_string(device_names, ' ') ILIKE %s OR id::text = %s)")
        args += [f"%{q}%", f"%{q}%", re.sub(r"^(#|ntf-?)", "", q.strip(), flags=re.I)]
    total = conn.execute(f"SELECT count(*) FROM rule_notifications WHERE {' AND '.join(where)}", args).fetchone()[0]
    offset, paging = _paging(page, total)
    items = _rows(conn, f"SELECT {_NOTE_COLS} FROM rule_notifications WHERE {' AND '.join(where)} "
                        "ORDER BY last_seen DESC, id DESC LIMIT %s OFFSET %s", (*args, PAGE_SIZE, offset))
    counts = dict(conn.execute("SELECT status, count(*) FROM rule_notifications WHERE source = %s AND source_instance = %s "
                               "GROUP BY status", (SOURCE, instance)).fetchall())
    return {"items": [_jsonable(i) for i in items], "counts": {"new": counts.get("new", 0), "handled": counts.get("handled", 0)},
            **paging}


def notification_detail(conn, instance: str, notification_id: int) -> dict[str, Any]:
    rows = _rows(conn, f"SELECT {_NOTE_COLS} FROM rule_notifications WHERE id = %s AND source = %s AND source_instance = %s",
                 (notification_id, SOURCE, instance))
    if not rows:
        raise UserError("No such notification.")
    events = _rows(conn, f"SELECT {', '.join('e.' + c.strip() for c in _EVENT_COLS.split(','))} FROM events e "
                         "JOIN notification_events ne ON ne.event_id = e.id WHERE ne.notification_id = %s ORDER BY e.id",
                   (notification_id,))
    out = _jsonable(rows[0])
    out["events"] = [_event(e) for e in events]
    return out


def set_notification_status(conn, instance: str, notification_id: int, handled: bool, by: str) -> dict[str, Any]:
    """Mark handled, or new again (a mistake). Recorded in the change log."""
    row = conn.execute("SELECT status FROM rule_notifications WHERE id = %s AND source = %s AND source_instance = %s",
                       (notification_id, SOURCE, instance)).fetchone()
    if not row:
        raise UserError("No such notification.")
    status = "handled" if handled else "new"
    if row[0] != status:
        with conn.transaction():
            conn.execute("UPDATE rule_notifications SET status = %s, handled_at = %s, handled_by = %s, updated_at = now() "
                         "WHERE id = %s", (status, datetime.now(timezone.utc) if handled else None, by if handled else None,
                                           notification_id))
            log_change(conn, f"notification:{notification_id}", {"status": row[0]}, {"status": status}, by)
    return notification_detail(conn, instance, notification_id)


_LOOKS_RESOLVED = ("status = 'open' AND EXISTS (SELECT 1 FROM resolve_suggestions s WHERE s.incident_id = incidents.id "
                   "AND s.status = 'open')")


def incidents_list(conn, instance: str, tab: str = "all", status: str = "open", q: str = "", resolved: bool = False,
                   page: int = 1, event_name: str = "", device_id: str = "", size: int = PAGE_SIZE) -> dict[str, Any]:
    """The incident list, 50 per page. `resolved` = only open incidents the agent thinks are resolved (12/05).
    `event_name` / `device_id` filter by an event type inside the incident, or a device (12/10); the lists of
    types and devices to choose from come from the incidents with the same status."""
    base, base_args = ["source = %s", "source_instance = %s"], [SOURCE, instance]
    if status in ("open", "closed"):
        base.append("status = %s")
        base_args.append(status)
    types = conn.execute(
        "SELECT e.event_name, count(DISTINCT i.id) FROM incidents i JOIN incident_events ie ON ie.incident_id = i.id "
        f"JOIN events e ON e.id = ie.event_id WHERE {' AND '.join('i.' + w for w in base)} AND e.event_name IS NOT NULL "
        "GROUP BY 1 ORDER BY 2 DESC, 1", base_args).fetchall()
    devices = conn.execute(
        "SELECT d.id, d.name, count(*) FROM incidents i, unnest(i.device_ids, i.device_names) AS d(id, name) "
        f"WHERE {' AND '.join('i.' + w for w in base)} GROUP BY 1, 2 ORDER BY 3 DESC, 2", base_args).fetchall()
    where, args = list(base), list(base_args)
    if q:
        where.append("(title ILIKE %s OR array_to_string(device_names, ' ') ILIKE %s OR id::text = %s)")
        args += [f"%{q}%", f"%{q}%", re.sub(r"^(#|inc-?)", "", q.strip(), flags=re.I)]
    if event_name:
        where.append("EXISTS (SELECT 1 FROM incident_events ie JOIN events e ON e.id = ie.event_id "
                     "WHERE ie.incident_id = incidents.id AND e.event_name = %s)")
        args.append(event_name)
    if device_id:
        where.append("%s = ANY(device_ids)")
        args.append(device_id)
    looks_resolved = conn.execute(f"SELECT count(*) FROM incidents WHERE {' AND '.join(where)} AND {_LOOKS_RESOLVED}",
                                  args).fetchone()[0]
    if resolved:
        where.append(_LOOKS_RESOLVED)
    counts = {ENTRY[k]: n for k, n in conn.execute(
        f"SELECT entry_point, count(*) FROM incidents WHERE {' AND '.join(where)} GROUP BY entry_point", args)}
    if tab in TABS:
        where.append("entry_point = %s")
        args.append(TABS[tab])
    total = conn.execute(f"SELECT count(*) FROM incidents WHERE {' AND '.join(where)}", args).fetchone()[0]
    offset, paging = _paging(page, total, size)
    rows = _rows(conn, f"SELECT {_INCIDENT_COLS} FROM incidents WHERE {' AND '.join(where)} "
                       f"ORDER BY last_seen DESC, id DESC LIMIT %s OFFSET %s", (*args, size, offset))
    return {"counts": {**{k: counts.get(k, 0) for k in ("rules", "kaspersky", "agent")}, "resolved": looks_resolved},
            "types": [{"name": t[0], "count": t[1]} for t in types],
            "devices": [{"id": d[0], "name": d[1], "count": d[2]} for d in devices],
            "items": [_incident(r) for r in rows], **paging}


# What the incident and sweep pages show of an action (the agent's suggestions, with Approve and Reject).
_ACTION_COLS = ("id, template_name, status, device_names, reason, requested_by, requested_at, decided_by, decided_at, "
                "decision_note, finished_at, error, finding_id")


def incident_detail(conn, instance: str, incident_id: int) -> dict[str, Any]:
    rows = _rows(conn, f"SELECT {_INCIDENT_COLS} FROM incidents WHERE id = %s AND source = %s AND source_instance = %s",
                 (incident_id, SOURCE, instance))
    if not rows:
        raise UserError("No such incident.")
    out = _incident(rows[0])
    # sweep findings about this incident: the ones that opened it, or that found its events again later
    findings = _rows(conn, "SELECT f.id, f.run_id, f.severity, f.title, f.summary, f.timeline, f.recommended_action, "
                           "f.note, r.started_at FROM sweep_findings f JOIN agent_runs r ON r.id = f.run_id "
                           "WHERE f.incident_id = %s ORDER BY f.run_id DESC, f.seq LIMIT 20", (incident_id,))
    events = _rows(conn, f"SELECT {', '.join('e.' + c.strip() for c in _EVENT_COLS.split(','))} FROM events e "
                         "JOIN incident_events ie ON ie.event_id = e.id WHERE ie.incident_id = %s "
                         "ORDER BY COALESCE(e.occurred_at, e.registered_at), e.id LIMIT 300", (incident_id,))
    verdicts = _rows(conn, "SELECT v.id, v.run_id, v.severity, v.summary, v.timeline, v.recommended_action, v.links, "
                           "v.created_at, r.trigger = 'sweep' AS from_sweep FROM verdicts v JOIN agent_runs r ON r.id = v.run_id "
                           "WHERE v.incident_id = %s ORDER BY v.id DESC LIMIT 10", (incident_id,))
    actions = _rows(conn, f"SELECT {_ACTION_COLS} FROM actions WHERE incident_id = %s ORDER BY id DESC", (incident_id,))
    resolve = _rows(conn, "SELECT id, run_id, reason, event_ids, created_at FROM resolve_suggestions "
                          "WHERE incident_id = %s AND status = 'open' ORDER BY id DESC LIMIT 1", (incident_id,))
    out.update({"events": [_event(e) for e in events], "verdicts": [_jsonable(v) for v in verdicts],
                "findings": [_jsonable(f) for f in findings],
                "actions": [_jsonable(a) for a in actions],
                "resolve": _jsonable(resolve[0]) if resolve and out["status"] == "open" else None})
    return out


# ---------- device memory (agent step 2) ----------

_ACTION_WORD = {"add": "Add", "change": "Change", "retire": "Retire"}


def device_memory(conn, instance: str, device_id: str, now: datetime, run_id: int | None = None) -> dict[str, Any]:
    """A device's saved facts, the agent's changes waiting for a person, and (for a sweep) what that run suggested."""
    facts = _rows(conn, "SELECT id, kind, text, added_by, locked, expires_at, updated_at, source_event_ids FROM device_facts "
                        "WHERE source = %s AND source_instance = %s AND device_id = %s AND status = 'active' "
                        "AND (expires_at IS NULL OR expires_at > %s) ORDER BY locked DESC, updated_at DESC",
                  (SOURCE, instance, device_id, now))
    out = {"facts": [_jsonable(f) for f in facts],
           "proposals": [_jsonable(p) for p in waiting_proposals(conn, SOURCE, instance, device_id)]}
    if run_id is not None:
        rows = _rows(conn, "SELECT p.id, p.run_id, p.action, p.fact_id, p.text, p.reason, p.source_event_ids, p.created_at, "
                           "p.status, p.decided_by, p.decided_at, f.text AS fact_text FROM fact_proposals p "
                           "LEFT JOIN device_facts f ON f.id = p.fact_id WHERE p.run_id = %s ORDER BY p.id", (run_id,))
        out["suggested"] = [_jsonable(r) for r in rows]
    return out


def _fact(conn, instance: str, fact_id: int) -> dict[str, Any]:
    rows = _rows(conn, "SELECT id, device_id, text, locked, status, source_event_ids FROM device_facts WHERE id = %s "
                       "AND source = %s AND source_instance = %s", (fact_id, SOURCE, instance))
    if not rows or rows[0]["status"] != "active":
        raise UserError("No such fact.")
    return rows[0]


def decide_fact_proposal(conn, instance: str, proposal_id: int, approve: bool, by: str, now: datetime,
                         note: str = "", text: str | None = None) -> dict[str, Any]:
    """Approve (optionally with corrected wording) or reject one of the agent's waiting memory changes."""
    row = conn.execute("SELECT p.device_id, p.action, p.text, f.text FROM fact_proposals p LEFT JOIN device_facts f "
                       "ON f.id = p.fact_id WHERE p.id = %s AND p.source = %s AND p.source_instance = %s",
                       (proposal_id, SOURCE, instance)).fetchone()
    if not row:
        raise UserError("No such memory change.")
    wording = (text or "").strip() or row[2] or row[3] or ""
    try:
        with conn.transaction():
            decide_proposal(conn, proposal_id, approve, by, now, load_agent_settings(conn).fact_recent_days, note, text)
            log_change(conn, f"device:{row[0]}", None,
                       {"agent suggested": f"{_ACTION_WORD[row[1]]}: {wording}",
                        "decision": ("approved" if approve else "rejected") + (f" ({note.strip()})" if note.strip() else "")},
                       by)
    except FactError as e:
        raise UserError(f"Can't do that: {e}.") from None
    return {"device_id": row[0]}


def edit_fact(conn, instance: str, fact_id: int, by: str, now: datetime, text: str | None = None,
              locked: bool | None = None) -> dict[str, Any]:
    """A person changes a fact's wording, or locks or unlocks it (a locked fact can't be changed by the agent)."""
    f = _fact(conn, instance, fact_id)
    try:
        with conn.transaction():
            if text is not None and text.strip() and text.strip() != f["text"]:
                change_fact(conn, fact_id, text.strip(), f"edited by {by}", f["source_event_ids"], by,
                            load_agent_settings(conn).fact_recent_days, now)
                log_change(conn, f"device:{f['device_id']}", {"fact": f["text"]}, {"fact": text.strip()}, by)
            if locked is not None and locked != f["locked"]:
                analyst_update(conn, fact_id, by, "locked" if locked else "unlocked", now, locked=locked)
                log_change(conn, f"device:{f['device_id']}", {"fact": f["text"], "locked": f["locked"]},
                           {"fact": f["text"], "locked": locked}, by)
    except FactError as e:
        raise UserError(f"Can't do that: {e}.") from None
    return {"device_id": f["device_id"]}


def delete_fact(conn, instance: str, fact_id: int, by: str, now: datetime) -> dict[str, Any]:
    """The fact leaves the device's memory; its history (who, when) is kept."""
    f = _fact(conn, instance, fact_id)
    try:
        with conn.transaction():
            retire_fact(conn, fact_id, f"deleted by {by}", [], by, now)
            log_change(conn, f"device:{f['device_id']}", {"fact": f["text"]}, {"fact": "deleted"}, by)
    except FactError as e:
        raise UserError(f"Can't do that: {e}.") from None
    return {"device_id": f["device_id"]}


def decide_resolve(conn, instance: str, incident_id: int, suggestion_id: int, accept: bool, by: str) -> dict[str, Any]:
    """The agent thinks an incident is resolved. Accept: close the incident with the agent's reason as the note.
    Dismiss: keep it open; the suggestion stays in the change log."""
    row = conn.execute("SELECT s.reason, s.status, i.status FROM resolve_suggestions s JOIN incidents i ON i.id = s.incident_id "
                       "WHERE s.id = %s AND s.incident_id = %s AND i.source = %s AND i.source_instance = %s",
                       (suggestion_id, incident_id, SOURCE, instance)).fetchone()
    if not row:
        raise UserError("No such suggestion.")
    if row[1] != "open" or row[2] != "open":
        raise UserError("This was already decided.")
    with conn.transaction():
        conn.execute("UPDATE resolve_suggestions SET status = %s, decided_by = %s, decided_at = now() WHERE id = %s",
                     ("accepted" if accept else "dismissed", by, suggestion_id))
        if accept:
            set_incident_status(conn, instance, incident_id, True, by, f"Resolved, as the agent found: {row[0]}")
        else:
            log_change(conn, f"incident:{incident_id}", {"agent thinks resolved": row[0]},
                       {"agent thinks resolved": "dismissed"}, by)
    return incident_detail(conn, instance, incident_id)


def set_incident_status(conn, instance: str, incident_id: int, close: bool, by: str, note: str = "") -> dict[str, Any]:
    """Close (with a note) or reopen. New events for a closed incident open a new incident."""
    row = conn.execute("SELECT status FROM incidents WHERE id = %s AND source = %s AND source_instance = %s",
                       (incident_id, SOURCE, instance)).fetchone()
    if not row:
        raise UserError("No such incident.")
    if close and row[0] == "closed":
        raise UserError("This incident is already closed.")
    if not close and row[0] == "open":
        raise UserError("This incident is already open.")
    with conn.transaction():
        if close:
            conn.execute("UPDATE incidents SET status = 'closed', closed_at = now(), closed_by = %s, close_note = %s, "
                         "updated_at = now() WHERE id = %s", (by, note.strip()[:1000] or None, incident_id))
        else:
            conn.execute("UPDATE incidents SET status = 'open', closed_at = NULL, closed_by = NULL, close_note = NULL, "
                         "updated_at = now() WHERE id = %s", (incident_id,))
            # an old "looks resolved" no longer applies once someone reopens it
            conn.execute("UPDATE resolve_suggestions SET status = 'dismissed', decided_by = %s, decided_at = now() "
                         "WHERE incident_id = %s AND status = 'open'", (by, incident_id))
        log_change(conn, f"incident:{incident_id}", {"status": row[0]},
                   {"status": "closed" if close else "open", **({"note": note.strip()[:1000]} if close and note.strip() else {})}, by)
    return incident_detail(conn, instance, incident_id)


# ---------- sweeps ----------

_RUN_COLS = ("r.id, r.device_id, r.status, r.event_count, r.summary, r.error, r.started_at, r.finished_at, "
             "(SELECT d.device_name FROM devices d WHERE d.source = r.source AND d.source_instance = r.source_instance "
             " AND d.device_id = r.device_id) AS device_name, "
             "(SELECT count(*) FROM sweep_findings f WHERE f.run_id = r.id) AS findings, "
             "(SELECT max(f.severity) FROM sweep_findings f WHERE f.run_id = r.id) AS max_severity, "
             "(SELECT count(*) FROM fact_proposals p WHERE p.run_id = r.id AND p.status = 'waiting') AS memory_waiting, "
             "(SELECT count(*) FROM fact_proposals p WHERE p.run_id = r.id AND p.status = 'approved') AS memory_saved")


def _run(row: dict[str, Any]) -> dict[str, Any]:
    out = _jsonable(row)
    out["device_name"] = out.get("device_name") or out["device_id"].removeprefix("name:")
    return out


def _day_start(now: datetime, tz: ZoneInfo) -> datetime:
    local = now.astimezone(tz)
    return local.replace(hour=0, minute=0, second=0, microsecond=0)


def sweeps_list(conn, instance: str, now: datetime, device_id: str | None = None, limit: int = PAGE_SIZE,
                show: str = "all", page: int = 1) -> dict[str, Any]:
    """The sweep list. `show`: all | findings (runs that found something) | memory (memory waiting for a person) (12/05)."""
    base, args = ["r.source = %s", "r.source_instance = %s", "r.trigger = 'sweep'"], [SOURCE, instance]
    devices = _rows(conn, f"SELECT DISTINCT r.device_id, COALESCE((SELECT d.device_name FROM devices d WHERE d.source = r.source "
                          f"AND d.source_instance = r.source_instance AND d.device_id = r.device_id), r.device_id) AS name "
                          f"FROM agent_runs r WHERE {' AND '.join(base)} ORDER BY 2", tuple(args))
    where = list(base)
    if device_id:
        where.append("r.device_id = %s")
        args.append(device_id)
    if show == "findings":
        where.append("EXISTS (SELECT 1 FROM sweep_findings f WHERE f.run_id = r.id)")
    elif show == "memory":
        where.append("EXISTS (SELECT 1 FROM fact_proposals p WHERE p.run_id = r.id AND p.status = 'waiting')")
    total = conn.execute(f"SELECT count(*) FROM agent_runs r WHERE {' AND '.join(where)}", args).fetchone()[0]
    offset, paging = _paging(page, total, min(limit, PAGE_SIZE))
    rows = _rows(conn, f"SELECT {_RUN_COLS} FROM agent_runs r WHERE {' AND '.join(where)} ORDER BY r.started_at DESC, r.id DESC "
                       "LIMIT %s OFFSET %s", (*args, paging["size"], offset))
    today = _day_start(now, _tz(conn))
    k = conn.execute(
        "SELECT count(*), COALESCE(sum(r.event_count), 0), "
        "(SELECT count(*) FROM sweep_findings f JOIN agent_runs r2 ON r2.id = f.run_id WHERE r2.source = %s "
        " AND r2.source_instance = %s AND r2.started_at >= %s), "
        "(SELECT count(*) FROM sweep_findings f JOIN agent_runs r2 ON r2.id = f.run_id WHERE r2.source = %s "
        " AND r2.source_instance = %s AND r2.started_at >= %s AND f.incident_id IS NOT NULL) "
        "FROM agent_runs r WHERE r.source = %s AND r.source_instance = %s AND r.trigger = 'sweep' AND r.started_at >= %s",
        (SOURCE, instance, today, SOURCE, instance, today, SOURCE, instance, today)).fetchone()
    return {"today": {"runs": k[0], "events": int(k[1]), "findings": k[2], "incidents": k[3]},
            "devices": [{"device_id": d["device_id"], "name": d["name"].removeprefix("name:")} for d in devices],
            "items": [_run(r) for r in rows], **paging}


def sweep_detail(conn, instance: str, run_id: int, now: datetime) -> dict[str, Any]:
    rows = _rows(conn, f"SELECT {_RUN_COLS}, r.first_event_id, r.last_event_id, r.model FROM agent_runs r "
                       "WHERE r.id = %s AND r.source = %s AND r.source_instance = %s AND r.trigger = 'sweep'",
                 (run_id, SOURCE, instance))
    if not rows:
        raise UserError("No such sweep.")
    findings = _rows(conn, "SELECT id, seq, severity, title, summary, timeline, recommended_action, links, incident_id, note "
                           "FROM sweep_findings WHERE run_id = %s ORDER BY seq", (run_id,))
    resolves = _rows(conn, "SELECT s.incident_id, s.reason, s.status, i.title FROM resolve_suggestions s "
                           "JOIN incidents i ON i.id = s.incident_id WHERE s.run_id = %s ORDER BY s.id", (run_id,))
    tools = conn.execute("SELECT count(*) FROM tool_calls WHERE run_id = %s", (run_id,)).fetchone()[0]
    actions = _rows(conn, f"SELECT {_ACTION_COLS} FROM actions WHERE finding_id = ANY(%s) ORDER BY id",
                    ([f["id"] for f in findings],))
    for f in findings:
        f["actions"] = [_jsonable(a) for a in actions if a["finding_id"] == f["id"]]
    out = _run(rows[0])
    out.update({"findings": [_jsonable(f) for f in findings], "resolves": [_jsonable(r) for r in resolves],
                "tool_calls": tools, "memory": device_memory(conn, instance, out["device_id"], now, run_id)})
    return out


# ---------- dashboard ----------

def dashboard(conn, instance: str, now: datetime) -> dict[str, Any]:
    tz = _tz(conn)
    settings, pairs, contact_days = _healths(conn, instance, now)
    open_counts = _open_by_device(conn, instance)
    devices = [_device_summary(d, h, now, contact_days, open_counts) for d, h in pairs]
    devices.sort(key=lambda x: (not x["critical"], x["score"]))
    checks = []
    for check_id, c in settings.checks.items():
        if c.enabled:
            passing = sum(1 for _, h in pairs if any(r.id == check_id and r.passed for r in h.results))
            checks.append({"id": check_id, "label": BY_ID[check_id].label, "passing": passing, "total": len(pairs)})

    inc = conn.execute(
        "SELECT entry_point, vendor_severity, agent_severity, count(*) FROM incidents "
        "WHERE source = %s AND source_instance = %s AND status = 'open' GROUP BY 1, 2, 3", (SOURCE, instance)).fetchall()
    by_entry = {"rules": 0, "kaspersky": 0, "agent": 0}
    by_vendor = {"1": 0, "2": 0, "3": 0, "4": 0, "none": 0}
    by_agent = {"1": 0, "2": 0, "3": 0, "4": 0, "none": 0}
    for entry, vendor, agent, n in inc:
        by_entry[ENTRY[entry]] += n
        by_vendor[str(vendor) if vendor else "none"] += n
        by_agent[str(agent) if agent else "none"] += n
    recent = _rows(conn, f"SELECT {_INCIDENT_COLS} FROM incidents WHERE source = %s AND source_instance = %s "
                         "AND status = 'open' ORDER BY last_seen DESC LIMIT 6", (SOURCE, instance))

    # Events per day (7 days) and by time of day, in the display time zone.
    start = _day_start(now, tz) - timedelta(days=6)
    days = [(start + timedelta(days=i)) for i in range(7)]
    per_day = {d.date(): 0 for d in days}
    heat = [[0] * 7 for _ in range(6)]
    for when, n in conn.execute(
            "SELECT date_trunc('hour', COALESCE(occurred_at, registered_at, collected_at) AT TIME ZONE %s), count(*) "
            "FROM events WHERE source = %s AND source_instance = %s "
            "AND COALESCE(occurred_at, registered_at, collected_at) >= %s GROUP BY 1",
            (str(tz), SOURCE, instance, start)):
        day = when.date()
        if day in per_day:
            per_day[day] += n
            heat[when.hour // 4][(day - start.date()).days] += n
    total_week = sum(per_day.values())
    parts = {"night": sum(sum(r) for r in heat[0:2]), "work": sum(sum(r) for r in heat[2:4]),
             "evening": sum(sum(r) for r in heat[4:6])}

    actions_pending = conn.execute("SELECT count(*) FROM actions WHERE source = %s AND source_instance = %s "
                                   "AND status = 'pending'", (SOURCE, instance)).fetchone()[0]
    sweeps = sweeps_list(conn, instance, now, limit=5)
    insight = _rows(conn, f"SELECT {_RUN_COLS} FROM agent_runs r WHERE r.source = %s AND r.source_instance = %s "
                          "AND r.trigger = 'sweep' AND r.status = 'ok' AND r.summary IS NOT NULL "
                          "ORDER BY (SELECT count(*) FROM sweep_findings f WHERE f.run_id = r.id) > 0 DESC, r.id DESC LIMIT 1",
                    (SOURCE, instance))
    findings = _rows(conn, "SELECT f.id, f.run_id, f.severity, f.title, f.summary, f.recommended_action, f.incident_id, "
                           "r.started_at, r.device_id, (SELECT d.device_name FROM devices d WHERE d.source = r.source "
                           " AND d.source_instance = r.source_instance AND d.device_id = r.device_id) AS device_name "
                           "FROM sweep_findings f JOIN agent_runs r ON r.id = f.run_id "
                           "WHERE r.source = %s AND r.source_instance = %s ORDER BY f.id DESC LIMIT 8", (SOURCE, instance))
    avg = round(sum(x["score"] for x in devices) / len(devices)) if devices else None
    last_event = conn.execute("SELECT max(collected_at) FROM events WHERE source = %s AND source_instance = %s",
                              (SOURCE, instance)).fetchone()[0]
    return {
        "instance": instance, "now": now.isoformat(), "last_collected": _iso(last_event),
        "devices": {"total": len(devices), "critical": sum(x["critical"] for x in devices),
                    "failing": sum(1 for x in devices if x["failed"]),
                    "not_reporting": sum(x["not_reporting"] for x in devices), "avg_health": avg},
        "incidents": {"open": sum(by_entry.values()), "by_entry": by_entry, "by_vendor": by_vendor, "by_agent": by_agent},
        "actions_pending": actions_pending,
        "sweeps_today": sweeps["today"],
        "events_week": {"total": total_week,
                        "days": [{"date": d.date().isoformat(), "label": d.strftime("%a"), "count": per_day[d.date()]}
                                 for d in days]},
        "heat": {"blocks": ["00", "04", "08", "12", "16", "20"], "days": [d.strftime("%a")[:2] for d in days],
                 "counts": heat, "parts": parts},
        "recent_incidents": [_incident(r) for r in recent],
        "device_list": devices[:6],
        "checks": checks,
        "latest_sweeps": sweeps["items"],
        "insight": _run(insight[0]) if insight else None,
        "findings": [_run(f) for f in findings],
    }
