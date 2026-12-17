"""What the web pages show, read from the database (step 8b). Read only, except closing alerts.

Every function takes the connection, the KSC instance and "now", and returns plain dicts and lists
that become JSON. Times are returned in UTC (ISO); the browser shows them in Asia/Riyadh.
Day and hour buckets (charts) are made here in the display time zone.
"""

import re
from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import psycopg
from psycopg.rows import dict_row

from soc_core.agent_settings import load_agent_settings
from soc_core.incident_settings import load_incident_settings
from soc_core.memory import FactError, analyst_update, change_fact, decide_proposal, retire_fact, waiting_proposals
from source_kaspersky import ksc_status
from source_kaspersky.health import BY_ID, CHECKS, evaluate, load_settings as load_health_settings, overview_ids
from source_kaspersky.parse import SOURCE
from source_kaspersky.store import load_devices

from .users import UserError, log_change, show_names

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
        "open_alerts": open_counts.get(d.device_id, 0),
    }


def _open_by_device(conn, instance: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for (ids,) in conn.execute("SELECT device_ids FROM alerts WHERE source = %s AND source_instance = %s AND status = 'open'",
                               (SOURCE, instance)):
        for i in ids:
            out[i] = out.get(i, 0) + 1
    return out


def _hardware(conn, instance: str, device_id: str | None = None) -> dict[str, dict[str, Any]]:
    """Hardware from KSC's hardware inventory (migration 0009, matched by name): device_id -> fields."""
    sql = ("SELECT device_id, serial_number, manufacturer, cpu, memory_mb, disk_gb, hardware_seen_at FROM devices "
           "WHERE source = %s AND source_instance = %s" + (" AND device_id = %s" if device_id else ""))
    out = {}
    for r in _rows(conn, sql, (SOURCE, instance) + ((device_id,) if device_id else ())):
        out[r.pop("device_id")] = {**r, "hardware_seen_at": _iso(r["hardware_seen_at"])}
    return out


def devices_list(conn, instance: str, now: datetime) -> dict[str, Any]:
    """Every device, with the numbers for the rings at the top of the Devices page (batch 3): the average health,
    KSC's own statuses, and how many devices pass each check that is on."""
    settings, pairs, contact_days = _healths(conn, instance, now)
    open_counts = _open_by_device(conn, instance)
    items = [_device_summary(d, h, now, contact_days, open_counts) for d, h in pairs]
    waiting = memory_waiting(conn, instance)
    serials = {k: v["serial_number"] for k, v in _hardware(conn, instance).items()}
    for x in items:
        x["memory_waiting"] = waiting.get(x["device_id"], 0)
        x["serial_number"] = serials.get(x["device_id"])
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
               "ksc": ksc, "checks": checks,
               "memory_waiting": sum(x["memory_waiting"] for x in items),
               "memory_devices": sum(1 for x in items if x["memory_waiting"])}
    return {"items": items, "groups": groups, "contact_days": contact_days, "summary": summary}


def action_devices(conn, instance: str, now: datetime) -> list[dict[str, Any]]:
    """Devices an action can target, with what the New request filters need (12/17): the same filters as the
    Devices page (group, critical, failing a check, not reporting, KSC status) and the search (name, IP, serial)."""
    _, pairs, contact_days = _healths(conn, instance, now)
    serials = {k: v["serial_number"] for k, v in _hardware(conn, instance).items()}
    out = [{"device_id": d.device_id, "name": d.device_name or d.device_id, "group": d.group_name,
            "ip": str(d.ip) if d.ip else None, "serial_number": serials.get(d.device_id),
            "critical": h.critical, "failing": bool(h.failed), "failed_ids": [r.id for r in h.failed],
            "not_reporting": _not_reporting(d, now, contact_days),
            "ksc_status": ksc_status.status(d.status_id)} for d, h in pairs]
    return sorted(out, key=lambda x: x["name"].lower())


def action_checks(conn) -> list[dict[str, str]]:
    """The checks that are on, for the New request "Failing checks" filter (12/17)."""
    settings = load_health_settings(conn)
    return [{"id": c.id, "label": c.label} for c in CHECKS if settings.checks.get(c.id) and settings.checks[c.id].enabled]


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
        **_hardware(conn, instance, device_id).get(device_id, {}),
        "checks": [{"id": r.id, "label": r.label, "passed": r.passed, "reason": r.reason, "weight": r.weight,
                    "critical": r.critical} for r in h.results],
    })
    alerts = _rows(conn, f"SELECT {_ALERT_COLS} FROM alerts WHERE source = %s AND source_instance = %s "
                            "AND %s = ANY(device_ids) ORDER BY status = 'open' DESC, last_seen DESC LIMIT 20",
                      (SOURCE, instance, device_id))
    events = _rows(conn, f"SELECT {_EVENT_COLS} FROM events WHERE source = %s AND source_instance = %s "
                         f"AND {DEVICE_KEY} = %s ORDER BY COALESCE(occurred_at, registered_at, collected_at) DESC, id DESC LIMIT 40", (SOURCE, instance, device_id))
    summary.update(device_memory(conn, instance, device_id, now))
    summary.update({"alerts": [_alert(i) for i in alerts], "events": [_event(e) for e in events]})
    return summary


# ---------- alerts ----------

_ALERT_COLS = ("id, rule_id, type_key, type_name, title, vendor_severity, status, device_ids, device_names, "
                  "first_seen, last_seen, event_count, details, closed_at, closed_by, close_note, "
                  "EXISTS (SELECT 1 FROM resolve_suggestions s WHERE s.alert_id = alerts.id AND s.status = 'open') "
                  "AND status = 'open' AS looks_resolved, "
                  "(SELECT ia.incident_id FROM incident_alerts ia WHERE ia.alert_id = alerts.id) AS incident_id")
_EVENT_COLS = ("id, source_event_id, occurred_at, registered_at, event_type, event_name, vendor_severity, description, "
               "subject_device_id, subject_device_name, object_name, threat_name, sha256, task_name, user_name")


def _alert(row: dict[str, Any]) -> dict[str, Any]:
    out = _jsonable(row)
    out.pop("details", None)
    return out


def _event(row: dict[str, Any]) -> dict[str, Any]:
    out = _jsonable(row)
    out["time"] = out.get("occurred_at") or out.get("registered_at")
    return out


def menu_counts(conn, instance: str | None, alerts: bool, actions: bool, settings: bool = False,
                incidents: bool = False, devices: bool = False) -> dict[str, int | None]:
    """The sidebar numbers: what waits for a person on each page (12/17: decisions are made in their page,
    not on the Overview). `new_types`: event types nobody has looked at yet (Settings -> Event types);
    `incident_suggestions`: the agent's waiting incident suggestions ("suggest" mode); `looks_resolved`:
    open alerts the agent thinks are over; `memory_waiting`: device memory changes to approve."""
    if not instance:
        return {"alerts_open": None, "actions_waiting": None, "new_types": None, "incidents_open": None,
                "incident_suggestions": None, "looks_resolved": None, "memory_waiting": None,
                "last_event_saved": None}
    inc_open = conn.execute("SELECT count(*) FROM incidents WHERE source = %s AND source_instance = %s "
                            "AND status = 'open'", (SOURCE, instance)).fetchone()[0] if incidents else None
    inc_sug = conn.execute("SELECT count(*) FROM incident_suggestions s JOIN alerts a ON a.id = s.alert_id "
                           "WHERE s.status = 'pending' AND a.source = %s AND a.source_instance = %s",
                           (SOURCE, instance)).fetchone()[0] if incidents else None
    new = conn.execute("SELECT count(*) FROM event_types WHERE source = %s AND source_instance = %s AND NOT seen",
                       (SOURCE, instance)).fetchone()[0] if settings else None
    inc = conn.execute("SELECT count(*) FROM alerts WHERE source = %s AND source_instance = %s AND status = 'open'",
                       (SOURCE, instance)).fetchone()[0] if alerts else None
    act = conn.execute("SELECT count(*) FROM actions WHERE source = %s AND source_instance = %s AND status = 'pending'",
                       (SOURCE, instance)).fetchone()[0] if actions else None
    resolved = conn.execute(
        "SELECT count(*) FROM alerts i WHERE i.source = %s AND i.source_instance = %s AND i.status = 'open' "
        "AND EXISTS (SELECT 1 FROM resolve_suggestions s WHERE s.alert_id = i.id AND s.status = 'open')",
        (SOURCE, instance)).fetchone()[0] if alerts else None
    memory = conn.execute("SELECT count(*) FROM fact_proposals WHERE source = %s AND source_instance = %s "
                          "AND status = 'waiting'", (SOURCE, instance)).fetchone()[0] if devices else None
    saved = conn.execute("SELECT updated_at FROM checkpoints WHERE source = %s AND source_instance = %s AND stream = 'events'",
                         (SOURCE, instance)).fetchone()
    return {"alerts_open": inc, "actions_waiting": act, "new_types": new, "incidents_open": inc_open,
            "incident_suggestions": inc_sug, "looks_resolved": resolved, "memory_waiting": memory,
            "last_event_saved": _iso(saved[0]) if saved else None}


# ---------- paging (12/10): every long list shows 50 per page ----------

PAGE_SIZE = 50


def _paging(page: int, total: int, size: int = PAGE_SIZE) -> tuple[int, dict[str, int]]:
    """The OFFSET for this page, and what the page shows about itself (page, pages, total, size)."""
    pages = max(1, -(-total // size))
    page = min(max(1, page), pages)
    return (page - 1) * size, {"page": page, "pages": pages, "total": total, "size": size}


_LOOKS_RESOLVED = ("status = 'open' AND EXISTS (SELECT 1 FROM resolve_suggestions s WHERE s.alert_id = alerts.id "
                   "AND s.status = 'open')")


def alerts_list(conn, instance: str, status: str = "open", q: str = "", resolved: bool = False, page: int = 1,
                type_key: str = "", device_id: str = "", size: int = PAGE_SIZE) -> dict[str, Any]:
    """The alert list, 50 per page, with filters: status, event type, device, "looks resolved" (12/13).
    `types` is the type dashboard on top: every type among the alerts with the chosen status and device, with
    its alerts and their events. `devices` lists the devices to choose from (same status and type)."""
    base, base_args = ["source = %s", "source_instance = %s"], [SOURCE, instance]
    if status in ("open", "closed"):
        base.append("status = %s")
        base_args.append(status)
    by_device = (["%s = ANY(device_ids)"], [device_id]) if device_id else ([], [])
    by_type = (["type_key = %s"], [type_key]) if type_key else ([], [])
    types = conn.execute(
        f"SELECT type_key, max(type_name), count(*), sum(event_count), bool_or(rule_id = 'threat') FROM alerts "
        f"WHERE {' AND '.join(base + by_device[0])} GROUP BY 1 ORDER BY 3 DESC, 2", base_args + by_device[1]).fetchall()
    devices = conn.execute(
        "SELECT d.id, d.name, count(*) FROM alerts, unnest(device_ids, device_names) AS d(id, name) "
        f"WHERE {' AND '.join(base + by_type[0])} GROUP BY 1, 2 ORDER BY 3 DESC, 2", base_args + by_type[1]).fetchall()
    tabs = dict(conn.execute(
        f"SELECT status, count(*) FROM alerts WHERE {' AND '.join(['source = %s', 'source_instance = %s'] + by_device[0] + by_type[0])} "
        "GROUP BY 1", [SOURCE, instance] + by_device[1] + by_type[1]).fetchall())
    where, args = base + by_device[0] + by_type[0], base_args + by_device[1] + by_type[1]
    if q:
        where.append("(title ILIKE %s OR array_to_string(device_names, ' ') ILIKE %s OR id::text = %s)")
        args += [f"%{q}%", f"%{q}%", re.sub(r"^(#|alr-?)", "", q.strip(), flags=re.I)]
    looks_resolved = conn.execute(f"SELECT count(*) FROM alerts WHERE {' AND '.join(where)} AND {_LOOKS_RESOLVED}",
                                  args).fetchone()[0]
    if resolved:
        where.append(_LOOKS_RESOLVED)
    total = conn.execute(f"SELECT count(*) FROM alerts WHERE {' AND '.join(where)}", args).fetchone()[0]
    offset, paging = _paging(page, total, size)
    rows = _rows(conn, f"SELECT {_ALERT_COLS} FROM alerts WHERE {' AND '.join(where)} "
                       f"ORDER BY last_seen DESC, id DESC LIMIT %s OFFSET %s", (*args, size, offset))
    return {"counts": {"resolved": looks_resolved, "open": tabs.get("open", 0), "closed": tabs.get("closed", 0)},
            "types": [{"key": t[0], "name": t[1], "alerts": t[2], "events": int(t[3] or 0), "threat": t[4]} for t in types],
            "devices": [{"id": d[0], "name": d[1], "count": d[2]} for d in devices],
            "items": [_alert(r) for r in rows], **paging}


# What the alert page shows of an action (the agent's suggestions, with Approve and Reject).
_ACTION_COLS = ("id, template_name, status, device_names, reason, requested_by, requested_at, decided_by, decided_at, "
                "decision_note, finished_at, error")


def alert_detail(conn, instance: str, alert_id: int) -> dict[str, Any]:
    rows = _rows(conn, f"SELECT {_ALERT_COLS} FROM alerts WHERE id = %s AND source = %s AND source_instance = %s",
                 (alert_id, SOURCE, instance))
    if not rows:
        raise UserError("No such alert.")
    out = _alert(rows[0])
    events = _rows(conn, f"SELECT {', '.join('e.' + c.strip() for c in _EVENT_COLS.split(','))} FROM events e "
                         "JOIN alert_events ie ON ie.event_id = e.id WHERE ie.alert_id = %s "
                         "ORDER BY COALESCE(e.occurred_at, e.registered_at), e.id LIMIT 300", (alert_id,))
    verdicts = _rows(conn, "SELECT v.id, v.run_id, v.incident, v.summary, v.timeline, v.recommended_action, v.links, "
                           "v.created_at FROM verdicts v JOIN agent_runs r ON r.id = v.run_id "
                           "WHERE v.alert_id = %s ORDER BY v.id DESC LIMIT 10", (alert_id,))
    actions = _rows(conn, f"SELECT {_ACTION_COLS} FROM actions WHERE alert_id = %s ORDER BY id DESC", (alert_id,))
    resolve = _rows(conn, "SELECT id, run_id, reason, event_ids, created_at FROM resolve_suggestions "
                          "WHERE alert_id = %s AND status = 'open' ORDER BY id DESC LIMIT 1", (alert_id,))
    out.update({"events": [_event(e) for e in events], "verdicts": [_jsonable(v) for v in verdicts],
                "actions": [_jsonable(a) for a in actions],
                "resolve": _jsonable(resolve[0]) if resolve and out["status"] == "open" else None})
    show_names(conn, [out], ("closed_by",))
    show_names(conn, out["actions"], ("requested_by", "decided_by"))
    return out


# ---------- device memory (agent step 2) ----------

_ACTION_WORD = {"add": "Add", "change": "Change", "retire": "Retire"}


def device_memory(conn, instance: str, device_id: str, now: datetime, run_id: int | None = None) -> dict[str, Any]:
    """A device's saved facts, the agent's changes waiting for a person, and (for one run) what that run suggested."""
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


def decide_resolve(conn, instance: str, alert_id: int, suggestion_id: int, accept: bool, by: str) -> dict[str, Any]:
    """The agent thinks an alert is resolved. Accept: close the alert with the agent's reason as the note.
    Dismiss: keep it open; the suggestion stays in the change log."""
    row = conn.execute("SELECT s.reason, s.status, i.status FROM resolve_suggestions s JOIN alerts i ON i.id = s.alert_id "
                       "WHERE s.id = %s AND s.alert_id = %s AND i.source = %s AND i.source_instance = %s",
                       (suggestion_id, alert_id, SOURCE, instance)).fetchone()
    if not row:
        raise UserError("No such suggestion.")
    if row[1] != "open" or row[2] != "open":
        raise UserError("This was already decided.")
    with conn.transaction():
        conn.execute("UPDATE resolve_suggestions SET status = %s, decided_by = %s, decided_at = now() WHERE id = %s",
                     ("accepted" if accept else "dismissed", by, suggestion_id))
        if accept:
            set_alert_status(conn, instance, alert_id, True, by, f"Resolved, as the agent found: {row[0]}")
        else:
            log_change(conn, f"alert:{alert_id}", {"agent thinks resolved": row[0]},
                       {"agent thinks resolved": "dismissed"}, by)
    return alert_detail(conn, instance, alert_id)


def set_alert_status(conn, instance: str, alert_id: int, close: bool, by: str, note: str = "") -> dict[str, Any]:
    """Close (with a note) or reopen. New events for a closed alert open a new alert."""
    row = conn.execute("SELECT status FROM alerts WHERE id = %s AND source = %s AND source_instance = %s",
                       (alert_id, SOURCE, instance)).fetchone()
    if not row:
        raise UserError("No such alert.")
    if close and row[0] == "closed":
        raise UserError("This alert is already closed.")
    if not close and row[0] == "open":
        raise UserError("This alert is already open.")
    with conn.transaction():
        if close:
            conn.execute("UPDATE alerts SET status = 'closed', closed_at = now(), closed_by = %s, close_note = %s, "
                         "updated_at = now() WHERE id = %s", (by, note.strip()[:1000] or None, alert_id))
        else:
            conn.execute("UPDATE alerts SET status = 'open', closed_at = NULL, closed_by = NULL, close_note = NULL, "
                         "updated_at = now() WHERE id = %s", (alert_id,))
            # an old "looks resolved" no longer applies once someone reopens it
            conn.execute("UPDATE resolve_suggestions SET status = 'dismissed', decided_by = %s, decided_at = now() "
                         "WHERE alert_id = %s AND status = 'open'", (by, alert_id))
        log_change(conn, f"alert:{alert_id}", {"status": row[0]},
                   {"status": "closed" if close else "open", **({"note": note.strip()[:1000]} if close and note.strip() else {})}, by)
    return alert_detail(conn, instance, alert_id)


def memory_waiting(conn, instance: str) -> dict[str, int]:
    """Devices with memory changes waiting for a person (device key -> how many), for the Devices page (12/10)."""
    return dict(conn.execute("SELECT device_id, count(*) FROM fact_proposals WHERE source = %s AND source_instance = %s "
                             "AND status = 'waiting' GROUP BY 1", (SOURCE, instance)).fetchall())


def _day_start(now: datetime, tz: ZoneInfo) -> datetime:
    local = now.astimezone(tz)
    return local.replace(hour=0, minute=0, second=0, microsecond=0)


def dashboard(conn, instance: str, now: datetime) -> dict[str, Any]:
    tz = _tz(conn)
    settings, pairs, contact_days = _healths(conn, instance, now)
    open_counts = _open_by_device(conn, instance)
    devices = [_device_summary(d, h, now, contact_days, open_counts) for d, h in pairs]
    devices.sort(key=lambda x: (not x["critical"], x["score"]))
    checks = []  # the checks chosen for the Overview (Settings -> Health checks), at most 8
    for check_id in overview_ids(settings):
        passing = sum(1 for _, h in pairs if any(r.id == check_id and r.passed for r in h.results))
        checks.append({"id": check_id, "label": BY_ID[check_id].label, "passing": passing, "total": len(pairs)})

    inc = conn.execute(
        "SELECT vendor_severity, count(*) FROM alerts "
        "WHERE source = %s AND source_instance = %s AND status = 'open' GROUP BY 1", (SOURCE, instance)).fetchall()
    by_vendor = {"1": 0, "2": 0, "3": 0, "4": 0, "none": 0}
    for vendor, n in inc:
        by_vendor[str(vendor) if vendor else "none"] += n
    incident_levels = dict(conn.execute(
        "SELECT level, count(*) FROM incidents WHERE source = %s AND source_instance = %s AND status = 'open' "
        "GROUP BY 1", (SOURCE, instance)).fetchall())
    recent = _rows(conn, f"SELECT {_ALERT_COLS} FROM alerts WHERE source = %s AND source_instance = %s "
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
    agent_today = _agent_today(conn, instance, _day_start(now, tz))
    week_ago = now - timedelta(days=7)
    inc_week = conn.execute(
        "SELECT count(*) FILTER (WHERE created_at >= %s), count(*) FILTER (WHERE status = 'closed' AND closed_at >= %s) "
        "FROM incidents WHERE source = %s AND source_instance = %s", (week_ago, week_ago, SOURCE, instance)).fetchone()
    # In "suggest" mode the agent suggests incidents (a person opens them); in "open" mode it opens them itself.
    suggests = load_incident_settings(conn).mode == "suggest"
    incidents_sql = ("(SELECT count(*) FROM incident_suggestions s JOIN alerts a ON a.id = s.alert_id "
                     "        WHERE a.source = %s AND a.source_instance = %s AND s.created_at >= %s), " if suggests else
                     "(SELECT count(*) FROM incidents WHERE source = %s AND source_instance = %s AND created_by = 'agent' "
                     "        AND created_at >= %s), ")
    agent_week = conn.execute(
        "SELECT (SELECT count(*) FROM agent_runs WHERE source = %s AND source_instance = %s AND started_at >= %s "
        "        AND status = 'ok'), " + incidents_sql +
        "(SELECT count(*) FROM actions WHERE source = %s AND source_instance = %s AND requested_by = 'agent' "
        "        AND requested_at >= %s)", (SOURCE, instance, week_ago) * 3).fetchone()
    avg = round(sum(x["score"] for x in devices) / len(devices)) if devices else None
    last_event = conn.execute("SELECT max(collected_at) FROM events WHERE source = %s AND source_instance = %s",
                              (SOURCE, instance)).fetchone()[0]
    return {
        "instance": instance, "now": now.isoformat(), "last_collected": _iso(last_event),
        "devices": {"total": len(devices), "critical": sum(x["critical"] for x in devices),
                    "failing": sum(1 for x in devices if x["failed"]),
                    "not_reporting": sum(x["not_reporting"] for x in devices), "avg_health": avg},
        "alerts": {"open": sum(n for *_, n in inc), "by_vendor": by_vendor},
        "incidents": {"open": sum(incident_levels.values()),
                      "by_level": {str(k): incident_levels.get(k, 0) for k in (1, 2, 3, 4)},
                      "opened_week": inc_week[0], "closed_week": inc_week[1]},
        "agent_week": {"reviews": agent_week[0], "incidents": agent_week[1],
                       "incidents_word": "suggested" if suggests else "opened", "actions_suggested": agent_week[2]},
        # How many devices score 80-100%, 60-79% and under 60% (the Overview's health line, 12/17).
        "health_bands": {"good": sum(1 for x in devices if x["score"] >= 80),
                         "fair": sum(1 for x in devices if 60 <= x["score"] < 80),
                         "poor": sum(1 for x in devices if x["score"] < 60)},
        "actions_pending": actions_pending,
        "agent_today": agent_today,
        "events_week": {"total": total_week,
                        "days": [{"date": d.date().isoformat(), "label": d.strftime("%a"), "count": per_day[d.date()]}
                                 for d in days]},
        "heat": {"blocks": ["00", "04", "08", "12", "16", "20"], "days": [d.strftime("%a")[:2] for d in days],
                 "counts": heat, "parts": parts},
        "recent_alerts": [_alert(r) for r in recent],
        "device_list": devices[:6],
        "checks": checks,
    }


def _agent_today(conn, instance: str, since: datetime) -> dict[str, int]:
    """The Overview's "Agent today" card (12/10): alert reviews since midnight, open alerts the agent thinks
    are resolved, memory changes waiting for a person, and the open alerts. (Alerts come in batch 5.)"""
    row = conn.execute(
        "SELECT (SELECT count(*) FROM agent_runs WHERE source = %s AND source_instance = %s AND started_at >= %s "
        "        AND status = 'ok'), "
        "(SELECT count(*) FROM agent_runs WHERE source = %s AND source_instance = %s AND started_at >= %s "
        "        AND status IN ('failed', 'rejected')), "
        "(SELECT count(*) FROM alerts i WHERE i.source = %s AND i.source_instance = %s AND i.status = 'open' "
        "        AND EXISTS (SELECT 1 FROM resolve_suggestions s WHERE s.alert_id = i.id AND s.status = 'open')), "
        "(SELECT count(*) FROM fact_proposals WHERE source = %s AND source_instance = %s AND status = 'waiting'), "
        "(SELECT count(DISTINCT device_id) FROM fact_proposals WHERE source = %s AND source_instance = %s "
        "        AND status = 'waiting'), "
        "(SELECT count(*) FROM alerts WHERE source = %s AND source_instance = %s AND status = 'open'), "
        "(SELECT count(*) FROM incidents WHERE source = %s AND source_instance = %s AND created_by = 'agent' "
        "        AND created_at >= %s)",
        (SOURCE, instance, since) * 2 + (SOURCE, instance) * 4 + (SOURCE, instance, since)).fetchone()
    return {"reviews": row[0], "failed": row[1], "looks_resolved": row[2], "memory_waiting": row[3],
            "memory_devices": row[4], "open_alerts": row[5], "incidents_opened": row[6]}
