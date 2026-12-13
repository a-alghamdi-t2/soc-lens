"""Settings -> Event types and "Always ignore" (batch 5, 12/13; docs/architecture.md, "Alerts").

Every event type soc-lens has seen is a row of `event_types` (kept up to date by soc_core/alerts.py) with two
switches: "Show in Alerts" (its events make or join an alert) and "Send to agent" (the agent reviews those
alerts; only with Show on). A type seen for the first time is marked New until someone changes it or presses Seen.
"Always ignore" on an alert turns the type off everywhere, or only on that alert's device (`event_type_ignores`),
and can close the open alerts it covers. Every change goes to the change log.
"""

from typing import Any

from psycopg.rows import dict_row

from source_kaspersky.parse import SOURCE

from .users import UserError, log_change
from .views import _jsonable

_COLS = ("t.type_key, t.event_type, t.name, t.ksc_severity, t.show_alert, t.send_agent, t.seen, t.event_count, "
         "t.first_seen, t.last_seen, t.updated_by, t.updated_at")


def _get(conn, instance: str, key: str) -> dict[str, Any]:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(f"SELECT {_COLS} FROM event_types t WHERE source = %s AND source_instance = %s AND type_key = %s",
                    (SOURCE, instance, key))
        row = cur.fetchone()
    if not row:
        raise UserError("No such event type.")
    return row


def types_list(conn, instance: str) -> dict[str, Any]:
    """All types, New first, then the most events. Each with its latest example, its open alerts and the devices
    it is ignored on."""
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            f"SELECT {_COLS}, e.description AS sample_text, e.subject_device_name AS sample_device, "
            "COALESCE(e.occurred_at, e.registered_at, e.collected_at) AS sample_time, "
            "(SELECT count(*) FROM alerts a WHERE a.source = t.source AND a.source_instance = t.source_instance "
            " AND a.type_key = t.type_key AND a.status = 'open') AS open_alerts, "
            "COALESCE((SELECT json_agg(json_build_object('device_id', i.device_id, 'device_name', i.device_name, "
            " 'by', i.created_by, 'at', i.created_at) ORDER BY i.device_name) FROM event_type_ignores i "
            " WHERE i.source = t.source AND i.source_instance = t.source_instance AND i.type_key = t.type_key), "
            " '[]') AS ignored_on "
            "FROM event_types t LEFT JOIN events e ON e.id = t.sample_event_id "
            "WHERE t.source = %s AND t.source_instance = %s ORDER BY t.seen, t.event_count DESC, t.name",
            (SOURCE, instance))
        rows = cur.fetchall()
    items = [_jsonable(r) for r in rows]
    return {"items": items, "new": sum(1 for r in rows if not r["seen"]),
            "shown": sum(1 for r in rows if r["show_alert"]), "sent": sum(1 for r in rows if r["send_agent"])}


def set_type(conn, instance: str, key: str, by: str, show: bool | None = None, send: bool | None = None,
             seen: bool | None = None) -> dict[str, Any]:
    """Change a type's switches (or only mark it Seen). Send needs Show: turning Show off turns Send off too, and
    turning Send on turns Show on. Open alerts stay as they are; only new events follow the new switches."""
    old = _get(conn, instance, key)
    new_show = old["show_alert"] if show is None else show
    new_send = old["send_agent"] if send is None else send
    if show is False:
        new_send = False
    if send is True:
        new_show = True
    switched = (new_show, new_send) != (old["show_alert"], old["send_agent"])
    with conn.transaction():
        conn.execute("UPDATE event_types SET show_alert = %s, send_agent = %s, seen = %s, "
                     "updated_by = CASE WHEN %s THEN %s ELSE updated_by END, "
                     "updated_at = CASE WHEN %s THEN now() ELSE updated_at END "
                     "WHERE source = %s AND source_instance = %s AND type_key = %s",
                     (new_show, new_send, True if (switched or seen) else old["seen"], switched, by, switched,
                      SOURCE, instance, key))
        if switched:
            log_change(conn, f"event_type:{key}", {"show": old["show_alert"], "send": old["send_agent"]},
                       {"show": new_show, "send": new_send, "name": old["name"]}, by)
    return _jsonable(_get(conn, instance, key))


def mark_all_seen(conn, instance: str) -> int:
    return conn.execute("UPDATE event_types SET seen = true WHERE source = %s AND source_instance = %s AND NOT seen",
                        (SOURCE, instance)).rowcount


def ignore(conn, instance: str, alert_id: int, everywhere: bool, close_open: bool, by: str) -> dict[str, Any]:
    """"Always ignore" from an alert: its type everywhere (Show off), or on this alert's device only. With
    `close_open`, the open alerts it covers are closed too. Returns how many were closed."""
    row = conn.execute("SELECT type_key, device_ids, device_names FROM alerts WHERE id = %s AND source = %s "
                       "AND source_instance = %s", (alert_id, SOURCE, instance)).fetchone()
    if not row:
        raise UserError("No such alert.")
    key, device_ids, device_names = row
    t = _get(conn, instance, key)
    if not everywhere and len(device_ids) != 1:
        raise UserError("This alert has no single device to ignore it on.")
    closed = 0
    with conn.transaction():
        if everywhere:
            set_type(conn, instance, key, by, show=False)
            where, args = "", ()
        else:
            conn.execute("INSERT INTO event_type_ignores (source, source_instance, type_key, device_id, device_name, "
                         "created_by) VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                         (SOURCE, instance, key, device_ids[0], device_names[0] or "", by))
            log_change(conn, f"event_type:{key}", None,
                       {"ignored_on": device_names[0] or device_ids[0], "name": t["name"]}, by)
            where, args = " AND %s = ANY(device_ids)", (device_ids[0],)
        if close_open:
            note = f"Always ignored ({'everywhere' if everywhere else 'on this device'})"
            ids = [r[0] for r in conn.execute(
                f"UPDATE alerts SET status = 'closed', closed_at = now(), closed_by = %s, close_note = %s, "
                f"updated_at = now() WHERE source = %s AND source_instance = %s AND type_key = %s AND status = 'open'"
                f"{where} RETURNING id", (by, note, SOURCE, instance, key, *args)).fetchall()]
            for i in ids:
                log_change(conn, f"alert:{i}", {"status": "open"}, {"status": "closed", "note": note}, by)
            closed = len(ids)
    return {"closed": closed}


def unignore(conn, instance: str, key: str, device_id: str, by: str) -> dict[str, Any]:
    t = _get(conn, instance, key)
    with conn.transaction():
        row = conn.execute("DELETE FROM event_type_ignores WHERE source = %s AND source_instance = %s AND type_key = %s "
                           "AND device_id = %s RETURNING device_name", (SOURCE, instance, key, device_id)).fetchone()
        if not row:
            raise UserError("It is not ignored on that device.")
        log_change(conn, f"event_type:{key}", {"ignored_on": row[0] or device_id, "name": t["name"]},
                   {"ignored_on": None}, by)
    return {"ok": True}


def ignore_counts(conn, instance: str, alert: dict[str, Any]) -> dict[str, Any]:
    """For the "Always ignore" pop-up: open alerts of this type, everywhere and on this device."""
    key = alert.get("type_key") or ""
    devices = alert.get("device_ids") or []
    everywhere, on_device = conn.execute(
        "SELECT count(*), count(*) FILTER (WHERE %s = ANY(device_ids)) FROM alerts WHERE source = %s "
        "AND source_instance = %s AND type_key = %s AND status = 'open'",
        (devices[0] if len(devices) == 1 else None, SOURCE, instance, key)).fetchone()
    show = conn.execute("SELECT show_alert FROM event_types WHERE source = %s AND source_instance = %s AND type_key = %s",
                        (SOURCE, instance, key)).fetchone()
    ignored = len(devices) == 1 and conn.execute(
        "SELECT 1 FROM event_type_ignores WHERE source = %s AND source_instance = %s AND type_key = %s AND device_id = %s",
        (SOURCE, instance, key, devices[0])).fetchone() is not None
    return {"open_everywhere": everywhere, "open_on_device": on_device, "one_device": len(devices) == 1,
            "shown": bool(show and show[0]), "ignored_on_device": ignored}
