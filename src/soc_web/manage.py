"""Actions, settings and the change log in the web app (step 8c).

Actions: people request a template (a KSC task, 12/03) for devices; someone with "Approve actions" approves or
rejects it, on the Actions page or where the agent suggested it (an alert). Starting it in KSC
stays with the collector loop (--actions), as in step 7. The template prefix and what the agent may suggest
are settings.
Settings: the health checks, the agent and the action runner, each checked by its own model before saving.
Every change here is written to `settings_changes`, which the Change log page shows.
"""

from typing import Any

from datetime import datetime, timezone
import psycopg
from psycopg.rows import dict_row
from pydantic import ValidationError

from soc_core.agent_settings import AgentSettings, load_agent_settings, save_agent_settings
from soc_core.app_settings import set_setting
from soc_core.incident_settings import IncidentSettings, load_incident_settings, save_incident_settings
from source_kaspersky import actions as A
from source_kaspersky.collector import CollectionSettings, load_collection_settings, save_collection_settings, start_of_today
from source_kaspersky.health import BY_ID, CHECKS, OVERVIEW_MAX, HealthSettings, default_settings, overview_ids
from source_kaspersky.health import load_settings as load_health, save_settings as save_health
from source_kaspersky.parse import SOURCE

from . import notify as N
from .users import UserError, log_change, show_names
from .views import _jsonable

ACTION_COLS = ("id, template_task_id, template_name, device_ids, device_names, reason, requested_by, requested_at, "
               "agent_run_id, alert_id, status, decided_by, decided_at, decision_note, started_at, "
               "finished_at, results, error, task_deleted_at")
GROUPS = {
    "waiting": ("pending",),
    "running": ("approved", "in_progress"),
    "finished": ("done", "failed", "rejected"),
}


# ---------- actions ----------

def actions_list(conn, instance: str, group: str = "all", limit: int = 200) -> dict[str, Any]:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT status, count(*) AS n FROM actions WHERE source = %s AND source_instance = %s GROUP BY status",
                    (SOURCE, instance))
        by_status = {r["status"]: r["n"] for r in cur.fetchall()}
        where, args = ["source = %s", "source_instance = %s"], [SOURCE, instance]
        if group in GROUPS:
            where.append("status = ANY(%s)")
            args.append(list(GROUPS[group]))
        cur.execute(
            f"SELECT {ACTION_COLS} "
            f"FROM actions WHERE {' AND '.join(where)} ORDER BY (status = 'pending') DESC, id DESC LIMIT %s",
            (*args, min(limit, 500)))
        items = [_jsonable(r) for r in cur.fetchall()]
    show_names(conn, items, ("requested_by", "decided_by"))
    counts = {g: sum(by_status.get(s, 0) for s in statuses) for g, statuses in GROUPS.items()}
    return {"counts": counts, "items": items}


def templates_view(conn, instance: str) -> dict[str, Any]:
    """The Actions page's template list and prefix. Templates hidden by the prefix aren't listed."""
    prefix = A.load_prefix(conn)
    rows = A.templates(conn, instance, prefix)
    known = conn.execute("SELECT count(*) FROM action_templates WHERE source = %s AND source_instance = %s AND in_ksc",
                         (SOURCE, instance)).fetchone()[0]
    return {"prefix": prefix, "items": [_jsonable(r) for r in rows], "ksc_tasks": known}


def set_prefix(conn, instance: str, prefix: str, by: str) -> dict[str, Any]:
    try:
        A.save_prefix(conn, prefix, by)
    except ValidationError as exc:
        raise UserError(_errors(exc)) from None
    return templates_view(conn, instance)


def set_template(conn, instance: str, task_id: str, agent_can_suggest: bool, when_to_use: str, by: str) -> dict[str, Any]:
    try:
        with conn.transaction():
            old = A.set_template(conn, instance, task_id, agent_can_suggest, when_to_use)
            new = {"agent_can_suggest": agent_can_suggest, "when_to_use": when_to_use.strip()[:500]}
            if new != old:
                name = conn.execute("SELECT name FROM action_templates WHERE source = %s AND source_instance = %s "
                                    "AND task_id = %s", (SOURCE, instance, task_id)).fetchone()[0]
                log_change(conn, f"template:{task_id}", {"template": name, **old}, {"template": name, **new}, by)
    except A.ActionError as exc:
        raise UserError(str(exc)) from None
    return templates_view(conn, instance)


def request(conn, instance: str, template_id: str, device_ids: list[str], reason: str, by: str,
            approve_now: bool = False) -> dict[str, Any]:
    """A person's request. `approve_now` (12/17): someone who may approve actions asks and approves in one step;
    their reason is the note, and the collector starts it in KSC on its next turn."""
    names = dict(conn.execute("SELECT device_id, COALESCE(device_name, device_id) FROM devices WHERE source = %s "
                              "AND source_instance = %s AND device_id = ANY(%s)", (SOURCE, instance, device_ids)).fetchall())
    unknown = [d for d in device_ids if d not in names]
    if not device_ids or unknown:
        raise UserError("Choose at least one device." if not device_ids else "Some devices are not known to soc-lens.")
    try:
        with conn.transaction():
            action_id = A.request_action(conn, instance, template_id, [(d, names[d]) for d in device_ids], reason, by)
            if action_id is None:
                raise UserError("Those devices already have an open request of this template.")
            name = conn.execute("SELECT template_name FROM actions WHERE id = %s", (action_id,)).fetchone()[0]
            log_change(conn, f"action:{action_id}", None,
                       {"requested": name, "devices": [names[d] for d in device_ids], "reason": reason.strip(),
                        **({"status": "approved"} if approve_now else {})}, by)
            if approve_now:
                A.approve(conn, action_id, by, reason.strip())
    except A.ActionError as exc:
        raise UserError(str(exc)) from None
    kept = set(conn.execute("SELECT device_ids FROM actions WHERE id = %s", (action_id,)).fetchone()[0])
    left_out = [names[d] for d in device_ids if d not in kept]  # they already have an open request of this template
    return {"id": action_id, "status": "approved" if approve_now else "pending", "left_out": left_out}


def decide(conn, action_id: int, approve: bool, by: str, note: str = "") -> None:
    try:
        with conn.transaction():
            if approve:
                A.approve(conn, action_id, by, note.strip() or None)
            else:
                A.reject(conn, action_id, by, note)
            log_change(conn, f"action:{action_id}", {"status": "pending"},
                       {"status": "approved" if approve else "rejected", **({"note": note.strip()} if note.strip() else {})}, by)
    except A.ActionError as exc:
        raise UserError(str(exc)) from None


# ---------- settings ----------

def _errors(exc: ValidationError) -> str:
    parts = []
    for e in exc.errors():
        where = ".".join(str(x) for x in e["loc"])
        msg = e["msg"].removeprefix("Value error, ")
        parts.append(f"{where}: {msg}" if where else msg)
    return "; ".join(parts)


def settings_all(conn) -> dict[str, Any]:
    health = load_health(conn)
    shown = set(overview_ids(health))
    return {
        "health": {
            # `overview` filled in (true/false) so the form shows what the Overview shows now
            "value": {"checks": {k: {**c.model_dump(), "overview": k in shown} for k, c in health.checks.items()}},
            "overview_max": OVERVIEW_MAX,
            "defaults": default_settings().model_dump(),
            "checks": [{"id": c.id, "label": c.label, "default_params": c.params, "default_enabled": c.enabled,
                        "default_critical": c.critical} for c in CHECKS],
        },
        "agent": {"value": load_agent_settings(conn).model_dump(), "schema": AgentSettings.model_json_schema()["properties"]},
        "actions": {"value": A.load_action_settings(conn).model_dump(),
                    "schema": A.ActionSettings.model_json_schema()["properties"]},
        "notifications": {"value": N.load_notify_settings(conn).model_dump(mode="json"),
                          "recipients": {"incident": N.recipients(conn, "incident"), "weekly": N.recipients(conn, "weekly")}},
        "collection": {"value": load_collection_settings(conn).model_dump(mode="json")},
        "incidents": {"value": load_incident_settings(conn).model_dump(), "defaults": IncidentSettings().model_dump()},
    }


def save(conn, key: str, value: dict[str, Any], by: str, now=None) -> dict[str, Any]:
    try:
        if key == "health":
            settings = HealthSettings.model_validate({"checks": value.get("checks", {})})
            missing = set(BY_ID) - set(settings.checks)
            if missing:
                raise UserError(f"Missing checks: {', '.join(sorted(missing))}")
            save_health(conn, settings, by)
        elif key == "agent":
            current = load_agent_settings(conn).model_dump()
            value = {**value, "display_timezone": current["display_timezone"]}  # not changed from the web
            save_agent_settings(conn, AgentSettings.model_validate(value), by)
        elif key == "notifications":
            N.save_notify_settings(conn, {k: v for k, v in value.items() if k != "incidents_since"}, by, now)
        elif key == "actions":
            set_setting(conn, "actions", A.ActionSettings.model_validate(value).model_dump(), by)
        elif key == "incidents":
            save_incident_settings(conn, IncidentSettings.model_validate(value), by)
        elif key == "collection":
            settings = CollectionSettings.model_validate(value)
            if settings.events_from is not None and settings.events_from < start_of_today(now or datetime.now(timezone.utc)):
                raise UserError("Pick today or a later date: soc-lens doesn't go back for older events.")
            save_collection_settings(conn, settings, by)
        else:
            raise UserError("Unknown settings.")
    except ValidationError as exc:
        raise UserError(_errors(exc)) from None
    return settings_all(conn)


# ---------- change log ----------

KINDS = {"settings": "key NOT LIKE '%%:%%' AND key <> 'action_prefix'", "users": "key LIKE 'user:%%'", "alerts": "key LIKE 'alert:%%'", "incidents": "key LIKE 'incident:%%'",
         "actions": "(key LIKE 'action:%%' OR key LIKE 'template:%%' OR key = 'action_prefix')", "devices": "key LIKE 'device:%%'",
         "event_types": "key LIKE 'event\\_type:%%'",
         "database": "key LIKE 'database:%%'"}


def changelog(conn: psycopg.Connection, kind: str = "all", before_id: int | None = None, q: str = "",
              limit: int = 100) -> dict[str, Any]:
    where, args = [], []
    if kind in KINDS:
        where.append(KINDS[kind])
    if before_id:
        where.append("id < %s")
        args.append(before_id)
    if q:
        where.append("(key ILIKE %s OR changed_by ILIKE %s)")
        args += [f"%{q}%", f"%{q}%"]
    sql = ("SELECT id, key, old_value, new_value, changed_at, changed_by FROM settings_changes "
           f"{'WHERE ' + ' AND '.join(where) if where else ''} ORDER BY id DESC LIMIT %s")
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(sql, (*args, min(limit, 200) + 1))
        rows = cur.fetchall()
    more = len(rows) > limit
    defaults = {"health_checks": lambda: default_settings().model_dump(), "agent": lambda: AgentSettings().model_dump(),
                "actions": lambda: A.ActionSettings().model_dump(),
                "collection": lambda: CollectionSettings().model_dump(mode="json"),
                "action_prefix": lambda: A.PrefixSetting().model_dump(),
                "notifications": lambda: N.NotifySettings().model_dump(mode="json")}
    names = dict(conn.execute("SELECT email, name FROM users").fetchall())
    device_ids = [r["key"][7:] for r in rows if r["key"].startswith("device:")]
    device_names = dict(conn.execute("SELECT device_id, device_name FROM devices WHERE device_id = ANY(%s)",
                                     (device_ids,)).fetchall()) if device_ids else {}
    for r in rows:
        r["changed_by_name"] = names.get(r["changed_by"]) or None
        if r["key"].startswith("device:"):
            r["device_name"] = device_names.get(r["key"][7:]) or r["key"][7:].removeprefix("name:")
        # The first save of a setting has no old value: compare it with the defaults that were in use.
        if r["old_value"] is None and r["key"] in defaults:
            r["old_value"] = defaults[r["key"]]()
    return {"items": [_jsonable(r) for r in rows[:limit]], "more": more}
