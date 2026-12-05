"""Actions on devices (step 7; docs/architecture.md, "Actions"). Code only, never the agent.

What can run: **templates**, KSC tasks a KSC admin made (12/03). The collector (--actions) reads KSC's
task list every cycle (`sync_templates`); the Actions page offers those whose name starts with the prefix
(setting "action_prefix", "soc-lens:" by default; empty = every task). soc-lens's own copies are never
templates. A template's settings (what a scan checks, what it does with a threat) stay the KSC admin's:
soc-lens only chooses the devices.

Life of an action: pending -> approved -> in_progress -> done (or rejected / failed). "in_progress" means the
KSC task exists and is being followed; each device has its own state ("not started yet", "running",
"finished", "failed", ...).
- **Requested** by an analyst on the Actions page, or **suggested by the agent** (a review or sweep finding
  that recommends a template the agent may suggest becomes a pending request). An open request of the
  same template for the same device isn't repeated.
- **Approved** by a person (the requester may approve; Decided 11/30). The collector then copies the
  template for these devices only, and starts it. A template deleted in KSC fails its waiting requests.
- **Followed** per device from KSC's latest task state (no run ID exists; a device's state counts once
  it started after our start). Done when every device finished, or after `timeout_hours` (devices
  that never ran, e.g. switched off, are marked so).
- **Cleaned up:** the copy is deleted only after the collector's bookmark has passed the run's last
  event (Decided), so the run's results and anything it found are saved in soc-lens first. When KSC
  gives no event number for a device's run (seen 11/30: a failed run had none), the runner waits until
  a final-state event of our copy (found by its task name) from that device is saved, or
  `cleanup_wait_minutes` after the action finished. Nothing ran anywhere: deleted at once.
"""

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import psycopg
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from soc_core.app_settings import get_setting, set_setting
from source_kaspersky.ksc_tasks import FAILED, FINISHED, OK, RUNNING, WARNING, TaskRunner
from source_kaspersky.parse import SOURCE, to_utc

AGENT = "agent"
OPEN = ("pending", "approved", "in_progress")
NOT_STARTED = "not started yet"
OWN_COPY = "soc-lens action #"  # our copies' names start with this; they are never templates
DEFAULT_PREFIX = "soc-lens:"


class ActionError(ValueError):
    pass


class ActionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timeout_hours: float = Field(24, gt=0)  # stop waiting for devices that never ran (e.g. switched off)
    cleanup_wait_minutes: float = Field(60, gt=0)  # with no run event number: longest wait before deleting the copy


class PrefixSetting(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prefix: str = Field(DEFAULT_PREFIX, max_length=100)


def load_action_settings(conn) -> ActionSettings:
    value = get_setting(conn, "actions")
    return ActionSettings() if value is None else ActionSettings.model_validate(value)


def load_prefix(conn) -> str:
    value = get_setting(conn, "action_prefix")
    return (PrefixSetting() if value is None else PrefixSetting.model_validate(value)).prefix


def save_prefix(conn, prefix: str, by: str) -> str:
    value = PrefixSetting(prefix=prefix.strip())
    set_setting(conn, "action_prefix", value.model_dump(), by)
    return value.prefix


def task_name(action_id: int, template_name: str) -> str:
    """Our copy's name in KSC; its events carry it as their task name. The space after the number is
    what field_guide.own_action_sql looks for."""
    return f"{OWN_COPY}{action_id} ({template_name[:120]})"


# ---------- templates ----------

def sync_templates(conn, instance: str, tasks: list[tuple[str, str]], now: datetime) -> list[int]:
    """Save KSC's task list (id, name). Tasks no longer in KSC are marked so, and their waiting requests
    fail. Returns the ids of the requests that failed."""
    tasks = [(str(i), n.strip()) for i, n in tasks if str(i).strip() and n and not n.startswith(OWN_COPY)]
    with conn.transaction():
        for task_id, name in tasks:
            conn.execute(
                "INSERT INTO action_templates (source, source_instance, task_id, name, first_seen, last_seen) "
                "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (source, source_instance, task_id) DO UPDATE SET "
                "name = EXCLUDED.name, in_ksc = true, last_seen = EXCLUDED.last_seen",
                (SOURCE, instance, task_id, name, now, now))
        ids = [i for i, _ in tasks]
        conn.execute("UPDATE action_templates SET in_ksc = false WHERE source = %s AND source_instance = %s "
                     "AND in_ksc AND NOT task_id = ANY(%s)", (SOURCE, instance, ids))
        failed = [r[0] for r in conn.execute(
            "UPDATE actions SET status = 'failed', finished_at = %s, error = 'The template ' || template_name || "
            "' was deleted in KSC, so this request can no longer run.' WHERE source = %s AND source_instance = %s "
            "AND status IN ('pending', 'approved') AND NOT template_task_id = ANY(%s) RETURNING id",
            (now, SOURCE, instance, ids)).fetchall()]
    return failed


def _matches(name: str, prefix: str) -> bool:
    return name.casefold().startswith(prefix.strip().casefold())


def templates(conn, instance: str, prefix: str | None = None) -> list[dict[str, Any]]:
    """The templates on offer: in KSC now and starting with the prefix, by name."""
    prefix = load_prefix(conn) if prefix is None else prefix
    with conn.cursor(row_factory=dict_row) as cur:
        rows = cur.execute("SELECT task_id, name, agent_can_suggest, when_to_use, first_seen, last_seen "
                           "FROM action_templates WHERE source = %s AND source_instance = %s AND in_ksc "
                           "ORDER BY lower(name), task_id", (SOURCE, instance)).fetchall()
    return [r for r in rows if _matches(r["name"], prefix)]


def agent_templates(conn, instance: str) -> list[dict[str, Any]]:
    """What the agent may suggest: the templates on offer that are ticked in Settings -> Actions."""
    return [t for t in templates(conn, instance) if t["agent_can_suggest"]]


def template(conn, instance: str, task_id: str) -> dict[str, Any] | None:
    """One template, if it is on offer now."""
    return next((t for t in templates(conn, instance) if t["task_id"] == str(task_id)), None)


def set_template(conn, instance: str, task_id: str, agent_can_suggest: bool, when_to_use: str) -> dict[str, Any]:
    """Settings -> Actions: may the agent suggest it, and when. Returns the old values."""
    row = conn.execute("SELECT agent_can_suggest, when_to_use FROM action_templates WHERE source = %s AND "
                       "source_instance = %s AND task_id = %s FOR UPDATE", (SOURCE, instance, str(task_id))).fetchone()
    if row is None:
        raise ActionError("No such template.")
    conn.execute("UPDATE action_templates SET agent_can_suggest = %s, when_to_use = %s WHERE source = %s AND "
                 "source_instance = %s AND task_id = %s", (agent_can_suggest, when_to_use.strip()[:500], SOURCE,
                                                           instance, str(task_id)))
    return {"agent_can_suggest": row[0], "when_to_use": row[1]}


# ---------- requests and decisions ----------

def request_action(conn: psycopg.Connection, instance: str, template_id: str, devices: list[tuple[str, str]],
                   reason: str, requested_by: str, agent_run_id: int | None = None, incident_id: int | None = None,
                   finding_id: int | None = None) -> int | None:
    """A pending request to run a template on these devices. Devices that already have an open request of
    this template are left out; None if none is left."""
    t = template(conn, instance, template_id)
    if t is None:
        raise ActionError("That template is not available: it was deleted in KSC, or its name doesn't start "
                          "with the template prefix.")
    if not reason.strip() or not requested_by.strip():
        raise ActionError("A request needs a reason and who asked.")
    open_ids = {d for (ids,) in conn.execute(
        "SELECT device_ids FROM actions WHERE source = %s AND source_instance = %s AND template_task_id = %s "
        "AND status = ANY(%s)", (SOURCE, instance, t["task_id"], list(OPEN))).fetchall() for d in ids}
    devices = [(i, n) for i, n in devices if i not in open_ids and not i.startswith("name:")]
    if not devices:
        return None
    return conn.execute(
        "INSERT INTO actions (source, source_instance, template_task_id, template_name, device_ids, device_names, "
        "reason, requested_by, agent_run_id, incident_id, finding_id) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (SOURCE, instance, t["task_id"], t["name"], [i for i, _ in devices], [n for _, n in devices], reason.strip(),
         requested_by.strip(), agent_run_id, incident_id, finding_id)).fetchone()[0]


def _decide(conn, action_id: int, by: str, status: str, note: str | None) -> None:
    if not by.strip() or by.strip().lower() == AGENT:
        raise ActionError("A person decides: give your name.")
    with conn.transaction():
        row = conn.execute("SELECT status, source_instance, template_task_id, template_name FROM actions "
                           "WHERE id = %s FOR UPDATE", (action_id,)).fetchone()
        if row is None:
            raise ActionError(f"No action {action_id}.")
        if row[0] != "pending":
            raise ActionError(f"Action {action_id} is {row[0]}, not pending.")
        if status == "approved" and template(conn, row[1], row[2]) is None:
            raise ActionError(f"The template {row[3]} is not available any more (deleted in KSC, or its name no "
                              f"longer starts with the template prefix). Reject this request instead.")
        conn.execute("UPDATE actions SET status = %s, decided_by = %s, decided_at = now(), decision_note = %s "
                     "WHERE id = %s", (status, by.strip(), note, action_id))


def approve(conn, action_id: int, by: str, note: str | None = None) -> None:
    _decide(conn, action_id, by, "approved", note)


def reject(conn, action_id: int, by: str, reason: str) -> None:
    if not reason.strip():
        raise ActionError("Rejecting needs a reason.")
    _decide(conn, action_id, by, "rejected", reason.strip())


# ---------- running ----------

def start_action(conn, ksc: TaskRunner, action_id: int, now: datetime) -> int:
    """Copy the template for this approved action's devices and start it. Returns the KSC task id."""
    with conn.cursor(row_factory=dict_row) as cur:
        a = cur.execute("SELECT * FROM actions WHERE id = %s", (action_id,)).fetchone()
    if a is None or a["status"] != "approved":
        raise ActionError(f"Action {action_id} is not approved.")
    task_id = None
    try:
        if template(conn, a["source_instance"], a["template_task_id"]) is None:
            raise ActionError(f"the template {a['template_name']} is not available any more (deleted in KSC, or its "
                              f"name no longer starts with the template prefix)")
        task_id = ksc.copy_template(a["template_task_id"], task_name(action_id, a["template_name"]),
                                    list(zip(a["device_ids"], a["device_names"])))
        started = now - timedelta(seconds=5)  # a little before, as in the lab test (clock differences)
        ksc.run(task_id)
    except Exception as e:
        conn.execute("UPDATE actions SET status = 'failed', error = %s, ksc_task_id = %s, finished_at = now() "
                     "WHERE id = %s", (f"could not start: {e}", task_id, action_id))
        conn.commit()
        raise
    conn.execute("UPDATE actions SET status = 'in_progress', ksc_task_id = %s, started_at = %s WHERE id = %s",
                 (task_id, started, action_id))
    conn.commit()
    return task_id


def _device_result(rec: dict[str, Any], started: datetime) -> dict[str, Any]:
    code = rec.get("state_code") or 0
    start = to_utc(rec.get("start_time"))
    ours = start is not None and start >= started and bool(code & (RUNNING | FINISHED))
    if not ours:
        state = NOT_STARTED  # offline, pending, or still showing an older run
    elif code & FAILED:
        state = "failed"
    elif code & WARNING:
        state = "finished with warning"
    elif code & OK:
        state = "finished"
    else:
        state = "running"
    return {"name": rec.get("hostdn"), "state": state, "start": start.isoformat() if ours else None,
            "finish": to_utc(rec.get("finish_time")).isoformat() if ours and rec.get("finish_time") else None,
            "text": rec.get("state_descr") if ours else None, "percent": rec.get("completed_percent") if ours else None,
            "src_event_id": rec.get("src_event_id") if ours else None}


def follow_action(conn, ksc: TaskRunner, action: dict[str, Any], settings: ActionSettings, now: datetime) -> bool:
    """Read each device's state; save it when it changed; finish when all are done or time is up.
    True = the action is done now."""
    states = {r.get("hostname"): _device_result(r, action["started_at"]) for r in ksc.host_states(action["ksc_task_id"])}
    results = {}
    for device_id, name in zip(action["device_ids"], action["device_names"]):
        results[device_id] = states.get(device_id) or {"name": name, "state": NOT_STARTED}
    finals = ("finished", "finished with warning", "failed")
    done = all(r["state"] in finals for r in results.values())
    timed_out = now - action["started_at"] > timedelta(hours=settings.timeout_hours)
    if timed_out and not done:
        for r in results.values():
            if r["state"] not in finals:
                r["state"] = "did not run (timed out)" if r["state"] == NOT_STARTED else "no result (timed out)"
        done = True
    events = [r["src_event_id"] for r in results.values() if r.get("src_event_id")]
    last_event = max((int(e) for e in events), default=None)
    if results != action["results"] or done:
        conn.execute("UPDATE actions SET results = %s, last_event_id = %s, status = %s, finished_at = %s WHERE id = %s",
                     (json.dumps(results), last_event, "done" if done else "in_progress", now if done else None,
                      action["id"]))
        conn.commit()
    return done


def _final_events_saved(conn, action: dict[str, Any], device_ids: list[str]) -> bool:
    """For each device: a final-state event of our copy (Completed... / Failed...) is in the database."""
    found = {r[0] for r in conn.execute(
        "SELECT DISTINCT subject_device_id FROM events WHERE source = %s AND source_instance = %s AND task_name = %s "
        "AND event_type = 'KLPRCI_TaskState' AND (event_name ILIKE 'Completed%%' OR event_name ILIKE 'Failed%%') "
        "AND subject_device_id = ANY(%s)",
        (action["source"], action["source_instance"], task_name(action["id"], action["template_name"]), device_ids)).fetchall()}
    return found >= set(device_ids)


def cleanup_action(conn, ksc: TaskRunner, action: dict[str, Any], collector_bookmark: int | None,
                   settings: ActionSettings | None = None, now: datetime | None = None) -> bool:
    """Delete the KSC copy once the collector has saved the run's events. True = deleted (or gone)."""
    if action["ksc_task_id"] is None or action["task_deleted_at"] is not None:
        return False
    if action["last_event_id"] is not None and (collector_bookmark is None or collector_bookmark < action["last_event_id"]):
        return False  # the collector hasn't saved the run's last event yet
    # Devices whose run gave no event number: wait for their final-state event, or until the wait is over.
    ran_without_number = [d for d, r in (action["results"] or {}).items()
                          if r.get("start") and not r.get("src_event_id")]
    if ran_without_number and not _final_events_saved(conn, action, ran_without_number):
        settings, now = settings or ActionSettings(), now or datetime.now(action["started_at"].tzinfo)
        finished = action["finished_at"] or now
        if now - finished < timedelta(minutes=settings.cleanup_wait_minutes):
            return False
    ksc.delete(action["ksc_task_id"])
    conn.execute("UPDATE actions SET task_deleted_at = now() WHERE id = %s", (action["id"],))
    conn.commit()
    return True


@dataclass
class ActionsSummary:
    started: list[int] = field(default_factory=list)
    finished: list[int] = field(default_factory=list)
    deleted: list[int] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    active: bool = False  # something still running or waiting to be cleaned up


def actions_step(conn, ksc: TaskRunner, instance: str, collector_bookmark: int | None, now: datetime) -> ActionsSummary:
    """One pass: start approved actions (normally the approval already did), follow running ones,
    delete finished copies whose events are saved."""
    settings = load_action_settings(conn)
    s = ActionsSummary()
    with conn.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(
            "SELECT * FROM actions WHERE source = %s AND source_instance = %s AND (status IN ('approved', 'in_progress') "
            "OR (status IN ('done', 'failed') AND ksc_task_id IS NOT NULL AND task_deleted_at IS NULL)) ORDER BY id",
            (SOURCE, instance)).fetchall()
    conn.commit()
    for a in rows:
        try:
            if a["status"] == "approved":
                start_action(conn, ksc, a["id"], now)
                s.started.append(a["id"])
                s.active = True
            elif a["status"] == "in_progress":
                if follow_action(conn, ksc, a, settings, now):
                    s.finished.append(a["id"])
                s.active = True
            elif cleanup_action(conn, ksc, a, collector_bookmark, settings, now):
                s.deleted.append(a["id"])
            else:
                s.active = True
        except Exception as e:
            conn.rollback()
            s.errors.append(f"action {a['id']}: {e}")
            s.active = True
    return s
