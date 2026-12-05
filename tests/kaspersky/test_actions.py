"""Actions (step 7): templates read from KSC (12/03), request, approve, start, follow, clean up; the agent's
suggestions. A fake KSC records the calls. DB tests need TEST_DATABASE_URL (conftest.py)."""

import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from soc_core.agent_settings import AgentSettings
from soc_core.incidents import group_new_events
from soc_core.llm import ChatResponse, ScriptedModel
from source_kaspersky.actions import (
    ActionError, actions_step, agent_templates, approve, cleanup_action, follow_action, load_action_settings,
    load_prefix, reject, request_action, save_prefix, set_template, start_action, sync_templates, templates,
)
from source_kaspersky.agent import run_agent
from source_kaspersky.agent_context import context_for_device, context_for_incident
from source_kaspersky.collector import collect_once
from source_kaspersky.fake import FakeKsc
from source_kaspersky.rules import KasperskyRules

LAB_NOW = datetime(2026, 11, 26, 13, 0, tzinfo=timezone.utc)
NOW = datetime(2026, 11, 30, 8, 0, tzinfo=timezone.utc)
LAB_PC01 = "1a41bdf4-4735-48a1-b8f4-eca8ec3f6d2c"
SCAN, UPDATE = "108", "102"  # KSC task ids of the two templates below
KSC_TASKS = [(SCAN, "soc-lens: Full scan"), (UPDATE, "soc-lens: Update databases"), ("50", "Uninstall application"),
             ("501", "soc-lens action #1 (soc-lens: Full scan)")]  # the last is one of our own copies
needs_db = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")


class FakeTasks:
    def __init__(self, fail_copy=False):
        self.copies, self.runs, self.deleted, self.states, self.fail_copy = [], [], [], {}, fail_copy

    def copy_template(self, template_id, name, devices):
        if self.fail_copy:
            raise RuntimeError("KSC said no")
        self.copies.append((template_id, name, devices))
        return 500 + len(self.copies) - 1

    def run(self, task_id):
        self.runs.append(task_id)

    def host_states(self, task_id):
        return self.states.get(task_id, [])

    def delete(self, task_id):
        self.deleted.append(task_id)
        return True


def state(code, start=None, finish=None, event=None, text=None):
    return {"hostname": LAB_PC01, "hostdn": "LAB-PC01", "state_code": code, "start_time": start, "finish_time": finish,
            "state_descr": text, "src_event_id": event}


@pytest.fixture()
def lab(conn):
    collect_once(FakeKsc(), conn, "lab", now=LAB_NOW)
    group_new_events(conn, KasperskyRules(), "kaspersky", "lab", now=LAB_NOW)
    sync_templates(conn, "lab", KSC_TASKS, LAB_NOW)
    conn.commit()
    return conn


def action(conn, action_id):
    from psycopg.rows import dict_row
    with conn.cursor(row_factory=dict_row) as cur:
        return cur.execute("SELECT * FROM actions WHERE id = %s", (action_id,)).fetchone()


@needs_db
def test_templates_come_from_ksc_and_the_prefix(lab):
    """Our own copies are never templates; the prefix decides what is offered (empty = every task)."""
    assert load_prefix(lab) == "soc-lens:"
    assert [t["name"] for t in templates(lab, "lab")] == ["soc-lens: Full scan", "soc-lens: Update databases"]
    save_prefix(lab, "  ", "admin@example.com")
    assert [t["task_id"] for t in templates(lab, "lab")] == [SCAN, UPDATE, "50"]
    assert lab.execute("SELECT count(*) FROM action_templates WHERE task_id = '501'").fetchone()[0] == 0
    save_prefix(lab, "SOC-LENS: full", "admin@example.com")  # case doesn't matter
    assert [t["task_id"] for t in templates(lab, "lab")] == [SCAN]


@needs_db
def test_a_template_deleted_in_ksc_disappears_and_fails_its_waiting_requests(lab):
    waiting = request_action(lab, "lab", UPDATE, [(LAB_PC01, "LAB-PC01")], "Databases old", "Sara")
    set_template(lab, "lab", UPDATE, False, "Old databases")
    failed = sync_templates(lab, "lab", [t for t in KSC_TASKS if t[0] != UPDATE], NOW)
    assert failed == [waiting] and [t["task_id"] for t in templates(lab, "lab")] == [SCAN]
    a = action(lab, waiting)
    assert a["status"] == "failed" and "soc-lens: Update databases was deleted in KSC" in a["error"]
    with pytest.raises(ActionError, match="not available"):
        request_action(lab, "lab", UPDATE, [(LAB_PC01, "LAB-PC01")], "x", "Sara")
    sync_templates(lab, "lab", KSC_TASKS + [(UPDATE, "soc-lens: Update bases")], NOW)  # back, and renamed in KSC
    t = next(t for t in templates(lab, "lab") if t["task_id"] == UPDATE)
    assert (t["name"], t["agent_can_suggest"], t["when_to_use"]) == ("soc-lens: Update bases", False, "Old databases")


@needs_db
def test_approving_needs_the_template_still_on_offer(lab):
    a_id = request_action(lab, "lab", SCAN, [(LAB_PC01, "LAB-PC01")], "x", "Sara")
    save_prefix(lab, "other:", "admin@example.com")
    with pytest.raises(ActionError, match="not available any more"):
        approve(lab, a_id, "Sara")
    save_prefix(lab, "soc-lens:", "admin@example.com")
    approve(lab, a_id, "Sara")


@needs_db
def test_scan_from_request_to_cleanup(lab):
    a_id = request_action(lab, "lab", SCAN, [(LAB_PC01, "LAB-PC01")], "Threat found yesterday", "Abdulmohsen")
    assert action(lab, a_id)["status"] == "pending"
    assert request_action(lab, "lab", SCAN, [(LAB_PC01, "LAB-PC01")], "again", "Sara") is None  # already open
    with pytest.raises(ActionError, match="A person decides"):
        approve(lab, a_id, "agent")
    approve(lab, a_id, "Abdulmohsen")  # the requester may approve (Decided)
    ksc = FakeTasks()
    task = start_action(lab, ksc, a_id, NOW)
    assert ksc.copies == [(SCAN, f"soc-lens action #{a_id} (soc-lens: Full scan)", [(LAB_PC01, "LAB-PC01")])]
    assert ksc.runs == [task]
    a = action(lab, a_id)
    assert (a["status"], a["ksc_task_id"], a["template_task_id"]) == ("in_progress", task, SCAN)

    settings = load_action_settings(lab)
    ksc.states[task] = [state(0x20, start="2026-11-29T10:00:00")]  # an older scheduled state: not our run yet
    assert not follow_action(lab, ksc, action(lab, a_id), settings, NOW + timedelta(minutes=1))
    assert action(lab, a_id)["results"][LAB_PC01]["state"] == "not started yet"
    ksc.states[task] = [state(0x02, start="2026-11-30T08:00:01")]
    assert not follow_action(lab, ksc, action(lab, a_id), settings, NOW + timedelta(minutes=2))
    assert action(lab, a_id)["results"][LAB_PC01]["state"] == "running"
    ksc.states[task] = [state(0x04, start="2026-11-30T08:00:01", finish="2026-11-30T08:21:25", event=612)]
    assert follow_action(lab, ksc, action(lab, a_id), settings, NOW + timedelta(minutes=22))
    a = action(lab, a_id)
    assert a["status"] == "done" and a["last_event_id"] == 612 and a["results"][LAB_PC01]["state"] == "finished"

    assert not cleanup_action(lab, ksc, a, collector_bookmark=611) and ksc.deleted == []  # event 612 not saved yet
    assert cleanup_action(lab, ksc, a, collector_bookmark=612) and ksc.deleted == [task]
    assert action(lab, a_id)["task_deleted_at"] is not None


@needs_db
def test_device_that_never_runs_times_out_and_the_copy_goes(lab):
    a_id = request_action(lab, "lab", UPDATE, [(LAB_PC01, "LAB-PC01")], "Databases old", "Abdulmohsen")
    approve(lab, a_id, "Abdulmohsen")
    ksc = FakeTasks()
    task = start_action(lab, ksc, a_id, NOW)
    assert ksc.copies[0][0] == UPDATE
    ksc.states[task] = [state(0x01)]  # pending: the laptop is off
    assert follow_action(lab, ksc, action(lab, a_id), load_action_settings(lab), NOW + timedelta(hours=25))
    a = action(lab, a_id)
    assert a["results"][LAB_PC01]["state"] == "did not run (timed out)" and a["last_event_id"] is None
    assert cleanup_action(lab, ksc, a, collector_bookmark=None)  # no run events to wait for


@needs_db
def test_run_without_an_event_number_waits_for_its_final_event(lab):
    """Seen 11/30: a failed run ("Cannot start two tasks at the same time") had no src_event_id."""
    a_id = request_action(lab, "lab", UPDATE, [(LAB_PC01, "LAB-PC01")], "Lab test", "Abdulmohsen")
    approve(lab, a_id, "Abdulmohsen")
    ksc = FakeTasks()
    task = start_action(lab, ksc, a_id, NOW)
    settings = load_action_settings(lab)
    ksc.states[task] = [state(0x10, start="2026-11-30T08:48:30", finish="2026-11-30T08:48:30",
                              text="Cannot start two tasks at the same time")]
    done_at = NOW + timedelta(minutes=49)
    assert follow_action(lab, ksc, action(lab, a_id), settings, done_at)
    a = action(lab, a_id)
    assert a["results"][LAB_PC01]["state"] == "failed" and a["last_event_id"] is None
    assert not cleanup_action(lab, ksc, a, 999, settings, done_at + timedelta(minutes=1))  # its event isn't saved yet
    lab.execute("UPDATE events SET task_name = %s, event_name = 'Failed' WHERE id = (SELECT max(id) FROM events "
                "WHERE event_type = 'KLPRCI_TaskState' AND subject_device_id = %s)",
                (f"soc-lens action #{a_id} (soc-lens: Update databases)", LAB_PC01))
    assert cleanup_action(lab, ksc, a, 999, settings, done_at + timedelta(minutes=2)) and ksc.deleted == [task]


@needs_db
def test_run_without_an_event_number_is_cleaned_up_after_the_wait(lab):
    a_id = request_action(lab, "lab", SCAN, [(LAB_PC01, "LAB-PC01")], "x", "Abdulmohsen")
    approve(lab, a_id, "Abdulmohsen")
    ksc = FakeTasks()
    task = start_action(lab, ksc, a_id, NOW)
    settings = load_action_settings(lab)
    ksc.states[task] = [state(0x10, start="2026-11-30T08:01:00", finish="2026-11-30T08:01:00")]
    follow_action(lab, ksc, action(lab, a_id), settings, NOW + timedelta(minutes=2))
    a = action(lab, a_id)
    assert not cleanup_action(lab, ksc, a, 999, settings, NOW + timedelta(minutes=30))
    assert cleanup_action(lab, ksc, a, 999, settings, NOW + timedelta(minutes=63))  # 60-minute wait is over


@needs_db
def test_start_failures_are_recorded(lab):
    a_id = request_action(lab, "lab", SCAN, [(LAB_PC01, "LAB-PC01")], "x", "Abdulmohsen")
    approve(lab, a_id, "Abdulmohsen")
    save_prefix(lab, "other:", "admin@example.com")  # hidden between approval and start
    with pytest.raises(ActionError, match="not available any more"):
        start_action(lab, FakeTasks(), a_id, NOW)
    a = action(lab, a_id)
    assert a["status"] == "failed" and "could not start" in a["error"]
    save_prefix(lab, "soc-lens:", "admin@example.com")
    b_id = request_action(lab, "lab", SCAN, [(LAB_PC01, "LAB-PC01")], "y", "Abdulmohsen")  # the old one is closed
    approve(lab, b_id, "Abdulmohsen")
    with pytest.raises(RuntimeError):
        start_action(lab, FakeTasks(fail_copy=True), b_id, NOW)
    assert "KSC said no" in action(lab, b_id)["error"]


@needs_db
def test_reject(lab):
    a_id = request_action(lab, "lab", SCAN, [(LAB_PC01, "LAB-PC01")], "x", "agent")
    with pytest.raises(ActionError, match="needs a reason"):
        reject(lab, a_id, "Sara", " ")
    reject(lab, a_id, "Sara", "Scanned yesterday")
    a = action(lab, a_id)
    assert (a["status"], a["decided_by"], a["decision_note"]) == ("rejected", "Sara", "Scanned yesterday")
    with pytest.raises(ActionError, match="is rejected, not pending"):
        approve(lab, a_id, "Sara")


@needs_db
def test_unknown_devices_and_templates(lab):
    assert request_action(lab, "lab", SCAN, [("name:PC-X", "PC-X")], "x", "Sara") is None
    for not_on_offer in ("999", "50", "501"):  # unknown; hidden by the prefix; our own copy
        with pytest.raises(ActionError, match="not available"):
            request_action(lab, "lab", not_on_offer, [(LAB_PC01, "LAB-PC01")], "x", "Sara")


@needs_db
def test_actions_step_starts_follows_and_cleans_up(lab):
    a_id = request_action(lab, "lab", SCAN, [(LAB_PC01, "LAB-PC01")], "x", "Abdulmohsen")
    approve(lab, a_id, "Abdulmohsen")
    lab.commit()
    ksc = FakeTasks()
    s = actions_step(lab, ksc, "lab", None, NOW)
    assert s.started == [a_id] and s.active
    task = action(lab, a_id)["ksc_task_id"]
    ksc.states[task] = [state(0x04, start="2026-11-30T08:00:01", finish="2026-11-30T08:20:00", event=700)]
    s = actions_step(lab, ksc, "lab", 650, NOW + timedelta(minutes=21))
    assert s.finished == [a_id] and s.active
    s = actions_step(lab, ksc, "lab", 650, NOW + timedelta(minutes=22))
    assert s.deleted == [] and s.active  # waiting for the collector to pass event 700
    s = actions_step(lab, ksc, "lab", 701, NOW + timedelta(minutes=23))
    assert s.deleted == [a_id] and not s.active


@needs_db
def test_agent_suggestions_become_pending_requests(lab):
    incident = lab.execute("SELECT id FROM incidents WHERE title LIKE 'EICAR%%' ORDER BY first_seen DESC LIMIT 1").fetchone()[0]
    ctx = context_for_incident(lab, "lab", incident, AgentSettings(), LAB_NOW)
    first = min(ctx.event_ids)
    verdict = {"severity": 3, "summary": "Threat removed; scan to be sure.", "recommended_action": "soc-lens: full scan ",
               "timeline": [{"time": "2026-11-26 14:06:19", "what": "Detected", "event_ids": [first]}]}
    r = run_agent(lab, ScriptedModel([ChatResponse(json.dumps(verdict))]), "lab", ctx, AgentSettings(), LAB_NOW)
    assert r.status == "ok"
    a = lab.execute("SELECT template_task_id, template_name, status, requested_by, agent_run_id, incident_id, device_ids, "
                    "reason FROM actions").fetchone()
    assert a[:7] == (SCAN, "soc-lens: Full scan", "pending", "agent", r.run_id, incident, [LAB_PC01])
    assert a[7] == "Suggested by the agent: Threat removed; scan to be sure."
    assert lab.execute("SELECT recommended_action FROM verdicts WHERE run_id = %s", (r.run_id,)).fetchone()[0] \
        == "soc-lens: Full scan"  # saved with KSC's spelling
    run_agent(lab, ScriptedModel([ChatResponse(json.dumps(verdict))]), "lab", ctx, AgentSettings(), LAB_NOW)
    assert lab.execute("SELECT count(*) FROM actions").fetchone()[0] == 1  # still open: not asked again

    sweep = context_for_device(lab, "lab", "LAB-PC01", AgentSettings(), LAB_NOW, after=0)
    new_event = next(e["id"] for e in sweep.events if not e["incident_ids"])
    answer = {"summary": "x", "findings": [{"severity": 2, "title": "Databases out of date", "summary": "y",
              "timeline": [{"time": "2026-11-24 19:00:01", "what": "z", "event_ids": [new_event]}],
              "recommended_action": "soc-lens: Update databases", "links": []}]}
    r = run_agent(lab, ScriptedModel([ChatResponse(json.dumps(answer))]), "lab", sweep, AgentSettings(), LAB_NOW)
    assert r.status == "ok"
    rows = lab.execute("SELECT template_task_id, reason, finding_id FROM actions ORDER BY id").fetchall()
    finding = lab.execute("SELECT id FROM sweep_findings WHERE run_id = %s", (r.run_id,)).fetchone()[0]
    assert rows[1] == (UPDATE, "Suggested by the agent: Databases out of date", finding)


@needs_db
def test_the_agent_sees_only_ticked_templates(lab):
    from source_kaspersky.agent import incident_prompt

    set_template(lab, "lab", UPDATE, False, "")
    set_template(lab, "lab", SCAN, True, "Malware was found or is suspected on the device")
    shown = agent_templates(lab, "lab")
    assert [t["name"] for t in shown] == ["soc-lens: Full scan"]
    text = incident_prompt(AgentSettings(), shown)
    assert "Available actions:\n- soc-lens: Full scan: Malware was found or is suspected on the device" in text
    assert "Update databases" not in text and "No actions are available." in incident_prompt(AgentSettings())

    incident = lab.execute("SELECT id FROM incidents WHERE title LIKE 'EICAR%%' ORDER BY first_seen DESC LIMIT 1").fetchone()[0]
    ctx = context_for_incident(lab, "lab", incident, AgentSettings(), LAB_NOW)
    first = min(ctx.event_ids)
    bad = {"severity": 2, "summary": "s", "recommended_action": "soc-lens: Update databases",
           "timeline": [{"time": "2026-11-26 14:06:19", "what": "Detected", "event_ids": [first]}]}
    good = {**bad, "recommended_action": "check_with_it"}
    model = ScriptedModel([ChatResponse(json.dumps(bad)), ChatResponse(json.dumps(good))])
    assert run_agent(lab, model, "lab", ctx, AgentSettings(), LAB_NOW).status == "ok"
    repair = model.requests[1]["messages"][-1]["content"]
    assert 'recommended_action "soc-lens: Update databases" is not "none"' in repair  # hidden: sent back
    assert lab.execute("SELECT count(*) FROM actions").fetchone()[0] == 0  # advice only: no request
