"""The agent on its own (step 4e): incident queue, sweep, findings opening incidents, retries.
A fake model answers (no Groq). Needs TEST_DATABASE_URL (conftest.py)."""

import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from soc_core.agent_settings import AgentSettings, save_agent_settings
from soc_core.incidents import group_new_events, rejudge, reset_grouping
from soc_core.llm import ChatResponse
from source_kaspersky.agent_context import DEVICE_KEY_SQL
from source_kaspersky.agent_loop import agent_step, incidents_to_review, open_finding_incidents
from source_kaspersky.collect import AgentTimer
from source_kaspersky.collector import collect_once
from source_kaspersky.fake import FakeKsc
from source_kaspersky.rules import KasperskyRules
from source_kaspersky.schema import utc_now

LAB_NOW = datetime(2026, 11, 26, 13, 0, tzinfo=timezone.utc)
LAB_PC01 = "1a41bdf4-4735-48a1-b8f4-eca8ec3f6d2c"
KSC_SRV = "7202dc19-842b-482c-8c8c-ad52f7f91475"
needs_db = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")


def batch_events(messages) -> list[dict]:
    text = messages[1]["content"].split("<events>\n")[1].split("\n</events>")[0]
    return [json.loads(line) for line in text.splitlines()]


class FakeAgent:
    """Answers any review: incidents with severity 1, sweeps with no findings, unless told otherwise."""

    name = "fake"

    def __init__(self, findings=None, broken=False):
        self.findings, self.broken, self.calls = findings, broken, []

    def chat(self, messages, tools=None):
        incident = "This review: one incident" in messages[0]["content"]
        self.calls.append(("incident" if incident else "sweep", messages))
        if self.broken:
            return ChatResponse("not json")
        if incident:
            body = {"severity": 1, "summary": "Routine.", "timeline": [], "recommended_action": "none"}
        else:
            body = {"summary": "Batch reviewed.", "findings": self.findings(batch_events(messages)) if self.findings else []}
        return ChatResponse(json.dumps(body), prompt_tokens=100, completion_tokens=20)

    def runs(self, kind):
        return sum(1 for k, _ in self.calls if k == kind)


@pytest.fixture()
def lab(conn):
    collect_once(FakeKsc(), conn, "lab", now=LAB_NOW)
    group_new_events(conn, KasperskyRules(), "kaspersky", "lab", now=LAB_NOW)
    conn.commit()
    return conn


def bookmark(conn, device):
    row = conn.execute("SELECT last_event_id FROM device_reviews WHERE device_id = %s", (device,)).fetchone()
    return row[0] if row else None


def set_bookmark(conn, device, event_id):
    conn.execute("UPDATE device_reviews SET last_event_id = %s WHERE device_id = %s", (event_id, device))
    conn.commit()


@needs_db
def test_first_step_reviews_incidents_and_devices_start_from_now(lab):
    model = FakeAgent()
    s = agent_step(lab, model, "lab", utc_now(), sweep=True)
    assert s.incident_runs == 6 and s.sweep_runs == 0 and s.new_devices == 2 and not s.pending  # notifications: no review
    assert (bookmark(lab, LAB_PC01), bookmark(lab, KSC_SRV)) == (365, 367)  # their newest events: start from now
    assert lab.execute("SELECT count(*) FROM incidents WHERE agent_severity = 1").fetchone()[0] == 6
    again = agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=True)
    assert again.runs == 0 and again.new_devices == 0  # nothing changed, nothing new: no Groq call


@needs_db
def test_sweep_reviews_new_events_in_batches_and_moves_the_bookmark(lab):
    agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=True)
    save_agent_settings(lab, AgentSettings(batch_size=10), "test")
    set_bookmark(lab, LAB_PC01, 340)  # pretend LAB-PC01's events after 340 are new
    new = lab.execute("SELECT count(*) FROM events WHERE id > 340 AND subject_device_id = %s", (LAB_PC01,)).fetchone()[0]
    model = FakeAgent()
    s = agent_step(lab, model, "lab", utc_now(), sweep=True)
    assert s.sweep_runs == model.runs("sweep") == -(-new // 10) and s.failed == 0
    assert bookmark(lab, LAB_PC01) == 365 and bookmark(lab, KSC_SRV) == 367  # KSC-SRV was quiet: skipped
    marked = [e for _, m in model.calls for e in batch_events(m) if "in_incident" in e]
    assert marked  # events already in incidents arrive marked


@needs_db
def test_no_sweep_unless_asked(lab):
    agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=True)
    set_bookmark(lab, LAB_PC01, 340)
    s = agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=False)
    assert s.sweep_runs == 0 and bookmark(lab, LAB_PC01) == 340


@needs_db
def test_finding_opens_its_own_incident(lab):
    agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=True)
    ksc = {n: lab.execute("SELECT id FROM events WHERE source_event_id = %s", (n,)).fetchone()[0] for n in (224, 225, 292)}
    set_bookmark(lab, LAB_PC01, ksc[224] - 1)

    def findings(events):
        ids = {e.get("id") for e in events}
        if ksc[224] not in ids:
            return []
        return [{"severity": 2, "title": "Windows Update unreachable (LAB-PC01)", "summary": "Name not resolved.",
                 "timeline": [{"time": "2026-11-24 19:00:01", "what": "x", "event_ids": [ksc[224], ksc[225]]}],
                 "recommended_action": "check_with_it", "links": []},
                {"severity": 1, "title": "Licence note", "summary": "Harmless.",
                 "timeline": [{"time": "2026-11-25 14:17:07", "what": "x", "event_ids": [ksc[292]]}],
                 "recommended_action": "none", "links": []}]

    s = agent_step(lab, FakeAgent(findings), "lab", utc_now(), sweep=True)
    assert len(s.incidents_opened) == 1
    i = lab.execute("SELECT id, rule_id, entry_point, title, vendor_severity, agent_severity, device_ids, event_count "
                    "FROM incidents WHERE id = %s", (s.incidents_opened[0],)).fetchone()
    assert i[1:] == ("agent_finding", "A", "Windows Update unreachable (LAB-PC01)", 2, 2, [LAB_PC01], 2)
    linked = lab.execute("SELECT array_agg(event_id ORDER BY event_id) FROM incident_events WHERE incident_id = %s",
                         (i[0],)).fetchone()[0]
    assert linked == [ksc[224], ksc[225]]
    assert lab.execute("SELECT severity, incident_id FROM sweep_findings ORDER BY seq").fetchall() == [(2, i[0]), (1, None)]
    # the finding is also the incident's review, with no extra model call
    review = lab.execute("SELECT severity, summary, recommended_action, timeline->0->'event_ids' FROM verdicts "
                         "WHERE incident_id = %s", (i[0],)).fetchall()
    assert review == [(2, "Name not resolved.", "check_with_it", [ksc[224], ksc[225]])]
    # the agent's own incidents are not queued for review, and regrouping leaves them alone
    assert i[0] not in incidents_to_review(lab, "lab")
    assert rejudge(lab, KasperskyRules(), "kaspersky", "lab", now=LAB_NOW) == 7
    assert reset_grouping(lab, "kaspersky", "lab") == 7
    assert lab.execute("SELECT count(*) FROM incidents WHERE entry_point = 'A'").fetchone()[0] == 1


@needs_db
def test_findings_sharing_events_become_one_incident(lab):
    """Findings that share events (directly or through another finding) make one incident holding all of them:
    title from the most serious, each saved as a review. A weak finding in a strong group still joins."""
    agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=True)
    ksc = {n: lab.execute("SELECT id FROM events WHERE source_event_id = %s", (n,)).fetchone()[0] for n in (224, 225, 226)}
    set_bookmark(lab, LAB_PC01, ksc[224] - 1)

    def f(sev, title, events):
        return {"severity": sev, "title": title, "summary": title + ".", "recommended_action": "none", "links": [],
                "timeline": [{"time": "2026-11-24 19:00:01", "what": "x", "event_ids": events}]}

    def findings(events):
        if ksc[224] not in {e.get("id") for e in events}:
            return []
        return [f(2, "Name resolution fails", [ksc[225], ksc[226]]), f(3, "Update server unreachable", [ksc[224], ksc[225]]),
                f(1, "Routine retry", [ksc[226]])]

    s = agent_step(lab, FakeAgent(findings), "lab", utc_now(), sweep=True)
    first = lab.execute("SELECT incident_id FROM sweep_findings WHERE title = 'Update server unreachable'").fetchone()[0]
    rows = lab.execute("SELECT title, incident_id, note FROM sweep_findings ORDER BY seq").fetchall()
    assert [(t, i == first, n) for t, i, n in rows[:3]] == [
        ("Name resolution fails", True, None), ("Update server unreachable", True, None), ("Routine retry", True, None)]
    inc = lab.execute("SELECT title, agent_severity, event_count FROM incidents WHERE id = %s", (first,)).fetchone()
    assert inc == ("Update server unreachable", 3, 3)
    reviews = lab.execute("SELECT summary FROM verdicts WHERE incident_id = %s ORDER BY id", (first,)).fetchall()
    assert [r[0] for r in reviews] == ["Name resolution fails.", "Routine retry.", "Update server unreachable."]  # most serious last
    assert s.incidents_opened == [first]


@needs_db
def test_finding_whose_events_are_in_an_older_incident_points_to_it(lab):
    held = lab.execute("SELECT ie.event_id, ie.incident_id FROM incident_events ie JOIN incidents i ON i.id = ie.incident_id "
                       "WHERE i.entry_point IN ('B', 'C') ORDER BY ie.event_id DESC LIMIT 1").fetchone()
    device = lab.execute(f"SELECT {DEVICE_KEY_SQL} FROM events WHERE id = %s", (held[0],)).fetchone()[0]
    run = lab.execute("INSERT INTO agent_runs (source, source_instance, device_id, trigger, status) "
                      "VALUES ('kaspersky', 'lab', %s, 'sweep', 'ok') RETURNING id", (device,)).fetchone()[0]
    lab.execute("INSERT INTO sweep_findings (run_id, device_id, seq, severity, title, summary, timeline, recommended_action) "
                "VALUES (%s, %s, 1, 3, 'Seen again', 's', %s, 'none')",
                (run, device, json.dumps([{"time": "t", "what": "x", "event_ids": [held[0]]}])))
    assert open_finding_incidents(lab, "lab", device, run, AgentSettings()) == []
    assert lab.execute("SELECT incident_id, note FROM sweep_findings WHERE title = 'Seen again'").fetchone() == (
        held[1], f"Opened no incident: its events are already in incident #{held[1]}.")


@needs_db
def test_failed_sweep_keeps_the_bookmark_retries_later_then_leaves_it(lab):
    agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=True)
    set_bookmark(lab, LAB_PC01, 340)
    now = utc_now()
    s = agent_step(lab, FakeAgent(broken=True), "lab", now, sweep=True)
    assert s.failed == 1 and s.pending and bookmark(lab, LAB_PC01) == 340
    waiting = FakeAgent()
    assert agent_step(lab, waiting, "lab", now + timedelta(minutes=5), sweep=True).pending and not waiting.calls
    agent_step(lab, FakeAgent(broken=True), "lab", now + timedelta(minutes=31), sweep=True)
    agent_step(lab, FakeAgent(broken=True), "lab", now + timedelta(minutes=62), sweep=True)
    left = FakeAgent()
    s = agent_step(lab, left, "lab", now + timedelta(minutes=200), sweep=True)
    assert not left.calls and not s.pending and bookmark(lab, LAB_PC01) == 340  # 3 failures: left for a person


@needs_db
def test_incident_reviewed_again_when_it_grows(lab):
    agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=False)
    assert incidents_to_review(lab, "lab") == []
    lab.execute("UPDATE incidents SET event_count = event_count + 1 WHERE id = (SELECT min(id) FROM incidents)")
    lab.commit()
    model = FakeAgent()
    assert agent_step(lab, model, "lab", utc_now(), sweep=False).incident_runs == 1 == model.runs("incident")


@needs_db
def test_sweep_stops_at_grouping_bookmark(lab):
    agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=True)
    set_bookmark(lab, LAB_PC01, 340)
    lab.execute("UPDATE checkpoints SET last_event_id = 350 WHERE stream = 'grouping'")
    lab.commit()
    model = FakeAgent()
    agent_step(lab, model, "lab", utc_now(), sweep=True)
    seen = {e.get("id") for _, m in model.calls for e in batch_events(m)}
    last_before = lab.execute("SELECT max(id) FROM events WHERE id <= 350 AND subject_device_id = %s",
                              (LAB_PC01,)).fetchone()[0]
    assert seen and max(seen) <= 350 and bookmark(lab, LAB_PC01) == last_before


@needs_db
def test_only_ignored_logins_left_moves_the_bookmark_without_a_run(lab):
    agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=True)
    save_agent_settings(lab, AgentSettings(ignored_login_accounts=["KSC-SRV\\Administrator"]), "test")
    set_bookmark(lab, KSC_SRV, 361)  # after 361 KSC-SRV has only our own logins (363, 366, 367)
    model = FakeAgent()
    s = agent_step(lab, model, "lab", utc_now(), sweep=True)
    assert s.sweep_runs == 0 and not model.calls and bookmark(lab, KSC_SRV) == 367


@needs_db
def test_runs_per_cycle_are_capped(lab):
    save_agent_settings(lab, AgentSettings(max_runs_per_cycle=3), "test")
    s = agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=False)
    assert s.incident_runs == 3 and s.pending
    assert agent_step(lab, FakeAgent(), "lab", utc_now(), sweep=False).incident_runs == 3


def test_agent_timer():
    t = AgentTimer(sweep_every=600)
    assert t.decide(0, saved_new=False) == (True, True)  # first time: sweep
    t.done(0, swept=True, pending=False)
    assert t.decide(60, saved_new=False) == (False, False)  # nothing new: the database is not woken
    assert t.decide(120, saved_new=True) == (True, False)  # new events: incidents now, sweep not yet due
    t.done(120, swept=False, pending=False)
    assert t.decide(600, saved_new=False) == (True, True)  # sweep due and events saved since the last one
    t.done(600, swept=True, pending=False)
    assert t.decide(1300, saved_new=False) == (False, False)  # due, but nothing to sweep
    t.done(1300, swept=False, pending=True)
    assert t.decide(1400, saved_new=False) == (True, True)  # a retry is waiting: wake for it
