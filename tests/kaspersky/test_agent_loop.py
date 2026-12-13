"""The agent on its own (step 4e): the incident queue, retries, the per-cycle cap, and when the collector wakes it.
Sweeps were removed on 12/10 (batch 4). A fake model answers (no Groq). Needs TEST_DATABASE_URL (conftest.py)."""

import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from soc_core.agent_settings import AgentSettings, load_agent_settings, save_agent_settings
from soc_core.incidents import group_new_events
from soc_core.llm import ChatResponse
from source_kaspersky.agent_loop import agent_step, incidents_to_review
from source_kaspersky.collect import AgentTimer
from source_kaspersky.collector import collect_once
from source_kaspersky.fake import FakeKsc
from source_kaspersky.rules import KasperskyRules
from source_kaspersky.schema import utc_now

LAB_NOW = datetime(2026, 11, 26, 13, 0, tzinfo=timezone.utc)
needs_db = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")


class FakeAgent:
    """Answers any incident review with severity 1, or not JSON when broken."""

    name = "fake"

    def __init__(self, broken=False):
        self.broken, self.calls = broken, []

    def chat(self, messages, tools=None):
        assert "This review: one incident" in messages[0]["content"]
        self.calls.append(messages)
        if self.broken:
            return ChatResponse("not json")
        body = {"severity": 1, "summary": "Routine.", "timeline": [], "recommended_action": "none"}
        return ChatResponse(json.dumps(body), prompt_tokens=100, completion_tokens=20)


@pytest.fixture()
def lab(conn):
    collect_once(FakeKsc(), conn, "lab", now=LAB_NOW)
    group_new_events(conn, KasperskyRules(), "kaspersky", "lab", now=LAB_NOW)
    conn.commit()
    return conn


@needs_db
def test_step_reviews_every_open_rule_incident_once(lab):
    model = FakeAgent()
    s = agent_step(lab, model, "lab", utc_now())
    assert s.incident_runs == 6 == len(model.calls) and not s.pending  # notifications: no review
    assert lab.execute("SELECT count(*) FROM incidents WHERE agent_severity = 1").fetchone()[0] == 6
    again = FakeAgent()
    assert agent_step(lab, again, "lab", utc_now()).runs == 0 and not again.calls  # nothing changed: no Groq call
    assert lab.execute("SELECT DISTINCT trigger FROM agent_runs").fetchall() == [("incident",)]


@needs_db
def test_incident_reviewed_again_when_it_grows(lab):
    agent_step(lab, FakeAgent(), "lab", utc_now())
    assert incidents_to_review(lab, "lab") == []
    lab.execute("UPDATE incidents SET event_count = event_count + 1 WHERE id = (SELECT min(id) FROM incidents)")
    lab.commit()
    model = FakeAgent()
    assert agent_step(lab, model, "lab", utc_now()).incident_runs == 1 == len(model.calls)


@needs_db
def test_failed_review_retries_later_then_is_left_for_a_person(lab):
    save_agent_settings(lab, AgentSettings(max_runs_per_cycle=1), "test")
    now = utc_now()
    s = agent_step(lab, FakeAgent(broken=True), "lab", now)
    assert s.failed == 1 and s.pending
    first = lab.execute("SELECT incident_id FROM agent_runs ORDER BY id LIMIT 1").fetchone()[0]
    for minutes in (31, 62):
        agent_step(lab, FakeAgent(broken=True), "lab", now + timedelta(minutes=minutes))
    tries = lab.execute("SELECT count(*) FROM agent_runs WHERE incident_id = %s AND status = 'rejected'", (first,)).fetchone()[0]
    assert tries == 3
    save_agent_settings(lab, AgentSettings(), "test")
    model = FakeAgent()
    agent_step(lab, model, "lab", now + timedelta(minutes=200))
    reviewed = lab.execute("SELECT count(*) FROM agent_runs WHERE incident_id = %s AND status = 'ok'", (first,)).fetchone()[0]
    assert reviewed == 0  # 3 failures in a row: left for a person; the others were reviewed
    assert len(model.calls) == 5


@needs_db
def test_runs_per_cycle_are_capped(lab):
    save_agent_settings(lab, AgentSettings(max_runs_per_cycle=3), "test")
    s = agent_step(lab, FakeAgent(), "lab", utc_now())
    assert s.incident_runs == 3 and s.pending
    assert agent_step(lab, FakeAgent(), "lab", utc_now()).incident_runs == 3


@needs_db
def test_an_old_saved_setting_with_sweep_settings_still_loads(lab):
    from soc_core.app_settings import set_setting
    set_setting(lab, "agent", {"batch_size": 50, "sweep_interval_minutes": 10, "max_runs_per_cycle": 7}, "test")
    assert load_agent_settings(lab).max_runs_per_cycle == 7


def test_agent_timer():
    t = AgentTimer()
    assert t.decide(0, saved_new=False)  # first time: look at incidents left from before a restart
    t.done(0, pending=False)
    assert not t.decide(60, saved_new=False)  # nothing new and nothing waiting: the database is not woken
    assert t.decide(90, saved_new=True)  # new events: review now
    t.done(90, pending=True)  # the cap was reached, or a retry waits
    assert not t.decide(150, saved_new=False)  # not every cycle
    assert t.decide(90 + AgentTimer.PENDING_EVERY, saved_new=False)  # then it looks again
    t.done(300, pending=False)
    assert not t.decide(1000, saved_new=False)
