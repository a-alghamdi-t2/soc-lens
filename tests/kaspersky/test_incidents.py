"""The incident agent (batch 6, 12/13): the alert review also decides "incident or not", the level, and joins
the same threat on another device into the same incident. Scripted model, no Groq call. Needs TEST_DATABASE_URL."""

import copy
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from soc_core.agent_settings import AgentSettings
from soc_core.alerts import group_new_events
from soc_core.incident_settings import IncidentSettings, save_incident_settings
from soc_core.incidents import decide_suggestion, incident_of, set_status
from soc_core.llm import ChatResponse, ScriptedModel
from source_kaspersky.agent import alert_prompt, run_agent
from source_kaspersky.agent_context import context_for_alert
from source_kaspersky.collector import collect_once
from source_kaspersky.fake import FakeKsc
from source_kaspersky.rules import KasperskyRules

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")
NOW = datetime(2026, 11, 26, 13, 0, tzinfo=timezone.utc)
LATER = NOW + timedelta(hours=3)
LAB_PC01 = "1a41bdf4-4735-48a1-b8f4-eca8ec3f6d2c"
SETTINGS = AgentSettings()


@pytest.fixture()
def two_devices(conn):
    """The lab history plus the zip-scan EICAR chain copied to a second device, PC-2."""
    fake = FakeKsc()
    for n, e in enumerate(x for x in FakeKsc().events if x["event_db_id"] in {450, 451, 452, 453}):
        c = copy.deepcopy(e)
        c["event_db_id"], c["hostname"], c["hostdn"] = 1000 + n, "pc2-id", "PC-2"
        for k in ("rise_time", "registration_time"):
            c[k] = (datetime.fromisoformat(c[k]) + timedelta(hours=2)).isoformat()
        fake.events.append(c)
    collect_once(fake, conn, "lab", now=NOW)
    group_new_events(conn, KasperskyRules(), "kaspersky", "lab", now=NOW)
    return conn


def threat(conn, device):
    return conn.execute("SELECT id FROM alerts WHERE rule_id = 'threat' AND %s = ANY(device_ids)", (device,)).fetchone()[0]


def review(conn, alert_id, incident, **extra):
    ctx = context_for_alert(conn, "lab", alert_id, SETTINGS, LATER)
    verdict = {"summary": "EICAR found and deleted.",
               "timeline": [{"time": "2026-11-26 14:06:19", "what": "Detected", "event_ids": [min(ctx.event_ids)]}],
               "recommended_action": "none", "incident": incident, **extra}
    model = ScriptedModel([ChatResponse(json.dumps(verdict))] * 2)
    return run_agent(conn, model, "lab", ctx, SETTINGS, LATER), ctx, model


NEW = {"is_incident": True, "reason": "The same test file keeps coming back.", "level": 2, "join_incident": None,
       "title": "EICAR test file on several devices"}


def test_the_prompt_carries_the_teams_definition_and_levels():
    text = alert_prompt(SETTINGS, [], IncidentSettings(definition="Only ransomware counts.",
                                                        levels=[{"name": f"L{n}", "description": f"d{n}"} for n in range(4)]))
    assert "<definition>\nOnly ransomware counts.\n</definition>" in text and "1 = L0: d0" in text and "4 = L3: d3" in text


def test_agent_opens_an_incident_and_the_other_device_joins_it(two_devices):
    conn = two_devices
    pc1, pc2 = threat(conn, LAB_PC01), threat(conn, "pc2-id")
    r, ctx, _ = review(conn, pc1, NEW)
    assert r.status == "ok" and "The alert under review is not in an incident." in ctx.render()
    inc = incident_of(conn, pc1)[0]
    row = conn.execute("SELECT title, level, level_by, created_by, reason, alert_count, device_names FROM incidents "
                       "WHERE id = %s", (inc,)).fetchone()
    assert row == ("EICAR test file on several devices", 2, "agent", "agent", NEW["reason"], 1, ["LAB-PC01"])
    # PC-2's review sees the open incident with the file's hash, and joins it; the level goes up to 3
    r, ctx, _ = review(conn, pc2, {**NEW, "join_incident": inc, "title": None, "level": 3})
    text = ctx.render()
    assert r.status == "ok" and f"INC-{inc} [2 Medium (set by the agent), open]: EICAR test file on several devices" in text
    assert "sha256: 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" in text
    assert incident_of(conn, pc2) == (inc, "open")
    assert conn.execute("SELECT level, alert_count, device_names FROM incidents WHERE id = %s", (inc,)).fetchone() == (
        3, 2, ["LAB-PC01", "PC-2"])
    assert conn.execute("SELECT incident->>'join_incident' FROM verdicts ORDER BY id DESC LIMIT 1").fetchone()[0] == str(inc)
    # a later review can lower it too (decided 12/13)
    review(conn, pc1, {**NEW, "join_incident": inc, "title": None, "level": 1})
    assert conn.execute("SELECT level FROM incidents WHERE id = %s", (inc,)).fetchone()[0] == 1


def test_not_an_incident_changes_nothing(two_devices):
    r, _, _ = review(two_devices, threat(two_devices, LAB_PC01), {"is_incident": False, "reason": "Removed, nothing more."})
    assert r.status == "ok" and two_devices.execute("SELECT count(*) FROM incidents").fetchone()[0] == 0


def test_bad_incident_answers_are_sent_back(two_devices):
    conn = two_devices
    pc1 = threat(conn, LAB_PC01)
    r, _, model = review(conn, pc1, {**NEW, "join_incident": 999, "title": None})
    assert r.status == "rejected" and "INC-999 doesn't exist" in r.error
    r, _, _ = review(conn, pc1, {**NEW, "level": None})
    assert "incident.level is missing" in r.error
    r, _, _ = review(conn, pc1, {"is_incident": False, "reason": "no", "level": 2})
    assert "must be null" in r.error
    r, _, _ = review(conn, pc1, {**NEW, "title": " "})
    assert "incident.title is missing" in r.error


def test_the_agent_may_change_a_persons_level_and_a_closed_incident_comes_back(two_devices):
    conn = two_devices
    pc1, pc2 = threat(conn, LAB_PC01), threat(conn, "pc2-id")
    review(conn, pc1, NEW)
    inc = incident_of(conn, pc1)[0]
    conn.execute("UPDATE incidents SET level = 1, level_by = 'analyst@example.com' WHERE id = %s", (inc,))
    set_status(conn, inc, True, "analyst@example.com", "test")
    # joining the analyst's closed incident is refused: it isn't this alert's own
    r, _, _ = review(conn, pc2, {**NEW, "join_incident": inc, "title": None, "level": 4})
    assert r.status == "rejected" and f"INC-{inc} is closed" in r.error
    # its own alert's review may: the problem is back, so it reopens; the agent's level replaces the person's
    r, ctx, _ = review(conn, pc1, {**NEW, "join_incident": inc, "title": None, "level": 4})
    assert r.status == "ok" and "[1 Low (set by a person), closed]" in ctx.render()
    assert conn.execute("SELECT status, level, level_by FROM incidents WHERE id = %s", (inc,)).fetchone() == ("open", 4, "agent")


def test_suggest_mode_waits_for_a_person(two_devices):
    conn = two_devices
    save_incident_settings(conn, IncidentSettings(mode="suggest"), "test")
    pc1 = threat(conn, LAB_PC01)
    review(conn, pc1, NEW)
    review(conn, pc1, NEW)  # a newer review replaces the waiting suggestion
    assert conn.execute("SELECT count(*) FROM incidents").fetchone()[0] == 0
    rows = conn.execute("SELECT id, status FROM incident_suggestions ORDER BY id").fetchall()
    assert [s for _, s in rows] == ["dismissed", "pending"]
    inc = decide_suggestion(conn, "kaspersky", "lab", rows[1][0], True, "analyst@example.com")
    assert incident_of(conn, pc1) == (inc, "open")
    assert conn.execute("SELECT created_by, level FROM incidents").fetchone() == ("analyst@example.com", 2)
    with pytest.raises(ValueError):
        decide_suggestion(conn, "kaspersky", "lab", rows[1][0], True, "analyst@example.com")
