"""The agent's tools on the lab history. Needs TEST_DATABASE_URL (conftest.py)."""

import json
import os
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from soc_core.incidents import group_new_events
from source_kaspersky.agent_context import select_sweep_batch
from source_kaspersky.agent_tools import TOOLS, ToolEnv, run_tool, tool_schemas
from source_kaspersky.collector import collect_once
from source_kaspersky.fake import FakeKsc
from source_kaspersky.rules import KasperskyRules

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")
NOW = datetime(2026, 11, 26, 13, 0, tzinfo=timezone.utc)
LAB_PC01 = "1a41bdf4-4735-48a1-b8f4-eca8ec3f6d2c"
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


@pytest.fixture()
def env(conn):
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    group_new_events(conn, KasperskyRules(), "kaspersky", "lab", now=NOW)
    return ToolEnv(conn, "lab", ZoneInfo("Asia/Riyadh"), NOW)


def call(env, name, **args):
    text, ok = run_tool(env, name, args)
    assert ok, text
    return text


def test_schemas_are_what_the_model_gets():
    names = [s["function"]["name"] for s in tool_schemas()]
    assert names == ["get_events", "get_event_raw", "get_device", "get_incidents", "find_related", "get_fleet_stats"]
    ev = next(s for s in tool_schemas() if s["function"]["name"] == "get_events")["function"]["parameters"]
    assert ev["required"] == ["device"] and set(ev["properties"]) == {"device", "start", "end", "event_type", "page"}


def test_get_events_time_range_pages_and_incident_mark(env):
    text = call(env, "get_events", device="LAB-PC01", start="2026-11-25", end="2026-11-25 23:59")
    assert text.startswith("Events for LAB-PC01: ") and "page 1 of 1" in text
    eid = env.conn.execute("SELECT id FROM events WHERE source_event_id = 249").fetchone()[0]
    assert f'{{"id": {eid}, ' in text and '"in_incident": [' in text  # EICAR chain events are in incidents
    lines = text.split("<events>\n")[1].split("\n</events>")[0].splitlines()
    assert all(json.loads(line) for line in lines)
    assert "2026-11-25 10:21:59" in text  # Riyadh time
    everything = call(env, "get_events", device="LAB-PC01")
    assert "page 1 of 2 (50 per page)" in everything
    assert "page 2 of 2" in call(env, "get_events", device="LAB-PC01", page=2)
    only = call(env, "get_events", device="lab-pc01", event_type="GNRL_EV_VIRUS_FOUND")  # name: any case
    assert "3 found" in only


def test_get_event_raw(env):
    eid = env.conn.execute("SELECT id FROM events WHERE source_event_id = 249").fetchone()[0]
    text = call(env, "get_event_raw", event_id=eid)
    assert "KSC #249" in text and '"GNRL_EA_PARAM_9"' in text and "<raw>" in text


def test_get_device_lists_every_check(env):
    text = call(env, "get_device", device="KSC-SRV")
    assert "Health: 50% CRITICAL" in text
    assert "FAIL  Kaspersky app installed (12.5%, critical): Kaspersky app not installed" in text
    assert "pass  In a managed group (12.5%): In group Managed devices" in text


def test_get_incidents(env):
    text = call(env, "get_incidents", device="LAB-PC01")
    assert "Incidents for LAB-PC01 (any): 4" in text  # the update failure is a notification now
    assert ("open (Kaspersky severity: Critical = 4 of 4; agent severity: not reviewed yet): "
            "EICAR-Test-File on LAB-PC01") in text and "Update failed" not in text
    assert "Incidents for LAB-PC01 (any, since 2026-11-26): 1" in call(env, "get_incidents", device=LAB_PC01,
                                                                       since="2026-11-26")


def test_find_related(env):
    by_hash = call(env, "find_related", value=EICAR.upper())
    assert "seen on 1 device(s)" in by_hash and "LAB-PC01: 12 events" in by_hash
    assert "eicar-test.zip//eicar.com" in by_hash
    assert "seen on 1 device(s)" in call(env, "find_related", value="EICAR-Test-File")
    assert "not seen on any device" in call(env, "find_related", value="Trojan.Win32.Nothing")


def test_fleet_stats(env):
    text = call(env, "get_fleet_stats", event_type="GNRL_EV_VIRUS_FOUND")
    assert "across 2 devices" in text and "last 7 days: 3 events on 1 device(s)" in text
    assert "Devices with it in the last 30 days: 1, page 1 of 1 (50 per page), most first:" in text
    assert "  LAB-PC01: 3 events, last 2026-11-26 14:06:19" in text
    logins = call(env, "get_fleet_stats", event_type="KLAUD_EV_SERVERCONNECT")
    assert "  KSC-SRV: 24 events, last 2026-11-26 14:54:50" in logins
    assert "No page 2." in call(env, "get_fleet_stats", event_type="GNRL_EV_VIRUS_FOUND", page=2)
    assert "  none" in call(env, "get_fleet_stats", event_type="NOTHING_LIKE_THIS")


def test_errors_come_back_as_text(env):
    text, ok = run_tool(env, "get_device", {"device": "PC-NOPE"})
    assert not ok and "No device 'PC-NOPE'. Known devices: KSC-SRV, LAB-PC01" in text
    text, ok = run_tool(env, "get_events", {"device": "LAB-PC01", "page": 0})
    assert not ok and "wrong arguments for get_events: page" in text
    text, ok = run_tool(env, "get_events", '{"device": "LAB-PC01", "colour": "red"}')
    assert not ok and "colour" in text
    text, ok = run_tool(env, "delete_device", {})
    assert not ok and "there is no tool 'delete_device'" in text
    text, ok = run_tool(env, "get_events", {"device": "LAB-PC01", "start": "yesterday"})
    assert not ok and "Can't read the time 'yesterday'" in text


def test_sweep_batch_marks_events_already_in_incidents(env):
    batch = select_sweep_batch(env.conn, "lab", LAB_PC01, 0, 500, [])
    marked = {e["source_event_id"]: e["incident_ids"] for e in batch if e["incident_ids"]}
    # the failed update (218-220) is in a notification, not an incident: free for the sweep
    assert {84, 249, 250, 251, 252, 293, 294, 295, 296, 450, 451, 452, 453} == set(marked)


def test_tools_are_read_only(env):
    before = env.conn.execute("SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM incidents)").fetchone()
    valid = {"get_events": {"device": "LAB-PC01"}, "get_event_raw": {"event_id": 1}, "get_device": {"device": "LAB-PC01"},
             "get_incidents": {"device": "LAB-PC01"}, "find_related": {"value": EICAR},
             "get_fleet_stats": {"event_type": "GNRL_EV_VIRUS_FOUND"}}
    assert set(valid) == set(TOOLS)
    for name, args in valid.items():
        assert run_tool(env, name, args)[1], name  # each one really ran
    assert env.conn.execute("SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM incidents)").fetchone() == before
    assert json.dumps(tool_schemas())  # serialisable as sent to the model
