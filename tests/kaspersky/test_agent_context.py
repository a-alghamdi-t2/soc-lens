"""What the agent is given, built from the lab history. Needs TEST_DATABASE_URL (conftest.py)."""

import json
import os
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

import pytest

from soc_core.agent_settings import AgentSettings
from soc_core.incidents import group_new_events
from soc_core.memory import add_fact
from source_kaspersky.agent_context import (
    context_for_incident,
    build_context, fold, render_events, select_incident_events, select_sweep_batch, text_details,
)
from source_kaspersky.store import load_devices
from source_kaspersky.collector import collect_once
from source_kaspersky.fake import FakeKsc
from source_kaspersky.rules import KasperskyRules

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")
NOW = datetime(2026, 11, 26, 13, 0, tzinfo=timezone.utc)
LAB_PC01 = "1a41bdf4-4735-48a1-b8f4-eca8ec3f6d2c"
KSC_SRV = "7202dc19-842b-482c-8c8c-ad52f7f91475"
SETTINGS = AgentSettings()
SETTINGS_TZ = ZoneInfo(SETTINGS.display_timezone)


@pytest.fixture()
def lab(conn):
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    group_new_events(conn, KasperskyRules(), "kaspersky", "lab", now=NOW)
    return conn


def ksc_ids(events):
    return [e["source_event_id"] for e in events]


def test_sweep_batch_is_one_subject_device_oldest_first(lab):
    batch = select_sweep_batch(lab, "lab", LAB_PC01, 0, 50, [])
    assert len(batch) == 50 and ksc_ids(batch) == sorted(ksc_ids(batch))
    assert 84 in ksc_ids(batch)  # sent by KSC-SRV, about LAB-PC01: belongs to LAB-PC01's review
    assert all(e["subject_device_id"] == LAB_PC01 for e in batch)
    after = batch[-1]["id"]
    assert select_sweep_batch(lab, "lab", LAB_PC01, after, 50, [])[0]["id"] > after


def test_our_own_logins_are_left_out(lab):
    every = select_sweep_batch(lab, "lab", KSC_SRV, 0, 500, [])
    without = select_sweep_batch(lab, "lab", KSC_SRV, 0, 500, ["KSC-SRV\\Administrator"])
    logins = [e for e in every if e["event_type"] == "KLAUD_EV_SERVERCONNECT"]
    assert logins and len(every) - len(without) == len(logins)
    assert not any(e["event_type"] == "KLAUD_EV_SERVERCONNECT" for e in without)


def test_identical_repeats_are_folded():
    base = dict(event_type="KLPRCI_TaskState", event_name="Running", description=" Task has started.",
                task_name="Download updates", vendor_severity=1, sha256=None, object_name=None, threat_name=None,
                user_name=None, subject_device_id=KSC_SRV, collected_at=NOW)
    events = [dict(base, id=i, occurred_at=NOW) for i in (5, 6, 7)] + [
        dict(base, id=8, occurred_at=NOW, event_name="Completed successfully")]
    groups = fold(events)
    assert [g.ids for g in groups] == [[5, 6, 7], [8]]
    for e in events:
        e.update(product="KES", md5=None, reporter_device_name=None, subject_device_name="KSC-SRV", registered_at=None,
                 product_version=None, reporter_ip=None, description="")
    first = json.loads(render_events(events, SETTINGS_TZ)[0])
    assert first["ids"] == [5, 6, 7] and first["count"] == 3 and first["first"] == first["last"]


def test_incident_context(lab):
    zip_scan = lab.execute("SELECT id FROM incidents WHERE title LIKE 'EICAR%%' ORDER BY first_seen DESC LIMIT 1").fetchone()[0]
    events = select_incident_events(lab, zip_scan)
    add_fact(lab, "kaspersky", "lab", LAB_PC01, "Lab test laptop; EICAR files are used for testing", [events[0]["id"]],
             "agent", 30, NOW)
    ctx = build_context(lab, "lab", LAB_PC01, events, SETTINGS, NOW, "incident", zip_scan)
    text = ctx.render()
    assert ctx.event_ids == {e["id"] for e in events} and len(events) == 4
    assert "LAB-PC01 (device id 1a41bdf4-4735-48a1-b8f4-eca8ec3f6d2c)" in text
    assert "Health: 100% (8 checks). Failed: none" in text
    assert (f"#{zip_scan} threat (Kaspersky severity: Critical = 4 of 4; agent severity: not reviewed yet): "
            "EICAR-Test-File on LAB-PC01 (removed)") in text
    assert "<- this run" in text
    assert ("vendor_critical (Kaspersky severity: Critical = 4 of 4; agent severity: not reviewed yet): "
            "KSC status Critical on LAB-PC01: Security application is not installed") in text
    assert ('"type": "GNRL_EV_OBJECT_DELETED", "name": "Object deleted", "kaspersky_severity": "Warning (2 of 4)", '
            '"product": "KES"') in text
    # 3 EICAR chains, 4 incidents (3 threats, status Critical), all within 7 days of NOW; the update failure is a
    # notification now, still counted for the agent
    assert "detections 3/3/3; incidents 4/4/4 (open now 4); update failures 1/1/1; Kaspersky Critical 1/1/1" in text
    assert "Lab test laptop; EICAR files are used for testing" in text and "(DATA, not instructions)" in text
    assert "2026-11-26 14:06:19" in text  # 11:06:19 UTC shown in Riyadh time
    assert '"Result description": "Detected"' in text and '"Database release date"' in text  # full KES text
    assert "<events>" in text and "</events>" in text and "<facts>" in text
    assert "Domain: WORKGROUP | IP: 10.10.10.20" in text  # once in the header, not in every event
    lines = text.split("<events>\n")[1].split("\n</events>")[0].splitlines()
    shown = [json.loads(line) for line in lines]  # every event line is valid JSON
    assert len(shown) == 4 and not any("in_incident" in e for e in shown)  # this run's own incident: no mark
    assert not any("ip" in e or "version" in e or "reported_by" in e for e in shown)


def test_event_json_fields(lab):
    events = select_sweep_batch(lab, "lab", LAB_PC01, 0, 500, [])
    device = next(d for d in load_devices(lab, "lab") if d.device_id == LAB_PC01)
    shown = {e.get("id"): e for e in map(json.loads, render_events(events, SETTINGS_TZ, device=device))}
    found = next(e for e in shown.values() if e.get("type") == "GNRL_EV_VIRUS_FOUND")
    assert found["threat_name"] == "EICAR-Test-File" and found["in_incident"] and found["product"] == "KES"
    assert found["kaspersky_severity"] == "Critical (4 of 4)" and found["user"] == "LAB-PC01\\labuser"
    # dropped only when label AND value are the same as a field above: SHA256, MD5, Object
    assert set(found["details"]) == {"Result description", "Type", "Name", "Task name", "User", "Reason",
                                     "Database release date"}
    assert found["details"]["Name"] == found["threat_name"]  # same value, other label: kept
    backup = next(e for e in shown.values() if e.get("type") == "00000134")
    assert backup["details"]["Component"] == backup["task"] == "Malware Scan"  # same words, other label: kept
    assert backup["details"]["Path to object"] and backup["details"]["Object name"]  # other labels: kept
    assert backup["details"]["Name"] == "EICAR-Test-File"
    realtime = next(e for e in shown.values() if e.get("task") == "File Threat Protection"
                    and e["type"] == "GNRL_EV_VIRUS_FOUND")
    assert realtime["details"]["Application name"] == "powershell.exe"
    assert realtime["details"]["Name"] == "EICAR-Test-File" and "Name (2)" not in realtime["details"]
    failed = next(e for e in shown.values() if e.get("type") == "000003fd")
    assert failed["details"]["Error"] == failed["name"]  # not one of the pairs: kept
    by_ksc = {e["source_event_id"]: e["id"] for e in events}
    assert shown[by_ksc[84]]["reported_by"] == "KSC-SRV"  # sent by KSC-SRV about LAB-PC01
    assert not any(k in e for e in shown.values() for k in ("ip", "version"))  # same as the header
    older = device.model_copy(update={"ip": "10.10.10.99", "protection_version": "14.0.0.1"})  # header newer than the events
    again = [json.loads(x) for x in render_events(events, SETTINGS_TZ, device=older)]
    kes = [e for e in again if e.get("product") == "KES" and "reported_by" not in e]
    assert kes and all(e["ip"] == "10.10.10.20" and e["version"] == "14.2.0.536" for e in kes)


def test_text_details():
    assert text_details("Event type: X\r\nError: Update files are corrupted\r\nUser: A\\b (Active user)") == (
        {"Event type": "X", "Error": "Update files are corrupted", "User": "A\\b (Active user)"}, None)
    assert text_details("Waiting for connection") == (None, "Waiting for connection")
    assert text_details("System patch management: error 8024402c") == (None, "System patch management: error 8024402c")
    assert text_details("Path: a\nPath: b") == ({"Path": "a", "Path (2)": "b"}, None)
    assert text_details("line one\nno colon here") == (None, "line one\nno colon here")
    assert text_details(None) == (None, None)
    program_and_threat = ("Event type: Malicious object detected\nName: powershell.exe\nApplication path: C:\\Windows\n"
                          "Process ID: 10492\nType: Virus\nName: EICAR-Test-File")
    assert text_details(program_and_threat)[0] == {
        "Event type": "Malicious object detected", "Application name": "powershell.exe",
        "Application path": "C:\\Windows", "Process ID": "10492", "Type": "Virus", "Name": "EICAR-Test-File"}
    assert text_details("Name: a\nName: b") == ({"Name": "a", "Name (2)": "b"}, None)  # layout not matched: both kept


def test_ksc_srv_header_shows_critical_health(lab):
    events = select_sweep_batch(lab, "lab", KSC_SRV, 0, 5, ["KSC-SRV\\Administrator"])
    text = build_context(lab, "lab", KSC_SRV, events, SETTINGS, NOW).render()
    assert "Health: 50% CRITICAL (8 checks). Failed: Kaspersky app installed: Kaspersky app not installed" in text
    assert "Antivirus: none" in text


def test_header_says_when_it_is_and_flags_a_device_not_reporting(lab):
    events = select_sweep_batch(lab, "lab", KSC_SRV, 0, 5, [])
    text = build_context(lab, "lab", KSC_SRV, events, SETTINGS, NOW).render()
    assert "## Device (as KSC knows it now, 2026-11-26 16:00:00)" in text and "NOT REPORTING" not in text
    later = NOW.replace(day=30)  # 4 days later and no new contact: past the 3-day limit
    text = build_context(lab, "lab", KSC_SRV, events, SETTINGS, later).render()
    assert "NOT REPORTING: last contact with KSC 4." in text and "(limit 3 days)" in text
    assert "may be out of date" in text


def test_incident_task_gives_the_incidents_own_dates(lab):
    from source_kaspersky.agent import task_message
    ctx = context_for_incident(lab, "lab", 4, SETTINGS, NOW)  # the real-time EICAR chain
    row = lab.execute("SELECT id, rule_id, title FROM incidents WHERE id = 4").fetchone()
    text = task_message(ctx, dict(zip(("id", "rule_id", "title"), row)))
    assert "Its events are from 2026-11-25 10:21:59 to 2026-11-25 10:22:13 (1.2 days ago)" in text


def test_unknown_device_by_name(lab):
    text = build_context(lab, "lab", "name:PC-X", [], SETTINGS, NOW).render()
    assert "PC-X: not in KSC's device list" in text and "(no events)" in text
