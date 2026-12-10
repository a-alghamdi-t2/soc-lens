"""Grouping on the real lab history (fake KSC -> PostgreSQL), plus cases the lab can't produce yet.

Needs TEST_DATABASE_URL (see conftest.py).
"""

import copy
import os
from datetime import datetime, timedelta, timezone

import pytest

from soc_core.incidents import group_new_events
from source_kaspersky.collector import collect_once
from source_kaspersky.fake import FakeKsc
from source_kaspersky.rules import KasperskyRules

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")
NOW = datetime(2026, 11, 26, 13, 0, tzinfo=timezone.utc)
LAB_PC01 = "1a41bdf4-4735-48a1-b8f4-eca8ec3f6d2c"
KSC_SRV = "7202dc19-842b-482c-8c8c-ad52f7f91475"
RULES = KasperskyRules()


def group(conn, now=NOW):
    return group_new_events(conn, RULES, "kaspersky", "lab", now=now)


def incidents(conn):
    rows = conn.execute(
        "SELECT i.id, rule_id, i.vendor_severity, entry_point, title, device_ids, event_count, details, "
        "array_agg(e.source_event_id ORDER BY e.source_event_id) "
        "FROM incidents i JOIN incident_events ie ON ie.incident_id = i.id JOIN events e ON e.id = ie.event_id "
        "GROUP BY i.id ORDER BY min(e.source_event_id), rule_id"
    ).fetchall()
    keys = ("id", "rule", "kaspersky", "entry", "title", "devices", "count", "details", "events")
    return [dict(zip(keys, r)) for r in rows]


def notifications(conn):
    rows = conn.execute(
        "SELECT n.id, rule_id, n.vendor_severity, title, device_ids, event_count, details, status, "
        "array_agg(e.source_event_id ORDER BY e.source_event_id) "
        "FROM rule_notifications n JOIN notification_events ne ON ne.notification_id = n.id JOIN events e ON e.id = ne.event_id "
        "GROUP BY n.id ORDER BY min(e.source_event_id)"
    ).fetchall()
    keys = ("id", "rule", "kaspersky", "title", "devices", "count", "details", "status", "events")
    return [dict(zip(keys, r)) for r in rows]


def chain_copy(fake, ids, new_first_id, hostname, hostdn, sha=None, shift=timedelta(0)):
    """Copies of real lab events, as if they came from another device (or with another hash)."""
    out = []
    for n, e in enumerate(e for e in fake.events if e["event_db_id"] in ids):
        c = copy.deepcopy(e)
        c["event_db_id"] = new_first_id + n
        c["hostname"], c["hostdn"] = hostname, hostdn
        if sha:
            c["GNRL_EA_PARAM_1"] = sha
            c["GNRL_EA_DESCRIPTION"] = c["GNRL_EA_DESCRIPTION"].replace(
                "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F", sha)
        for k in ("rise_time", "registration_time"):
            c[k] = (datetime.fromisoformat(c[k]) + shift).isoformat()
        out.append(c)
    return out


def test_lab_history(conn):
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    g = group(conn)
    found = incidents(conn)
    summary = [(i["rule"], i["kaspersky"], i["entry"], i["events"]) for i in found]
    # No severity of our own: Kaspersky's highest among the events. Every lab incident has a Critical event.
    assert summary == [
        ("vendor_critical", 4, "C", [1, 2, 3]),      # KSC: limited functionality mode (licence), 3 at once
        ("vendor_critical", 4, "C", [9]),            # KSC-SRV status Critical: no security application
        ("vendor_critical", 4, "C", [84]),           # LAB-PC01 status Critical (sent by KSC-SRV)
        ("threat", 4, "C", [249, 250, 251, 252]),    # EICAR, manual scan
        ("threat", 4, "C", [293, 294, 295, 296]),    # EICAR, real-time
        ("threat", 4, "C", [450, 451, 452, 453]),    # EICAR in a zip, scan copy (task 110)
    ]
    assert len(g.incidents_opened) == 6
    # our own rule makes a notification, not an incident (decided 12/03)
    notes = notifications(conn)
    assert [(n["rule"], n["kaspersky"], n["status"], n["events"]) for n in notes] == [("update_failed", 4, "new", [218, 219, 220])]
    assert g.notifications_opened == [notes[0]["id"]]
    assert notes[0]["title"] == "Update failed on LAB-PC01: Update files are corrupted; Not all components were updated"
    assert notes[0]["details"]["errors"] == ["Update files are corrupted", "Not all components were updated"]
    by_events = {tuple(i["events"]): i for i in found}
    assert by_events[(84,)]["devices"] == [LAB_PC01]  # the subject, not the reporter
    assert by_events[(9,)]["devices"] == [KSC_SRV]
    titles = {tuple(i["events"]): i["title"] for i in found}
    assert titles[(1, 2, 3)] == "Limited functionality mode on KSC-SRV · 3 notices"
    assert titles[(9,)] == "KSC status Critical on KSC-SRV: Security application is not installed"
    assert titles[(84,)] == "KSC status Critical on LAB-PC01: Security application is not installed"
    vendor = dict(conn.execute("SELECT rule_id || ':' || id, vendor_severity FROM incidents").fetchall())
    assert set(vendor.values()) == {4}  # every lab incident came from events Kaspersky marks Critical
    zip_scan = by_events[(450, 451, 452, 453)]
    assert zip_scan["title"] == "EICAR-Test-File on LAB-PC01 (removed)"
    assert zip_scan["details"]["outcome"] == "removed"
    assert zip_scan["details"]["objects"] == [r"C:\Users\labuser\Desktop\eicar-test.zip//eicar.com"]
    assert zip_scan["details"]["found_by"] == ["soc-lens test scan 2026-11-26 13:49"]
    assert "recheck" not in zip_scan["details"]


def test_grouping_twice_changes_nothing(conn):
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    group(conn)
    before = incidents(conn)
    g = group(conn)
    assert g.events_checked == 0 and g.incidents_opened == [] and g.notifications_opened == []
    assert incidents(conn) == before and len(notifications(conn)) == 1


def test_threat_title_follows_removal(conn):
    """Real-time chain read in two collector cycles: "NOT removed" at first, "removed" once "deleted"
    arrives; Kaspersky's severity stays 4 (the detection is Critical)."""
    fake = FakeKsc()
    everything = fake.events
    fake.events = [e for e in everything if e["event_db_id"] <= 295]  # first cycle: KSC has up to 295
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    first = next(i for i in incidents(conn) if i["events"] == [293, 294, 295])
    assert first["kaspersky"] == 4 and first["title"].endswith("(NOT removed)")
    assert first["details"]["outcome"] == "not removed"
    fake.events = everything  # next cycle: 296 "deleted" and the rest arrive
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    later = next(i for i in incidents(conn) if i["events"] == [293, 294, 295, 296])
    assert later["id"] == first["id"]  # same incident, updated
    assert later["kaspersky"] == 4 and later["title"].endswith("(removed)")


def test_same_file_on_two_devices_opens_a_spread_incident(conn):
    fake = FakeKsc()
    fake.events += chain_copy(fake, {450, 451, 452, 453}, 1000, "pc2-id", "PC-2", shift=timedelta(hours=2))
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    found = incidents(conn)
    spread = [i for i in found if i["rule"] == "threat_spread"]
    assert len(spread) == 1
    assert spread[0]["kaspersky"] == 4 and sorted(spread[0]["devices"]) == sorted([LAB_PC01, "pc2-id"])
    assert spread[0]["events"] == [450, 451, 452, 453, 1000, 1001, 1002, 1003]
    assert spread[0]["title"] == "Same file on 2 devices: EICAR-Test-File"
    # The device incidents stay separate: linked, never merged.
    assert [i["events"] for i in found if i["rule"] == "threat"][-2:] == [[450, 451, 452, 453], [1000, 1001, 1002, 1003]]
    # The earlier EICAR chains on LAB-PC01 (11/25) are more than 24 h before PC-2's: not in the spread.


def test_different_file_same_device_same_minute_is_not_merged(conn):
    fake = FakeKsc()
    other = "A" * 64
    fake.events += chain_copy(fake, {450, 451, 452, 453}, 1000, LAB_PC01, "LAB-PC01", sha=other)
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    threats = [i["events"] for i in incidents(conn) if i["rule"] == "threat"]
    assert [450, 451, 452, 453] in threats and [1000, 1001, 1002, 1003] in threats


def test_closed_incident_is_not_reused(conn):
    fake = FakeKsc()
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    conn.execute("UPDATE incidents SET status = 'closed' WHERE rule_id = 'threat'")
    fake.events = chain_copy(fake, {453}, 2000, LAB_PC01, "LAB-PC01", shift=timedelta(minutes=5))
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    threats = [i["events"] for i in incidents(conn) if i["rule"] == "threat"]
    assert threats[-1] == [2000]  # a new incident, not the closed one


def test_repeats_join_a_new_notification_never_a_handled_one(conn):
    fake = FakeKsc()
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    fake.events = chain_copy(fake, {220}, 2000, LAB_PC01, "LAB-PC01", shift=timedelta(minutes=5))
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    assert [n["events"] for n in notifications(conn)] == [[218, 219, 220, 2000]]  # grouped, as incidents were
    conn.execute("UPDATE rule_notifications SET status = 'handled'")
    fake.events = chain_copy(FakeKsc(), {220}, 2001, LAB_PC01, "LAB-PC01", shift=timedelta(minutes=10))
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    assert [(n["status"], n["events"]) for n in notifications(conn)] == [
        ("handled", [218, 219, 220, 2000]), ("new", [2001])]
    assert not any(i["rule"] == "update_failed" for i in incidents(conn))


def test_chain_split_across_pages_is_judged_once_complete(conn):
    """Grouping history later, in small pages: "found" and "deleted" land on different pages."""
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    group_new_events(conn, RULES, "kaspersky", "lab", now=NOW, page=3)
    threats = [(i["kaspersky"], i["details"]["outcome"]) for i in incidents(conn) if i["rule"] == "threat"]
    assert threats == [(4, "removed")] * 3


def test_old_rows_fixed_by_reparse_and_regroup(conn):
    """Neon, 11/26: backup events saved before the parser read their text had no hash and became
    separate critical incidents. Re-parsing from raw and regrouping fixes them."""
    from soc_core.incidents import reset_grouping
    from source_kaspersky.store import reparse_events

    collect_once(FakeKsc(), conn, "lab", now=NOW)
    conn.execute("UPDATE events SET sha256 = NULL, md5 = NULL, object_name = NULL WHERE event_type = '00000134'")
    group(conn)
    threats = [(i["events"], i["kaspersky"]) for i in incidents(conn) if i["rule"] == "threat"]
    assert ([249, 250, 252], 4) in threats  # the lone backup no longer opens an incident of its own
    assert not any(e in ([251], [295], [453]) for e, _ in threats)
    assert reparse_events(conn, "lab") == 367
    assert reset_grouping(conn, "kaspersky", "lab") == 7
    group(conn)
    threats = [(i["events"], i["kaspersky"]) for i in incidents(conn) if i["rule"] == "threat"]
    assert threats == [([249, 250, 251, 252], 4), ([293, 294, 295, 296], 4), ([450, 451, 452, 453], 4)]


def test_rejudge_keeps_incidents_and_updates_titles(conn):
    from soc_core.incidents import rejudge

    collect_once(FakeKsc(), conn, "lab", now=NOW)
    group(conn)
    conn.execute("UPDATE incidents SET title = 'old title', vendor_severity = NULL")
    before = [i["id"] for i in incidents(conn)]
    assert rejudge(conn, RULES, "kaspersky", "lab", now=NOW) == 7
    after = incidents(conn)
    assert [i["id"] for i in after] == before  # same incidents, same ids
    assert "old title" not in [i["title"] for i in after]
    assert conn.execute("SELECT count(*) FROM incidents WHERE vendor_severity IS NULL").fetchone()[0] == 0


def test_incident_shows_kaspersky_severity_of_its_events(conn):
    """Only the "deleted" event (Kaspersky: Warning = 2) -> the incident shows 2; no agent severity yet.
    The same event marked Critical -> 4 after rejudging."""
    fake = FakeKsc()
    fake.events = [e for e in fake.events if e["event_db_id"] == 452]
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    assert [(i["rule"], i["kaspersky"]) for i in incidents(conn)] == [("threat", 2)]
    assert conn.execute("SELECT agent_severity FROM incidents").fetchone() == (None,)
    conn.execute("UPDATE events SET vendor_severity = 4")
    from soc_core.incidents import rejudge
    rejudge(conn, RULES, "kaspersky", "lab", now=NOW)
    assert incidents(conn)[0]["kaspersky"] == 4


def test_short_titles_keep_one_telling_detail():
    from source_kaspersky.rules import KasperskyRules
    cert = ("Event type: The application established a connection to a website with an untrusted certificate\r\n"
            "Component: Protection\r\nServer address: relay-1.net.anydesk.com\r\nName: AnyDesk.exe\r\nProcess ID: 4748")
    e = {"event_type": "00000039", "event_name": "The application established a connection to a website with an untrusted certificate",
         "description": cert, "subject_device_name": "PC-1"}
    title = KasperskyRules._critical_title([e], "PC-1")
    assert title == ("The application established a connection to a website with an untrusted certificate on PC-1 · "
                     "relay-1.net.anydesk.com")
    other = dict(e, description=cert.replace("relay-1", "relay-2").replace("4748", "9999"))
    assert KasperskyRules._critical_title([e, other], "PC-1").endswith("on PC-1 · 2 notices")
    same_place = dict(e, description=cert.replace("4748", "1"))  # only the process id differs: still one place
    assert KasperskyRules._critical_title([e, same_place], "PC-1").endswith("· relay-1.net.anydesk.com")
