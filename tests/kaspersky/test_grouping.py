"""Grouping on the real lab history (fake KSC -> PostgreSQL), plus cases the lab can't produce yet.

Needs TEST_DATABASE_URL (see conftest.py).
"""

import copy
import os
from datetime import datetime, timedelta, timezone

import pytest

from soc_core.alerts import group_new_events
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


def alerts(conn):
    rows = conn.execute(
        "SELECT i.id, rule_id, i.vendor_severity, type_key, title, device_ids, event_count, details, status, "
        "array_agg(e.source_event_id ORDER BY e.source_event_id) "
        "FROM alerts i JOIN alert_events ie ON ie.alert_id = i.id JOIN events e ON e.id = ie.event_id "
        "GROUP BY i.id ORDER BY min(e.source_event_id), rule_id"
    ).fetchall()
    keys = ("id", "rule", "kaspersky", "type", "title", "devices", "count", "details", "status", "events")
    return [dict(zip(keys, r)) for r in rows]


def switch(conn, key, show, send=False):
    conn.execute("UPDATE event_types SET show_alert = %s, send_agent = %s WHERE type_key = %s", (show, send, key))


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
    found = alerts(conn)
    # One alert per device + type (threats: + the file), no time window: the three EICAR chains of the same file
    # on LAB-PC01 are one alert. Kaspersky's highest severity among the events; Info types are off at first.
    assert [(i["rule"], i["kaspersky"], i["events"]) for i in found] == [
        ("event", 4, [1, 2, 3]),                     # KSC: limited functionality mode (licence)
        ("event", 4, [218, 220]),                    # update: databases and modules corrupted
        ("event", 4, [219]),                         # update: not all components were updated
        ("event", 2, [226]),                         # a task completed with a warning
        ("threat", 4, [249, 250, 251, 252, 293, 294, 295, 296, 450, 451, 452, 453]),  # EICAR, 3 times
        ("event", 2, [292]),                         # licence allows components that are not installed
    ]
    assert len(g.alerts_opened) == 6 and g.events_checked == 367
    titles = {tuple(i["events"]): i["title"] for i in found}
    assert titles[(1, 2, 3)] == "Limited functionality mode on KSC-SRV · 3 notices"
    assert titles[(219,)] == "Not all components were updated on LAB-PC01"  # no hint that only repeats the name
    assert titles[(226,)].endswith(": Completed with warning on LAB-PC01")  # the task's name first
    threat = next(i for i in found if i["rule"] == "threat")
    assert threat["title"] == "EICAR-Test-File on LAB-PC01 (removed)" and threat["devices"] == [LAB_PC01]
    assert threat["type"] == "GNRL_EV_VIRUS_FOUND|Malicious object detected"
    assert threat["details"]["objects"][-1] == r"C:\Users\labuser\Desktop\eicar-test.zip//eicar.com"
    # every type is listed with its count and starting switches; nothing is "seen" yet
    types = {k: (sev, show, send, n) for k, sev, show, send, n, seen in conn.execute(
        "SELECT type_key, ksc_severity, show_alert, send_agent, event_count, seen FROM event_types")}
    assert len(types) == 24 and sum(v[3] for v in types.values()) == 367
    assert types["KLPRCI_TaskState|Running"][1:3] == (False, False)       # "Running (25%)" counts as Running
    assert types["KLSRV_HOST_STATUS_CRITICAL|Device status is Critical"][1:3] == (False, False)  # agreed list
    assert types["00000134|A backup copy of the object was created"][1:3] == (True, True)  # joins its chain
    assert types["KLSRV_UPD_BASES_UPDATED|Databases have been updated"][1:3] == (False, False)
    assert g.new_types and conn.execute("SELECT bool_or(seen) FROM event_types").fetchone()[0] is False


def test_switching_a_type_on_makes_its_alerts_from_then_on(conn):
    fake = FakeKsc()
    fake.events = [e for e in fake.events if e["event_db_id"] <= 100]
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    assert not any(i["type"].startswith("KLSRV_HOST_STATUS_CRITICAL") for i in alerts(conn))
    switch(conn, "KLSRV_HOST_STATUS_CRITICAL|Device status is Critical", True)
    collect_once(FakeKsc(), conn, "lab", now=NOW)  # the rest of the history arrives
    group(conn)
    # the earlier status events (9, 84) stay out; there are none later in the lab, so a copy arrives
    assert not any(i["type"].startswith("KLSRV_HOST_STATUS") for i in alerts(conn))
    copy_ = chain_copy(FakeKsc(), {84}, 3000, LAB_PC01, "LAB-PC01", shift=timedelta(hours=1))
    fake.events = copy_
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    status = [i for i in alerts(conn) if i["type"].startswith("KLSRV_HOST_STATUS")]
    assert [(i["events"], i["devices"]) for i in status] == [([3000], [LAB_PC01])]  # the subject, not the reporter
    assert status[0]["title"] == "KSC status Critical on LAB-PC01: Security application is not installed"


def test_grouping_twice_changes_nothing(conn):
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    group(conn)
    before = alerts(conn)
    g = group(conn)
    assert g.events_checked == 0 and g.alerts_opened == [] and g.new_types == []
    assert alerts(conn) == before


def test_threat_title_follows_removal(conn):
    """Real-time chain read in two collector cycles: "NOT removed" at first, "removed" once "deleted"
    arrives; Kaspersky's severity stays 4 (the detection is Critical)."""
    fake = FakeKsc()
    everything = fake.events
    fake.events = [e for e in everything if 290 <= e["event_db_id"] <= 295]
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    first = next(i for i in alerts(conn) if i["rule"] == "threat")
    assert first["events"] == [293, 294, 295] and first["kaspersky"] == 4 and first["title"].endswith("(NOT removed)")
    assert first["details"]["outcome"] == "not removed"
    fake.events = [e for e in everything if e["event_db_id"] == 296]
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    later = next(i for i in alerts(conn) if i["rule"] == "threat")
    assert later["id"] == first["id"] and later["events"] == [293, 294, 295, 296]  # same alert, updated
    assert later["kaspersky"] == 4 and later["title"].endswith("(removed)")


def test_same_file_on_two_devices_is_one_alert_each(conn):
    """threat_spread was dropped on 12/13: each device has its own alert."""
    fake = FakeKsc()
    fake.events += chain_copy(fake, {450, 451, 452, 453}, 1000, "pc2-id", "PC-2", shift=timedelta(hours=2))
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    threats = [i for i in alerts(conn) if i["rule"] == "threat"]
    assert [(i["devices"], i["events"][-4:]) for i in threats] == [
        ([LAB_PC01], [450, 451, 452, 453]), (["pc2-id"], [1000, 1001, 1002, 1003])]


def test_different_file_same_device_same_minute_is_not_merged(conn):
    fake = FakeKsc()
    other = "A" * 64
    fake.events += chain_copy(fake, {450, 451, 452, 453}, 1000, LAB_PC01, "LAB-PC01", sha=other)
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    threats = [i["events"] for i in alerts(conn) if i["rule"] == "threat"]
    assert len(threats) == 2 and [1000, 1001, 1002, 1003] in threats


def test_closed_alert_is_not_reused_and_looks_resolved_is_set_aside(conn):
    fake = FakeKsc()
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    update = next(i for i in alerts(conn) if i["events"] == [218, 220])
    run = conn.execute("INSERT INTO agent_runs (source, source_instance, device_id, trigger, alert_id) "
                       "VALUES ('kaspersky', 'lab', %s, 'alert', %s) RETURNING id", (LAB_PC01, update["id"])).fetchone()[0]
    conn.execute("INSERT INTO resolve_suggestions (run_id, alert_id, device_id, reason, event_ids) "
                 "VALUES (%s, %s, %s, 'fixed', '{}')", (run, update["id"], LAB_PC01))
    conn.execute("UPDATE alerts SET status = 'closed' WHERE rule_id = 'threat'")
    fake.events = (chain_copy(fake, {453}, 2000, LAB_PC01, "LAB-PC01", shift=timedelta(minutes=5))
                   + chain_copy(fake, {220}, 2001, LAB_PC01, "LAB-PC01", shift=timedelta(days=3)))
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    found = alerts(conn)
    assert [i["events"] for i in found if i["rule"] == "threat"][-1] == [2000]  # a new alert, not the closed one
    assert next(i for i in found if i["id"] == update["id"])["events"] == [218, 220, 2001]  # days later: same alert
    assert conn.execute("SELECT status, decided_by FROM resolve_suggestions").fetchone() == (
        "dismissed", "soc-lens: new events")  # the problem came back


def test_ignored_on_one_device(conn):
    fake = FakeKsc()
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    conn.execute("INSERT INTO event_type_ignores (source, source_instance, type_key, device_id, created_by) "
                 "VALUES ('kaspersky', 'lab', '000003fa|Error verifying application databases and modules', %s, 't')",
                 (LAB_PC01,))
    conn.execute("UPDATE alerts SET status = 'closed'")
    fake.events = (chain_copy(fake, {220}, 2000, LAB_PC01, "LAB-PC01", shift=timedelta(hours=1))
                   + chain_copy(fake, {220}, 2001, "pc2-id", "PC-2", shift=timedelta(hours=1)))
    collect_once(fake, conn, "lab", now=NOW)
    g = group(conn)
    assert [(i["devices"], i["events"]) for i in alerts(conn) if i["status"] == "open"] == [(["pc2-id"], [2001])]
    assert g.events_grouped == 1


def test_chain_split_across_pages_is_judged_once_complete(conn):
    """Grouping history later, in small pages: "found" and "deleted" land on different pages."""
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    group_new_events(conn, RULES, "kaspersky", "lab", now=NOW, page=3)
    threats = [(i["kaspersky"], i["details"]["outcome"], len(i["events"])) for i in alerts(conn) if i["rule"] == "threat"]
    assert threats == [(4, "removed", 12)]


def test_backup_without_a_hash_makes_no_alert(conn):
    """Neon, 11/26: backup events saved before the parser read their text had no hash. Alone they are no alert;
    re-parsing from raw and regrouping puts them back in their chain."""
    from soc_core.alerts import reset_grouping
    from source_kaspersky.store import reparse_events

    collect_once(FakeKsc(), conn, "lab", now=NOW)
    conn.execute("UPDATE events SET sha256 = NULL, md5 = NULL, object_name = NULL WHERE event_type = '00000134'")
    group(conn)
    threat = [i["events"] for i in alerts(conn) if i["rule"] == "threat"]
    assert threat == [[249, 250, 252, 293, 294, 296, 450, 451, 452]]  # the backups 251, 295, 453 left out
    assert reparse_events(conn, "lab") == 367
    assert reset_grouping(conn, "kaspersky", "lab") == 6
    group(conn)
    assert [len(i["events"]) for i in alerts(conn) if i["rule"] == "threat"] == [12]


def test_rejudge_keeps_alerts_and_updates_titles(conn):
    from soc_core.alerts import rejudge

    collect_once(FakeKsc(), conn, "lab", now=NOW)
    group(conn)
    conn.execute("UPDATE alerts SET title = 'old title', vendor_severity = NULL")
    before = [i["id"] for i in alerts(conn)]
    assert rejudge(conn, RULES, "kaspersky", "lab", now=NOW) == 6
    after = alerts(conn)
    assert [i["id"] for i in after] == before  # same alerts, same ids
    assert "old title" not in [i["title"] for i in after]
    assert conn.execute("SELECT count(*) FROM alerts WHERE vendor_severity IS NULL").fetchone()[0] == 0


def test_alert_shows_kaspersky_severity_of_its_events(conn):
    """Only the "deleted" event (Kaspersky: Warning = 2) -> the alert shows 2.
    The same event marked Critical -> 4 after rejudging."""
    fake = FakeKsc()
    fake.events = [e for e in fake.events if e["event_db_id"] == 452]
    collect_once(fake, conn, "lab", now=NOW)
    group(conn)
    assert [(i["rule"], i["kaspersky"]) for i in alerts(conn)] == [("threat", 2)]
    conn.execute("UPDATE events SET vendor_severity = 4")
    from soc_core.alerts import rejudge
    rejudge(conn, RULES, "kaspersky", "lab", now=NOW)
    assert alerts(conn)[0]["kaspersky"] == 4


def test_event_types_and_starting_switches():
    t = RULES.event_type({"event_type": "KLPRCI_TaskState", "event_name": "Running (25%)"})
    assert (t.key, t.name) == ("KLPRCI_TaskState|Running", "Running")
    unknown = RULES.event_type({"event_type": "0000abcd", "event_name": "Something new."})
    assert unknown.key == "0000abcd|Something new"
    assert RULES.defaults(unknown, 1) == (False, False) and RULES.defaults(unknown, 2) == (True, True)
    assert RULES.defaults(unknown, None) == (False, False)
    named = lambda n: RULES.defaults(RULES.event_type({"event_type": "x", "event_name": n}), 3)  # noqa: E731
    assert named("KSN servers available") == (False, False) and named("KSN servers unavailable") == (True, True)
    assert named("Task cannot be performed") == (True, False)
    assert named("Keyboard authorized") == (False, False) and named("Keyboard not authorized") == (True, True)
    # production codes (12/13)
    code = lambda c, n, sev: RULES.defaults(RULES.event_type({"event_type": c, "event_name": n}), sev)  # noqa: E731
    assert code("00000803", "Keyboard not authorized", 4) == (True, True)
    assert code("00000802", "Keyboard authorized", 1) == (False, False)
    assert code("KLNAG_EV_DEVICE_REMOVE", "Device has been removed.", 1) == (True, False)
    assert code("KLSRV_HOST_STATUS_WARNING", "Device status is Warning.", 2) == (False, False)


def test_short_titles_keep_one_telling_detail():
    cert = ("Event type: The application established a connection to a website with an untrusted certificate\r\n"
            "Component: Protection\r\nServer address: relay-1.net.anydesk.com\r\nName: AnyDesk.exe\r\nProcess ID: 4748")
    e = {"event_type": "00000039", "event_name": "The application established a connection to a website with an untrusted certificate",
         "description": cert, "subject_device_name": "PC-1"}
    title = KasperskyRules._event_title([e], "PC-1")
    assert title == ("The application established a connection to a website with an untrusted certificate on PC-1 · "
                     "relay-1.net.anydesk.com")
    other = dict(e, description=cert.replace("relay-1", "relay-2").replace("4748", "9999"))
    assert KasperskyRules._event_title([e, other], "PC-1").endswith("on PC-1 · 2 notices")
    same_place = dict(e, description=cert.replace("4748", "1"))  # only the process id differs: still one place
    assert KasperskyRules._event_title([e, same_place], "PC-1").endswith("· relay-1.net.anydesk.com")


def test_the_type_key_in_sql_matches_the_rules(conn):
    """The Events page filters by type in SQL (rules.TYPE_KEY_SQL): it must give the same keys as event_type."""
    from source_kaspersky.rules import TYPE_KEY_SQL

    collect_once(FakeKsc(), conn, "lab", now=NOW)
    conn.execute("UPDATE events SET event_name = 'Running (25%) ' WHERE id = (SELECT min(id) FROM events)")
    conn.execute("UPDATE events SET event_name = NULL WHERE id = (SELECT max(id) FROM events)")
    # with a parameter, as the page runs it ("%%" in the SQL is then one "%")
    rows = conn.execute(f"SELECT event_type, event_name, {TYPE_KEY_SQL.format(a='')} FROM events WHERE %s", (True,)).fetchall()
    assert rows and all(RULES.event_type({"event_type": t, "event_name": n}).key == k for t, n, k in rows)
