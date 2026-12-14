"""The Events page (batch 7, 12/13): filters, chart, top lists, one event, CSV."""

import pytest

from soc_core.db import connect

from seed import PC, SRV
from webhelp import NOON, analyst_for

VIRUS = "GNRL_EV_VIRUS_FOUND|Object detected"


@pytest.fixture()
def site(site, db_url):
    """The seed's times are relative to NOON; the page's ranges are relative to now: move the events to now."""
    with connect(db_url) as c:
        c.autocommit = True
        c.execute("UPDATE events SET occurred_at = occurred_at + (now() - %s)", (NOON,))
    return site


def ids_of(r):
    return [i["id"] for i in r.json()["items"]]


def test_filters(site):
    app, admin, seeded = site
    ids = seeded["events"]
    day = admin.get("/api/events").json()  # the last 24 hours by default
    assert day["total"] == 5 and [i["id"] for i in day["items"]] == ids[0:5]  # newest first
    first = day["items"][3]
    assert (first["name"], first["vendor_severity"], first["alert_id"], first["group_name"]) == (
        "Object detected", 4, seeded["threat"], "Managed devices")
    assert day["items"][0]["alert_id"] is None
    assert day["tz"] == "Asia/Riyadh"
    assert admin.get("/api/events?range=7d").json()["total"] == 30
    assert admin.get("/api/events?range=1h").json()["total"] == 1
    assert ids_of(admin.get("/api/events?sev=4")) == ids[3:5]
    assert admin.get("/api/events?sev=1,4").json()["total"] == 5
    assert ids_of(admin.get(f"/api/events?device={SRV}")) == [ids[0], ids[3]]
    assert admin.get("/api/events?group=Managed%20devices").json()["total"] == 5
    assert admin.get("/api/events?group=Other").json()["total"] == 0
    assert ids_of(admin.get("/api/events?type=GNRL_EV_VIRUS_FOUND%7CObject%20detected")) == ids[3:5]
    assert admin.get("/api/events?type=KLPRCI_TaskState%7CTask%20state%20changed&type=" + VIRUS.replace("|", "%7C")
                     ).json()["total"] == 5
    assert ids_of(admin.get("/api/events?in_alert=yes")) == ids[3:5]
    assert admin.get("/api/events?in_alert=no").json()["total"] == 3
    assert ids_of(admin.get("/api/events?q=eicar")) == ids[3:5]
    assert ids_of(admin.get(f"/api/events?q=%23{ids[2]}")) == [ids[2]]
    week = admin.get("/api/events?range=7d&page=2").json()  # 30 events: one page of 50, page 2 shows page 1
    assert (week["pages"], week["page"], week["items"][0]["id"]) == (1, 1, ids[0])


def test_custom_range_is_local_time(site):
    app, admin, seeded = site
    ids = seeded["events"]
    r = admin.get("/api/events?range=custom&start=2000-01-01T00:00&end=2000-01-02T00:00").json()
    assert r["total"] == 0 and r["from"].startswith("2000-01-01T00:00:00+03:00")  # Riyadh
    assert admin.get("/api/events?range=custom&start=nonsense").status_code == 400
    assert admin.get("/api/events?range=custom&start=2000-01-02T00:00&end=2000-01-01T00:00").status_code == 400
    assert admin.get("/api/events?range=forever").status_code == 400


def test_summary(site):
    app, admin, seeded = site
    ids = seeded["events"]
    s = admin.get("/api/events/summary").json()
    assert s["unit"] == "hour" and 24 <= len(s["buckets"]) <= 25 and s["total"] == 5
    assert s["by_severity"] == {"0": 0, "1": 3, "2": 0, "3": 0, "4": 2}
    assert sum(b["1"] + b["4"] for b in s["buckets"]) == 5
    assert [(t["name"], t["count"]) for t in s["top_types"]] == [("Task state changed", 3), ("Object detected", 2)]
    assert [(d["name"], d["count"]) for d in s["top_devices"]] == [("LAB-PC01", 3), ("KSC-SRV", 2)]
    week = admin.get("/api/events/summary?range=7d").json()
    assert week["unit"] == "day" and 7 <= len(week["buckets"]) <= 8 and week["total"] == 30
    assert admin.get(f"/api/events/summary?device={PC}&sev=4").json()["total"] == 1


def test_options_and_one_event(site):
    app, admin, seeded = site
    ids = seeded["events"]
    o = admin.get("/api/events/options").json()
    assert [d["name"] for d in o["devices"]] == ["KSC-SRV", "LAB-PC01"] and o["groups"] == ["Managed devices"]
    assert {t["key"] for t in o["types"]} >= {VIRUS}
    e = admin.get(f"/api/events/{ids[3]}").json()
    assert e["threat_name"] == "EICAR-Test-File" and (e["text"] or e["details"])
    assert [a["id"] for a in e["alerts"]] == [seeded["threat"]] and e["alerts"][0]["incident_id"] is None
    assert "raw" in e
    assert admin.get("/api/events/999999").status_code == 400


def test_csv(site, db_url):
    app, admin, seeded = site
    ids = seeded["events"]
    with connect(db_url) as c:
        c.autocommit = True
        c.execute("UPDATE events SET object_name = '=HYPERLINK(\"x\")' WHERE id = %s", (ids[0],))
    r = admin.get("/api/events/export")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert 'filename="soc-lens-events-' in r.headers["content-disposition"]
    lines = r.text.splitlines()
    assert lines[0].startswith("﻿event_id,time (Asia/Riyadh),device") and len(lines) == 6
    assert "'=HYPERLINK" in lines[1] and ",ALR-" in lines[4]


def test_who_may(site):
    app, admin, seeded = site
    ids = seeded["events"]
    assert analyst_for(app, admin, pages=["alerts"]).get("/api/events").status_code == 403
    assert analyst_for(app, admin, pages=["events"], email="e@example.com").get("/api/events").status_code == 200


def test_ksc_product_codes_show_as_names():
    from soc_web.event_views import product_name
    assert product_name("1093") == "Kaspersky Security Center"
    assert product_name("1103") == "Network Agent"
    assert product_name("Something else") == "Something else" and product_name(None) is None
