"""The Incidents page, "Move to incident" and incident emails (batch 6, 12/13)."""

from datetime import datetime, timedelta, timezone

from soc_core.db import connect
from soc_web import notify as N
from soc_web.users import bootstrap_admin

from seed import INSTANCE, SRV
from test_notify import WEB, Outbox
from webhelp import ADMIN, ADMIN_NAME, ADMIN_PASSWORD, analyst_for


def test_move_alerts_into_incidents_and_manage_them(site, db_url):
    app, admin, ids = site
    r = admin.post(f"/api/alerts/{ids['threat']}/incident", json={"title": "EICAR on the lab PC", "level": 3,
                                                                   "reason": "Test file again"})
    assert r.status_code == 200
    inc = r.json()
    assert (inc["title"], inc["level"], inc["level_by"], inc["created_by"], inc["alert_count"]) == (
        "EICAR on the lab PC", 3, ADMIN_NAME, ADMIN_NAME, 1)
    assert [a["id"] for a in inc["alerts"]] == [ids["threat"]] and inc["alerts"][0]["added_reason"] == "Test file again"
    # the other PC's closed alert joins it: devices and count follow
    inc = admin.post(f"/api/alerts/{ids['closed']}/incident", json={"incident_id": inc["id"]}).json()
    assert inc["alert_count"] == 2 and sorted(inc["device_names"]) == ["KSC-SRV", "LAB-PC01"]
    # the alert pages show it
    a = admin.get(f"/api/alerts/{ids['threat']}").json()
    assert a["incident_id"] == inc["id"] and a["incident"]["current"]["id"] == inc["id"]
    assert [c["id"] for c in a["incident"]["choices"]] == [inc["id"]]
    listed = admin.get("/api/incidents").json()
    assert [i["id"] for i in listed["items"]] == [inc["id"]] and listed["by_level"]["3"] == 1
    assert [lv["name"] for lv in listed["levels"]] == ["Low", "Medium", "High", "Critical"]
    assert admin.get(f"/api/incidents?q=INC-{inc['id']}").json()["total"] == 1
    assert admin.get(f"/api/incidents?device={SRV}").json()["total"] == 1
    assert admin.get("/api/incidents?status=open&level=&device=&q=&page=1").json()["total"] == 1  # as the page asks
    assert admin.get("/api/incidents?level=1").json()["total"] == 0
    assert admin.get("/api/counts").json()["incidents_open"] == 1
    # level and title by a person; take an alert out
    one = admin.patch(f"/api/incidents/{inc['id']}", json={"level": 4, "title": "EICAR in the lab"}).json()
    assert (one["level"], one["level_by"], one["title"]) == (4, ADMIN_NAME, "EICAR in the lab")
    one = admin.post(f"/api/incidents/{inc['id']}/remove/{ids['closed']}").json()
    assert one["alert_count"] == 1
    # close with its open alerts, then reopen
    one = admin.post(f"/api/incidents/{inc['id']}/close", json={"note": "Lab test", "close_alerts": True}).json()
    assert one["status"] == "closed" and one["alerts"][0]["status"] == "closed"
    assert admin.post(f"/api/incidents/{inc['id']}/close", json={}).status_code == 400
    assert admin.post(f"/api/incidents/{inc['id']}/reopen").json()["status"] == "open"
    # a closed incident can't be picked; the change log has it all
    assert admin.post(f"/api/incidents/{inc['id']}/close", json={}).status_code == 200
    assert admin.post(f"/api/alerts/{ids['rule']}/incident", json={"incident_id": inc["id"]}).status_code == 400
    log = admin.get("/api/changelog?kind=incidents").json()["items"]
    assert len(log) == 6 and log[-1]["new_value"]["opened"] == "EICAR on the lab PC"


def test_new_incident_needs_a_title_and_level(site):
    app, admin, ids = site
    assert admin.post(f"/api/alerts/{ids['rule']}/incident", json={"level": 2}).status_code == 400
    assert admin.post(f"/api/alerts/{ids['rule']}/incident", json={"title": "x", "level": 9}).status_code == 422
    assert admin.post(f"/api/alerts/{ids['rule']}/incident", json={"title": "x"}).status_code == 400


def test_who_may(site):
    app, admin, ids = site
    viewer = analyst_for(app, admin, pages=["alerts", "incidents"])
    assert viewer.get("/api/incidents").status_code == 200
    assert viewer.post(f"/api/alerts/{ids['rule']}/incident", json={"title": "x", "level": 2}).status_code == 403
    manager = analyst_for(app, admin, pages=["alerts", "incidents"], abilities=["manage_incidents"], email="m@example.com")
    inc = manager.post(f"/api/alerts/{ids['rule']}/incident", json={"title": "Updates fail", "level": 2}).json()
    assert manager.post(f"/api/incidents/{inc['id']}/close", json={"close_alerts": True}).status_code == 403  # needs Close alerts
    other = analyst_for(app, admin, pages=["alerts"], email="o@example.com")
    assert other.get("/api/incidents").status_code == 403 and other.get("/api/counts").json()["incidents_open"] is None


def test_suggestions_on_the_page(site, db_url):
    app, admin, ids = site
    with connect(db_url) as c:
        c.autocommit = True
        sid = c.execute("INSERT INTO incident_suggestions (alert_id, title, level, reason) VALUES (%s, 'Updates fail', 2, "
                        "'Repeats') RETURNING id", (ids["rule"],)).fetchone()[0]
    assert admin.get("/api/counts").json()["incident_suggestions"] == 1
    assert [s["id"] for s in admin.get("/api/incidents/suggestions").json()["items"]] == [sid]
    assert admin.get(f"/api/alerts/{ids['rule']}").json()["incident"]["suggestion"]["id"] == sid
    inc = admin.post(f"/api/incidents/suggestions/{sid}/accept").json()["incident_id"]
    assert admin.get(f"/api/incidents/{inc}").json()["title"] == "Updates fail"
    assert admin.post(f"/api/incidents/suggestions/{sid}/dismiss").status_code == 400


def test_incident_settings(site):
    app, admin, ids = site
    s = admin.get("/api/settings").json()["incidents"]
    assert s["value"]["mode"] == "open" and len(s["value"]["levels"]) == 4
    value = {**s["value"], "mode": "suggest", "definition": "Only real attacks."}
    assert admin.put("/api/settings/incidents", json=value).json()["incidents"]["value"]["mode"] == "suggest"
    assert admin.put("/api/settings/incidents", json={**value, "levels": value["levels"][:3]}).status_code == 400
    viewer = analyst_for(app, admin, abilities=["view_settings"])
    assert viewer.put("/api/settings/incidents", json=value).status_code == 403


def test_emails_are_for_incidents_from_the_level(db_url, data):
    with connect(db_url) as conn:
        conn.autocommit = True
        bootstrap_admin(conn, ADMIN, ADMIN_PASSWORD)
        now = datetime.now(timezone.utc)
        s = N.NotifySettings(incidents_on=True, incidents_since=now - timedelta(hours=1), min_minutes_between=0)
        for title, level, alert in (("Low one", 1, data["closed"]), ("High one", 3, data["threat"])):
            inc = conn.execute("INSERT INTO incidents (source, source_instance, title, level, level_by, reason, created_by) "
                               "VALUES ('kaspersky', %s, %s, %s, 'agent', 'Because <b>', 'agent') RETURNING id",
                               (INSTANCE, title, level)).fetchone()[0]
            conn.execute("INSERT INTO incident_alerts (incident_id, alert_id, added_by) VALUES (%s, %s, 'agent')", (inc, alert))
        box = Outbox()
        r = N.incident_step(conn, INSTANCE, WEB, s, now, box)
        assert r["sent"] == 1 and len(r["incidents"]) == 1  # High (3) and up, by default
        mail = box.sent[0]
        assert mail["subject"].endswith("High: High one") and "Because &lt;b&gt;" in mail["html"]
        assert "/incidents?status=all&amp;id=" in mail["html"] and "Opened by the incident agent" in mail["text"]
        assert N.incident_step(conn, INSTANCE, WEB, s, now, box) == {"sent": 0}  # each once
        r = N.incident_step(conn, INSTANCE, WEB, s.model_copy(update={"min_level": 1}), now, box)
        assert r["sent"] == 1  # the Low one, when the setting allows it
        # old saved settings (before 12/13) still load
        conn.execute("INSERT INTO settings (key, value, updated_by) VALUES ('notifications', "
                     "'{\"incidents_on\": true, \"sources\": [\"kaspersky\"], \"min_agent_severity\": 3}', 't') "
                     "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
        assert N.load_notify_settings(conn).min_level == 3
