from soc_core.db import connect
from soc_core.llm import ChatResponse, ScriptedModel, ToolCall
from soc_web import views
from soc_web.app import create_app

from seed import INSTANCE, PC, SRV
from webhelp import ADMIN, ADMIN_NAME, ADMIN_PASSWORD, NOON, analyst_for, client_for, make_settings

def test_dashboard_numbers(db_url, data):
    with connect(db_url) as conn:
        d = views.dashboard(conn, INSTANCE, NOON)
    assert d["devices"] == {"total": 2, "critical": 2, "failing": 2, "not_reporting": 0, "avg_health": d["devices"]["avg_health"]}
    assert d["health_bands"] == {"good": 0, "fair": 1, "poor": 1}  # 80-100%, 60-79%, under 60% (12/17)
    assert d["alerts"]["open"] == 2
    assert d["alerts"]["by_vendor"]["4"] == 2 and "by_agent" not in d["alerts"]
    assert d["actions_pending"] == 1 and d["incidents"] == {"open": 0, "by_level": {"1": 0, "2": 0, "3": 0, "4": 0},
                                                            "opened_week": 0, "closed_week": 0}
    # The executive Overview's week (12/17): both reviews (30 minutes and 14 hours ago) are in the last 7 days
    assert d["agent_week"] == {"reviews": 2, "incidents": 0, "incidents_word": "opened", "actions_suggested": 1}
    # "Agent today" (12/10): the review 30 minutes ago counts; the one 14 hours ago was yesterday (NOON is midday)
    assert d["agent_today"] == {"reviews": 1, "failed": 0, "looks_resolved": 1, "memory_waiting": 1,
                                "memory_devices": 1, "open_alerts": 2, "incidents_opened": 0}
    assert "sweeps_today" not in d and "findings" not in d
    assert len(d["events_week"]["days"]) == 7 and 20 <= d["events_week"]["total"] <= 30
    assert sum(map(sum, d["heat"]["counts"])) == d["events_week"]["total"]
    assert [c["label"] for c in d["checks"]][0] == "Kaspersky app installed"
    assert len(d["checks"]) <= 8  # the checks chosen for the Overview; none chosen yet = the first 8 that are on


def test_alert_tabs_detail_and_search(site):
    app, admin, ids = site
    body = admin.get("/api/alerts").json()
    assert body["counts"] == {"resolved": 1, "open": 2, "closed": 1} and len(body["items"]) == 2
    assert [i["id"] for i in admin.get("/api/alerts?status=closed").json()["items"]] == [ids["closed"]]
    assert [i["id"] for i in admin.get("/api/alerts?q=EICAR").json()["items"]] == [ids["threat"]]
    for key in (f"ALR-{ids['threat']}", f"alr{ids['threat']}", f"#{ids['threat']}"):  # the keys the pages show
        assert [i["id"] for i in admin.get(f"/api/alerts?q={key.replace('#', '%23')}").json()["items"]] == [ids["threat"]]
    d = admin.get(f"/api/alerts/{ids['threat']}").json()
    assert d["vendor_severity"] == 4 and "agent_severity" not in d and len(d["events"]) == 2
    assert d["verdicts"][0]["recommended_action"] == "soc-lens: Full scan" and d["actions"][0]["status"] == "pending"
    assert d["actions"][0]["template_name"] == "soc-lens: Full scan"
    assert "findings" not in d and "finding_id" not in d["actions"][0]


def test_closing_needs_the_ability_and_is_logged(site, db_url):
    app, admin, ids = site
    analyst = analyst_for(app, admin)
    assert analyst.get("/api/alerts").status_code == 200
    assert analyst.post(f"/api/alerts/{ids['threat']}/close", json={"note": "x"}).status_code == 403
    r = admin.post(f"/api/alerts/{ids['threat']}/close", json={"note": "Test file, expected in the lab"})
    assert r.json()["status"] == "closed" and r.json()["closed_by"] == ADMIN_NAME
    assert admin.post(f"/api/alerts/{ids['threat']}/close", json={}).status_code == 400
    assert admin.post(f"/api/alerts/{ids['threat']}/reopen").json()["status"] == "open"
    with connect(db_url) as conn:
        assert conn.execute("SELECT count(*) FROM settings_changes WHERE key = %s", (f"alert:{ids['threat']}",)).fetchone()[0] == 2


def test_pages_are_checked(site):
    app, admin, ids = site
    analyst = analyst_for(app, admin)  # dashboard and alerts only
    assert analyst.get("/api/dashboard").status_code == 200
    assert analyst.get("/api/sweeps").status_code == 404  # sweeps were removed (12/10)
    assert analyst.get("/api/devices").status_code == 403
    assert client_for(app).get("/api/alerts").status_code == 401


def test_devices_and_their_memory(site):
    app, admin, ids = site
    devices = admin.get("/api/devices").json()
    assert {d["name"] for d in devices["items"]} == {"KSC-SRV", "LAB-PC01"} and devices["groups"] == ["Managed devices"]
    waiting = {d["name"]: d["memory_waiting"] for d in devices["items"]}
    assert waiting == {"KSC-SRV": 0, "LAB-PC01": 1}  # the "Memory to review" filter (12/10)
    assert (devices["summary"]["memory_waiting"], devices["summary"]["memory_devices"]) == (1, 1)
    d = admin.get(f"/api/devices/{PC}").json()
    assert d["facts"][0]["text"].startswith("Lab test machine") and "sweeps" not in d
    assert any(not c["passed"] and c["id"] == "protection_running" for c in d["checks"])
    assert {i["id"] for i in d["alerts"]} >= {ids["threat"], ids["rule"]}
    assert admin.get("/api/devices/nope").status_code == 400

    # Hardware from KSC's hardware inventory (12/17): on the device page, and in the list for the serial search
    with connect(app.state.pool.conninfo) as conn:
        conn.execute("UPDATE devices SET serial_number = 'SN-123', memory_mb = 4096 WHERE device_id = %s", (PC,))
    assert {d["name"]: d["serial_number"] for d in admin.get("/api/devices").json()["items"]} == {"KSC-SRV": None, "LAB-PC01": "SN-123"}
    d = admin.get(f"/api/devices/{PC}").json()
    assert (d["serial_number"], d["memory_mb"], d["manufacturer"]) == ("SN-123", 4096, None)


def test_ask_uses_the_chat_agent_and_keeps_the_conversation(site, model):
    app, admin, ids = site
    model.responses += [
        ChatResponse(None, [ToolCall("c1", "get_health_summary", "{}")]),
        ChatResponse("Both devices are critical: KSC-SRV has no antivirus, LAB-PC01's protection is stopped."),
        ChatResponse("LAB-PC01 has 2 open alerts."),
    ]
    first = admin.post("/api/ask", json={"question": "Which devices need attention?"}).json()
    assert first["answer"].startswith("Both devices") and first["tools"] == [{"name": "get_health_summary", "ok": True}]
    second = admin.post("/api/ask", json={"question": "And LAB-PC01?", "conversation_id": first["conversation_id"]}).json()
    assert second["conversation_id"] == first["conversation_id"]
    assert any(m.get("content") == "Which devices need attention?" for m in model.requests[-1]["messages"])
    assert admin.post("/api/ask", json={"question": "  "}).status_code == 400


def test_ask_without_a_model(db_url, data, sent):
    app = create_app(make_settings(), db_url, serve_web=False, instance=INSTANCE, model_factory=lambda: None)
    with client_for(app) as c:
        c.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD})
        r = c.post("/api/ask", json={"question": "hi"})
        assert r.status_code == 503 and "GROQ_API_KEY" in r.json()["detail"]


def test_menu_counts_follow_the_pages(site):
    app, admin, ids = site
    assert admin.get("/api/me").json()["instance"] == INSTANCE
    c = admin.get("/api/counts").json()
    assert c["alerts_open"] == 2 and c["actions_waiting"] == 1 and "last_event_saved" in c
    assert c["looks_resolved"] == 1 and c["memory_waiting"] == 1  # waiting on the Alerts and Devices pages (12/17)
    analyst = analyst_for(app, admin, pages=["dashboard"])
    c = analyst.get("/api/counts").json()
    assert c["alerts_open"] is None and c["actions_waiting"] is None  # no Alerts or Actions page
    assert c["looks_resolved"] is None and c["memory_waiting"] is None


def test_agent_thinks_resolved_close_or_dismiss(site):
    app, admin, ids = site
    rule = admin.get(f"/api/alerts/{ids['rule']}").json()
    assert rule["resolve"]["reason"] == "The next update succeeded."
    listed = {i["id"]: i["looks_resolved"] for i in admin.get("/api/alerts").json()["items"]}
    assert listed[ids["rule"]] is True and listed[ids["threat"]] is False
    only = admin.get("/api/alerts?resolved=1").json()  # the "Looks resolved" filter (12/05)
    assert [i["id"] for i in only["items"]] == [ids["rule"]] and only["counts"]["resolved"] == 1
    assert admin.get("/api/alerts?status=closed&resolved=1").json()["items"] == []
    analyst = analyst_for(app, admin, pages=["alerts"])  # can see it, can't close
    url = f"/api/alerts/{ids['rule']}/resolve/{ids['suggestion']}"
    assert analyst.post(f"{url}/accept").status_code == 403
    # dismiss keeps it open; reopening later doesn't bring the suggestion back
    r = admin.post(f"{url}/dismiss").json()
    assert r["status"] == "open" and r["resolve"] is None
    assert admin.get("/api/alerts?resolved=1").json()["counts"]["resolved"] == 0
    assert admin.post(f"{url}/accept").status_code == 400  # already decided
    log = admin.get("/api/changelog?kind=alerts").json()["items"][0]
    assert log["key"] == f"alert:{ids['rule']}" and log["new_value"] == {"agent thinks resolved": "dismissed"}


def test_accepting_closes_with_the_agents_reason(site):
    app, admin, ids = site
    r = admin.post(f"/api/alerts/{ids['rule']}/resolve/{ids['suggestion']}/accept").json()
    assert r["status"] == "closed" and r["close_note"] == "Resolved, as the agent found: The next update succeeded."
    assert r["resolve"] is None


def test_agent_memory_waits_for_approval(site):
    app, admin, ids = site
    device = admin.get(f"/api/devices/{PC}").json()
    assert [p["text"] for p in device["proposals"]] == ["Updates fail when it is off the office network."]
    assert len(device["facts"]) == 1  # not a fact yet
    viewer = analyst_for(app, admin, pages=["devices"])  # no "Change settings"
    assert viewer.post(f"/api/memory/{ids['proposal']}/approve", json={}).status_code == 403
    assert admin.post(f"/api/memory/{ids['proposal']}/approve", json={}).status_code == 200
    device = admin.get(f"/api/devices/{PC}").json()
    assert device["proposals"] == [] and len(device["facts"]) == 2
    assert admin.post(f"/api/memory/{ids['proposal']}/reject", json={}).status_code == 400  # already decided
    log = admin.get("/api/changelog?kind=devices").json()["items"][0]
    assert log["key"] == f"device:{PC}" and log["device_name"] == "LAB-PC01"
    assert log["new_value"] == {"agent suggested": "Add: Updates fail when it is off the office network.",
                                "decision": "approved"}


def test_approve_with_edited_wording(site):
    app, admin, ids = site
    admin.post(f"/api/memory/{ids['proposal']}/approve", json={"text": "Updates fail off the office network."})
    device = admin.get(f"/api/devices/{PC}").json()
    assert device["proposals"] == [] and "Updates fail off the office network." in [f["text"] for f in device["facts"]]
    assert admin.get("/api/devices").json()["summary"]["memory_waiting"] == 0


def test_people_edit_lock_and_delete_facts(site):
    app, admin, ids = site
    fact = admin.get(f"/api/devices/{PC}").json()["facts"][0]
    viewer = analyst_for(app, admin, pages=["devices"])
    assert viewer.patch(f"/api/facts/{fact['id']}", json={"locked": True}).status_code == 403
    assert admin.patch(f"/api/facts/{fact['id']}", json={"text": "Lab machine: EICAR tests expected."}).status_code == 200
    assert admin.patch(f"/api/facts/{fact['id']}", json={"locked": True}).status_code == 200
    fact = admin.get(f"/api/devices/{PC}").json()["facts"][0]
    assert (fact["text"], fact["locked"]) == ("Lab machine: EICAR tests expected.", True)
    assert admin.delete(f"/api/facts/{fact['id']}").status_code == 200
    assert admin.get(f"/api/devices/{PC}").json()["facts"] == []
    assert admin.delete(f"/api/facts/{fact['id']}").status_code == 400  # already gone
    changes = [c["new_value"] for c in admin.get("/api/changelog?kind=devices").json()["items"]]
    assert changes[:3] == [{"fact": "deleted"}, {"fact": "Lab machine: EICAR tests expected.", "locked": True},
                           {"fact": "Lab machine: EICAR tests expected."}]



def test_alert_type_dashboard_and_filters(site):
    app, admin, ids = site
    body = admin.get("/api/alerts").json()
    assert {t["key"]: (t["alerts"], t["events"], t["threat"]) for t in body["types"]} == {
        "GNRL_EV_VIRUS_FOUND|Object detected": (1, 2, True), "000003fa|Update failed": (1, 2, False)}
    assert [i["id"] for i in admin.get("/api/alerts?type=000003fa%7CUpdate%20failed").json()["items"]] == [ids["rule"]]
    assert [i["id"] for i in admin.get(f"/api/alerts?status=all&type=000003fa%7CUpdate%20failed&device={SRV}").json()["items"]] \
        == [ids["closed"]]
    assert [i["id"] for i in admin.get("/api/alerts?resolved=true").json()["items"]] == [ids["rule"]]
    assert admin.get("/api/notifications").status_code == 404  # Notifications joined Alerts (12/13)
    assert admin.get("/api/counts").json()["new_types"] == 1


def test_event_types_settings(site):
    app, admin, ids = site
    body = admin.get("/api/settings/event-types").json()
    assert (body["new"], body["shown"], body["sent"]) == (1, 2, 2)
    assert body["items"][0]["type_key"] == "000003fa|Update failed" and not body["items"][0]["seen"]  # New first
    # Send needs Show: Send on turns Show on, Show off turns Send off
    r = admin.post("/api/settings/event-types", json={"key": "KLPRCI_TaskState|Task state changed", "send": True}).json()
    assert (r["show_alert"], r["send_agent"]) == (True, True)
    r = admin.post("/api/settings/event-types", json={"key": "KLPRCI_TaskState|Task state changed", "show": False}).json()
    assert (r["show_alert"], r["send_agent"]) == (False, False)
    assert admin.post("/api/settings/event-types", json={"key": "000003fa|Update failed", "seen": True}).json()["seen"]
    assert admin.get("/api/counts").json()["new_types"] == 0
    log = [c["new_value"] for c in admin.get("/api/changelog?kind=event_types").json()["items"]]
    assert [(x["show"], x["send"]) for x in log] == [(False, False), (True, True)]  # Seen alone is not logged
    viewer = analyst_for(app, admin, abilities=["view_settings"])
    assert viewer.get("/api/settings/event-types").status_code == 200
    assert viewer.post("/api/settings/event-types", json={"key": "000003fa|Update failed", "show": False}).status_code == 403


def test_always_ignore(site, db_url):
    app, admin, ids = site
    pop = admin.get(f"/api/alerts/{ids['rule']}").json()["ignore"]
    assert pop == {"open_everywhere": 1, "open_on_device": 1, "one_device": True, "shown": True, "ignored_on_device": False}
    # on this device only: needs Close alerts, and closes its open alerts when asked
    analyst = analyst_for(app, admin)
    assert analyst.post(f"/api/alerts/{ids['rule']}/ignore", json={"everywhere": False}).status_code == 403
    assert admin.post(f"/api/alerts/{ids['rule']}/ignore", json={"everywhere": False, "close_open": True}).json() == {"closed": 1}
    d = admin.get(f"/api/alerts/{ids['rule']}").json()
    assert d["status"] == "closed" and d["close_note"] == "Always ignored (on this device)" and d["ignore"]["ignored_on_device"]
    t = next(x for x in admin.get("/api/settings/event-types").json()["items"] if x["type_key"] == "000003fa|Update failed")
    assert t["show_alert"] and [i["device_name"] for i in t["ignored_on"]] == ["LAB-PC01"]
    assert admin.post("/api/settings/event-types/unignore", json={"key": t["type_key"], "device_id": PC}).json() == {"ok": True}
    # everywhere: the type's Show goes off; open alerts stay unless asked
    assert admin.post(f"/api/alerts/{ids['threat']}/ignore", json={"everywhere": True}).json() == {"closed": 0}
    t = next(x for x in admin.get("/api/settings/event-types").json()["items"] if x["type_key"].startswith("GNRL_EV_VIRUS"))
    assert (t["show_alert"], t["send_agent"], t["open_alerts"]) == (False, False, 1)


def test_devices_page_numbers(site):
    app, admin, ids = site
    body = admin.get("/api/devices").json()
    s = body["summary"]
    assert s["devices"] == len(body["items"]) and s["average_health"] is not None
    assert sum(s["ksc"].values()) == s["devices"]
    labels = [c["label"] for c in s["checks"]]
    assert labels[0] == "Kaspersky app installed" and "Network Agent installed" not in labels  # that one is off by default
    for c in s["checks"]:
        assert c["passing"] + c["failing"] == s["devices"]
        assert c["failing"] == sum(1 for d in body["items"] if c["id"] in d["failed_ids"])
    for d in body["items"]:
        assert d["ksc_status"] in ("ok", "warning", "critical", None) and isinstance(d["ksc_reasons"], list)


def test_ksc_reasons_from_the_mask():
    from source_kaspersky import ksc_status
    assert ksc_status.status(1) == "critical" and ksc_status.status(None) is None
    assert ksc_status.reasons(0b100100) == ["The Kaspersky app is installed but not running", "The Kaspersky app is not installed"]
    assert ksc_status.reasons(1 << 25) == ["Reason 25"] and ksc_status.reasons(None) == []
