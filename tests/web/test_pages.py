from soc_core.db import connect
from soc_core.llm import ChatResponse, ScriptedModel, ToolCall
from soc_web import views
from soc_web.app import create_app

from seed import INSTANCE, PC, SRV
from webhelp import ADMIN, ADMIN_PASSWORD, NOON, analyst_for, client_for, make_settings

def test_dashboard_numbers(db_url, data):
    with connect(db_url) as conn:
        d = views.dashboard(conn, INSTANCE, NOON)
    assert d["devices"] == {"total": 2, "critical": 2, "failing": 2, "not_reporting": 0, "avg_health": d["devices"]["avg_health"]}
    assert d["incidents"]["open"] == 3
    assert d["incidents"]["by_entry"] == {"rules": 1, "kaspersky": 1, "agent": 1}
    assert d["incidents"]["by_vendor"]["4"] == 2 and d["incidents"]["by_agent"]["3"] == 2
    assert d["actions_pending"] == 1
    assert d["sweeps_today"] == {"runs": 2, "events": 12, "findings": 1, "incidents": 1}
    assert len(d["events_week"]["days"]) == 7 and 20 <= d["events_week"]["total"] <= 30
    assert sum(map(sum, d["heat"]["counts"])) == d["events_week"]["total"]
    assert d["insight"]["id"] == data["sweep"]  # the latest sweep that found something
    assert [c["label"] for c in d["checks"]][0] == "Kaspersky app installed"
    assert d["recent_incidents"][0]["tab"] == "agent"


def test_incident_tabs_detail_and_search(site):
    app, admin, ids = site
    body = admin.get("/api/incidents").json()
    assert body["counts"] == {"rules": 1, "kaspersky": 1, "agent": 1, "resolved": 1} and len(body["items"]) == 3
    assert [i["id"] for i in admin.get("/api/incidents?tab=agent").json()["items"]] == [ids["agent"]]
    assert [i["id"] for i in admin.get("/api/incidents?status=closed").json()["items"]] == [ids["closed"]]
    assert [i["id"] for i in admin.get("/api/incidents?q=EICAR").json()["items"]] == [ids["threat"]]
    for key in (f"INC-{ids['threat']}", f"inc{ids['threat']}", f"#{ids['threat']}"):  # the keys the pages show
        assert [i["id"] for i in admin.get(f"/api/incidents?q={key.replace('#', '%23')}").json()["items"]] == [ids["threat"]]
    d = admin.get(f"/api/incidents/{ids['threat']}").json()
    assert d["vendor_severity"] == 4 and d["agent_severity"] == 3 and len(d["events"]) == 2
    assert d["verdicts"][0]["recommended_action"] == "soc-lens: Full scan" and d["actions"][0]["status"] == "pending"
    assert d["actions"][0]["template_name"] == "soc-lens: Full scan"
    a = admin.get(f"/api/incidents/{ids['agent']}").json()
    assert [f["summary"] for f in a["findings"]] == ["Cloud reputation checks are off."]


def test_closing_needs_the_ability_and_is_logged(site, db_url):
    app, admin, ids = site
    analyst = analyst_for(app, admin)
    assert analyst.get("/api/incidents").status_code == 200
    assert analyst.post(f"/api/incidents/{ids['threat']}/close", json={"note": "x"}).status_code == 403
    r = admin.post(f"/api/incidents/{ids['threat']}/close", json={"note": "Test file, expected in the lab"})
    assert r.json()["status"] == "closed" and r.json()["closed_by"] == ADMIN
    assert admin.post(f"/api/incidents/{ids['threat']}/close", json={}).status_code == 400
    assert admin.post(f"/api/incidents/{ids['threat']}/reopen").json()["status"] == "open"
    with connect(db_url) as conn:
        assert conn.execute("SELECT count(*) FROM settings_changes WHERE key = %s", (f"incident:{ids['threat']}",)).fetchone()[0] == 2


def test_pages_are_checked(site):
    app, admin, ids = site
    analyst = analyst_for(app, admin)  # dashboard and incidents only
    assert analyst.get("/api/dashboard").status_code == 200
    assert analyst.get("/api/sweeps").status_code == 403
    assert analyst.get("/api/devices").status_code == 403
    assert client_for(app).get("/api/incidents").status_code == 401


def test_sweeps_and_devices(site):
    app, admin, ids = site
    sweeps = admin.get("/api/sweeps").json()
    assert [s["id"] for s in sweeps["items"]][:2] == [ids["quiet"], ids["sweep"]]
    first = next(s for s in sweeps["items"] if s["id"] == ids["sweep"])
    assert (first["memory_waiting"], first["memory_saved"]) == (1, 0)  # the memory column (12/05)
    assert [s["id"] for s in admin.get("/api/sweeps?show=findings").json()["items"]] == [ids["sweep"]]
    assert [s["id"] for s in admin.get("/api/sweeps?show=memory").json()["items"]] == [ids["sweep"]]
    assert {d["name"] for d in sweeps["devices"]} == {"KSC-SRV", "LAB-PC01"}
    assert admin.get(f"/api/sweeps?device={SRV}").json()["items"][0]["id"] == ids["quiet"]
    s = admin.get(f"/api/sweeps/{ids['sweep']}").json()
    assert s["device_name"] == "LAB-PC01" and s["findings"][0]["incident_id"] == ids["agent"]
    devices = admin.get("/api/devices").json()
    assert {d["name"] for d in devices["items"]} == {"KSC-SRV", "LAB-PC01"} and devices["groups"] == ["Managed devices"]
    d = admin.get(f"/api/devices/{PC}").json()
    assert d["facts"][0]["text"].startswith("Lab test machine")
    assert any(not c["passed"] and c["id"] == "protection_running" for c in d["checks"])
    assert {i["id"] for i in d["incidents"]} >= {ids["threat"], ids["agent"]}
    assert admin.get("/api/devices/nope").status_code == 400


def test_ask_uses_the_chat_agent_and_keeps_the_conversation(site, model):
    app, admin, ids = site
    model.responses += [
        ChatResponse(None, [ToolCall("c1", "get_health_summary", "{}")]),
        ChatResponse("Both devices are critical: KSC-SRV has no antivirus, LAB-PC01's protection is stopped."),
        ChatResponse("LAB-PC01 has 2 open incidents."),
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
    assert c["incidents_open"] == 3 and c["actions_waiting"] == 1 and "last_event_saved" in c
    analyst = analyst_for(app, admin, pages=["dashboard"])
    c = analyst.get("/api/counts").json()
    assert c["incidents_open"] is None and c["actions_waiting"] is None  # no Incidents or Actions page


def test_agent_thinks_resolved_close_or_dismiss(site):
    app, admin, ids = site
    rule = admin.get(f"/api/incidents/{ids['rule']}").json()
    assert rule["resolve"]["reason"] == "The next update succeeded."
    listed = {i["id"]: i["looks_resolved"] for i in admin.get("/api/incidents").json()["items"]}
    assert listed[ids["rule"]] is True and listed[ids["threat"]] is False
    only = admin.get("/api/incidents?resolved=1").json()  # the "Looks resolved" filter (12/05)
    assert [i["id"] for i in only["items"]] == [ids["rule"]] and only["counts"]["resolved"] == 1
    assert admin.get("/api/incidents?status=closed&resolved=1").json()["items"] == []
    sweep = admin.get(f"/api/sweeps/{ids['sweep']}").json()
    assert [(r["incident_id"], r["status"]) for r in sweep["resolves"]] == [(ids["rule"], "open")]
    analyst = analyst_for(app, admin, pages=["incidents"])  # can see it, can't close
    url = f"/api/incidents/{ids['rule']}/resolve/{ids['suggestion']}"
    assert analyst.post(f"{url}/accept").status_code == 403
    # dismiss keeps it open; reopening later doesn't bring the suggestion back
    r = admin.post(f"{url}/dismiss").json()
    assert r["status"] == "open" and r["resolve"] is None
    assert admin.get("/api/incidents?resolved=1").json()["counts"]["resolved"] == 0
    assert admin.post(f"{url}/accept").status_code == 400  # already decided
    log = admin.get("/api/changelog?kind=incidents").json()["items"][0]
    assert log["key"] == f"incident:{ids['rule']}" and log["new_value"] == {"agent thinks resolved": "dismissed"}


def test_accepting_closes_with_the_agents_reason(site):
    app, admin, ids = site
    r = admin.post(f"/api/incidents/{ids['rule']}/resolve/{ids['suggestion']}/accept").json()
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


def test_approve_with_edited_wording_shows_on_the_sweep(site):
    app, admin, ids = site
    sweep = admin.get(f"/api/sweeps/{ids['sweep']}").json()["memory"]
    assert [(p["id"], p["status"]) for p in sweep["suggested"]] == [(ids["proposal"], "waiting")]
    assert [f["text"] for f in sweep["facts"]] == ["Lab test machine; EICAR tests are expected."]
    admin.post(f"/api/memory/{ids['proposal']}/approve", json={"text": "Updates fail off the office network."})
    sweep = admin.get(f"/api/sweeps/{ids['sweep']}").json()["memory"]
    assert sweep["suggested"][0]["status"] == "approved" and sweep["suggested"][0]["decided_by"] == ADMIN
    assert "Updates fail off the office network." in [f["text"] for f in sweep["facts"]]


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



def test_notifications_page(site):
    app, admin, ids = site
    listed = admin.get("/api/notifications").json()
    assert [n["id"] for n in listed["items"]] == [ids["notification"]] and listed["counts"] == {"new": 1, "handled": 0}
    assert admin.get("/api/counts").json()["notifications_new"] == 1
    assert [n["id"] for n in admin.get(f"/api/notifications?status=all&q=NTF-{ids['notification']}").json()["items"]] == [ids["notification"]]
    one = admin.get(f"/api/notifications/{ids['notification']}").json()
    assert one["title"].startswith("Update failed on LAB-PC01") and len(one["events"]) == 2
    # anyone with the page can mark it handled, and back
    analyst = analyst_for(app, admin, pages=["notifications"])
    r = analyst.post(f"/api/notifications/{ids['notification']}/handled").json()
    assert r["status"] == "handled" and r["handled_by"] == "analyst@example.com"
    assert admin.get("/api/notifications").json()["items"] == []  # "new" is the default view
    assert admin.post(f"/api/notifications/{ids['notification']}/new").json()["status"] == "new"
    log = [c["new_value"] for c in admin.get("/api/changelog?kind=notifications").json()["items"]]
    assert log == [{"status": "new"}, {"status": "handled"}]
    # without the page: no list, no count
    other = analyst_for(app, admin, pages=["incidents"], email="other@example.com")
    assert other.get("/api/notifications").status_code == 403
    assert other.get("/api/counts").json()["notifications_new"] is None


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
