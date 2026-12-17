from seed import SRV
from webhelp import ADMIN, ADMIN_NAME, analyst_for


def test_request_approve_and_reject_actions(site):
    app, admin, ids = site
    body = admin.get("/api/actions").json()
    assert body["counts"] == {"waiting": 1, "running": 0, "finished": 0}  # the agent's request from the seed
    picker = admin.get("/api/actions/devices").json()
    assert {d["name"] for d in picker["items"]} == {"KSC-SRV", "LAB-PC01"}
    # The "Failing checks" filter (12/17): the checks that are on, and each device's failing ones
    assert picker["checks"][0] == {"id": "antivirus_installed", "label": "Kaspersky app installed"}
    assert all(set(d["failed_ids"]) <= {c["id"] for c in picker["checks"]} for d in picker["items"])

    r = admin.post("/api/actions", json={"template_id": "102", "device_ids": [SRV], "reason": "Databases are old"})
    new_id = r.json()["id"]
    assert r.json()["status"] == "approved" and r.json()["left_out"] == []  # asks and approves in one step (12/17)
    again = admin.post("/api/actions", json={"template_id": "102", "device_ids": [SRV], "reason": "again"})
    assert again.status_code == 400 and "already have an open request" in again.json()["detail"]
    assert admin.post("/api/actions", json={"template_id": "108", "device_ids": [], "reason": "x"}).status_code == 400
    hidden = admin.post("/api/actions", json={"template_id": "50", "device_ids": [SRV], "reason": "x"})  # not "soc-lens:"
    assert hidden.status_code == 400 and "not available" in hidden.json()["detail"]
    assert admin.post("/api/actions", json={"kind": "full_scan", "device_ids": [SRV], "reason": "x"}).status_code == 422

    assert admin.post(f"/api/actions/{new_id}/approve", json={}).status_code == 400  # already approved
    pending = next(a for a in admin.get("/api/actions?group=waiting").json()["items"])
    assert admin.post(f"/api/actions/{pending['id']}/reject", json={"note": ""}).status_code == 400  # needs a reason
    assert admin.post(f"/api/actions/{pending['id']}/reject", json={"note": "Lab test only"}).status_code == 200
    body = admin.get("/api/actions").json()
    assert body["counts"] == {"waiting": 0, "running": 1, "finished": 1}
    decided = {a["id"]: a for a in body["items"]}
    assert decided[new_id]["status"] == "approved" and decided[new_id]["decided_by"] == ADMIN_NAME
    assert decided[new_id]["decision_note"] == "Databases are old"  # the reason is the note


def test_actions_need_the_page_and_approving_needs_the_ability(site):
    app, admin, ids = site
    no_page = analyst_for(app, admin)
    assert no_page.get("/api/actions").status_code == 403
    viewer = analyst_for(app, admin, pages=["actions"], email="viewer@example.com")
    assert viewer.post("/api/actions", json={"template_id": "108", "device_ids": [SRV], "reason": "x"}).status_code == 403
    requester = analyst_for(app, admin, pages=["actions"], abilities=["request_actions"], email="requester@example.com")
    r = requester.post("/api/actions", json={"template_id": "108", "device_ids": [SRV], "reason": "Check the server"})
    assert r.status_code == 200 and r.json()["status"] == "pending"  # can't approve: waits for someone who can
    assert requester.post(f"/api/actions/{r.json()['id']}/approve", json={}).status_code == 403
    approver = analyst_for(app, admin, pages=["actions"], abilities=["approve_actions"], email="approver@example.com")
    assert approver.post(f"/api/actions/{r.json()['id']}/approve", json={}).status_code == 200


def test_templates_prefix_and_what_the_agent_sees(site):
    app, admin, ids = site
    t = admin.get("/api/actions/templates").json()
    assert t["prefix"] == "soc-lens:" and t["ksc_tasks"] == 3
    assert [x["name"] for x in t["items"]] == ["soc-lens: Full scan", "soc-lens: Update databases"]
    t = admin.put("/api/actions/templates/prefix", json={"prefix": ""}).json()
    assert [x["task_id"] for x in t["items"]] == ["108", "102", "50"]  # empty: every KSC task
    admin.put("/api/actions/templates/prefix", json={"prefix": "soc-lens:"})
    t = admin.put("/api/actions/templates/102", json={"agent_can_suggest": False, "when_to_use": " Old databases "}).json()
    row = next(x for x in t["items"] if x["task_id"] == "102")
    assert (row["agent_can_suggest"], row["when_to_use"]) == (False, "Old databases")
    assert admin.put("/api/actions/templates/999", json={"agent_can_suggest": True}).status_code == 400
    log = admin.get("/api/changelog?kind=actions").json()["items"]
    assert [x["key"] for x in log][:3] == ["template:102", "action_prefix", "action_prefix"]
    assert "action_prefix" not in [x["key"] for x in admin.get("/api/changelog?kind=settings").json()["items"]]

    viewer = analyst_for(app, admin, pages=["actions"], email="viewer@example.com")
    assert viewer.get("/api/actions/templates").status_code == 200
    assert viewer.put("/api/actions/templates/prefix", json={"prefix": ""}).status_code == 403
    assert viewer.put("/api/actions/templates/102", json={"agent_can_suggest": True}).status_code == 403


def test_collection_start_date(site):
    """Settings -> Collection (12/06): today or later only, cleared with null, logged."""
    from datetime import datetime, timedelta, timezone

    app, admin, ids = site
    assert admin.get("/api/settings").json()["collection"]["value"] == {"events_from": None}
    riyadh_today = (datetime.now(timezone.utc) + timedelta(hours=3)).date()
    tomorrow = f"{riyadh_today + timedelta(days=1)}T00:00:00+03:00"
    r = admin.put("/api/settings/collection", json={"events_from": tomorrow})
    assert r.status_code == 200 and r.json()["collection"]["value"]["events_from"] == tomorrow
    assert admin.put("/api/settings/collection", json={"events_from": f"{riyadh_today}T00:00:00+03:00"}).status_code == 200
    past = admin.put("/api/settings/collection", json={"events_from": f"{riyadh_today - timedelta(days=1)}T00:00:00+03:00"})
    assert past.status_code == 400 and "today or a later date" in past.json()["detail"]
    assert admin.put("/api/settings/collection", json={"events_from": f"{riyadh_today}T00:00:00"}).status_code == 400  # needs a time zone
    assert admin.put("/api/settings/collection", json={"events_from": None}).json()["collection"]["value"] == {"events_from": None}
    assert "collection" in [x["key"] for x in admin.get("/api/changelog?kind=settings").json()["items"]]


def test_settings_are_checked_before_saving(site, db_url):
    app, admin, ids = site
    s = admin.get("/api/settings").json()
    health = s["health"]["value"]
    assert len(health["checks"]) == 11 and s["agent"]["value"]["max_runs_per_cycle"] == 20
    assert s["agent"]["schema"]["max_runs_per_cycle"]["minimum"] == 1 and "batch_size" not in s["agent"]["value"]

    bad = {"checks": {**health["checks"], "recent_full_scan": {**health["checks"]["recent_full_scan"], "weight": 50}}}
    r = admin.put("/api/settings/health", json=bad)
    assert r.status_code == 400 and "add up to 100" in r.json()["detail"]

    checks = health["checks"]
    checks["recent_full_scan"]["params"]["full_scan_max_age_days"] = 14
    assert admin.put("/api/settings/health", json={"checks": checks}).status_code == 200
    assert admin.get("/api/settings").json()["health"]["value"]["checks"]["recent_full_scan"]["params"]["full_scan_max_age_days"] == 14

    # The Overview shows at most 8 checks (12/17); nothing chosen = the first 8 that are on
    on = [k for k, c in checks.items() if c["enabled"]]
    assert [k for k, c in admin.get("/api/settings").json()["health"]["value"]["checks"].items() if c["overview"]] == on[:8]
    nine = {k: {**c, "overview": c["enabled"]} for k, c in checks.items()}
    if len(on) > 8:
        r = admin.put("/api/settings/health", json={"checks": nine})
        assert r.status_code == 400 and "at most 8" in r.json()["detail"]
    two = {k: {**c, "overview": k in on[:2]} for k, c in checks.items()}
    assert admin.put("/api/settings/health", json={"checks": two}).status_code == 200
    assert [c["id"] for c in admin.get("/api/dashboard").json()["checks"]] == on[:2]

    agent = s["agent"]["value"]
    assert admin.put("/api/settings/agent", json={**agent, "max_runs_per_cycle": 0}).status_code == 400
    assert admin.put("/api/settings/agent", json={**agent, "batch_size": 80}).status_code == 400  # a sweep setting: gone
    r = admin.put("/api/settings/agent", json={**agent, "max_runs_per_cycle": 30, "display_timezone": "Mars/Base"})
    assert r.json()["agent"]["value"]["max_runs_per_cycle"] == 30 and r.json()["agent"]["value"]["display_timezone"] == "Asia/Riyadh"
    assert admin.put("/api/settings/actions", json={"timeout_hours": 12, "cleanup_wait_minutes": 30}).status_code == 200
    assert admin.put("/api/settings/rules", json={}).status_code == 422

    log = admin.get("/api/changelog?kind=settings").json()["items"]
    assert [x["key"] for x in log] == ["actions", "agent", "health_checks", "health_checks"] and log[0]["changed_by"] == ADMIN


def test_settings_need_the_ability(site):
    app, admin, ids = site
    analyst = analyst_for(app, admin)
    assert analyst.get("/api/settings").status_code == 403
    viewer = analyst_for(app, admin, abilities=["view_settings"], email="viewer@example.com")
    current = viewer.get("/api/settings").json()
    assert viewer.put("/api/settings/agent", json=current["agent"]["value"]).status_code == 403
    assert viewer.get("/api/settings/templates").status_code == 200
    assert viewer.put("/api/actions/templates/prefix", json={"prefix": ""}).status_code == 403
    editor = analyst_for(app, admin, abilities=["settings_agent"], email="editor@example.com")
    assert editor.get("/api/settings").status_code == 200  # changing a section includes seeing settings
    assert editor.put("/api/settings/agent", json=current["agent"]["value"]).status_code == 200
    assert editor.put("/api/settings/health", json=current["health"]["value"]).status_code == 403
    assert editor.put("/api/actions/templates/prefix", json={"prefix": ""}).status_code == 403
    assert editor.get("/api/users").status_code == 403  # users stay with admins


def test_change_log_lists_every_kind(site):
    app, admin, ids = site
    admin.post(f"/api/alerts/{ids['threat']}/close", json={"note": "lab"})
    admin.post("/api/actions", json={"template_id": "108", "device_ids": [SRV], "reason": "check"})
    everything = admin.get("/api/changelog").json()["items"]
    keys = [x["key"] for x in everything]
    assert any(k.startswith("action:") for k in keys) and f"alert:{ids['threat']}" in keys
    assert any(k.startswith("user:") for k in keys)
    assert all(x["key"].startswith("alert:") for x in admin.get("/api/changelog?kind=alerts").json()["items"])
    page = admin.get("/api/changelog?before=" + str(everything[0]["id"])).json()["items"]
    assert page[0]["id"] < everything[0]["id"]
    assert admin.get("/api/changelog?q=alert").json()["items"][0]["key"] == f"alert:{ids['threat']}"
