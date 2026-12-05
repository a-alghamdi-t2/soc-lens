from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from soc_core.db import connect
from soc_web import mail
from soc_web import notify as N
from soc_web.users import bootstrap_admin

from seed import INSTANCE, PC
from webhelp import ADMIN, ADMIN_PASSWORD, analyst_for, make_settings

WEB = make_settings(smtp_host="smtp.test", smtp_from="soc-lens <soc@example.com>")
RIYADH = ZoneInfo("Asia/Riyadh")


class Outbox:
    def __init__(self, fail=False):
        self.sent, self.fail = [], fail

    def __call__(self, settings, to, subject, text, body):
        if self.fail:
            raise mail.MailError("server down")
        self.sent.append({"to": to, "subject": subject, "text": text, "html": body})


@pytest.fixture()
def conn(db_url, data):
    with connect(db_url) as c:
        c.autocommit = True
        bootstrap_admin(c, ADMIN, ADMIN_PASSWORD)  # the one person who gets emails
        yield c


def on(**kw):
    return N.NotifySettings(incidents_on=True, incidents_since=datetime.now(timezone.utc) - timedelta(hours=1), **kw)


def test_nothing_without_mail_or_when_off(conn):
    now = datetime.now(timezone.utc)
    assert N.notify_step(conn, INSTANCE, make_settings(), now) == {"skipped": "mail is not set up"}
    assert N.notify_step(conn, INSTANCE, WEB, now) == {}  # both kinds are off by default


def test_one_email_for_the_matching_incidents_then_quiet(conn, data):
    now = datetime.now(timezone.utc)
    box = Outbox()
    r = N.incident_step(conn, INSTANCE, WEB, on(), now, box)
    # Kaspersky Critical (4) or agent 3+: the EICAR incident, not the agent's KSN one (2/2). The older rule incident
    # isn't emailed: soc-lens rules make notifications since 12/03 and left the default sources.
    assert r["incidents"] == [data["threat"]] and r["sent"] == 1
    email = box.sent[0]
    assert email["to"] == ADMIN and email["subject"].startswith(f"[soc-lens] INC-{data['threat']} ")
    assert "The test file was found and deleted." in email["html"] and "Recommended: soc-lens: Full scan" in email["html"]
    assert f"http://soc.test/incidents?status=all&amp;id={data['threat']}" in email["html"]
    assert N.incident_step(conn, INSTANCE, WEB, on(), now, box) == {"waiting": True}  # 10 minutes between emails
    assert N.incident_step(conn, INSTANCE, WEB, on(min_minutes_between=0), now, box) == {"sent": 0}  # each once
    assert len(box.sent) == 1


def test_thresholds_and_sources(conn, data):
    now = datetime.now(timezone.utc)
    assert {i["id"] for i in N.due_incidents(conn, INSTANCE, on(min_kaspersky_severity=2, min_agent_severity=0), now)} \
        == {data["threat"], data["agent"]}
    assert data["rule"] in {i["id"] for i in N.due_incidents(  # a setting saved before 12/03 can still include rules
        conn, INSTANCE, on(sources=["rules"], min_kaspersky_severity=2, min_agent_severity=0), now)}
    assert N.due_incidents(conn, INSTANCE, on(sources=["agent"]), now) == []
    assert N.due_incidents(conn, INSTANCE, on(min_kaspersky_severity=0, min_agent_severity=4), now) == []
    late = N.NotifySettings(incidents_on=True, incidents_since=datetime.now(timezone.utc) + timedelta(minutes=1))
    assert N.due_incidents(conn, INSTANCE, late, now + timedelta(minutes=2)) == []  # older than turning it on


def test_waits_for_the_agent_review(conn):
    now = datetime.now(timezone.utc)
    new = conn.execute(
        "INSERT INTO incidents (source, source_instance, rule_id, group_key, entry_point, title, vendor_severity, "
        "device_ids, device_names, first_seen, last_seen) VALUES ('kaspersky', %s, 'threat', 'x', 'C', 'New threat', 4, "
        "%s, %s, now(), now()) RETURNING id", (INSTANCE, [PC], ["LAB-PC01"])).fetchone()[0]
    assert new not in {i["id"] for i in N.due_incidents(conn, INSTANCE, on(), now)}
    assert new in {i["id"] for i in N.due_incidents(conn, INSTANCE, on(), now + timedelta(minutes=16))}


def test_failed_sends_are_retried_three_times(conn):
    now = datetime.now(timezone.utc)
    s = on(min_minutes_between=0)
    for _ in range(3):
        r = N.incident_step(conn, INSTANCE, WEB, s, now, Outbox(fail=True))
        assert r["sent"] == 0 and "server down" in r["errors"][0]
    assert N.incident_step(conn, INSTANCE, WEB, s, now, Outbox()) == {"sent": 0}
    statuses = [x["status"] for x in N.recent(conn)]
    assert statuses == ["failed"] * 3


def test_people_choose_and_need_the_ability(site, db_url):
    app, admin, ids = site
    analyst = analyst_for(app, admin)
    allowed = analyst_for(app, admin, abilities=["incident_emails"], email="watcher@example.com")
    with connect(db_url) as c:
        assert [p["email"] for p in N.recipients(c, "incident")] == [ADMIN, "watcher@example.com"]
    admin.patch("/api/me", json={"email_incidents": False})
    allowed.patch("/api/me", json={"email_weekly": False})
    with connect(db_url) as c:
        assert [p["email"] for p in N.recipients(c, "incident")] == ["watcher@example.com"]
        assert [p["email"] for p in N.recipients(c, "weekly")] == [ADMIN]
    assert analyst.get("/api/me").json()["user"]["email_incidents"] is True  # their switch, but no ability


def test_no_recipients_is_recorded_once(conn):
    conn.execute("UPDATE users SET email_incidents = false")
    now = datetime.now(timezone.utc)
    r = N.incident_step(conn, INSTANCE, WEB, on(min_minutes_between=0), now, Outbox())
    assert r["sent"] == 0 and len(r["no_recipients"]) == 1
    assert N.incident_step(conn, INSTANCE, WEB, on(min_minutes_between=0), now, Outbox()) == {"sent": 0}


def test_weekly_report_once_per_period(conn):
    s = N.NotifySettings(weekly_on=True, weekly_day=6, weekly_hour=8)
    sunday_9 = datetime(2026, 12, 6, 9, 0, tzinfo=RIYADH)  # a Sunday
    assert N.weekly_period(s, sunday_9, RIYADH) == datetime(2026, 12, 6, 8, 0, tzinfo=RIYADH)
    assert N.weekly_period(s, sunday_9.replace(hour=7), RIYADH) == datetime(2026, 11, 29, 8, 0, tzinfo=RIYADH)
    now = N.weekly_period(s, datetime.now(RIYADH), RIYADH) + timedelta(hours=1)
    box = Outbox()
    r = N.weekly_step(conn, INSTANCE, WEB, s, now, box)
    assert r["sent"] == 1 and box.sent[0]["subject"].startswith("[soc-lens] Weekly report")
    assert "Top incidents" in box.sent[0]["html"] and "Average health" in box.sent[0]["text"]
    assert N.weekly_step(conn, INSTANCE, WEB, s, now + timedelta(hours=2), box) == {"done": r["period"]}
    assert N.weekly_step(conn, INSTANCE, WEB, s, now + timedelta(days=3), box).get("missed")


def test_settings_page_and_test_email(site):
    app, admin, ids = site
    r = admin.put("/api/settings/notifications", json={**N.NotifySettings().model_dump(mode="json"), "incidents_on": True})
    value = r.json()["notifications"]["value"]
    assert value["incidents_on"] is True and value["incidents_since"]
    assert admin.put("/api/settings/notifications", json={**value, "min_agent_severity": 7}).status_code == 400
    assert r.json()["notifications"]["recipients"]["incident"][0]["email"] == ADMIN
    t = admin.post("/api/emails/test", json={"kind": "weekly"})
    assert t.status_code == 400 and "Mail is not set up" in t.json()["detail"]
    analyst = analyst_for(app, admin)
    assert analyst.get("/api/emails").status_code == 403
    assert admin.get("/api/emails").json() == {"items": []}


def test_email_text_is_escaped(conn):
    rows = [{"id": 1, "entry_point": "C", "title": "<script>x</script>", "vendor_severity": 4, "agent_severity": None,
             "device_names": ["<b>PC</b>"], "last_seen": datetime.now(timezone.utc), "details": {}}]
    subject, text, body = N.incident_email(rows, {}, "http://soc.test", RIYADH, "<i>Eve</i>")
    assert "<script>" not in body and "&lt;script&gt;" in body and "&lt;i&gt;Eve" in body
