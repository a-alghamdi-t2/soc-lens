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


def test_incident_emails_are_paused_until_batch_6(conn):
    """12/13: alerts are not emailed; incident emails come back with real incidents. The settings stay."""
    box, now = Outbox(), datetime.now(timezone.utc)
    N.save_notify_settings(conn, {**on(min_minutes_between=0).model_dump(mode="json"), "incidents_on": True}, ADMIN,
                           now - timedelta(hours=1))
    assert N.load_notify_settings(conn).incidents_on
    assert N.notify_step(conn, INSTANCE, WEB, now, box) == {} and box.sent == []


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


def test_weekly_report_once_per_period(conn):
    s = N.NotifySettings(weekly_on=True, weekly_day=6, weekly_hour=8)
    sunday_9 = datetime(2026, 12, 6, 9, 0, tzinfo=RIYADH)  # a Sunday
    assert N.weekly_period(s, sunday_9, RIYADH) == datetime(2026, 12, 6, 8, 0, tzinfo=RIYADH)
    assert N.weekly_period(s, sunday_9.replace(hour=7), RIYADH) == datetime(2026, 11, 29, 8, 0, tzinfo=RIYADH)
    now = N.weekly_period(s, datetime.now(RIYADH), RIYADH) + timedelta(hours=1)
    box = Outbox()
    r = N.weekly_step(conn, INSTANCE, WEB, s, now, box)
    assert r["sent"] == 1 and box.sent[0]["subject"].startswith("[soc-lens] Weekly report")
    assert "Top alerts" in box.sent[0]["html"] and "Average health" in box.sent[0]["text"]
    assert "Alerts opened: 0. Closed: 0. Open now: 2." in box.sent[0]["text"]  # the seed alerts are older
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
    t = admin.post("/api/emails/test", json={"kind": "incident"})
    assert t.status_code == 400
    analyst = analyst_for(app, admin)
    assert analyst.get("/api/emails").status_code == 403
    assert admin.get("/api/emails").json() == {"items": []}


def test_email_text_is_escaped(conn):
    now = datetime.now(timezone.utc)
    d = N.weekly_data(conn, INSTANCE, now - timedelta(days=7), now, now)
    d["top"] = [{"id": 1, "title": "<script>x</script>", "vendor_severity": 4, "agent_severity": None,
                 "device_names": ["<b>PC</b>"], "status": "open"}]
    subject, text, body = N.weekly_email(d, "http://soc.test", RIYADH, "<i>Eve</i>")
    assert "<script>" not in body and "&lt;script&gt;" in body and "&lt;i&gt;Eve" in body and "ALR-1" in body
