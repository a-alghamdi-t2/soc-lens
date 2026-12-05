"""Incident emails and the weekly report (step 8e). Runs inside the web app, once a minute.

Who gets them: active people who are admins or have "Get emails", and who left their own switch on
(Account page). Rules against flooding, all on Settings > Notifications:
- only incidents opened after incident emails were turned on (and at most a day old);
- Kaspersky severity at or above one level, or the agent's at or above another;
- wait up to N minutes for the agent's review, so the email can say what the agent thinks;
- at most one email every N minutes: what arrives meanwhile goes into one email (up to M incidents);
- each incident is emailed once; a failed send is tried again, at most 3 times.
The weekly report goes out once per period, at the chosen day and hour (Asia/Riyadh).
"""

import html
import logging
import threading
from datetime import datetime, timedelta
from typing import Any, Callable, Literal
from zoneinfo import ZoneInfo

import psycopg
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from soc_core.agent_settings import load_agent_settings
from soc_core.app_settings import get_setting, set_setting
from source_kaspersky.parse import SOURCE

from . import mail
from .settings import WebSettings
from .views import ENTRY, _healths

log = logging.getLogger("soc_web.notify")

SETTING_KEY = "notifications"
MAX_TRIES = 3
KSEV = {1: "Info", 2: "Warning", 3: "Error", 4: "Critical"}
KCOLOR = {1: "#8D92A3", 2: "#E5C15F", 3: "#F59E5B", 4: "#F26D6D"}
ACOLOR = {1: "#7C8CFF", 2: "#E5C15F", 3: "#F59E5B", 4: "#F26D6D"}
SOURCE_NAME = {"rules": "soc-lens rule", "kaspersky": "Kaspersky alert", "agent": "Agent finding"}
ACTION = {"none": "No action needed", "full_scan": "Run a full scan", "update_databases": "Update the databases",
          "contact_user": "Contact the user", "check_with_it": "Check with IT"}
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


class NotifySettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incidents_on: bool = False
    incidents_since: datetime | None = None  # set when turned on: older incidents are never emailed
    # "rules" stays accepted for settings saved before 12/03; our rules make notifications now, never emailed
    sources: list[Literal["rules", "kaspersky", "agent"]] = ["kaspersky", "agent"]
    min_kaspersky_severity: int = Field(4, ge=0, le=4)  # 0 = Kaspersky's severity alone never sends
    min_agent_severity: int = Field(3, ge=0, le=4)      # 0 = the agent's severity alone never sends
    wait_for_review_minutes: int = Field(15, ge=0, le=240)
    min_minutes_between: int = Field(10, ge=0, le=1440)
    max_per_email: int = Field(10, ge=1, le=50)
    weekly_on: bool = False
    weekly_day: int = Field(6, ge=0, le=6)   # 0 Monday .. 6 Sunday
    weekly_hour: int = Field(8, ge=0, le=23)


def load_notify_settings(conn) -> NotifySettings:
    value = get_setting(conn, SETTING_KEY)
    return NotifySettings() if value is None else NotifySettings.model_validate(value)


def save_notify_settings(conn, value: dict[str, Any], by: str, now: datetime) -> NotifySettings:
    old = load_notify_settings(conn)
    new = NotifySettings.model_validate({**value, "incidents_since": old.incidents_since})
    if new.incidents_on and not old.incidents_on:
        new.incidents_since = now
    set_setting(conn, SETTING_KEY, new.model_dump(mode="json"), by)
    return new


def recipients(conn, kind: str) -> list[dict[str, str]]:
    column = "email_incidents" if kind == "incident" else "email_weekly"
    rows = conn.execute(
        f"SELECT email, name FROM users WHERE NOT disabled AND {column} "
        "AND (is_admin OR 'incident_emails' = ANY(abilities)) ORDER BY email").fetchall()
    return [{"email": e, "name": n} for e, n in rows]


def _record(conn, kind: str, subject: str, status: str, people: list[str], incident_ids: list[int] | None = None,
            period: str | None = None, error: str | None = None) -> int:
    return conn.execute(
        "INSERT INTO notifications (kind, incident_ids, period, recipients, subject, status, error) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (kind, incident_ids or [], period, people, subject, status, error)).fetchone()[0]


def _send_all(web: WebSettings, people: list[dict[str, str]], subject: str, render: Callable[[str], tuple[str, str]],
              send: Callable) -> tuple[list[str], list[str]]:
    sent, errors = [], []
    for p in people:
        text, body = render(p["name"] or p["email"])
        try:
            send(web, p["email"], subject, text, body)
            sent.append(p["email"])
        except mail.MailError as exc:
            errors.append(f"{p['email']}: {exc}")
    return sent, errors


# ---------- incident emails ----------

def due_incidents(conn, instance: str, s: NotifySettings, now: datetime) -> list[dict[str, Any]]:
    if not s.incidents_on or not s.sources:
        return []
    since = max(s.incidents_since or now, now - timedelta(days=1))
    k = s.min_kaspersky_severity or 99
    a = s.min_agent_severity or 99
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(
            "SELECT i.id, i.entry_point, i.title, i.vendor_severity, i.agent_severity, i.device_names, i.first_seen, "
            "i.last_seen, i.event_count, i.created_at, i.details FROM incidents i "
            "WHERE i.source = %s AND i.source_instance = %s AND i.status = 'open' AND i.created_at >= %s "
            "AND i.entry_point = ANY(%s) AND (i.vendor_severity >= %s OR i.agent_severity >= %s) "
            "AND NOT EXISTS (SELECT 1 FROM notifications n WHERE n.kind = 'incident' AND i.id = ANY(n.incident_ids) "
            "                AND n.status IN ('sent', 'no_recipients')) "
            "AND (SELECT count(*) FROM notifications n WHERE n.kind = 'incident' AND i.id = ANY(n.incident_ids) "
            "     AND n.status = 'failed') < %s "
            "ORDER BY GREATEST(COALESCE(i.vendor_severity, 0), COALESCE(i.agent_severity, 0)) DESC, i.created_at",
            (SOURCE, instance, since, [{v: k2 for k2, v in ENTRY.items()}[x] for x in s.sources], k, a, MAX_TRIES))
        rows = cur.fetchall()
    wait = timedelta(minutes=s.wait_for_review_minutes)
    # Not reviewed yet and still young: wait for the agent, so the email can include its view.
    return [r for r in rows if r["agent_severity"] is not None or r["entry_point"] == "A" or now - r["created_at"] >= wait]


def _reviews(conn, ids: list[int]) -> dict[int, dict[str, Any]]:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT DISTINCT ON (incident_id) incident_id, summary, recommended_action FROM verdicts "
                    "WHERE incident_id = ANY(%s) ORDER BY incident_id, id DESC", (ids,))
        return {r["incident_id"]: r for r in cur.fetchall()}


def _sev(label: str, value: str, color: str) -> str:
    """A small label and value, as the web app shows severities: a coloured square, then the words."""
    f = mail.FONT
    return (f'<td style="padding:0 22px 0 0;vertical-align:top"><div style="font:12px {f};color:{mail.MUTED};padding-bottom:3px">{html.escape(label)}</div>'
            f'<div style="font:13.5px {f};color:{mail.TEXT};white-space:nowrap"><span style="display:inline-block;width:8px;height:8px;'
            f'border-radius:2px;background:{color};margin-right:7px"></span>{html.escape(value)}</div></td>')


def _severities(vs: int | None, ag: int | None) -> str:
    return (_sev("Kaspersky", KSEV[vs] if vs else "None", KCOLOR[vs] if vs else mail.FAINT)
            + _sev("Agent", f"{ag}/4" if ag else "Not reviewed", ACOLOR[ag] if ag else mail.FAINT))


def incident_email(incidents: list[dict[str, Any]], reviews: dict[int, dict], base_url: str, tz: ZoneInfo,
                   name: str) -> tuple[str, str, str]:
    """Subject, plain text and HTML for one email about one or more incidents."""
    e = html.escape
    n = len(incidents)
    subject = f"[soc-lens] INC-{incidents[0]['id']} {incidents[0]['title']}" if n == 1 else f"[soc-lens] {n} new incidents"
    f = mail.FONT
    cards, lines = [], []
    for i in incidents:
        url = f"{base_url}/incidents?status=all&id={i['id']}"
        review = reviews.get(i["id"])
        summary = review["summary"] if review else ((i["details"] or {}).get("summary") if i["entry_point"] == "A" else None)
        action = (review or {}).get("recommended_action") or ((i["details"] or {}).get("recommended_action") if i["entry_point"] == "A" else None)
        vs, ag = i["vendor_severity"], i["agent_severity"]
        seen = i["last_seen"].astimezone(tz)
        when = f"{seen.day} {seen:%b, %H:%M}"
        source = SOURCE_NAME[ENTRY[i["entry_point"]]]
        devices = ", ".join(i["device_names"]) or "No device"
        agent = ""
        if summary:
            agent = (f'<div style="margin-top:14px;padding:12px 14px;border-left:2px solid {mail.ACCENT};background:#151827;border-radius:0 8px 8px 0;'
                     f'font:13.5px/1.6 {f};color:{mail.SOFT}"><div style="font:600 12px {f};color:{mail.TEXT};padding-bottom:4px">What the agent found</div>{e(summary)}'
                     + (f'<div style="padding-top:6px;color:{mail.TEXT}">Recommended: {e(ACTION.get(action, action))}</div>' if action else '') + '</div>')
        cards.append(f"""
<tr><td style="padding:0 0 12px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:{mail.BG};border:1px solid {mail.BORDER};border-radius:10px">
<tr><td style="padding:16px 18px">
<div style="font:12px 'JetBrains Mono',Consolas,monospace;color:{mail.FAINT};padding-bottom:6px">INC-{i['id']}</div>
<div style="font:600 15px/1.4 {f};color:{mail.TEXT};padding-bottom:4px">{e(i['title'])}</div>
<div style="font:12.5px/1.5 {f};color:{mail.MUTED};padding-bottom:14px">{e(source)}, {e(devices)}, {e(when)}</div>
<table role="presentation" cellspacing="0" cellpadding="0"><tr>{_severities(vs, ag)}</tr></table>
{agent}
<div style="padding-top:14px"><a href="{e(url)}" style="font:600 13px {f};color:{mail.ACCENT};text-decoration:none">Open in soc-lens</a></div>
</td></tr></table>
</td></tr>""")
        lines.append(f"INC-{i['id']} {i['title']}\n  {source}, {devices}, {when}\n"
                     f"  Kaspersky: {KSEV.get(vs, 'none')}. Agent: {f'{ag}/4' if ag else 'not reviewed'}."
                     + (f"\n  The agent: {summary}" if summary else "") + f"\n  {url}")
    title = "New incident" if n == 1 else f"{n} new incidents"
    intro = f"Hello {e(name)}, soc-lens opened {'an incident' if n == 1 else f'{n} incidents'} that match your alert rules."
    body = f'<tr><td><table role="presentation" width="100%" cellspacing="0" cellpadding="0">{"".join(cards)}</table></td></tr>'
    after = "You get this because you can get emails in soc-lens. Turn them off on your account page."
    text = f"Hello {name},\n\n" + "\n\n".join(lines) + "\n\n" + after + "\n"
    return subject, text, mail._layout(title, intro, None, None, after, body=body, width=600)


def incident_step(conn, instance: str, web: WebSettings, s: NotifySettings, now: datetime, send=None) -> dict:
    send = send or mail.send
    last = conn.execute("SELECT max(created_at) FROM notifications WHERE kind = 'incident' AND status = 'sent'").fetchone()[0]
    if s.min_minutes_between and last and now - last < timedelta(minutes=s.min_minutes_between):
        return {"waiting": True}
    due = due_incidents(conn, instance, s, now)[: s.max_per_email]
    if not due:
        return {"sent": 0}
    ids = [i["id"] for i in due]
    reviews = _reviews(conn, ids)
    tz = ZoneInfo(load_agent_settings(conn).display_timezone)
    base = web.public_url
    people = recipients(conn, "incident")
    subject = incident_email(due, reviews, base, tz, "")[0]
    if not people:
        _record(conn, "incident", subject, "no_recipients", [], ids)
        return {"sent": 0, "no_recipients": ids}
    sent, errors = _send_all(web, people, subject, lambda name: incident_email(due, reviews, base, tz, name)[1:], send)
    _record(conn, "incident", subject, "sent" if sent else "failed", sent, ids, error="; ".join(errors) or None)
    return {"sent": len(sent), "incidents": ids, "errors": errors}


# ---------- weekly report ----------

def weekly_period(s: NotifySettings, now: datetime, tz: ZoneInfo) -> datetime:
    """The latest scheduled report time at or before now (local time)."""
    local = now.astimezone(tz)
    at = (local - timedelta(days=(local.weekday() - s.weekly_day) % 7)).replace(
        hour=s.weekly_hour, minute=0, second=0, microsecond=0)
    return at - timedelta(days=7) if at > local else at


def weekly_data(conn, instance: str, start: datetime, end: datetime, now: datetime) -> dict[str, Any]:
    q = lambda sql, *a: conn.execute(sql, a).fetchone()  # noqa: E731
    opened = conn.execute(
        "SELECT entry_point, count(*) FROM incidents WHERE source = %s AND source_instance = %s "
        "AND created_at >= %s AND created_at < %s GROUP BY 1", (SOURCE, instance, start, end)).fetchall()
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT id, title, entry_point, vendor_severity, agent_severity, device_names, status FROM incidents "
                    "WHERE source = %s AND source_instance = %s AND created_at >= %s AND created_at < %s "
                    "ORDER BY GREATEST(COALESCE(vendor_severity, 0), COALESCE(agent_severity, 0)) DESC, created_at DESC LIMIT 5",
                    (SOURCE, instance, start, end))
        top = cur.fetchall()
    _, pairs, contact_days = _healths(conn, instance, now)
    scores = [h.score for _, h in pairs]
    from .views import _not_reporting
    return {
        "start": start, "end": end,
        "opened": {ENTRY[k]: n for k, n in opened},
        "closed": q("SELECT count(*) FROM incidents WHERE source = %s AND source_instance = %s AND closed_at >= %s "
                    "AND closed_at < %s", SOURCE, instance, start, end)[0],
        "open_now": q("SELECT count(*) FROM incidents WHERE source = %s AND source_instance = %s AND status = 'open'",
                      SOURCE, instance)[0],
        "events": q("SELECT count(*) FROM events WHERE source = %s AND source_instance = %s "
                    "AND collected_at >= %s AND collected_at < %s", SOURCE, instance, start, end)[0],
        "sweeps": q("SELECT count(*), (SELECT count(*) FROM sweep_findings f JOIN agent_runs r ON r.id = f.run_id "
                    " WHERE r.source_instance = %s AND r.started_at >= %s AND r.started_at < %s) "
                    "FROM agent_runs WHERE source_instance = %s AND trigger = 'sweep' AND started_at >= %s AND started_at < %s",
                    instance, start, end, instance, start, end),
        "actions": q("SELECT count(*) FILTER (WHERE status = 'done'), count(*) FILTER (WHERE status = 'failed'), count(*) "
                     "FROM actions WHERE source_instance = %s AND requested_at >= %s AND requested_at < %s", instance, start, end),
        "devices": len(pairs), "avg_health": round(sum(scores) / len(scores)) if scores else None,
        "critical": sorted(d.device_name or d.device_id for d, h in pairs if h.critical),
        "silent": sorted(d.device_name or d.device_id for d, h in pairs if _not_reporting(d, now, contact_days)),
        "top": top,
        "notifications": q("SELECT count(*) FROM rule_notifications WHERE source = %s AND source_instance = %s "
                           "AND created_at >= %s AND created_at < %s", SOURCE, instance, start, end)[0],
    }


def weekly_email(d: dict[str, Any], base_url: str, tz: ZoneInfo, name: str) -> tuple[str, str, str]:
    e = html.escape
    f = mail.FONT
    start, end = d["start"].astimezone(tz), d["end"].astimezone(tz)
    span = f"{start.day} {start:%b} to {end.day} {end:%b %Y}"
    subject = f"[soc-lens] Weekly report, {span}"
    opened = sum(d["opened"].values())
    tiles = [("Incidents opened", opened), ("Closed", d["closed"]), ("Open now", d["open_now"]),
             ("Average health", f"{d['avg_health']}%" if d["avg_health"] is not None else "–")]
    tile_html = "".join(
        f'<td width="25%" style="padding:0 4px"><div style="background:{mail.BG};border:1px solid {mail.BORDER};border-radius:10px;padding:12px 14px">'
        f'<div style="font:12px {f};color:{mail.MUTED}">{e(label)}</div>'
        f'<div style="font:600 22px {f};color:{mail.TEXT};padding-top:4px">{e(str(value))}</div></div></td>'
        for label, value in tiles)
    # soc-lens rules make notifications since 12/03; "rules" is listed only if older incidents of that kind appear
    by_source = ", ".join(f"{SOURCE_NAME[k]} {d['opened'].get(k, 0)}" for k in ("kaspersky", "rules", "agent")
                          if k != "rules" or d["opened"].get(k))
    rows = "".join(
        f'<tr><td style="padding:10px 0;border-bottom:1px solid {mail.BORDER}">'
        f'<div style="font:12px Consolas,monospace;color:{mail.FAINT};padding-bottom:3px">INC-{t["id"]}{" (closed)" if t["status"] == "closed" else ""}</div>'
        f'<a href="{e(base_url)}/incidents?status=all&id={t["id"]}" style="font:500 14px/1.4 {f};color:{mail.TEXT};text-decoration:none">{e(t["title"])}</a>'
        f'<div style="font:12.5px {f};color:{mail.MUTED};padding:3px 0 8px">{e(", ".join(t["device_names"]) or "No device")}</div>'
        f'<table role="presentation" cellspacing="0" cellpadding="0"><tr>{_severities(t["vendor_severity"], t["agent_severity"])}</tr></table></td></tr>'
        for t in d["top"]) or f'<tr><td style="padding:8px 0;font:13px {f};color:{mail.MUTED}">No incidents this week.</td></tr>'
    sweeps, findings = d["sweeps"]
    done, failed, asked = d["actions"]
    facts = [
        ("Devices", f"{d['devices']}, critical: {', '.join(d['critical']) or 'none'}"),
        ("Not reporting to KSC", ", ".join(d["silent"]) or "none"),
        ("Events collected", f"{d['events']:,}"),
        ("Agent sweeps", f"{sweeps}, with {findings} finding{'' if findings == 1 else 's'}"),
        ("Actions", f"{asked} requested, {done} done, {failed} failed"),
        ("Notifications", f"{d.get('notifications', 0)} new this week (from soc-lens rules, e.g. failed updates)"),
    ]
    facts_html = "".join(
        f'<tr><td width="170" style="width:170px;padding:7px 12px 7px 0;font:13px {f};color:{mail.MUTED};border-bottom:1px solid {mail.BORDER};white-space:nowrap;vertical-align:top">{e(k)}</td>'
        f'<td style="padding:7px 0;font:13px {f};color:{mail.TEXT};border-bottom:1px solid {mail.BORDER}">{e(v)}</td></tr>' for k, v in facts)
    body = f"""
<tr><td style="padding:0 0 8px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="margin:0 -4px"><tr>{tile_html}</tr></table></td></tr>
<tr><td style="padding:0 0 20px;font:12.5px {f};color:{mail.MUTED}">Opened by source: {e(by_source)}</td></tr>
<tr><td style="padding:0 0 4px;font:600 14px {f};color:{mail.TEXT}">Top incidents</td></tr>
<tr><td style="padding:0 0 20px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0">{rows}</table></td></tr>
<tr><td style="padding:0 0 4px;font:600 14px {f};color:{mail.TEXT}">Devices and the agent</td></tr>
<tr><td style="padding:0 0 22px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0">{facts_html}</table></td></tr>"""
    intro = f"Hello {e(name)}, here is the week in soc-lens, {e(span)} (Asia/Riyadh time)."
    after = "You get this because you can get emails in soc-lens. Turn the weekly report off on your account page."
    text = (f"Hello {name},\n\nsoc-lens weekly report, {span}\n\n"
            f"Incidents opened: {opened} ({by_source}). Closed: {d['closed']}. Open now: {d['open_now']}.\n"
            f"Average health: {d['avg_health']}%\n" + "\n".join(f"{k}: {v}" for k, v in facts) + "\n\nTop incidents:\n"
            + ("\n".join(f"  INC-{t['id']} {t['title']}" for t in d["top"]) or "  none") + f"\n\n{base_url}/dashboard\n")
    return subject, text, mail._layout("Weekly report", intro, "Open soc-lens", f"{base_url}/dashboard", after, body=body, width=600)


def weekly_step(conn, instance: str, web: WebSettings, s: NotifySettings, now: datetime, send=None) -> dict:
    send = send or mail.send
    tz = ZoneInfo(load_agent_settings(conn).display_timezone)
    at = weekly_period(s, now, tz)
    if now.astimezone(tz) - at > timedelta(days=2):
        return {"missed": at.date().isoformat()}  # the app was off for too long; wait for the next one
    period = at.date().isoformat()
    tries = conn.execute("SELECT status FROM notifications WHERE kind = 'weekly' AND period = %s", (period,)).fetchall()
    if any(t[0] in ("sent", "no_recipients") for t in tries) or len(tries) >= MAX_TRIES:
        return {"done": period}
    data = weekly_data(conn, instance, at - timedelta(days=7), at, now)
    base = web.public_url
    subject = weekly_email(data, base, tz, "")[0]
    people = recipients(conn, "weekly")
    if not people:
        _record(conn, "weekly", subject, "no_recipients", [], period=period)
        return {"sent": 0, "period": period}
    sent, errors = _send_all(web, people, subject, lambda name: weekly_email(data, base, tz, name)[1:], send)
    _record(conn, "weekly", subject, "sent" if sent else "failed", sent, period=period, error="; ".join(errors) or None)
    return {"sent": len(sent), "period": period, "errors": errors}


def notify_step(conn, instance: str, web: WebSettings, now: datetime, send=None) -> dict:
    if not web.mail_ready:
        return {"skipped": "mail is not set up"}
    s = load_notify_settings(conn)
    out = {}
    if s.incidents_on:
        out["incidents"] = incident_step(conn, instance, web, s, now, send)
    if s.weekly_on:
        out["weekly"] = weekly_step(conn, instance, web, s, now, send)
    return out


def test_email(conn, instance: str, web: WebSettings, kind: str, to: str, name: str, now: datetime) -> None:
    """Send one example to the person asking (not recorded, no rules applied)."""
    tz = ZoneInfo(load_agent_settings(conn).display_timezone)
    base = web.public_url
    if kind == "weekly":
        subject, text, body = weekly_email(weekly_data(conn, instance, now - timedelta(days=7), now, now), base, tz, name)
    else:
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SELECT id, entry_point, title, vendor_severity, agent_severity, device_names, first_seen, last_seen, "
                        "event_count, created_at, details FROM incidents WHERE source = %s AND source_instance = %s "
                        "ORDER BY created_at DESC LIMIT 1", (SOURCE, instance))
            rows = cur.fetchall()
        if not rows:
            raise mail.MailError("There is no incident yet to show in an example.")
        subject, text, body = incident_email(rows, _reviews(conn, [rows[0]["id"]]), base, tz, name)
    mail.send(web, to, "[test] " + subject, text, body)


def recent(conn, limit: int = 30) -> list[dict[str, Any]]:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute("SELECT id, kind, incident_ids, period, recipients, subject, status, error, created_at "
                    "FROM notifications ORDER BY id DESC LIMIT %s", (limit,))
        return [{**r, "created_at": r["created_at"].isoformat()} for r in cur.fetchall()]


class Notifier:
    """Runs notify_step once a minute in a background thread of the web app."""

    def __init__(self, pool, instance: str, web: WebSettings, every: float = 60, now=None):
        self.pool, self.instance, self.web, self.every = pool, instance, web, every
        self.now = now or (lambda: datetime.now().astimezone())
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="soc-lens-notify", daemon=True)
        self._said_no_mail = False

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=10)

    def _run(self):
        while not self._stop.wait(self.every):
            try:
                with self.pool.connection() as conn:
                    result = notify_step(conn, self.instance, self.web, self.now())
                if result.get("skipped") and not self._said_no_mail:
                    log.warning("Notifications: %s.", result["skipped"])
                    self._said_no_mail = True
                for kind in ("incidents", "weekly"):
                    r = result.get(kind) or {}
                    if r.get("sent"):
                        log.info("Notifications: %s email sent to %s people.", kind, r["sent"])
                    for err in r.get("errors") or []:
                        log.warning("Notifications: %s", err)
            except Exception:  # never let one bad cycle stop the loop
                log.exception("Notifications: this cycle failed")
