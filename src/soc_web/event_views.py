"""The Events page (batch 7, 12/13; docs/architecture.md, "Events page").

Every event soc-lens collected, also those that never became an alert. Filtered and sorted by when it
happened on the device (KSC's registration time when that is missing), shown in the display time zone
(Settings -> Agent, Asia/Riyadh). Filters: time range, device, group, Kaspersky severity, event type,
in an alert or not, and a search. A chart by hour or day, the top types and devices, a list of 50 per page,
one event in full, and a CSV of the filter (up to 10,000 rows).
"""

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from psycopg.rows import dict_row

from soc_core.agent_settings import load_agent_settings
from source_kaspersky.agent_context import text_details
from source_kaspersky.parse import SOURCE
from source_kaspersky.rules import TYPE_KEY_SQL

from .users import UserError
from .views import PAGE_SIZE, _jsonable, _paging

EXPORT_ROWS = 10_000
RANGES = {"1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
WHEN = "COALESCE(e.occurred_at, e.registered_at)"  # when it happened (the index events_happened)
TYPE_KEY = TYPE_KEY_SQL.format(a="e.")
GROUP = "COALESCE(d.group_path, d.group_name, e.reporter_group)"
_COLS = (f"e.id, {WHEN} AS time, e.occurred_at, e.registered_at, e.collected_at, e.subject_device_id, "
         "e.subject_device_name, e.reporter_device_name, e.product, e.event_type, e.event_name, e.vendor_severity, "
         "e.task_name, e.threat_name, e.object_name, e.user_name, e.sha256, "
         f"{TYPE_KEY} AS type_key, {GROUP} AS group_name, "
         "(SELECT ae.alert_id FROM alert_events ae WHERE ae.event_id = e.id ORDER BY ae.alert_id LIMIT 1) AS alert_id")
_FROM = ("FROM events e LEFT JOIN devices d ON d.source = e.source AND d.source_instance = e.source_instance "
         "AND d.device_id = e.subject_device_id")


@dataclass
class Filters:
    range: str = "24h"            # 1h, 24h, 7d, 30d or custom (start, end)
    start: str = ""               # custom, local time "YYYY-MM-DDTHH:MM"
    end: str = ""
    device: str = ""              # device id
    group: str = ""
    severities: list[int] = field(default_factory=list)   # 1..4, 0 = none
    types: list[str] = field(default_factory=list)        # type keys
    in_alert: str = "any"         # yes, no, any
    q: str = ""


def _tz(conn) -> ZoneInfo:
    return ZoneInfo(load_agent_settings(conn).display_timezone)


def _local(text: str, tz: ZoneInfo) -> datetime:
    try:
        return datetime.fromisoformat(text.strip()).replace(tzinfo=tz)
    except ValueError:
        raise UserError(f"Not a date and time: {text!r} (use YYYY-MM-DD HH:MM).") from None


def window(f: Filters, tz: ZoneInfo, now: datetime) -> tuple[datetime, datetime]:
    if f.range in RANGES:
        return now - RANGES[f.range], now
    if f.range != "custom":
        raise UserError("Unknown time range.")
    start, end = _local(f.start, tz), (_local(f.end, tz) if f.end.strip() else now)
    if end <= start:
        raise UserError("The end must be after the start.")
    if end - start > timedelta(days=366):
        raise UserError("Choose at most a year.")
    return start, end


def _where(conn, instance: str, f: Filters, now: datetime) -> tuple[list[str], list[Any], datetime, datetime, ZoneInfo]:
    tz = _tz(conn)
    start, end = window(f, tz, now)
    where = ["e.source = %s", "e.source_instance = %s", f"{WHEN} >= %s", f"{WHEN} < %s"]
    args: list[Any] = [SOURCE, instance, start, end]
    if f.device:
        where.append("e.subject_device_id = %s")
        args.append(f.device)
    if f.group:
        where.append(f"{GROUP} = %s")
        args.append(f.group)
    if f.severities:
        sev = [s for s in f.severities if s in (1, 2, 3, 4)]
        part = ["e.vendor_severity = ANY(%s)"] if sev else []
        if 0 in f.severities:
            part.append("e.vendor_severity IS NULL")
        where.append("(" + " OR ".join(part) + ")")
        if sev:
            args.append(sev)
    if f.types:
        where.append(f"{TYPE_KEY} = ANY(%s)")
        args.append(f.types)
    if f.in_alert in ("yes", "no"):
        where.append(("" if f.in_alert == "yes" else "NOT ") + "EXISTS (SELECT 1 FROM alert_events ae WHERE ae.event_id = e.id)")
    if f.q.strip():
        q = f"%{f.q.strip()}%"
        where.append("(e.description ILIKE %s OR e.object_name ILIKE %s OR e.threat_name ILIKE %s OR e.user_name ILIKE %s "
                     "OR e.sha256 ILIKE %s OR e.md5 ILIKE %s OR e.event_name ILIKE %s OR e.task_name ILIKE %s "
                     "OR e.subject_device_name ILIKE %s OR e.id::text = %s)")
        args += [q] * 9 + [re.sub(r"^(#|event\s*)", "", f.q.strip(), flags=re.I)]
    return where, args, start, end, tz


# KSC names its own programs with codes; people see the name.
PRODUCT_NAMES = {"1093": "Kaspersky Security Center", "1103": "Network Agent", "KES": "Kaspersky Endpoint Security"}


def product_name(code: str | None) -> str | None:
    return PRODUCT_NAMES.get(code, code) if code else code


def _item(r: dict[str, Any]) -> dict[str, Any]:
    out = _jsonable(r)
    if "product" in out:
        out["product"] = product_name(out["product"])
    out["name"] = r["type_key"].split("|", 1)[1] if r["type_key"] else r["event_name"]
    return out


def events_list(conn, instance: str, f: Filters, page: int = 1, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    where, args, start, end, tz = _where(conn, instance, f, now)
    sql_where = " AND ".join(where)
    total = conn.execute(f"SELECT count(*) {_FROM} WHERE {sql_where}", args).fetchone()[0]
    offset, paging = _paging(page, total)
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(f"SELECT {_COLS} {_FROM} WHERE {sql_where} ORDER BY {WHEN} DESC, e.id DESC LIMIT %s OFFSET %s",
                    (*args, PAGE_SIZE, offset))
        rows = cur.fetchall()
    return {"items": [_item(r) for r in rows], "from": start.isoformat(), "to": end.isoformat(), "tz": str(tz),
            **paging}


def events_summary(conn, instance: str, f: Filters, now: datetime | None = None) -> dict[str, Any]:
    """The chart (by hour up to 2 days, else by day, in local time), totals by severity, top 5 types and devices."""
    now = now or datetime.now(timezone.utc)
    where, args, start, end, tz = _where(conn, instance, f, now)
    sql_where = " AND ".join(where)
    unit = "hour" if end - start <= timedelta(days=2) else "day"
    rows = conn.execute(
        f"SELECT date_trunc('{unit}', {WHEN} AT TIME ZONE %s) AS b, COALESCE(e.vendor_severity, 0), count(*) "
        f"{_FROM} WHERE {sql_where} GROUP BY 1, 2", (str(tz), *args)).fetchall()
    counts: dict[datetime, dict[str, int]] = {}
    for b, sev, n in rows:
        counts.setdefault(b, {"0": 0, "1": 0, "2": 0, "3": 0, "4": 0})[str(sev)] += n
    # every bucket in the window, empty ones too
    step = timedelta(hours=1) if unit == "hour" else timedelta(days=1)
    t = start.astimezone(tz).replace(tzinfo=None, minute=0, second=0, microsecond=0)
    if unit == "day":
        t = t.replace(hour=0)
    last = end.astimezone(tz).replace(tzinfo=None)
    buckets = []
    while t < last and len(buckets) < 400:
        buckets.append({"t": t.isoformat(), **counts.get(t, {"0": 0, "1": 0, "2": 0, "3": 0, "4": 0})})
        t += step
    by_sev = {k: sum(b[k] for b in buckets) for k in ("0", "1", "2", "3", "4")}
    top_types = conn.execute(f"SELECT {TYPE_KEY}, count(*) {_FROM} WHERE {sql_where} GROUP BY 1 ORDER BY 2 DESC, 1 "
                             "LIMIT 5", args).fetchall()
    top_devices = conn.execute(f"SELECT e.subject_device_id, max(e.subject_device_name), count(*) {_FROM} "
                               f"WHERE {sql_where} AND e.subject_device_id IS NOT NULL GROUP BY 1 ORDER BY 3 DESC, 2 "
                               "LIMIT 5", args).fetchall()
    return {"unit": unit, "buckets": buckets, "by_severity": by_sev, "total": sum(by_sev.values()),
            "top_types": [{"key": k, "name": k.split("|", 1)[1], "count": n} for k, n in top_types],
            "top_devices": [{"id": i, "name": nm or i, "count": n} for i, nm, n in top_devices],
            "from": start.isoformat(), "to": end.isoformat(), "tz": str(tz)}


def events_options(conn, instance: str) -> dict[str, Any]:
    """What the filters offer: devices, groups, event types (with Settings -> Event types' names)."""
    devices = conn.execute("SELECT device_id, COALESCE(device_name, netbios_name, device_id) FROM devices "
                           "WHERE source = %s AND source_instance = %s ORDER BY 2", (SOURCE, instance)).fetchall()
    groups = conn.execute("SELECT DISTINCT COALESCE(group_path, group_name) FROM devices WHERE source = %s "
                          "AND source_instance = %s AND COALESCE(group_path, group_name) IS NOT NULL ORDER BY 1",
                          (SOURCE, instance)).fetchall()
    types = conn.execute("SELECT type_key, name, event_count FROM event_types WHERE source = %s AND source_instance = %s "
                         "ORDER BY event_count DESC, name", (SOURCE, instance)).fetchall()
    return {"devices": [{"id": i, "name": n} for i, n in devices], "groups": [g for (g,) in groups],
            "types": [{"key": k, "name": n, "count": c} for k, n, c in types], "tz": str(_tz(conn))}


def event_detail(conn, instance: str, event_id: int) -> dict[str, Any]:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(f"SELECT {_COLS}, e.description, e.md5, e.task_id, e.product_version, e.reporter_ip, "
                    f"e.subject_match, e.raw {_FROM} WHERE e.id = %s AND e.source = %s AND e.source_instance = %s",
                    (event_id, SOURCE, instance))
        row = cur.fetchone()
        if not row:
            raise UserError("No such event.")
        cur.execute("SELECT a.id, a.title, a.status, ia.incident_id, i.title AS incident_title FROM alert_events ae "
                    "JOIN alerts a ON a.id = ae.alert_id LEFT JOIN incident_alerts ia ON ia.alert_id = a.id "
                    "LEFT JOIN incidents i ON i.id = ia.incident_id WHERE ae.event_id = %s ORDER BY a.id", (event_id,))
        alerts = cur.fetchall()
    out = _item(row)
    details, text = text_details(row["description"])
    out["details"], out["text"] = details or {}, text
    out["alerts"] = [_jsonable(a) for a in alerts]
    out["reporter_ip"] = str(row["reporter_ip"]) if row["reporter_ip"] else None
    return out


def _cell(v: Any) -> Any:
    """Event text comes from devices and users: a cell starting with = + - @ would run as a formula in Excel."""
    return "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def events_csv(conn, instance: str, f: Filters, now: datetime | None = None) -> tuple[str, int]:
    """The filter as CSV (newest first, up to EXPORT_ROWS), times in local time. Returns (text, rows)."""
    now = now or datetime.now(timezone.utc)
    where, args, _, _, tz = _where(conn, instance, f, now)
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(f"SELECT {_COLS}, e.description {_FROM} WHERE {' AND '.join(where)} "
                    f"ORDER BY {WHEN} DESC, e.id DESC LIMIT %s", (*args, EXPORT_ROWS))
        rows = cur.fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["event_id", f"time ({tz})", "device", "group", "event_type", "name", "kaspersky_severity", "product", "task",
                "threat", "object", "user", "sha256", "alert", "text"])
    for r in rows:
        w.writerow([_cell(x) for x in [r["id"], r["time"].astimezone(tz).strftime("%Y-%m-%d %H:%M:%S") if r["time"] else "",
                    r["subject_device_name"] or "", r["group_name"] or "", r["event_type"], _item(r)["name"] or "",
                    r["vendor_severity"] or "", product_name(r["product"]) or "", r["task_name"] or "", r["threat_name"] or "", r["object_name"] or "",
                    r["user_name"] or "", r["sha256"] or "", f"ALR-{r['alert_id']}" if r["alert_id"] else "",
                    (r["description"] or "").replace("\r\n", " | ").replace("\n", " | ")]])
    return "﻿" + buf.getvalue(), len(rows)
