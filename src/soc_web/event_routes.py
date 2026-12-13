"""API for the Events page (batch 7, 12/13). Needs the Events page."""

from datetime import datetime

import psycopg
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response

from . import event_views as EV
from .app import db, need_page
from .data_routes import _instance
from .users import User

router = APIRouter(prefix="/api/events")


def filters(range: str = "24h", start: str = "", end: str = "", device: str = "", group: str = "", sev: str = "",
            type: list[str] = Query(default=[]), in_alert: str = "any", q: str = "") -> EV.Filters:
    """Query parameters: range=1h|24h|7d|30d|custom (start, end in local time), sev=1,2 (0 = none), type= repeated."""
    severities = [int(x) for x in sev.split(",") if x.strip() in ("0", "1", "2", "3", "4")]
    return EV.Filters(range=range, start=start[:20], end=end[:20], device=device[:300], group=group[:300],
                      severities=severities, types=[t[:500] for t in type[:50]], in_alert=in_alert, q=q[:200])


@router.get("")
def get_events(request: Request, page: int = 1, f: EV.Filters = Depends(filters),
               _: User = Depends(need_page("events")), conn: psycopg.Connection = Depends(db)):
    return EV.events_list(conn, _instance(request), f, page)


@router.get("/summary")
def get_summary(request: Request, f: EV.Filters = Depends(filters), _: User = Depends(need_page("events")),
                conn: psycopg.Connection = Depends(db)):
    return EV.events_summary(conn, _instance(request), f)


@router.get("/options")
def get_options(request: Request, _: User = Depends(need_page("events")), conn: psycopg.Connection = Depends(db)):
    return EV.events_options(conn, _instance(request))


@router.get("/export")
def export(request: Request, f: EV.Filters = Depends(filters), _: User = Depends(need_page("events")),
           conn: psycopg.Connection = Depends(db)):
    text, _rows = EV.events_csv(conn, _instance(request), f)
    name = f"soc-lens-events-{datetime.now(EV._tz(conn)):%Y-%m-%d-%H%M}.csv"
    return Response(text, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/{event_id}")
def get_event(event_id: int, request: Request, _: User = Depends(need_page("events")),
              conn: psycopg.Connection = Depends(db)):
    return EV.event_detail(conn, _instance(request), event_id)
