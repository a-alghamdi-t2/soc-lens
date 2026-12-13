"""API for the Incidents page and "Move to incident" (batch 6, 12/13).
Seeing needs the Incidents page; changing needs "Manage incidents"."""

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from . import incident_views as IV
from .app import db, need_page
from .data_routes import _instance
from .users import User

router = APIRouter(prefix="/api")


def _manager(user: User = Depends(need_page("incidents"))) -> User:
    if not user.can("manage_incidents"):
        raise HTTPException(403, "You are not allowed to change incidents.")
    return user


class MoveBody(BaseModel):
    incident_id: int | None = None  # None = a new incident
    title: str = Field("", max_length=300)
    level: int | None = Field(None, ge=1, le=4)
    reason: str = Field("", max_length=2000)


class PatchBody(BaseModel):
    title: str | None = Field(None, max_length=300)
    level: int | None = Field(None, ge=1, le=4)


class CloseBody(BaseModel):
    note: str = Field("", max_length=1000)
    close_alerts: bool = False


@router.get("/incidents")
def get_incidents(request: Request, status: str = "open", level: str = "", device: str = "", q: str = "",
                  page: int = 1, _: User = Depends(need_page("incidents")), conn: psycopg.Connection = Depends(db)):
    """`level` may be empty (all levels), as the page sends it."""
    lv = int(level) if level.strip() in ("1", "2", "3", "4") else None
    return IV.incidents_list(conn, _instance(request), status, lv, device.strip()[:200], q.strip()[:100], page)


@router.get("/incidents/suggestions")
def get_suggestions(request: Request, _: User = Depends(need_page("incidents")), conn: psycopg.Connection = Depends(db)):
    return {"items": IV.suggestions(conn, _instance(request))}


@router.post("/incidents/suggestions/{suggestion_id}/{decision}")
def decide_suggestion(suggestion_id: int, decision: str, request: Request, user: User = Depends(_manager),
                      conn: psycopg.Connection = Depends(db)):
    if decision not in ("accept", "dismiss"):
        raise HTTPException(404, "Not found.")
    return IV.decide_suggestion(conn, _instance(request), suggestion_id, decision == "accept", user.email)


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int, request: Request, _: User = Depends(need_page("incidents")),
                 conn: psycopg.Connection = Depends(db)):
    return IV.incident_detail(conn, _instance(request), incident_id)


@router.patch("/incidents/{incident_id}")
def patch_incident(incident_id: int, body: PatchBody, request: Request, user: User = Depends(_manager),
                   conn: psycopg.Connection = Depends(db)):
    return IV.update_incident(conn, _instance(request), incident_id, user.email, body.title, body.level)


@router.post("/incidents/{incident_id}/close")
def close_incident(incident_id: int, body: CloseBody, request: Request, user: User = Depends(_manager),
                   conn: psycopg.Connection = Depends(db)):
    if body.close_alerts and not user.can("close_alerts"):
        raise HTTPException(403, "Closing its alerts needs the Close alerts ability.")
    return IV.set_incident_status(conn, _instance(request), incident_id, True, user.email, body.note, body.close_alerts)


@router.post("/incidents/{incident_id}/reopen")
def reopen_incident(incident_id: int, request: Request, user: User = Depends(_manager),
                    conn: psycopg.Connection = Depends(db)):
    return IV.set_incident_status(conn, _instance(request), incident_id, False, user.email)


@router.post("/incidents/{incident_id}/remove/{alert_id}")
def remove_alert(incident_id: int, alert_id: int, request: Request, user: User = Depends(_manager),
                 conn: psycopg.Connection = Depends(db)):
    return IV.remove_alert(conn, _instance(request), incident_id, alert_id, user.email)


@router.post("/alerts/{alert_id}/incident")
def move_to_incident(alert_id: int, body: MoveBody, request: Request, user: User = Depends(_manager),
                     conn: psycopg.Connection = Depends(db)):
    """"Move to incident" on an alert: into an open incident, or a new one."""
    if not user.can_open("alerts"):
        raise HTTPException(403, "You do not have access to this page.")
    return IV.move_alert(conn, _instance(request), alert_id, user.email, body.incident_id, body.title, body.level,
                         body.reason)
