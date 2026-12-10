"""API for the pages that show data (step 8b): dashboard, incidents, sweeps, devices, and the Ask bar.
Each route checks that the person may open the page it belongs to."""

from datetime import datetime

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from source_kaspersky.schema import utc_now

from . import views
from .app import db, me, need_ability, need_page
from .ask import AskError, Conversations, ask
from .users import User

router = APIRouter(prefix="/api")
_conversations = Conversations()


def _instance(request: Request) -> str:
    instance = request.app.state.instance
    if not instance:
        raise HTTPException(503, "KASPERSKY_INSTANCE is not set in .env.")
    return instance


def _now() -> datetime:
    return utc_now()


class CloseBody(BaseModel):
    note: str = ""


class ProposalBody(BaseModel):
    note: str = Field("", max_length=500)
    text: str | None = Field(None, max_length=1000)


class FactBody(BaseModel):
    text: str | None = Field(None, max_length=1000)
    locked: bool | None = None


class AskBody(BaseModel):
    question: str
    conversation_id: str | None = None


@router.get("/dashboard")
def get_dashboard(request: Request, _: User = Depends(need_page("dashboard")), conn: psycopg.Connection = Depends(db)):
    return views.dashboard(conn, _instance(request), _now())


@router.get("/counts")
def get_counts(request: Request, user: User = Depends(me), conn: psycopg.Connection = Depends(db)):
    """Small numbers for the menu: open incidents, new notifications and actions waiting, only for pages the person may open."""
    return views.menu_counts(conn, request.app.state.instance, user.can_open("incidents"), user.can_open("actions"),
                             user.can_open("notifications"))


@router.get("/notifications")
def get_notifications(request: Request, status: str = "new", q: str = "", page: int = 1,
                      _: User = Depends(need_page("notifications")), conn: psycopg.Connection = Depends(db)):
    return views.notifications_list(conn, _instance(request), status, q.strip()[:100], page)


@router.get("/notifications/{notification_id}")
def get_notification(notification_id: int, request: Request, _: User = Depends(need_page("notifications")),
                     conn: psycopg.Connection = Depends(db)):
    return views.notification_detail(conn, _instance(request), notification_id)


@router.post("/notifications/{notification_id}/{action}")
def mark_notification(notification_id: int, action: str, request: Request, user: User = Depends(need_page("notifications")),
                      conn: psycopg.Connection = Depends(db)):
    """Anyone with the Notifications page can mark one handled, or new again."""
    if action not in ("handled", "new"):
        raise HTTPException(404, "Not found.")
    return views.set_notification_status(conn, _instance(request), notification_id, action == "handled", user.email)


@router.post("/ask")
def post_ask(body: AskBody, request: Request, user: User = Depends(need_page("dashboard")),
             conn: psycopg.Connection = Depends(db)):
    factory = request.app.state.model_factory
    model = factory() if factory else None
    if model is None:
        raise HTTPException(503, "The Ask bar needs GROQ_API_KEY in .env on the server.")
    try:
        return ask(_conversations, conn, model, _instance(request), user.id, body.question, body.conversation_id)
    except AskError as exc:
        raise HTTPException(400, str(exc)) from None


@router.get("/incidents")
def get_incidents(request: Request, tab: str = "all", status: str = "open", q: str = "", resolved: bool = False,
                  page: int = 1, type: str = "", device: str = "",
                  _: User = Depends(need_page("incidents")), conn: psycopg.Connection = Depends(db)):
    return views.incidents_list(conn, _instance(request), tab, status, q.strip()[:100], resolved, page,
                                type.strip()[:300], device.strip()[:200])


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int, request: Request, _: User = Depends(need_page("incidents")),
                 conn: psycopg.Connection = Depends(db)):
    return views.incident_detail(conn, _instance(request), incident_id)


@router.post("/incidents/{incident_id}/close")
def close_incident(incident_id: int, body: CloseBody, request: Request,
                   user: User = Depends(need_ability("close_incidents")), conn: psycopg.Connection = Depends(db)):
    if not user.can_open("incidents"):
        raise HTTPException(403, "You do not have access to this page.")
    return views.set_incident_status(conn, _instance(request), incident_id, True, user.email, body.note)


@router.post("/incidents/{incident_id}/reopen")
def reopen_incident(incident_id: int, request: Request, user: User = Depends(need_ability("close_incidents")),
                    conn: psycopg.Connection = Depends(db)):
    if not user.can_open("incidents"):
        raise HTTPException(403, "You do not have access to this page.")
    return views.set_incident_status(conn, _instance(request), incident_id, False, user.email)


@router.post("/incidents/{incident_id}/resolve/{suggestion_id}/{decision}")
def decide_resolve(incident_id: int, suggestion_id: int, decision: str, request: Request,
                   user: User = Depends(need_ability("close_incidents")), conn: psycopg.Connection = Depends(db)):
    """The agent thinks this incident is resolved: accept (close it) or dismiss."""
    if not user.can_open("incidents"):
        raise HTTPException(403, "You do not have access to this page.")
    if decision not in ("accept", "dismiss"):
        raise HTTPException(404, "Not found.")
    return views.decide_resolve(conn, _instance(request), incident_id, suggestion_id, decision == "accept", user.email)


def _memory_user(user: User) -> None:
    """Device memory is shown on the Devices and Sweeps pages; changing it needs "Device memory"."""
    if not (user.can_open("devices") or user.can_open("sweeps")):
        raise HTTPException(403, "You do not have access to this page.")


@router.post("/memory/{proposal_id}/{decision}")
def decide_memory(proposal_id: int, decision: str, body: ProposalBody, request: Request,
                  user: User = Depends(need_ability("device_memory")), conn: psycopg.Connection = Depends(db)):
    """Approve (with corrected wording, if given) or reject one of the agent's waiting memory changes."""
    _memory_user(user)
    if decision not in ("approve", "reject"):
        raise HTTPException(404, "Not found.")
    return views.decide_fact_proposal(conn, _instance(request), proposal_id, decision == "approve", user.email, _now(),
                                      body.note, body.text)


@router.patch("/facts/{fact_id}")
def patch_fact(fact_id: int, body: FactBody, request: Request, user: User = Depends(need_ability("device_memory")),
               conn: psycopg.Connection = Depends(db)):
    _memory_user(user)
    return views.edit_fact(conn, _instance(request), fact_id, user.email, _now(), body.text, body.locked)


@router.delete("/facts/{fact_id}")
def remove_fact(fact_id: int, request: Request, user: User = Depends(need_ability("device_memory")),
                conn: psycopg.Connection = Depends(db)):
    _memory_user(user)
    return views.delete_fact(conn, _instance(request), fact_id, user.email, _now())


@router.get("/sweeps")
def get_sweeps(request: Request, device: str | None = None, show: str = "all", page: int = 1, _: User = Depends(need_page("sweeps")),
               conn: psycopg.Connection = Depends(db)):
    return views.sweeps_list(conn, _instance(request), _now(), device or None, show=show, page=page)


@router.get("/sweeps/{run_id}")
def get_sweep(run_id: int, request: Request, _: User = Depends(need_page("sweeps")), conn: psycopg.Connection = Depends(db)):
    return views.sweep_detail(conn, _instance(request), run_id, _now())


@router.get("/devices")
def get_devices(request: Request, _: User = Depends(need_page("devices")), conn: psycopg.Connection = Depends(db)):
    return views.devices_list(conn, _instance(request), _now())


@router.get("/devices/{device_id:path}")
def get_device(device_id: str, request: Request, _: User = Depends(need_page("devices")),
               conn: psycopg.Connection = Depends(db)):
    return views.device_detail(conn, _instance(request), device_id, _now())
