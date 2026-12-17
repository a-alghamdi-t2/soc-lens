"""API for the pages that show data (step 8b): dashboard, alerts, devices, and the Ask bar.
Each route checks that the person may open the page it belongs to."""

from datetime import datetime

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from source_kaspersky.schema import utc_now

from . import event_types, incident_views, views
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
    """Small numbers for the menu: what waits for a person on each page, only for what the person may open."""
    return views.menu_counts(conn, request.app.state.instance, user.can_open("alerts"), user.can_open("actions"),
                             user.sees_settings(), user.can_open("incidents"), user.can_open("devices"))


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


@router.get("/alerts")
def get_alerts(request: Request, status: str = "open", q: str = "", resolved: bool = False,
               page: int = 1, type: str = "", device: str = "",
               _: User = Depends(need_page("alerts")), conn: psycopg.Connection = Depends(db)):
    return views.alerts_list(conn, _instance(request), status, q.strip()[:100], resolved, page,
                             type.strip()[:300], device.strip()[:200])


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int, request: Request, _: User = Depends(need_page("alerts")),
              conn: psycopg.Connection = Depends(db)):
    out = views.alert_detail(conn, _instance(request), alert_id)
    out["ignore"] = event_types.ignore_counts(conn, _instance(request), out)
    out["incident"] = incident_views.alert_incident(conn, _instance(request), alert_id)
    return out


class IgnoreBody(BaseModel):
    everywhere: bool
    close_open: bool = False


@router.post("/alerts/{alert_id}/ignore")
def ignore_alert_type(alert_id: int, body: IgnoreBody, request: Request, user: User = Depends(need_page("alerts")),
                      conn: psycopg.Connection = Depends(db)):
    """"Always ignore": everywhere needs Settings -> Event types; on this device only needs Close alerts."""
    if not user.can("settings_event_types" if body.everywhere else "close_alerts"):
        raise HTTPException(403, "You are not allowed to do this." if not body.everywhere else
                            "Ignoring a type everywhere needs the Event types settings ability.")
    if body.close_open and not user.can("close_alerts"):
        raise HTTPException(403, "Closing alerts needs the Close alerts ability.")
    return event_types.ignore(conn, _instance(request), alert_id, body.everywhere, body.close_open, user.email)


@router.post("/alerts/{alert_id}/close")
def close_alert(alert_id: int, body: CloseBody, request: Request,
                   user: User = Depends(need_ability("close_alerts")), conn: psycopg.Connection = Depends(db)):
    if not user.can_open("alerts"):
        raise HTTPException(403, "You do not have access to this page.")
    return views.set_alert_status(conn, _instance(request), alert_id, True, user.email, body.note)


@router.post("/alerts/{alert_id}/reopen")
def reopen_alert(alert_id: int, request: Request, user: User = Depends(need_ability("close_alerts")),
                    conn: psycopg.Connection = Depends(db)):
    if not user.can_open("alerts"):
        raise HTTPException(403, "You do not have access to this page.")
    return views.set_alert_status(conn, _instance(request), alert_id, False, user.email)


@router.post("/alerts/{alert_id}/resolve/{suggestion_id}/{decision}")
def decide_resolve(alert_id: int, suggestion_id: int, decision: str, request: Request,
                   user: User = Depends(need_ability("close_alerts")), conn: psycopg.Connection = Depends(db)):
    """The agent thinks this alert is resolved: accept (close it) or dismiss."""
    if not user.can_open("alerts"):
        raise HTTPException(403, "You do not have access to this page.")
    if decision not in ("accept", "dismiss"):
        raise HTTPException(404, "Not found.")
    return views.decide_resolve(conn, _instance(request), alert_id, suggestion_id, decision == "accept", user.email)


def _memory_user(user: User) -> None:
    """Device memory is shown on the Devices page; changing it needs "Device memory"."""
    if not user.can_open("devices"):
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


@router.get("/devices")
def get_devices(request: Request, _: User = Depends(need_page("devices")), conn: psycopg.Connection = Depends(db)):
    return views.devices_list(conn, _instance(request), _now())


@router.get("/devices/{device_id:path}")
def get_device(device_id: str, request: Request, _: User = Depends(need_page("devices")),
               conn: psycopg.Connection = Depends(db)):
    return views.device_detail(conn, _instance(request), device_id, _now())
