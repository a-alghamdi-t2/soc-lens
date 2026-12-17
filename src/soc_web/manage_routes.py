"""API for Actions, Settings (health checks, agent, actions) and the Change log (step 8c)."""

from typing import Any, Literal

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from source_kaspersky.schema import utc_now

from . import event_types, mail, manage, notify, views
from .app import db, need_ability, need_page, need_settings_view
from .data_routes import _instance
from .users import SETTINGS_ABILITIES, User

router = APIRouter(prefix="/api")


class RequestBody(BaseModel):
    template_id: str
    device_ids: list[str]
    reason: str


class PrefixBody(BaseModel):
    prefix: str


class TemplateBody(BaseModel):
    agent_can_suggest: bool
    when_to_use: str = ""


class DecideBody(BaseModel):
    note: str = ""


@router.get("/actions")
def get_actions(request: Request, group: str = "all", _: User = Depends(need_page("actions")),
                conn: psycopg.Connection = Depends(db)):
    return manage.actions_list(conn, _instance(request), group)


@router.get("/actions/devices")
def get_action_devices(request: Request, _: User = Depends(need_page("actions")), conn: psycopg.Connection = Depends(db)):
    return {"items": views.action_devices(conn, _instance(request), utc_now()), "checks": views.action_checks(conn)}


@router.get("/actions/templates")
def get_templates(request: Request, _: User = Depends(need_page("actions")), conn: psycopg.Connection = Depends(db)):
    return manage.templates_view(conn, _instance(request))


@router.put("/actions/templates/prefix")
def put_prefix(body: PrefixBody, request: Request, user: User = Depends(need_ability("settings_actions")),
               conn: psycopg.Connection = Depends(db)):
    return manage.set_prefix(conn, _instance(request), body.prefix, user.email)


@router.put("/actions/templates/{task_id}")
def put_template(task_id: str, body: TemplateBody, request: Request, user: User = Depends(need_ability("settings_actions")),
                 conn: psycopg.Connection = Depends(db)):
    return manage.set_template(conn, _instance(request), task_id, body.agent_can_suggest, body.when_to_use, user.email)


@router.post("/actions")
def post_action(body: RequestBody, request: Request, user: User = Depends(need_ability("request_actions")),
                conn: psycopg.Connection = Depends(db)):
    if not user.can_open("actions"):
        raise HTTPException(403, "You do not have access to this page.")
    # Someone who may approve actions doesn't approve their own request a second time (12/17)
    return manage.request(conn, _instance(request), body.template_id, body.device_ids, body.reason, user.email,
                          approve_now=user.can("approve_actions"))


def _decide(action_id: int, approve: bool, body: DecideBody, user: User, conn) -> dict:
    if not user.can_open("actions"):
        raise HTTPException(403, "You do not have access to this page.")
    manage.decide(conn, action_id, approve, user.email, body.note)
    return {"ok": True}


@router.post("/actions/{action_id}/approve")
def approve_action(action_id: int, body: DecideBody, user: User = Depends(need_ability("approve_actions")),
                   conn: psycopg.Connection = Depends(db)):
    return _decide(action_id, True, body, user, conn)


@router.post("/actions/{action_id}/reject")
def reject_action(action_id: int, body: DecideBody, user: User = Depends(need_ability("approve_actions")),
                  conn: psycopg.Connection = Depends(db)):
    return _decide(action_id, False, body, user, conn)


@router.get("/settings")
def get_settings(_: User = Depends(need_settings_view), conn: psycopg.Connection = Depends(db)):
    return manage.settings_all(conn)


@router.get("/settings/templates")
def get_template_settings(request: Request, _: User = Depends(need_settings_view),
                          conn: psycopg.Connection = Depends(db)):
    """Settings -> Actions: the templates on offer, and whether the agent may suggest each one."""
    return manage.templates_view(conn, _instance(request))


@router.get("/settings/event-types")
def get_event_types(request: Request, _: User = Depends(need_settings_view), conn: psycopg.Connection = Depends(db)):
    """Settings -> Event types: every type seen, its switches and its latest example."""
    return event_types.types_list(conn, _instance(request))


class EventTypeBody(BaseModel):
    key: str = Field(max_length=500)
    show: bool | None = None
    send: bool | None = None
    seen: bool | None = None


@router.post("/settings/event-types")
def post_event_type(body: EventTypeBody, request: Request, user: User = Depends(need_ability("settings_event_types")),
                    conn: psycopg.Connection = Depends(db)):
    return event_types.set_type(conn, _instance(request), body.key, user.email, body.show, body.send, body.seen)


@router.post("/settings/event-types/seen")
def all_event_types_seen(request: Request, user: User = Depends(need_ability("settings_event_types")),
                         conn: psycopg.Connection = Depends(db)):
    return {"marked": event_types.mark_all_seen(conn, _instance(request))}


class UnignoreBody(BaseModel):
    key: str = Field(max_length=500)
    device_id: str = Field(max_length=300)


@router.post("/settings/event-types/unignore")
def unignore_event_type(body: UnignoreBody, request: Request, user: User = Depends(need_ability("settings_event_types")),
                        conn: psycopg.Connection = Depends(db)):
    return event_types.unignore(conn, _instance(request), body.key, body.device_id, user.email)


@router.put("/settings/{key}")
def put_settings(key: Literal["health", "agent", "actions", "notifications", "collection", "incidents"], value: dict[str, Any],
                 user: User = Depends(need_settings_view), conn: psycopg.Connection = Depends(db)):
    if not user.can(SETTINGS_ABILITIES[key]):
        raise HTTPException(403, "You are not allowed to change this section.")
    return manage.save(conn, key, value, user.email, utc_now())


class TestBody(BaseModel):
    kind: Literal["incident", "weekly"]


@router.get("/emails")
def get_emails(_: User = Depends(need_settings_view), conn: psycopg.Connection = Depends(db)):
    return {"items": notify.recent(conn)}


@router.post("/emails/test")
def test_notification(body: TestBody, request: Request, user: User = Depends(need_ability("settings_notifications")),
                      conn: psycopg.Connection = Depends(db)):
    try:
        notify.test_email(conn, _instance(request), request.app.state.web_settings, body.kind, user.email,
                          user.name or user.email, utc_now())
    except mail.MailError as exc:
        raise HTTPException(400, str(exc)) from None
    return {"ok": True, "to": user.email}


@router.get("/changelog")
def get_changelog(kind: str = "all", before: int | None = None, q: str = "", _: User = Depends(need_page("changelog")),
                  conn: psycopg.Connection = Depends(db)):
    return manage.changelog(conn, kind, before, q.strip()[:100])
