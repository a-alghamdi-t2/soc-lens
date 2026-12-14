"""The web app's API (FastAPI) and the built React pages (web/dist), served by one process.

Sign-in uses a session cookie (HttpOnly, SameSite=Strict). Every page and ability is checked here,
on the server; the React app only hides what a person cannot use.
"""

import html
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Callable

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from psycopg_pool import ConnectionPool
from pydantic import BaseModel

from . import mail
from . import users as U
from .settings import WebSettings

log = logging.getLogger("soc_web")

COOKIE = "soc_session"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "soc-lens"
WEB_DIST = Path(__file__).resolve().parents[2] / "web" / "dist"


# ---------- request bodies ----------

class LoginBody(BaseModel):
    email: str
    password: str


class LinkBody(BaseModel):
    password: str
    name: str = ""


class PasswordBody(BaseModel):
    current: str
    new: str


class ProfileBody(BaseModel):
    name: str | None = None
    email_incidents: bool | None = None
    email_weekly: bool | None = None


class InviteBody(BaseModel):
    email: str


class UserPatch(BaseModel):
    is_admin: bool | None = None
    pages: list[str] | None = None
    abilities: list[str] | None = None
    disabled: bool | None = None
    name: str | None = None


# ---------- dependencies (used by every route) ----------

def db(request: Request):
    with request.app.state.pool.connection() as conn:
        yield conn


def me(request: Request, conn: psycopg.Connection = Depends(db)) -> U.User:
    user = U.session_user(conn, request.cookies.get(COOKIE))
    if not user:
        raise HTTPException(401, "Please sign in.")
    return user


def admin(user: U.User = Depends(me)) -> U.User:
    if not user.is_admin:
        raise HTTPException(403, "Only admins can do this.")
    return user


def need_page(page: str) -> Callable:
    """Dependency: signed in, and allowed to open this page."""
    def check(user: U.User = Depends(me)) -> U.User:
        if not user.can_open(page):
            raise HTTPException(403, "You do not have access to this page.")
        return user
    return check


def need_settings_view(user: U.User = Depends(me)) -> U.User:
    """Dependency: may open the Settings pages (view_settings, or the right to change any section)."""
    if not user.sees_settings():
        raise HTTPException(403, "You do not have access to settings.")
    return user


def need_ability(ability: str) -> Callable:
    """Dependency: signed in, and allowed to do this (approve actions, close alerts, ...)."""
    def check(user: U.User = Depends(me)) -> U.User:
        if not user.can(ability):
            raise HTTPException(403, "You are not allowed to do this.")
        return user
    return check


def create_app(settings: WebSettings, database_url: str, *, serve_web: bool = True, instance: str | None = None,
               model_factory: Callable | None = None, notify: bool = False) -> FastAPI:
    """instance: the KSC server's short name (KASPERSKY_INSTANCE). model_factory: makes the chat model for
    the Ask bar, or returns None when there is no GROQ_API_KEY."""
    pool = ConnectionPool(database_url, min_size=1, max_size=8, open=False,
                          kwargs={"prepare_threshold": None, "autocommit": True})

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        pool.open(wait=True)
        with pool.connection() as conn:
            admin = U.bootstrap_admin(conn, settings.web_admin_email,
                                      settings.web_admin_password.get_secret_value() if settings.web_admin_password else None)
            if admin:
                log.warning("Created the first admin %s from .env. Change the password in the app.", admin.email)
            elif not U.has_admin(conn):
                log.warning("No admin yet: set WEB_ADMIN_EMAIL and WEB_ADMIN_PASSWORD in .env and restart.")
        if not settings.mail_ready:
            log.warning("Mail is not set up (SMTP_HOST, SMTP_FROM): invite links will be shown to the admin to copy.")
        notifier = None
        if notify and instance:
            from .notify import Notifier
            notifier = Notifier(pool, instance, settings)
            notifier.start()
        yield
        if notifier:
            notifier.stop()
        pool.close()

    app = FastAPI(title="soc-lens", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.pool = pool
    app.state.database_url = database_url  # the Database page opens its own short read-only connections
    app.state.instance = instance
    app.state.model_factory = model_factory
    app.state.web_settings = settings

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Changes must come from our own pages: a browser on another site cannot add this header without CORS.
        if request.url.path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS"):
            if request.headers.get(CSRF_HEADER) != CSRF_VALUE:
                return JSONResponse({"detail": "Missing request header."}, status_code=403)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"  # invite links in the address bar never leak
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    base = settings.base_path

    @app.middleware("http")
    async def under_base_path(request: Request, call_next):
        # Behind a reverse proxy at /soclens: a proxy that keeps the prefix sends /soclens/api/me, one that strips it
        # sends /api/me. Both reach the same routes. (Added after `guard`, so it runs first.)
        path = request.scope["path"]
        if base and (path == base or path.startswith(base + "/")):
            request.scope["path"] = path[len(base):] or "/"
            request.scope["raw_path"] = request.scope["path"].encode()
        return await call_next(request)

    @app.exception_handler(U.UserError)
    async def user_error(request: Request, exc: U.UserError):
        return JSONResponse({"detail": str(exc)}, status_code=400)

    def set_cookie(response: Response, secret: str) -> None:
        response.set_cookie(COOKIE, secret, max_age=U.SESSION_HOURS * 3600, httponly=True,
                            secure=settings.secure_cookie, samesite="strict", path=settings.base_path or "/")

    def link_url(secret: str) -> str:
        return f"{settings.public_url}/invite/{secret}"

    def send_link(link: U.Link, secret: str, sender: U.User) -> dict:
        """Email the link. Without mail (or if sending fails) the admin gets the link to pass on."""
        url = link_url(secret)
        subject, text, body = mail.link_email(link.kind, url, sender.name or sender.email, U.LINK_HOURS[link.kind])
        try:
            mail.send(settings, link.email, subject, text, body)
            return {"sent": True, "link": None, "reason": None, "invite": link.public()}
        except mail.MailError as exc:
            return {"sent": False, "link": url, "reason": str(exc), "invite": link.public()}

    # ---------- signing in ----------

    @app.post("/api/auth/login")
    def login(body: LoginBody, response: Response, conn: psycopg.Connection = Depends(db)):
        user = U.sign_in(conn, body.email, body.password)
        set_cookie(response, U.start_session(conn, user.id))
        return {"user": user.public()}

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response, conn: psycopg.Connection = Depends(db)):
        U.end_session(conn, request.cookies.get(COOKIE))
        response.delete_cookie(COOKIE, path=settings.base_path or "/")
        return {"ok": True}

    @app.get("/api/me")
    def get_me(user: U.User = Depends(me)):
        return {"user": user.public(), "mail_ready": settings.mail_ready, "instance": app.state.instance}

    @app.patch("/api/me")
    def patch_me(body: ProfileBody, user: U.User = Depends(me), conn: psycopg.Connection = Depends(db)):
        if body.name is not None:
            conn.execute("UPDATE users SET name = %s WHERE id = %s", (body.name.strip()[:100], user.id))
        if body.email_incidents is not None or body.email_weekly is not None:
            U.set_email_choices(conn, U.get_user(conn, user.id), body.email_incidents, body.email_weekly)
        return {"user": U.get_user(conn, user.id).public()}

    @app.post("/api/me/password")
    def my_password(body: PasswordBody, response: Response, user: U.User = Depends(me),
                    conn: psycopg.Connection = Depends(db)):
        U.change_password(conn, user, body.current, body.new)
        set_cookie(response, U.start_session(conn, user.id))  # other browsers are signed out; this one stays in
        return {"ok": True}

    # ---------- links from emails ----------

    @app.get("/api/links/{secret}")
    def read_link(secret: str, conn: psycopg.Connection = Depends(db)):
        link = U.open_link(conn, secret)
        return {"kind": link.kind, "email": link.email, "expires_at": link.expires_at.isoformat()}

    @app.post("/api/links/{secret}")
    def finish_link(secret: str, body: LinkBody, response: Response, conn: psycopg.Connection = Depends(db)):
        user = U.use_link(conn, secret, body.password, body.name)
        set_cookie(response, U.start_session(conn, user.id))
        return {"user": user.public()}

    # ---------- users (admins only) ----------

    @app.get("/api/users")
    def get_users(_: U.User = Depends(admin), conn: psycopg.Connection = Depends(db)):
        return {"users": [u.public() for u in U.list_users(conn)],
                "pending": [l.public() for l in U.pending_links(conn)],
                "pages": U.PAGES, "abilities": U.ABILITIES, "mail_ready": settings.mail_ready}

    @app.post("/api/users/invite")
    def invite(body: InviteBody, user: U.User = Depends(admin), conn: psycopg.Connection = Depends(db)):
        link, secret = U.create_link(conn, "invite", body.email, user.email)
        return send_link(link, secret, user)

    @app.post("/api/users/{user_id}/reset")
    def reset(user_id: int, user: U.User = Depends(admin), conn: psycopg.Connection = Depends(db)):
        target = U.get_user(conn, user_id)
        if not target:
            raise HTTPException(404, "No such user.")
        link, secret = U.create_link(conn, "reset", target.email, user.email)
        return send_link(link, secret, user)

    @app.patch("/api/users/{user_id}")
    def patch_user(user_id: int, body: UserPatch, user: U.User = Depends(admin), conn: psycopg.Connection = Depends(db)):
        changed = U.update_user(conn, user, user_id, is_admin=body.is_admin, pages=body.pages,
                                abilities=body.abilities, disabled=body.disabled, name=body.name)
        return {"user": changed.public()}

    @app.delete("/api/users/{user_id}")
    def remove_user(user_id: int, user: U.User = Depends(admin), conn: psycopg.Connection = Depends(db)):
        U.delete_user(conn, user, user_id)
        return {"ok": True}

    @app.delete("/api/invites/{link_id}")
    def cancel_link(link_id: int, user: U.User = Depends(admin), conn: psycopg.Connection = Depends(db)):
        U.revoke_link(conn, link_id, user.email)
        return {"ok": True}

    @app.post("/api/mail/test")
    def mail_test(user: U.User = Depends(admin)):
        subject, text, body = mail.test_email(user.name)
        try:
            mail.send(settings, user.email, subject, text, body)
        except mail.MailError as exc:
            raise HTTPException(400, str(exc)) from None
        return {"ok": True, "to": user.email}

    @app.get("/api/health")
    def health():
        return {"ok": True}

    from .data_routes import router as data_router
    from .manage_routes import router as manage_router
    from .database_routes import router as database_router
    from .incident_routes import router as incident_router
    from .event_routes import router as event_router
    app.include_router(data_router)
    app.include_router(incident_router)
    app.include_router(event_router)
    app.include_router(manage_router)
    app.include_router(database_router)

    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PATCH", "PUT", "DELETE"])
    def no_api(rest: str):
        raise HTTPException(404, "Not found.")

    # ---------- the React pages ----------

    if serve_web and (WEB_DIST / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")
        # The pages are built with relative file names (./assets/...). Here they get the base path, and the page is
        # told its base path, so one build works at the root or under /soclens.
        index = (WEB_DIST / "index.html").read_text(encoding="utf-8")
        index = index.replace('"./', f'"{base}/').replace(
            "<head>", f'<head>\n    <meta name="soc-base" content="{html.escape(base)}" />', 1)

        @app.get("/{path:path}")
        def page(path: str):
            file = (WEB_DIST / path).resolve()
            if path and file.is_file() and WEB_DIST in file.parents and file.name != "index.html":
                return FileResponse(file)
            # every page address opens the React app
            return HTMLResponse(index, headers={"Cache-Control": "no-cache"})

    return app
