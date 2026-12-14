"""Helpers shared by the web tests."""

from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from fastapi.testclient import TestClient

from soc_web.app import CSRF_HEADER, CSRF_VALUE
from soc_web.settings import WebSettings

ADMIN = "admin@example.com"
ADMIN_PASSWORD = "first admin password"
ADMIN_NAME = "Admin"  # pages show people by name; the first admin is named "Admin"
PASSWORD = "a long enough password"
# Noon in Riyadh, so "today" holds the seeded review from 30 minutes before.
NOON = datetime.now(ZoneInfo("Asia/Riyadh")).replace(hour=12, minute=0, second=0, microsecond=0).astimezone(timezone.utc)


def make_settings(**kw) -> WebSettings:
    values = {"web_admin_email": ADMIN, "web_admin_password": ADMIN_PASSWORD, "web_public_url": "http://soc.test"}
    values.update(kw)
    return WebSettings(_env_file=None, **values)


def client_for(app) -> TestClient:
    """A browser. Only one client per test should use `with` (it starts and stops the app)."""
    client = TestClient(app, base_url="http://soc.test")
    client.headers[CSRF_HEADER] = CSRF_VALUE
    return client


def analyst_for(app, admin, pages=None, abilities=None, email="analyst@example.com"):
    link = admin.post("/api/users/invite", json={"email": email}).json()["link"]
    c = client_for(app)
    uid = c.post(f"/api/links/{link.rsplit('/', 1)[1]}", json={"password": PASSWORD}).json()["user"]["id"]
    change = {k: v for k, v in {"pages": pages, "abilities": abilities}.items() if v is not None}
    if change:
        admin.patch(f"/api/users/{uid}", json=change)
    return c
