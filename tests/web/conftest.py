"""Web app tests: a throwaway database (TEST_DATABASE_URL) and the app with test settings.
Never point TEST_DATABASE_URL at Neon's main branch: everything in it is dropped."""

import os

import pytest

from soc_core.db import apply_migrations, connect
from soc_web import mail
from soc_web.app import create_app

from seed import INSTANCE, seed
from soc_core.llm import ScriptedModel
from webhelp import ADMIN, ADMIN_PASSWORD, NOON, client_for, make_settings

URL = os.environ.get("TEST_DATABASE_URL")


@pytest.fixture()
def db_url():
    if not URL:
        pytest.skip("TEST_DATABASE_URL not set")
    with connect(URL) as c:
        c.autocommit = True
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    apply_migrations(URL)
    return URL


@pytest.fixture()
def sent(monkeypatch):
    """Emails the app tried to send, instead of a real mail server."""
    outbox = []

    def fake_send(settings, to, subject, text, html_body):
        if not settings.mail_ready:
            raise mail.MailError("Mail is not set up (SMTP_HOST and SMTP_FROM in .env).")
        outbox.append({"to": to, "subject": subject, "text": text, "html": html_body})

    monkeypatch.setattr(mail, "send", fake_send)
    return outbox


@pytest.fixture()
def app(db_url, sent):
    return create_app(make_settings(), db_url, serve_web=False)


@pytest.fixture()
def admin(app):
    with client_for(app) as c:
        r = c.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD})
        assert r.status_code == 200, r.text
        yield c


@pytest.fixture()
def data(db_url):
    with connect(db_url) as conn:
        conn.autocommit = True
        ids = seed(conn, NOON)
    return ids


@pytest.fixture()
def model():
    return ScriptedModel([])


@pytest.fixture()
def site(db_url, data, sent, model):
    app = create_app(make_settings(), db_url, serve_web=False, instance=INSTANCE, model_factory=lambda: model)
    with client_for(app) as admin:
        admin.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD})
        yield app, admin, data
