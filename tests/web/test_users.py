import re

from soc_core.db import connect
from soc_web import mail
from soc_web.app import create_app, need_ability, need_page

from webhelp import ADMIN, ADMIN_PASSWORD, client_for, make_settings

PASSWORD = "a long enough password"


def invite(admin, email="analyst@example.com"):
    r = admin.post("/api/users/invite", json={"email": email})
    assert r.status_code == 200, r.text
    return r.json()


def secret_of(url):
    return url.rsplit("/", 1)[1]


def join(app, link_url, name="Analyst"):
    c = client_for(app)
    r = c.post(f"/api/links/{secret_of(link_url)}", json={"password": PASSWORD, "name": name})
    assert r.status_code == 200, r.text
    return c


def test_first_admin_comes_from_env_once(db_url, sent):
    with client_for(create_app(make_settings(), db_url, serve_web=False)) as c:
        me = c.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD}).json()["user"]
        assert me["is_admin"] and me["created_by"] == ".env"
    # A new password in .env later changes nothing: the admin already exists.
    with client_for(create_app(make_settings(web_admin_password="another password here"), db_url, serve_web=False)) as c:
        assert c.post("/api/auth/login", json={"email": ADMIN, "password": "another password here"}).status_code == 400
        assert c.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD}).status_code == 200
    with connect(db_url) as conn:
        assert conn.execute("SELECT password_hash FROM users").fetchone()[0].startswith("$argon2")


def test_sign_in_needs_the_right_password_and_locks_after_five(app):
    with client_for(app) as c:
        assert c.get("/api/me").status_code == 401
        assert c.post("/api/auth/login", json={"email": "nobody@example.com", "password": "x"}).json()["detail"] == "Email or password is wrong."
        for _ in range(5):
            assert c.post("/api/auth/login", json={"email": ADMIN, "password": "wrong password"}).status_code == 400
        r = c.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD})
        assert r.status_code == 400 and "Too many" in r.json()["detail"]


def test_changes_need_our_header(app):
    with client_for(app) as c:
        del c.headers["x-requested-with"]
        r = c.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD})
        assert r.status_code == 403


def test_session_cookie_is_httponly_and_strict(app):
    with client_for(app) as c:
        r = c.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD})
        cookie = r.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=strict" in cookie and "secure" not in cookie  # http:// in tests
        assert c.get("/api/me").json()["user"]["email"] == ADMIN
        c.post("/api/auth/logout")
        assert c.get("/api/me").status_code == 401


def test_invite_without_mail_gives_the_admin_the_link(app, admin, sent):
    body = invite(admin)
    assert body["sent"] is False and body["link"].startswith("http://soc.test/invite/") and not sent
    secret = secret_of(body["link"])
    c = client_for(app)
    assert c.get(f"/api/links/{secret}").json()["email"] == "analyst@example.com"
    short = c.post(f"/api/links/{secret}", json={"password": "short", "name": "A"})
    assert short.status_code == 400 and "12 characters" in short.json()["detail"]
    r = c.post(f"/api/links/{secret}", json={"password": PASSWORD, "name": "Analyst"})
    user = r.json()["user"]
    assert user["pages"] == ["dashboard", "alerts", "incidents", "events"] and user["abilities"] == [] and not user["is_admin"]
    assert c.get("/api/me").status_code == 200  # signed in right away
    again = c.post(f"/api/links/{secret}", json={"password": PASSWORD})
    assert again.status_code == 400 and "already been used" in again.json()["detail"]
    with connect(app.state.pool.conninfo) as conn:
        assert secret not in str(conn.execute("SELECT * FROM invites").fetchall())  # only the hash is stored


def test_invite_with_mail_sends_a_soc_lens_email(db_url, sent):
    app = create_app(make_settings(smtp_host="smtp.test", smtp_from="soc-lens <soc@example.com>"), db_url, serve_web=False)
    with client_for(app) as c:
        c.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD})
        body = invite(c, "new@example.com")
    assert body["sent"] is True and body["link"] is None
    email = sent[0]
    assert email["to"] == "new@example.com" and email["subject"] == "You're invited to soc-lens"
    url = re.search(r"http://soc\.test/invite/[\w-]+", email["text"]).group(0)
    assert url in email["html"] and "soc-lens" in email["html"] and "48 hours" in email["text"]


def test_a_new_invite_replaces_the_old_one_and_admins_can_cancel(app, admin):
    first = invite(admin)
    second = invite(admin)
    c = client_for(app)
    assert c.get(f"/api/links/{secret_of(first['link'])}").status_code == 400
    assert c.get(f"/api/links/{secret_of(second['link'])}").status_code == 200
    assert admin.delete(f"/api/invites/{second['invite']['id']}").status_code == 200
    assert admin.get("/api/users").json()["pending"] == []


def test_only_admins_manage_users(app, admin):
    analyst = join(app, invite(admin)["link"])
    assert analyst.get("/api/users").status_code == 403
    assert analyst.post("/api/users/invite", json={"email": "x@example.com"}).status_code == 403


def test_admin_turns_pages_and_abilities_on_and_off(app, admin):
    join(app, invite(admin)["link"])
    users = admin.get("/api/users").json()["users"]
    analyst = next(u for u in users if u["email"] == "analyst@example.com")
    r = admin.patch(f"/api/users/{analyst['id']}", json={"pages": ["devices", "dashboard"], "abilities": ["close_alerts"]})
    assert r.json()["user"]["pages"] == ["dashboard", "devices"]  # kept in menu order
    assert r.json()["user"]["abilities"] == ["close_alerts"]
    assert admin.patch(f"/api/users/{analyst['id']}", json={"pages": ["secret"]}).status_code == 400
    me = admin.get("/api/me").json()["user"]
    r = admin.patch(f"/api/users/{me['id']}", json={"is_admin": False})
    assert r.status_code == 400 and "own admin" in r.json()["detail"]
    with connect(app.state.pool.conninfo) as conn:
        assert conn.execute("SELECT count(*) FROM settings_changes WHERE key = 'user:analyst@example.com'").fetchone()[0] >= 2


def test_turning_someone_off_signs_them_out(app, admin):
    analyst = join(app, invite(admin)["link"])
    uid = analyst.get("/api/me").json()["user"]["id"]
    admin.patch(f"/api/users/{uid}", json={"disabled": True})
    assert analyst.get("/api/me").status_code == 401
    r = analyst.post("/api/auth/login", json={"email": "analyst@example.com", "password": PASSWORD})
    assert "turned off" in r.json()["detail"]


def test_admin_deletes_a_user_but_not_themselves(app, admin):
    analyst = join(app, invite(admin)["link"])
    uid = analyst.get("/api/me").json()["user"]["id"]
    assert analyst.delete(f"/api/users/{uid}").status_code == 403  # only admins
    assert admin.delete(f"/api/users/{uid}").status_code == 200
    assert analyst.get("/api/me").status_code == 401  # signed out with the account
    assert all(u["id"] != uid for u in admin.get("/api/users").json()["users"])
    me = admin.get("/api/me").json()["user"]
    r = admin.delete(f"/api/users/{me['id']}")
    assert r.status_code == 400 and "own account" in r.json()["detail"]
    assert admin.delete(f"/api/users/{uid}").status_code == 400  # already gone
    with connect(app.state.pool.conninfo) as conn:
        row = conn.execute("SELECT new_value FROM settings_changes WHERE key = 'user:analyst@example.com' "
                           "ORDER BY id DESC LIMIT 1").fetchone()
        assert row[0] == {"deleted": True}


def test_reset_link_sets_a_new_password_and_signs_out_other_browsers(app, admin):
    analyst = join(app, invite(admin)["link"])
    uid = analyst.get("/api/me").json()["user"]["id"]
    link = admin.post(f"/api/users/{uid}/reset").json()["link"]
    c = client_for(app)
    assert c.get(f"/api/links/{secret_of(link)}").json()["kind"] == "reset"
    c.post(f"/api/links/{secret_of(link)}", json={"password": "the new password!"})
    assert c.get("/api/me").status_code == 200
    assert analyst.get("/api/me").status_code == 401


def test_change_own_password(app, admin):
    other = client_for(app)
    other.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD})
    wrong = admin.post("/api/me/password", json={"current": "nope", "new": "brand new password"})
    assert wrong.status_code == 400
    assert admin.post("/api/me/password", json={"current": ADMIN_PASSWORD, "new": "brand new password"}).status_code == 200
    assert admin.get("/api/me").status_code == 200   # this browser stays signed in
    assert other.get("/api/me").status_code == 401   # the other one is signed out


def test_pages_and_abilities_are_checked_on_the_server(db_url, sent):
    app = create_app(make_settings(), db_url, serve_web=False)

    @app.get("/api/test/devices")
    def devices(user=__import__("fastapi").Depends(need_page("devices"))):
        return {"ok": True}

    @app.post("/api/test/approve")
    def approve(user=__import__("fastapi").Depends(need_ability("approve_actions"))):
        return {"ok": True}

    # The catch-all /api route was added first, so move ours ahead of it.
    app.router.routes.sort(key=lambda r: 0 if getattr(r, "path", "").startswith("/api/test") else 1)
    with client_for(app) as admin:
        admin.post("/api/auth/login", json={"email": ADMIN, "password": ADMIN_PASSWORD})
        assert admin.get("/api/test/devices").status_code == 200
        analyst = join(app, invite(admin)["link"])
        assert analyst.get("/api/test/devices").status_code == 403
        assert analyst.post("/api/test/approve").status_code == 403
        uid = analyst.get("/api/me").json()["user"]["id"]
        admin.patch(f"/api/users/{uid}", json={"pages": ["devices"], "abilities": ["approve_actions"]})
        assert analyst.get("/api/test/devices").status_code == 200   # takes effect at once
        assert analyst.post("/api/test/approve").status_code == 200


def test_email_escapes_names():
    subject, text, html_body = mail.link_email("invite", "http://soc.test/invite/abc", "<b>Eve</b>", 48)
    assert "&lt;b&gt;Eve&lt;/b&gt;" in html_body and "<b>Eve</b>" not in html_body
