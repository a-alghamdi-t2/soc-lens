"""The Database page: read-only SQL, table browsing, who may open it, and the abilities migration."""

from pathlib import Path

from soc_core.db import connect
from soc_web import database

from webhelp import ADMIN, analyst_for

MIGRATION = Path(__file__).resolve().parents[2] / "migrations" / "0002.finer-abilities.sql"


def q(client, text):
    return client.post("/api/database/query", json={"sql": text})


def users_count(db_url):
    with connect(db_url) as c:
        return c.execute("SELECT count(*) FROM users").fetchone()[0]


def test_select_runs_and_is_logged(site):
    app, admin, ids = site
    r = q(admin, "SELECT id, email FROM users ORDER BY id;")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["columns"] == ["id", "email"] and body["rows"][0][1] == ADMIN and body["more"] is False
    assert body["total"] == 1
    log = admin.get("/api/changelog?kind=database").json()["items"]
    assert log[0]["key"] == "database:query" and log[0]["new_value"]["sql"] == "SELECT id, email FROM users ORDER BY id"
    assert log[0]["new_value"]["rows"] == 1 and log[0]["changed_by"] == ADMIN
    assert "database:query" not in [x["key"] for x in admin.get("/api/changelog?kind=settings").json()["items"]]


def test_nothing_can_be_changed(site, db_url):
    app, admin, ids = site
    before = users_count(db_url)
    attempts = [
        "DELETE FROM users",
        "UPDATE users SET name = 'x'",
        "DROP TABLE users",
        "SELECT 1; DELETE FROM users",
        "SELECT 1); DELETE FROM users; SELECT (1",
        "WITH d AS (DELETE FROM users RETURNING id) SELECT * FROM d",
        "SELECT nextval('users_id_seq')",
        "SELECT 1 FROM users FOR UPDATE",
        "/* hi */ TRUNCATE users",
        "SET TRANSACTION READ WRITE",
    ]
    for text in attempts:
        r = q(admin, text)
        assert r.status_code == 400, (text, r.text)
    assert users_count(db_url) == before
    # The five that reached PostgreSQL failed there and are logged; the other five were refused before running.
    errors = [x["new_value"].get("error") for x in admin.get("/api/changelog?kind=database").json()["items"]]
    assert len(errors) == 5 and all(errors)
    assert q(admin, "SELECT 1; SELECT 2").json()["detail"].startswith("Run one statement at a time")


def test_pages_export_and_timeout(site, monkeypatch):
    app, admin, ids = site
    text = "SELECT g FROM generate_series(1, 120) g ORDER BY g"
    first = q(admin, text).json()
    assert [r[0] for r in first["rows"]] == list(range(1, 51)) and first["more"] and first["total"] == 120
    third = admin.post("/api/database/query", json={"sql": text, "page": 3}).json()
    assert [r[0] for r in third["rows"]] == list(range(101, 121)) and not third["more"]
    export = admin.post("/api/database/query", json={"sql": text, "export": True}).json()
    assert len(export["rows"]) == 120
    logged = [x for x in admin.get("/api/changelog?kind=database").json()["items"] if x["new_value"]["sql"] == text]
    assert len(logged) == 1 and logged[0]["new_value"]["rows"] == 120  # page 3 and the download are not logged again
    monkeypatch.setattr(database, "QUERY_SECONDS", 1)
    r = q(admin, "SELECT pg_sleep(3)")
    assert r.status_code == 400 and "longer than 1 seconds" in r.json()["detail"]
    assert q(admin, "   ").status_code == 400


def test_tables_and_one_table(site):
    app, admin, ids = site
    names = [t["name"] for t in admin.get("/api/database/tables").json()["items"]]
    assert {"events", "users", "incidents"} <= set(names)
    t = admin.get("/api/database/tables/users").json()
    assert "email" in [c["name"] for c in t["columns"]] and t["preview"]["rows"]
    assert t["sql"].startswith("SELECT * FROM users") and t["preview"]["total"] == len(t["preview"]["rows"])
    events = admin.get("/api/database/tables/events?page=2").json()["preview"]
    assert events["offset"] == 50
    assert admin.get('/api/database/tables/users" ; DROP TABLE users; --').status_code in (400, 404)
    assert not admin.get("/api/changelog?kind=database").json()["items"]  # browsing is not logged


def test_page_needs_access(site):
    app, admin, ids = site
    analyst = analyst_for(app, admin)
    assert analyst.get("/api/database/tables").status_code == 403
    assert q(analyst, "SELECT 1").status_code == 403
    allowed = analyst_for(app, admin, pages=["database"], email="dba@example.com")
    assert q(allowed, "SELECT 1 AS one").json()["rows"] == [[1]]


def test_migration_keeps_what_people_could_do(db_url):
    with connect(db_url) as c:
        c.autocommit = True
        c.execute("INSERT INTO users (email, password_hash, pages, abilities, created_by) VALUES "
                  "('old@example.com', 'x', '{dashboard,actions}', '{change_settings,close_incidents}', 'test'), "
                  "('plain@example.com', 'x', '{dashboard}', '{}', 'test')")
        c.execute(MIGRATION.read_text().split("COMMENT ON")[0].replace("-- depends:", "--"))
        rows = dict(c.execute("SELECT email, abilities FROM users WHERE created_by = 'test'").fetchall())
    assert set(rows["old@example.com"]) == {"close_incidents", "view_settings", "settings_collection", "settings_health",
                                             "settings_agent", "settings_actions", "settings_notifications",
                                             "device_memory", "request_actions"}
    assert rows["plain@example.com"] == []


SHORT_TITLES = Path(__file__).resolve().parents[2] / "migrations" / "0003.short-incident-titles.sql"


def test_migration_shortens_old_titles(db_url):
    cert = ("The application established a connection to a website with an untrusted certificate: Event type: The application "
            "established a connection to a website with an untrusted certificate\r\nComponent: Protection\r\nServer address: "
            "relay-4757ad50.net.anydesk.com\r\nName: AnyDesk.exe\r\nProcess ID: 4748\r\nCertificate verification status: "
            "Invalid certificate name (PC-1)")
    ksn = ("KSN servers unavailable: Event type: KSN servers unavailable\r\nName: avp.exe\r\nComponent: Protection\r\n"
           "Additional: Configuration issue: No network connection (PC-2)")
    olds = {cert: "The application established a connection to a website with an untrusted certificate on PC-1 · "
                  "relay-4757ad50.net.anydesk.com",
            ksn: "KSN servers unavailable on PC-2 · Configuration issue: No network connection",
            "KSN servers unavailable: 2 notices (PC-3)": "KSN servers unavailable on PC-3 · 2 notices",
            "KSC status Critical: Protection is disabled; Security application is not running (PC-4)":
                "KSC status Critical on PC-4: Protection is disabled; Security application is not running",
            "Already short on PC-5": "Already short on PC-5"}
    with connect(db_url) as c:
        c.autocommit = True
        for title in olds:
            c.execute("INSERT INTO incidents (source, source_instance, rule_id, group_key, entry_point, title, first_seen, "
                      "last_seen) VALUES ('kaspersky', 'x', 'vendor_critical', 'k', 'C', %s, now(), now())", (title,))
        c.execute("INSERT INTO incidents (source, source_instance, rule_id, group_key, entry_point, title, first_seen, "
                  "last_seen) VALUES ('kaspersky', 'x', 'threat', 'k', 'B', %s, now(), now())", (ksn,))
        c.execute(SHORT_TITLES.read_text().replace("-- depends:", "--"))
        got = [r[0] for r in c.execute("SELECT title FROM incidents WHERE source_instance = 'x' ORDER BY id")]
    assert got == [*olds.values(), ksn]  # other rules are left alone
