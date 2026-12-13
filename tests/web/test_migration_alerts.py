"""Migration 0005 (12/13) on data shaped like production: incidents and notifications go, events, memory, action
history and people stay, alerts start from the next new event."""

import os

import pytest
from yoyo import get_backend, read_migrations

from soc_core.db import MIGRATIONS, connect

URL = os.environ.get("TEST_DATABASE_URL")


def _backend():
    return get_backend(URL.replace("postgresql://", "postgresql+psycopg://"))


def test_0005_keeps_events_memory_actions_and_people():
    if not URL:
        pytest.skip("TEST_DATABASE_URL not set")
    with connect(URL) as c:
        c.autocommit = True
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    backend, migs = _backend(), read_migrations(str(MIGRATIONS))
    with backend.lock():
        backend.apply_migrations(backend.to_apply(migs.filter(lambda m: m.id < "0005")))
    with connect(URL) as c:
        c.autocommit = True
        ev = [c.execute("INSERT INTO events (source, source_instance, source_event_id, collected_at, event_type, subject_match, raw) "
                        "VALUES ('kaspersky', 'x', %s, now(), 'T', 'reporter', '{}') RETURNING id", (n,)).fetchone()[0] for n in (1, 2)]
        inc = c.execute("INSERT INTO incidents (source, source_instance, rule_id, group_key, entry_point, title, first_seen, "
                        "last_seen) VALUES ('kaspersky', 'x', 'threat', 'k', 'C', 't', now(), now()) RETURNING id").fetchone()[0]
        c.execute("INSERT INTO incident_events VALUES (%s, %s)", (inc, ev[0]))
        run = c.execute("INSERT INTO agent_runs (source, source_instance, device_id, trigger, incident_id) "
                        "VALUES ('kaspersky', 'x', 'd', 'incident', %s) RETURNING id", (inc,)).fetchone()[0]
        c.execute("INSERT INTO verdicts (run_id, incident_id, device_id, severity, summary, recommended_action) "
                  "VALUES (%s, %s, 'd', 2, 'v', 'none')", (run, inc))
        c.execute("INSERT INTO fact_proposals (source, source_instance, device_id, run_id, action, text, reason) "
                  "VALUES ('kaspersky', 'x', 'd', %s, 'add', 'fact', 'r')", (run,))
        c.execute("INSERT INTO actions (source, source_instance, template_task_id, template_name, device_ids, device_names, "
                  "reason, requested_by, incident_id) VALUES ('kaspersky', 'x', '1', 't', '{d}', '{d}', 'r', 'agent', %s)", (inc,))
        note = c.execute("INSERT INTO rule_notifications (source, source_instance, rule_id, group_key, title, first_seen, "
                         "last_seen) VALUES ('kaspersky', 'x', 'update_failed', 'k', 'n', now(), now()) RETURNING id").fetchone()[0]
        c.execute("INSERT INTO notification_events VALUES (%s, %s)", (note, ev[1]))
        c.execute("INSERT INTO checkpoints (source, source_instance, stream, last_event_id, updated_at) "
                  "VALUES ('kaspersky', 'x', 'grouping', 1, now())")
        c.execute("INSERT INTO users (email, password_hash, pages, abilities, created_by) VALUES "
                  "('a@x', 'x', '{dashboard,incidents,notifications}', '{close_incidents,settings_agent}', 't'), "
                  "('b@x', 'x', '{dashboard,notifications}', '{}', 't'), ('c@x', 'x', '{devices}', '{}', 't')")
    with backend.lock():
        backend.apply_migrations(backend.to_apply(migs.filter(lambda m: m.id < "0006")))
    with connect(URL) as c:
        assert c.execute("SELECT count(*) FROM alerts").fetchone()[0] == 0
        assert c.execute("SELECT count(*) FROM events").fetchone()[0] == 2
        assert c.execute("SELECT count(*) FROM agent_runs").fetchone()[0] == 0
        assert c.execute("SELECT text, run_id FROM fact_proposals").fetchall() == [("fact", None)]
        assert c.execute("SELECT alert_id FROM actions").fetchall() == [(None,)]
        assert c.execute("SELECT to_regclass('rule_notifications')").fetchone()[0] is None
        assert c.execute("SELECT last_event_id FROM checkpoints WHERE stream = 'grouping'").fetchone()[0] == max(ev)
        users = {e: (p, a) for e, p, a in c.execute("SELECT email, pages, abilities FROM users")}
        assert users["a@x"] == (["dashboard", "alerts"], ["close_alerts", "settings_agent", "settings_event_types"])
        assert users["b@x"][0] == ["dashboard", "alerts"] and users["c@x"][0] == ["devices"]
    # and back
    with backend.lock():
        backend.rollback_migrations(backend.to_rollback(migs.filter(lambda m: m.id.startswith("0005"))))
    with connect(URL) as c:
        assert c.execute("SELECT to_regclass('incidents'), to_regclass('rule_notifications')").fetchone() == (
            "incidents", "rule_notifications")
        assert c.execute("SELECT pages FROM users WHERE email = 'a@x'").fetchone()[0] == ["dashboard", "incidents"]


def test_0006_moves_the_email_settings_and_gives_the_new_rights():
    if not URL:
        pytest.skip("TEST_DATABASE_URL not set")
    with connect(URL) as c:
        c.autocommit = True
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    backend, migs = _backend(), read_migrations(str(MIGRATIONS))
    with backend.lock():
        backend.apply_migrations(backend.to_apply(migs.filter(lambda m: m.id < "0006")))
    with connect(URL) as c:
        c.autocommit = True
        c.execute("INSERT INTO settings (key, value, updated_by) VALUES ('notifications', '{\"incidents_on\": true, "
                  "\"sources\": [\"kaspersky\"], \"min_agent_severity\": 3, \"wait_for_review_minutes\": 15}', 't')")
        c.execute("INSERT INTO users (email, password_hash, pages, abilities, created_by) VALUES "
                  "('a@x', 'x', '{dashboard,alerts}', '{close_alerts,settings_agent}', 't'), ('b@x', 'x', '{devices}', '{}', 't')")
    with backend.lock():
        backend.apply_migrations(backend.to_apply(migs.filter(lambda m: m.id < "0007")))
    with connect(URL) as c:
        assert c.execute("SELECT value FROM settings WHERE key = 'notifications'").fetchone()[0] == {
            "incidents_on": True, "min_level": 3}
        users = {e: (p, a) for e, p, a in c.execute("SELECT email, pages, abilities FROM users")}
        assert users["a@x"] == (["dashboard", "alerts", "incidents"],
                                ["close_alerts", "settings_agent", "manage_incidents", "settings_incidents"])
        assert users["b@x"] == (["devices"], [])
    with backend.lock():
        backend.rollback_migrations(backend.to_rollback(migs.filter(lambda m: m.id.startswith("0006"))))
    with connect(URL) as c:
        assert c.execute("SELECT to_regclass('incidents')").fetchone()[0] is None
        assert c.execute("SELECT pages FROM users WHERE email = 'a@x'").fetchone()[0] == ["dashboard", "alerts"]


def test_0008_gives_the_events_page_to_whoever_has_alerts():
    if not URL:
        pytest.skip("TEST_DATABASE_URL not set")
    with connect(URL) as c:
        c.autocommit = True
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    backend, migs = _backend(), read_migrations(str(MIGRATIONS))
    with backend.lock():
        backend.apply_migrations(backend.to_apply(migs.filter(lambda m: m.id < "0008")))
    with connect(URL) as c:
        c.autocommit = True
        c.execute("INSERT INTO users (email, password_hash, pages, abilities, created_by) VALUES "
                  "('a@x', 'x', '{dashboard,alerts}', '{}', 't'), ('b@x', 'x', '{devices}', '{}', 't')")
    with backend.lock():
        backend.apply_migrations(backend.to_apply(migs))
    with connect(URL) as c:
        pages = dict(c.execute("SELECT email, pages FROM users").fetchall())
        assert pages == {"a@x": ["dashboard", "alerts", "events"], "b@x": ["devices"]}
        assert c.execute("SELECT to_regclass('events_happened')").fetchone()[0] == "events_happened"
    with backend.lock():
        backend.rollback_migrations(backend.to_rollback(migs.filter(lambda m: m.id.startswith("0008"))))
    with connect(URL) as c:
        assert c.execute("SELECT pages FROM users WHERE email = 'a@x'").fetchone()[0] == ["dashboard", "alerts"]
