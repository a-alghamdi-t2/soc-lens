"""Shared test database for collector and grouping tests.

Needs a throwaway database: set TEST_DATABASE_URL (all soc-lens tables are dropped and re-created).
Tests using `conn` are skipped when it is not set. Never point it at Neon's main branch.
"""

import os

import pytest

from soc_core.db import apply_migrations, connect

URL = os.environ.get("TEST_DATABASE_URL")


@pytest.fixture()
def conn():
    if not URL:
        pytest.skip("TEST_DATABASE_URL not set")
    with connect(URL) as c:
        c.autocommit = True
        c.execute("DROP TABLE IF EXISTS notification_events, rule_notifications, fact_proposals, resolve_suggestions, notifications, sessions, invites, users, device_fact_history, device_facts, device_reviews, tool_calls, actions, action_templates, sweep_findings, verdicts, agent_runs, settings_changes, settings, incident_events, incidents, events, devices, checkpoints, "
                  "_yoyo_migration, _yoyo_log, _yoyo_version, yoyo_lock CASCADE")
    apply_migrations(URL)
    with connect(URL) as c:
        c.autocommit = True
        yield c
