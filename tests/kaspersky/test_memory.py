"""Laptop memory: facts, their history, locking, expiry. Needs TEST_DATABASE_URL (conftest.py)."""

import os
from datetime import datetime, timedelta, timezone

import pytest

from soc_core.memory import FactError, active_facts, add_fact, analyst_update, change_fact, retire_fact

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")
NOW = datetime(2026, 11, 26, 13, 0, tzinfo=timezone.utc)
DEV = "1a41bdf4-4735-48a1-b8f4-eca8ec3f6d2c"


def facts(conn, now=NOW):
    return active_facts(conn, "kaspersky", "lab", DEV, now)


def history(conn, fact_id):
    return conn.execute("SELECT version, text, status, reason, changed_by FROM device_fact_history "
                        "WHERE fact_id = %s ORDER BY version", (fact_id,)).fetchall()


def test_add_change_retire_keeps_every_version(conn):
    f = add_fact(conn, "kaspersky", "lab", DEV, "EICAR test files used for lab testing", [249, 250], "agent", 30, NOW)
    assert [x.text for x in facts(conn)] == ["EICAR test files used for lab testing"]
    change_fact(conn, f, "EICAR test files used on 11/25-11/26 for lab testing", "seen again", [450], "agent", 30,
                NOW + timedelta(days=1))
    retire_fact(conn, f, "lab testing finished", [], "agent", NOW + timedelta(days=2))
    assert facts(conn, NOW + timedelta(days=2)) == []
    assert history(conn, f) == [
        (1, "EICAR test files used for lab testing", "active", "added", "agent"),
        (2, "EICAR test files used on 11/25-11/26 for lab testing", "active", "seen again", "agent"),
        (3, "EICAR test files used on 11/25-11/26 for lab testing", "retired", "lab testing finished", "agent"),
    ]


def test_recent_facts_expire_and_a_change_restarts_the_clock(conn):
    f = add_fact(conn, "kaspersky", "lab", DEV, "fact", [1], "agent", 30, NOW)
    assert facts(conn, NOW + timedelta(days=29)) and not facts(conn, NOW + timedelta(days=31))
    change_fact(conn, f, "fact, confirmed", "confirmed", [2], "agent", 30, NOW + timedelta(days=20))
    assert facts(conn, NOW + timedelta(days=45))  # 20 + 30 days


def test_agent_cannot_change_locked_or_make_lasting(conn):
    f = add_fact(conn, "kaspersky", "lab", DEV, "IT admin laptop", [1], "agent", 30, NOW)
    with pytest.raises(FactError, match="only an analyst"):
        analyst_update(conn, f, "agent", "try", NOW, lasting=True)
    analyst_update(conn, f, "sara", "confirmed by IT", NOW, lasting=True, locked=True)
    with pytest.raises(FactError, match="locked"):
        change_fact(conn, f, "something else", "why not", [1], "agent", 30, NOW)
    with pytest.raises(FactError, match="locked"):
        retire_fact(conn, f, "old", [], "agent", NOW)
    assert facts(conn, NOW + timedelta(days=400))[0].kind == "lasting"  # lasting: never expires
    analyst_update(conn, f, "sara", "back to normal", NOW, lasting=False, locked=False)
    assert not facts(conn, NOW + timedelta(days=31))  # recent again: expires


def test_retired_fact_cannot_be_changed(conn):
    f = add_fact(conn, "kaspersky", "lab", DEV, "fact", [1], "agent", 30, NOW)
    retire_fact(conn, f, "done", [], "agent", NOW)
    with pytest.raises(FactError, match="retired"):
        change_fact(conn, f, "again", "again", [1], "agent", 30, NOW)
