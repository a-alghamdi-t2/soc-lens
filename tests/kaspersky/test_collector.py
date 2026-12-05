"""The collector against a real PostgreSQL, fed by the fake KSC (lab data).

Needs a throwaway database: set TEST_DATABASE_URL (all tables are dropped and re-created).
Skipped when it is not set.
"""

import os
from datetime import datetime, timezone

import pytest

from source_kaspersky import store
from source_kaspersky.collector import collect_once
from source_kaspersky.store import load_checkpoint
from source_kaspersky.fake import FakeKsc

pytestmark = pytest.mark.skipif(not os.environ.get("TEST_DATABASE_URL"), reason="TEST_DATABASE_URL not set")
NOW = datetime(2026, 11, 26, 7, 0, tzinfo=timezone.utc)


def count(conn, table):
    return conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


def test_first_run_saves_everything(conn):
    s = collect_once(FakeKsc(), conn, "lab", page_size=100, now=NOW)
    assert (s.devices, s.events_saved, s.last_event_id, s.warnings) == (2, 367, 473, [])
    assert count(conn, "events") == 367 and count(conn, "devices") == 2
    assert load_checkpoint(conn, "lab").last_event_id == 473


def test_second_run_rereads_overlap_and_saves_nothing(conn):
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    s = collect_once(FakeKsc(), conn, "lab", overlap=50, now=NOW)
    assert s.events_read > 0 and s.events_saved == 0 and s.warnings == []
    assert count(conn, "events") == 367


def test_crash_mid_page_moves_nothing(conn, monkeypatch):
    """The example from the chat: saving fails half-way -> no events kept, bookmark not moved."""
    real = store._check_skipped

    def crash(*args):
        raise RuntimeError("power cut")

    monkeypatch.setattr(store, "_check_skipped", crash)  # runs after the inserts, before the bookmark
    with pytest.raises(RuntimeError):
        collect_once(FakeKsc(), conn, "lab", now=NOW)
    assert count(conn, "events") == 0
    assert load_checkpoint(conn, "lab").last_event_id is None
    monkeypatch.setattr(store, "_check_skipped", real)
    assert collect_once(FakeKsc(), conn, "lab", now=NOW).events_saved == 367


def test_gap_after_bookmark_is_reported(conn):
    conn.execute("INSERT INTO checkpoints VALUES ('kaspersky', 'lab', 'events', 127, now())")
    s = collect_once(FakeKsc(), conn, "lab", overlap=0, now=NOW)
    assert any("128–140 are missing" in w for w in s.warnings)  # the lab files have no 128-140


def test_numbering_restart_stops_collection(conn):
    conn.execute("INSERT INTO checkpoints VALUES ('kaspersky', 'lab', 'events', 5000, now())")
    s = collect_once(FakeKsc(), conn, "lab", now=NOW)
    assert s.events_saved == 0 and "reinstalled or restored" in s.warnings[0]
    assert load_checkpoint(conn, "lab").last_event_id == 5000


def test_same_number_different_event_is_flagged(conn):
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    conn.execute("UPDATE events SET reporter_device_id = 'someone-else' WHERE source_event_id = 473")
    s = collect_once(FakeKsc(), conn, "lab", overlap=5, now=NOW)
    assert any("Event 473 already stored with a different device" in w for w in s.warnings)


def test_stored_values(conn):
    collect_once(FakeKsc(), conn, "lab", now=NOW)
    moved = conn.execute(
        "SELECT reporter_device_name, subject_device_name, subject_match FROM events WHERE source_event_id = 81"
    ).fetchone()
    assert moved == ("KSC-SRV", "LAB-PC01", "matched")
    eicar = conn.execute("SELECT sha256, host(reporter_ip) FROM events WHERE source_event_id = 249").fetchone()
    assert eicar == ("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "10.10.10.20")
    pc = conn.execute(
        "SELECT last_full_scan, first_seen_at IS NOT NULL FROM devices WHERE device_name = 'LAB-PC01'"
    ).fetchone()
    assert pc == (datetime(2026, 11, 25, 13, 59, 15, tzinfo=timezone.utc), True)


def test_device_refresh_keeps_first_seen(conn):
    collect_once(FakeKsc(devices_key="before_kes"), conn, "lab", now=NOW)
    first = conn.execute("SELECT first_seen_at, status_bits FROM devices WHERE device_name = 'LAB-PC01'").fetchone()
    collect_once(FakeKsc(devices_key="after_scan"), conn, "lab", now=NOW)
    later = conn.execute("SELECT first_seen_at, status_bits FROM devices WHERE device_name = 'LAB-PC01'").fetchone()
    assert later[0] == first[0] and (first[1], later[1]) == (13, 29)


def test_cycle_without_device_refresh_uses_stored_devices(conn):
    collect_once(FakeKsc(), conn, "lab", now=NOW, refresh_devices=False)  # no devices stored yet
    moved = conn.execute("SELECT subject_match FROM events WHERE source_event_id = 81").fetchone()
    assert moved == ("no_match",)  # never guessed when the device is unknown
    conn.execute("DELETE FROM events; DELETE FROM checkpoints")
    collect_once(FakeKsc(), conn, "lab", now=NOW)  # stores devices
    conn.execute("DELETE FROM events; DELETE FROM checkpoints")
    s = collect_once(FakeKsc(), conn, "lab", now=NOW, refresh_devices=False)
    assert s.devices == 0 and s.events_saved == 367
    assert conn.execute("SELECT subject_match FROM events WHERE source_event_id = 81").fetchone() == ("matched",)
