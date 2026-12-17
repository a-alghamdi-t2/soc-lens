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


# ---------- start date (Settings -> Collection, 12/06) ----------

def test_start_date_skips_older_events(conn):
    """Only events that happened on or after the date are saved; the bookmark still moves to KSC's newest."""
    from source_kaspersky.collector import CollectionSettings, save_collection_settings

    since = datetime(2026, 11, 26, 0, 0, tzinfo=timezone.utc)  # the second fixture file is all on 26 Nov
    save_collection_settings(conn, CollectionSettings(events_from=since), "admin@example.com")
    s = collect_once(FakeKsc(), conn, "lab", page_size=100, now=NOW)
    assert (s.events_saved, s.last_event_id, s.warnings) == (42, 473, [])
    assert conn.execute("SELECT min(occurred_at) FROM events").fetchone()[0] >= since
    assert load_checkpoint(conn, "lab").last_event_id == 473


def test_start_date_set_after_collecting_keeps_saved_events_and_warns_nothing(conn):
    """Events already saved stay; a date later than everything saved makes KSC skip numbers on purpose."""
    from source_kaspersky.collector import CollectionSettings, save_collection_settings

    collect_once(FakeKsc(files=("lab_events.json",)), conn, "lab", now=NOW)  # up to event 359 (25 Nov)
    save_collection_settings(conn, CollectionSettings(events_from=datetime(2026, 11, 26, 11, 0, tzinfo=timezone.utc)), "a")
    s = collect_once(FakeKsc(), conn, "lab", now=NOW)
    assert s.warnings == []  # numbers 360-431 don't exist and 432-... are before 11:00: no "missing events" warning
    assert count(conn, "events") == 325 + s.events_saved and s.events_saved < 42
    assert conn.execute("SELECT min(occurred_at) FROM events WHERE source_event_id > 359").fetchone()[0] >= \
        datetime(2026, 11, 26, 11, 0, tzinfo=timezone.utc)


def test_the_ksc_filter_asks_for_events_after_the_date():
    """The filter text sent to KSC; and if KSC refuses it, reading goes on by number only."""
    from source_kaspersky.client import KscClient

    client = KscClient.__new__(KscClient)  # no connection: _events is replaced below
    client._time_filter = True
    asked = []

    def events(flt, ascending, limit):
        asked.append(flt)
        if "rise_time" in flt and len(asked) > 1:
            raise RuntimeError("KSC: bad filter")
        return []

    client._events = events
    since = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    client.read_events_after(100, 500, since)
    assert asked[0] == '(&(event_db_id > 100)(rise_time > T"2026-11-30 23:59:59"))'
    client.read_events_after(None, 500, since)  # refused this time: falls back to no filter, and remembers
    assert asked[1:] == ['(rise_time > T"2026-11-30 23:59:59")', ""]
    client.read_events_after(5, 500, since)
    assert asked[-1] == "(event_db_id > 5)" and client._time_filter is False


def test_a_new_installation_starts_from_today():
    """No start date and no bookmark: the loop (start_today_if_new) collects from today 00:00 Riyadh, not all history."""
    from source_kaspersky.collector import start_of_today

    assert start_of_today(datetime(2026, 11, 26, 7, 0, tzinfo=timezone.utc)).isoformat() == "2026-11-26T00:00:00+03:00"
    assert start_of_today(datetime(2026, 11, 25, 22, 0, tzinfo=timezone.utc)).isoformat() == "2026-11-26T00:00:00+03:00"


def test_new_installation_collects_only_today(conn):
    s = collect_once(FakeKsc(), conn, "lab", page_size=100, now=NOW, start_today_if_new=True)
    # NOW is 26 Nov 10:00 Riyadh: only the 26 Nov events (second file) are saved, the bookmark is KSC's newest
    assert (s.events_saved, s.last_event_id) == (42, 473)
    # with a bookmark, an empty date means "carry on": nothing is skipped
    again = collect_once(FakeKsc(), conn, "lab", now=NOW, start_today_if_new=True)
    assert again.events_skipped == 0


def test_hardware_is_matched_to_devices_by_name(conn):
    """12/17: serial numbers etc. from KSC's hardware inventory, matched by device name; kept on later refreshes."""
    s = collect_once(FakeKsc(), conn, "lab", now=NOW)
    assert s.hardware == 2  # the printer and the PC with no device are left out
    rows = dict(conn.execute("SELECT device_name, serial_number FROM devices WHERE source_instance = 'lab'").fetchall())
    assert rows == {"KSC-SRV": "1000-0000-0000-0000-0000-0000-28", "LAB-PC01": "9400-0000-0000-0000-0000-0000-47"}
    mem, disk, seen = conn.execute("SELECT memory_mb, disk_gb, hardware_seen_at FROM devices WHERE device_name = 'KSC-SRV'").fetchone()
    assert (mem, disk, seen) == (8192, 127, datetime(2026, 12, 17, 7, 7, tzinfo=timezone.utc))

    class NoHardware(FakeKsc):  # e.g. the account may not read the hardware inventory
        def read_hardware(self):
            raise RuntimeError("access denied")

    s = collect_once(NoHardware(), conn, "lab", now=NOW)
    assert s.hardware == 0 and any("hardware inventory" in w for w in s.warnings)
    assert conn.execute("SELECT count(serial_number) FROM devices WHERE source_instance = 'lab'").fetchone()[0] == 2  # kept


def test_hardware_name_used_by_two_devices_is_skipped():
    from source_kaspersky.hardware import match
    from source_kaspersky.parse import parse_device

    raw = FakeKsc().read_devices()
    twin = dict(raw[0], KLHST_WKS_HOSTNAME="another-id")  # a second device named KSC-SRV
    devices = [parse_device(r, source_instance="lab", refreshed_at=NOW) for r in raw + [twin]]
    found, s = match(devices, FakeKsc().read_hardware())
    assert (s.pcs, s.matched, s.ambiguous, s.unmatched) == (3, 1, 1, 1)
    assert [d.device_name for d in devices if d.device_id in found] == ["LAB-PC01"]
