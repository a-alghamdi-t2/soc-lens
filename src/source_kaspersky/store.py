"""Database reads and writes for the KSC tables: events, devices and the collector's bookmark.

Used by the collector (save events and devices, its bookmark, the device names for linking
events), by scripts/health.py (the stored devices) and by scripts/reprocess.py (re-parsing).
"""

import psycopg
from psycopg.types.json import Jsonb

from source_kaspersky.parse import SOURCE, parse_event
from source_kaspersky.schema import Checkpoint, Device, Event, utc_now

EVENT_COLUMNS = [
    "source", "source_instance", "source_event_id", "collected_at", "occurred_at", "registered_at",
    "reporter_device_id", "reporter_device_name", "reporter_group", "reporter_ip",
    "subject_device_id", "subject_device_name", "subject_match",
    "product", "product_version", "event_type", "event_type_id", "event_name", "vendor_severity",
    "description", "task_name", "task_id", "task_state",
    "sha256", "md5", "object_name", "threat_name", "user_name", "detection_type", "raw",
]
DEVICE_COLUMNS = [
    "source", "source_instance", "device_id", "refreshed_at", "agent_id", "device_name", "netbios_name",
    "fqdn", "windows_domain", "group_id", "group_name", "group_path", "unassigned", "ip", "connect_ip",
    "last_visible", "last_agent_contact", "last_info_update", "status_bits", "protection_state",
    "protection_error", "bases_time", "last_update", "last_full_scan", "virus_count", "uncured_count",
    "status_id", "status_mask", "agent_version", "protection_version", "os_name", "os_build",
    "reboot_required", "computer_type", "created_in_ksc", "raw",
]


def _row(shape, columns):
    values = []
    for c in columns:
        v = getattr(shape, c)
        if c == "raw":
            v = Jsonb(v)
        elif c in ("ip", "connect_ip", "reporter_ip") and v is not None:
            v = str(v)
        elif c == "subject_match":
            v = v.value
        values.append(v)
    return values


def save_devices(conn: psycopg.Connection, devices: list[Device]) -> None:
    cols = ", ".join(DEVICE_COLUMNS)
    marks = ", ".join(["%s"] * len(DEVICE_COLUMNS))
    updates = ", ".join(f"{c} = EXCLUDED.{c}" for c in DEVICE_COLUMNS[3:])  # all but the key
    sql = (f"INSERT INTO devices ({cols}) VALUES ({marks}) "
           f"ON CONFLICT (source, source_instance, device_id) DO UPDATE SET {updates}")
    with conn.transaction(), conn.cursor() as cur:
        cur.executemany(sql, [_row(d, DEVICE_COLUMNS) for d in devices])


def save_hardware(conn: psycopg.Connection, instance: str, found: dict) -> None:
    """Each matched device's hardware (hardware.match). Devices without a match keep what they had."""
    rows = [(h.serial_number, h.manufacturer, h.cpu, h.memory_mb, h.disk_gb, h.seen_at, SOURCE, instance, device_id)
            for device_id, h in found.items()]
    with conn.transaction(), conn.cursor() as cur:
        cur.executemany("UPDATE devices SET serial_number = %s, manufacturer = %s, cpu = %s, memory_mb = %s, "
                        "disk_gb = %s, hardware_seen_at = %s "
                        "WHERE source = %s AND source_instance = %s AND device_id = %s", rows)


def load_device_lookup(conn: psycopg.Connection, instance: str) -> dict[str, list[str]]:
    """device_name -> device_ids from the stored devices (used when devices are not refreshed this cycle)."""
    out: dict[str, list[str]] = {}
    for name, device_id in conn.execute(
        "SELECT device_name, device_id FROM devices WHERE source = %s AND source_instance = %s AND device_name IS NOT NULL",
        (SOURCE, instance),
    ):
        out.setdefault(name, []).append(device_id)
    return out


def load_devices(conn: psycopg.Connection, instance: str) -> list[Device]:
    """The stored devices (their state at the last refresh)."""
    cur = conn.execute(
        f"SELECT {', '.join(DEVICE_COLUMNS)} FROM devices WHERE source = %s AND source_instance = %s ORDER BY device_name",
        (SOURCE, instance),
    )
    return [Device(**dict(zip(DEVICE_COLUMNS, row))) for row in cur.fetchall()]


def load_checkpoint(conn: psycopg.Connection, instance: str) -> Checkpoint:
    row = conn.execute(
        "SELECT last_event_id, updated_at FROM checkpoints WHERE source = %s AND source_instance = %s AND stream = 'events'",
        (SOURCE, instance),
    ).fetchone()
    if row is None:
        return Checkpoint(source=SOURCE, source_instance=instance, updated_at=utc_now())
    return Checkpoint(source=SOURCE, source_instance=instance, last_event_id=row[0], updated_at=row[1])


def save_events_page(conn: psycopg.Connection, events: list[Event], instance: str, new_last: int) -> tuple[int, list[str]]:
    """Insert a page of events and move the bookmark to new_last, all or nothing.
    Returns (how many were new, warnings)."""
    cols = ", ".join(EVENT_COLUMNS)
    marks = ", ".join(["%s"] * len(EVENT_COLUMNS))
    insert = (f"INSERT INTO events ({cols}) VALUES ({marks}) "
              f"ON CONFLICT (source, source_instance, source_event_id) DO NOTHING RETURNING source_event_id")
    with conn.transaction(), conn.cursor() as cur:
        saved = set()
        for e in events:
            cur.execute(insert, _row(e, EVENT_COLUMNS))
            if cur.fetchone() is not None:
                saved.add(e.source_event_id)
        warnings = _check_skipped(cur, [e for e in events if e.source_event_id not in saved], instance)
        cur.execute(
            "INSERT INTO checkpoints (source, source_instance, stream, last_event_id, updated_at) "
            "VALUES (%s, %s, 'events', %s, %s) "
            "ON CONFLICT (source, source_instance, stream) DO UPDATE "
            "SET last_event_id = GREATEST(checkpoints.last_event_id, EXCLUDED.last_event_id), updated_at = EXCLUDED.updated_at",
            (SOURCE, instance, new_last, utc_now()),
        )
    return len(saved), warnings


def _check_skipped(cur, skipped: list[Event], instance: str) -> list[str]:
    """A skipped event should be the same one we already have (overlap). If the stored one has a
    different device or time, KSC's numbering restarted: warn, never overwrite."""
    warnings = []
    for e in skipped:
        cur.execute(
            "SELECT reporter_device_id, occurred_at FROM events WHERE source = %s AND source_instance = %s AND source_event_id = %s",
            (SOURCE, instance, e.source_event_id),
        )
        stored = cur.fetchone()
        if stored and (stored[0] != e.reporter_device_id or stored[1] != e.occurred_at):
            warnings.append(
                f"Event {e.source_event_id} already stored with a different device or time "
                f"(stored {stored[0]} {stored[1]}, now {e.reporter_device_id} {e.occurred_at}): "
                "KSC's numbering may have restarted. Kept the stored one."
            )
    return warnings


def reparse_events(conn: psycopg.Connection, instance: str, page: int = 1000) -> int:
    """Parse stored events again from their `raw` record with the current parser, and update the
    parsed columns (key and collected_at unchanged). For parser improvements on old rows."""
    lookup = load_device_lookup(conn, instance)
    columns = [c for c in EVENT_COLUMNS if c not in ("source", "source_instance", "source_event_id", "collected_at")]
    sets = ", ".join(f"{c} = %s" for c in columns)
    done, after = 0, 0
    while True:
        rows = conn.execute(
            "SELECT id, raw, collected_at FROM events WHERE source = %s AND source_instance = %s AND id > %s ORDER BY id LIMIT %s",
            (SOURCE, instance, after, page),
        ).fetchall()
        if not rows:
            return done
        with conn.transaction(), conn.cursor() as cur:
            for event_id, raw, collected_at in rows:
                e = parse_event(raw, source_instance=instance, collected_at=collected_at, device_ids_by_name=lookup)
                cur.execute(f"UPDATE events SET {sets} WHERE id = %s", [*_row(e, columns), event_id])
        done += len(rows)
        after = rows[-1][0]
