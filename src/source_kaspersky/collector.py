"""One collection cycle: refresh devices, then read new events from the checkpoint on.

docs/architecture.md, "Checkpoint (the collector's bookmark)":
1. Ask KSC for (event_db_id > N - overlap), oldest first, page by page.
2. Save each page and move the bookmark in ONE transaction (crash = nothing half-done).
3. Re-read events are skipped by the key (source, source_instance, source_event_id).
4. Numbering restart (KSC's newest number < bookmark): warn and stop, never skip silently.
5. Gap after the bookmark (first new number > N + 1): report it. Lab: deleting a task deletes the
   events devices reported for it, so gaps are normal; KSC's storage limit can also cause them.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime

import psycopg

from source_kaspersky.client import EventSource
from source_kaspersky.parse import device_ids_by_name, parse_device, parse_event
from source_kaspersky.store import load_checkpoint, load_device_lookup, save_devices, save_events_page
from source_kaspersky.schema import utc_now

log = logging.getLogger("soc_lens.collector")

PAGE_SIZE = 500  # events per request
OVERLAP = 50  # safety margin: ids re-read below the bookmark (later: a setting on the settings page)


@dataclass
class Summary:
    devices: int = 0
    events_read: int = 0
    events_saved: int = 0
    last_event_id: int | None = None
    warnings: list[str] = field(default_factory=list)

    def warn(self, message: str) -> None:
        log.warning(message)
        self.warnings.append(message)


# ---------- the cycle ----------

def collect_once(
    source: EventSource,
    conn: psycopg.Connection,
    instance: str,
    *,
    page_size: int = PAGE_SIZE,
    overlap: int = OVERLAP,
    now: datetime | None = None,
    refresh_devices: bool = True,
) -> Summary:
    summary = Summary()
    now = now or utc_now()

    # 1. Devices: read all, overwrite the stored state (or reuse the stored ones for this cycle).
    if refresh_devices:
        devices = [parse_device(r, source_instance=instance, refreshed_at=now) for r in source.read_devices()]
        save_devices(conn, devices)
        summary.devices = len(devices)
        lookup = device_ids_by_name(devices)
    else:
        lookup = load_device_lookup(conn, instance)

    # 2. Events from the bookmark on.
    checkpoint = load_checkpoint(conn, instance)
    last = checkpoint.last_event_id
    summary.last_event_id = last
    highest = source.highest_event_id()
    if last is not None and highest is not None and highest < last:
        summary.warn(
            f"KSC's newest event is {highest}, below our bookmark {last}: the server was probably "
            "reinstalled or restored. Not collecting until someone checks."
        )
        return summary

    after = checkpoint.ask_after(overlap)
    first_page = True
    while True:
        records = source.read_events_after(after, page_size)
        if not records:
            break
        summary.events_read += len(records)
        events = [parse_event(r, source_instance=instance, collected_at=now, device_ids_by_name=lookup) for r in records]
        ids = [e.source_event_id for e in events]

        if first_page and last is not None:
            new_ids = [i for i in ids if i > last]
            if new_ids and min(new_ids) > last + 1:
                summary.warn(
                    f"Events {last + 1}–{min(new_ids) - 1} are missing on KSC. Usually their task was "
                    "deleted (KSC deletes a task's events with it); otherwise KSC's storage limit removed them."
                )
        first_page = False

        new_last = max(ids) if last is None else max(max(ids), last)
        saved, warnings = save_events_page(conn, events, instance, new_last)
        summary.events_saved += saved
        for w in warnings:
            summary.warn(w)
        last = summary.last_event_id = new_last
        after = max(ids)
        if len(records) < page_size:
            break
    return summary
