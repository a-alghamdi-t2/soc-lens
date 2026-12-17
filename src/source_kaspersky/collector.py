"""One collection cycle: refresh devices, then read new events from the checkpoint on.

docs/architecture.md, "Checkpoint (the collector's bookmark)":
1. Ask KSC for (event_db_id > N - overlap), oldest first, page by page.
2. Save each page and move the bookmark in ONE transaction (crash = nothing half-done).
3. Re-read events are skipped by the key (source, source_instance, source_event_id).
4. Numbering restart (KSC's newest number < bookmark): warn and stop, never skip silently.
5. Gap after the bookmark (first new number > N + 1): report it. Lab: deleting a task deletes the
   events devices reported for it, so gaps are normal; KSC's storage limit can also cause them.
6. Start date (Settings -> Collection, 12/06): events that happened before it are never saved. KSC is asked
   only for later ones, and anything older that still arrives is skipped here; the bookmark moves past them.
   Events saved before the date was set stay. The setting only takes today or later (soc-lens never goes back).
   No date and no bookmark yet (a new installation): the loop starts from today 00:00 Riyadh time
   (`start_today_if_new`), never from KSC's whole history.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo

import psycopg
from pydantic import AwareDatetime, BaseModel, ConfigDict

from soc_core.app_settings import get_setting, set_setting
from source_kaspersky.client import EventSource
from source_kaspersky.parse import device_ids_by_name, parse_device, parse_event
from source_kaspersky import hardware
from source_kaspersky.store import load_checkpoint, load_device_lookup, save_devices, save_events_page, save_hardware
from source_kaspersky.schema import utc_now

log = logging.getLogger("soc_lens.collector")

PAGE_SIZE = 500  # events per request
OVERLAP = 50  # safety margin: ids re-read below the bookmark (later: a setting on the settings page)


RIYADH = ZoneInfo("Asia/Riyadh")


def start_of_today(now: datetime) -> datetime:
    """Today 00:00 in Riyadh time."""
    return now.astimezone(RIYADH).replace(hour=0, minute=0, second=0, microsecond=0)


class CollectionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events_from: AwareDatetime | None = None  # events that happened before this are never collected; None = all


def load_collection_settings(conn) -> CollectionSettings:
    value = get_setting(conn, "collection")
    return CollectionSettings() if value is None else CollectionSettings.model_validate(value)


def save_collection_settings(conn, settings: CollectionSettings, by: str) -> None:
    set_setting(conn, "collection", settings.model_dump(mode="json"), by)


@dataclass
class Summary:
    devices: int = 0
    hardware: int = 0  # devices whose hardware (serial number) was matched this cycle
    events_read: int = 0
    events_saved: int = 0
    events_skipped: int = 0  # older than the start date
    last_event_id: int | None = None
    warnings: list[str] = field(default_factory=list)

    def warn(self, message: str) -> None:
        log.warning(message)
        self.warnings.append(message)


# ---------- the cycle ----------

def _refresh_hardware(conn, source: EventSource, instance: str, devices, summary: "Summary") -> None:
    """Serial numbers etc. from KSC's hardware inventory, matched to devices by name. A failure here (e.g. the
    account may not read the hardware inventory) is a warning, never a reason to stop collecting events."""
    read = getattr(source, "read_hardware", None)
    if read is None:
        return
    try:
        found, s = hardware.match(devices, read())
        save_hardware(conn, instance, found)
    except Exception as exc:  # noqa: BLE001
        summary.warn(f"Could not read KSC's hardware inventory (serial numbers): {exc}")
        return
    summary.hardware = len(found)
    if s.ambiguous:
        log.info("Hardware: %d PCs matched, %d skipped because their name fits more than one device, %d unmatched",
                 s.matched, s.ambiguous, s.unmatched)

def collect_once(
    source: EventSource,
    conn: psycopg.Connection,
    instance: str,
    *,
    page_size: int = PAGE_SIZE,
    overlap: int = OVERLAP,
    now: datetime | None = None,
    refresh_devices: bool = True,
    start_today_if_new: bool = False,
) -> Summary:
    summary = Summary()
    now = now or utc_now()

    # 1. Devices: read all, overwrite the stored state (or reuse the stored ones for this cycle).
    if refresh_devices:
        devices = [parse_device(r, source_instance=instance, refreshed_at=now) for r in source.read_devices()]
        save_devices(conn, devices)
        summary.devices = len(devices)
        lookup = device_ids_by_name(devices)
        _refresh_hardware(conn, source, instance, devices, summary)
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

    since = load_collection_settings(conn).events_from
    if since is None and last is None and start_today_if_new:  # a new installation: from today, not all history
        since = start_of_today(now)
        log.info("First run with no start date: collecting events from %s (Riyadh time)", since.strftime("%Y-%m-%d %H:%M"))
    # A start date after everything saved so far makes KSC skip numbers on purpose: no "missing events" warning then.
    date_jump = since is not None and last is not None and not conn.execute(
        "SELECT EXISTS (SELECT 1 FROM events WHERE source_instance = %s AND occurred_at >= %s)", (instance, since)).fetchone()[0]
    after = checkpoint.ask_after(overlap)
    first_page = True
    while True:
        records = source.read_events_after(after, page_size, since)
        if not records:
            break
        summary.events_read += len(records)
        events = [parse_event(r, source_instance=instance, collected_at=now, device_ids_by_name=lookup) for r in records]
        ids = [e.source_event_id for e in events]

        if first_page and last is not None and not date_jump:
            new_ids = [i for i in ids if i > last]
            if new_ids and min(new_ids) > last + 1:
                summary.warn(
                    f"Events {last + 1}–{min(new_ids) - 1} are missing on KSC. Usually their task was "
                    "deleted (KSC deletes a task's events with it); otherwise KSC's storage limit removed them."
                )
        first_page = False

        new_last = max(ids) if last is None else max(max(ids), last)
        if since is not None:
            keep = [e for e in events if e.occurred_at is None or e.occurred_at >= since]
            summary.events_skipped += len(events) - len(keep)
            events = keep
        saved, warnings = save_events_page(conn, events, instance, new_last)
        summary.events_saved += saved
        for w in warnings:
            summary.warn(w)
        last = summary.last_event_id = new_last
        after = max(ids)
        if len(records) < page_size:
            break
    return summary
