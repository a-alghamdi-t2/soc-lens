"""EVENT_SOURCE=kaspersky_fake: answers like the KSC API, from the lab data saved by the probe.

Same records, same field names and the same rules (filter "> N", oldest first, a page limit),
so the collector can be run and tested without KSC.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

DEFAULT_FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "kaspersky"


class FakeKsc:
    def __init__(self, fixtures: Path = DEFAULT_FIXTURES, devices_key: str = "after_scan",
                 files: tuple[str, ...] = ("lab_events.json", "lab_events_2.json")):
        events = []
        for name in files:
            events += json.loads((fixtures / name).read_text(encoding="utf-8"))["events"]
        self.events = sorted(events, key=lambda e: e["event_db_id"])
        self.devices = json.loads((fixtures / "lab_devices.json").read_text(encoding="utf-8"))[devices_key]
        hw = fixtures / "lab_hardware.json"
        self.hardware = json.loads(hw.read_text(encoding="utf-8"))["records"] if hw.exists() else []

    def read_devices(self) -> list[dict[str, Any]]:
        return [dict(d) for d in self.devices]

    def read_hardware(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.hardware]

    def highest_event_id(self) -> int | None:
        return self.events[-1]["event_db_id"] if self.events else None

    def read_events_after(self, after_id: int | None, limit: int, since: datetime | None = None) -> list[dict[str, Any]]:
        from source_kaspersky.parse import to_utc

        start = -1 if after_id is None else after_id
        found = [e for e in self.events if e["event_db_id"] > start]
        if since is not None:
            found = [e for e in found if (to_utc(e.get("rise_time")) or since) >= since]
        return [dict(e) for e in found][:limit]
