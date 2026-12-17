"""Each device's hardware (serial number, manufacturer, CPU, memory, disk) from KSC's hardware inventory.

KSC keeps it in SrvView "HWInvStorageSrvViewName", not in the device list. A hardware record has no KSC
device ID, only a name, MAC address and AD object, so we match it to a device by name (display name,
NetBIOS name, FQDN or its first part, case ignored). Lab check (scripts/ksc_hw_probe.py, 12/17): every PC
matched exactly one device. A name that fits two devices is skipped rather than guessed.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .parse import to_utc
from .schema import Device

PC = 0  # hardware object type "PC, notebooks"


@dataclass(frozen=True)
class Hardware:
    serial_number: str | None
    manufacturer: str | None
    cpu: str | None
    memory_mb: int | None
    disk_gb: int | None
    seen_at: datetime | None


@dataclass
class MatchSummary:
    pcs: int = 0          # PCs and notebooks, not written off
    matched: int = 0      # matched to exactly one device
    ambiguous: int = 0    # the name fits more than one device: skipped
    unmatched: int = 0


def _names(d: Device) -> set[str]:
    names = {d.device_name, d.netbios_name, d.fqdn, (d.fqdn or "").split(".")[0]}
    return {n.strip().lower() for n in names if n and n.strip()}


def _text(value: Any) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None


def _int(value: Any) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def match(devices: list[Device], records: list[dict[str, Any]]) -> tuple[dict[str, Hardware], MatchSummary]:
    """device_id -> its hardware. When two records fit one device, the most recently scanned wins."""
    by_name: dict[str, set[str]] = {}
    for d in devices:
        for n in _names(d):
            by_name.setdefault(n, set()).add(d.device_id)
    out: dict[str, Hardware] = {}
    s = MatchSummary()
    for r in records:
        if r.get("Type") != PC or r.get("IsWrittenOff"):
            continue
        s.pcs += 1
        found = by_name.get((_text(r.get("Name")) or "").lower(), set())
        if len(found) != 1:
            if found:
                s.ambiguous += 1
            else:
                s.unmatched += 1
            continue
        s.matched += 1
        device_id = next(iter(found))
        hw = Hardware(_text(r.get("SerialNumber")), _text(r.get("Manufacturer")), _text(r.get("CPU")),
                      _int(r.get("MemorySize")), _int(r.get("DiskSize")), to_utc(r.get("LastVisible")))
        old = out.get(device_id)
        if old is None or (hw.seen_at and (old.seen_at is None or hw.seen_at > old.seen_at)):
            out[device_id] = hw
    return out, s
