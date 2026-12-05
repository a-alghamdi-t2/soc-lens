"""The three shapes soc-lens stores from KSC: Event, Device and Checkpoint.

They live in source_kaspersky because their fields carry Kaspersky's meanings (status bits,
protection states, task states, detection types). soc-lens reads KSC only (architecture:
Source, Decided). Every field comes from the KSC Open API docs and was checked against lab
data (docs/ksc-field-reference.md). parse.py turns KSC records into these shapes.

Rules that apply to all three:
- Any vendor field can be missing: KSC leaves out attributes that have no value.
  So every vendor field is optional and missing means None.
- All times are timezone-aware UTC.
- `raw` keeps the full vendor record as JSON, so nothing is lost if a field is not mapped.
"""

from datetime import datetime, timezone
from enum import Enum
from ipaddress import IPv4Address
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

Source = Literal["kaspersky"]


class _Shape(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


def _lower_hex(value: str | None, length: int) -> str | None:
    if value is None:
        return None
    value = value.strip().lower()
    if len(value) != length or any(c not in "0123456789abcdef" for c in value):
        raise ValueError(f"expected {length} hex characters")
    return value


class SubjectMatch(str, Enum):
    """How the event's subject device was found (architecture: "Event device: reporter and subject")."""

    REPORTER = "reporter"  # the event is about the device that sent it (the usual case)
    MATCHED = "matched"  # a per-type rule gave a name that matched exactly one device
    NO_MATCH = "no_match"  # the rule gave a name that matched no device: keep the name, flag it
    SEVERAL = "several_matches"  # the name matched several devices: keep the name, flag it, never guess
    UNKNOWN = "unknown"  # the rule could not find a name in the event (e.g. the text changed)


class Event(_Shape):
    """One KSC event (EventsSrvViewName). Never stored twice: key = source + source_instance + source_event_id."""

    # Ours
    source: Source
    source_instance: str = Field(min_length=1, description="Configured name of the KSC server it came from")
    collected_at: AwareDatetime

    # Identity and time
    source_event_id: int = Field(ge=0, description="event_db_id: KSC's own counter, per server")
    occurred_at: AwareDatetime | None = None  # rise_time
    registered_at: AwareDatetime | None = None  # registration_time: when KSC received it

    # Reporter: the device that sent the event (KSC's hostname / hostdn)
    reporter_device_id: str | None = None
    reporter_device_name: str | None = None
    reporter_group: str | None = None
    reporter_ip: IPv4Address | None = None

    # Subject: the device the event is about. Same as the reporter except for known server events.
    subject_device_id: str | None = None
    subject_device_name: str | None = None
    subject_match: SubjectMatch = SubjectMatch.REPORTER

    # What happened
    product: str | None = None  # product_name: "1093" KSC, "1103" Network Agent, "KES"
    product_version: str | None = None
    event_type: str = Field(min_length=1)  # KES's own events use hex codes, e.g. "00000134"
    event_type_id: int | None = None  # missing on KES's own events
    event_name: str | None = None
    vendor_severity: int | None = None  # 1 Info, 2 Warning, 3 Error, 4 Critical
    description: str | None = None  # full text; only spaces at the very start/end removed. KES: multi-line "Field: value"

    # Task events
    task_name: str | None = None
    task_id: str | None = None  # KLEVP_EVENT_GROUP_TASK_ID, e.g. "102"
    task_state: int | None = None  # task_new_state: 1 running, 4 completed, 32 scheduled, ...

    # Threat events only (confirmed with EICAR)
    sha256: str | None = None  # lowercase hex
    md5: str | None = None  # lowercase hex, from the param_9 JSON
    object_name: str | None = None  # full path
    threat_name: str | None = None
    user_name: str | None = None
    detection_type: int | None = None  # param_8 code, e.g. 60 ("Type: Virus")

    raw: dict[str, Any]

    @field_validator("sha256")
    @classmethod
    def _sha256(cls, v: str | None) -> str | None:
        return _lower_hex(v, 64)

    @field_validator("md5")
    @classmethod
    def _md5(cls, v: str | None) -> str | None:
        return _lower_hex(v, 32)


class Device(_Shape):
    """A device's current state in KSC. Each refresh overwrites the stored one.

    first_seen_at is kept by the devices table (set on first insert), not by a reading.
    """

    # Ours
    source: Source
    source_instance: str = Field(min_length=1)
    refreshed_at: AwareDatetime

    # Identity
    device_id: str = Field(min_length=1)  # KLHST_WKS_HOSTNAME: KSC's ID, never changes
    agent_id: str | None = None  # KLHST_INSTANCEID: empty = no Network Agent

    # Names
    device_name: str | None = None  # KLHST_WKS_DN: name in the KSC console; a KSC admin can rename it there
    netbios_name: str | None = None  # KLHST_WKS_WINHOSTNAME, 15 characters max
    fqdn: str | None = None
    windows_domain: str | None = None

    # Location
    group_id: int | None = None
    group_name: str | None = None
    group_path: str | None = None  # grp_full_name, e.g. "Managed devices/Riyadh"
    unassigned: bool | None = None  # true = in "Unassigned devices" (warning)
    ip: IPv4Address | None = None
    connect_ip: IPv4Address | None = None

    # Contact
    last_visible: AwareDatetime | None = None
    last_agent_contact: AwareDatetime | None = None
    last_info_update: AwareDatetime | None = None
    status_bits: int | None = None  # bit 0 visible, 2 agent installed, 3 agent alive, 4 protection installed

    # Protection
    protection_state: int | None = None  # 0 Unknown, 1 Stopped, 2 Suspended, 3 Starting, 4 Running, ... 9 Failure
    protection_error: int | None = None
    bases_time: AwareDatetime | None = None  # how new the antivirus databases are
    last_update: AwareDatetime | None = None  # last update attempt (even when nothing new)
    last_full_scan: AwareDatetime | None = None  # finish time of the last full scan
    virus_count: int | None = None
    uncured_count: int | None = None
    status_id: int | None = None  # 0 OK, 1 Critical, 2 Warning
    status_mask: int | None = None  # reasons behind the status, one bit each

    # Software
    agent_version: str | None = None
    protection_version: str | None = None  # None when no antivirus
    os_name: str | None = None  # use this, not computer_type, to tell servers apart
    os_build: int | None = None
    reboot_required: bool | None = None
    computer_type: int | None = None
    created_in_ksc: AwareDatetime | None = None

    raw: dict[str, Any]

    def _bit(self, n: int) -> bool | None:
        return None if self.status_bits is None else bool(self.status_bits & (1 << n))

    @property
    def agent_alive(self) -> bool | None:
        return self._bit(3)

    @property
    def protection_installed(self) -> bool | None:
        return self._bit(4)


class Checkpoint(_Shape):
    """The collector's bookmark for one KSC server's events.

    Devices need no bookmark: every refresh reads all of them.
    The collector saves new events and moves last_event_id in the same database
    transaction, so a crash can never move the bookmark past events that were not saved.
    """

    source: Source
    source_instance: str = Field(min_length=1)
    stream: Literal["events"] = "events"
    last_event_id: int | None = Field(default=None, ge=0)  # highest event_db_id saved; None = never collected
    updated_at: AwareDatetime

    def ask_after(self, overlap: int = 0) -> int | None:
        """N for the KSC filter "(event_db_id > N)"; None = read everything.

        `overlap` re-reads the last few ids as a safety margin (in case KSC makes an event
        visible after a higher-numbered one); the re-read ones are skipped by the event key.
        """
        if self.last_event_id is None:
            return None
        return max(0, self.last_event_id - overlap)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
