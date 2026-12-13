"""Kaspersky rules for alerts (batch 5, 12/13): what type an event is, the starting switches of a new type, what
an event groups by, and the alert titles.

Which types make alerts is no longer decided here: people set it per type in Settings -> Event types
("Show in Alerts", "Send to agent"). These rules give a type seen for the first time its starting switches
(DEFAULTS, agreed 12/10 from the production events; else from KSC's severity), and say what an alert groups by:

| Rule   | Events                                              | Grouped by (one OPEN alert takes every later match) |
|--------|-----------------------------------------------------|------------------------------------------------------|
| threat | detected, disinfection impossible, deleted, backup  | device + SHA256 (else threat + object)              |
| event  | any other type that is shown in Alerts              | device + type                                        |

No severity of our own (Decided 11/29): an alert shows Kaspersky's highest severity among its events and, once
reviewed, the agent's own judgement. The cross-device threat_spread rule was dropped on 12/13 (one alert per device).
"""

import re
from datetime import datetime
from typing import Any

from soc_core.alerts import EventType, Match, Verdict, device_key, when

FOUND = "GNRL_EV_VIRUS_FOUND"
NOT_CURED = "GNRL_EV_OBJECT_NOTCURED"
DELETED = "GNRL_EV_OBJECT_DELETED"
BACKUP = "00000134"  # KES: "A backup copy of the object was created"
THREAT_TYPES = {FOUND, NOT_CURED, DELETED, BACKUP}
REMOVED_TYPES = {DELETED}  # quarantine etc. to add when seen in the lab

# Starting switches for types seen in production (agreed 12/10), by KSC code where we know it, else by name.
# Any other new type: Info -> both off; Warning and above -> both on. People change them in Settings -> Event types.
OFF = (False, False)
SHOW_ONLY = (True, False)  # shown in Alerts, not sent to the agent
BOTH = (True, True)
DEFAULTS: dict[tuple[str, str | None], tuple[bool, bool]] = {  # (code, name or None for any name)
    (FOUND, None): BOTH,                                 # the threat chain: one alert per device + threat
    (NOT_CURED, None): BOTH,
    (DELETED, None): BOTH,
    (BACKUP, None): BOTH,                                # joins its chain only (no alert alone, see match)
    ("KLEVP_GroupTaskSyncState", None): OFF,             # group task sync (Modified, Scheduled)
    ("KLPRCI_TaskState", "Running"): OFF,
    ("KLPRCI_TaskState", "Completed successfully"): OFF,
    ("KLPRCI_TaskState", "Stopped"): OFF,
    ("KLPRCI_TaskState", "Failed"): SHOW_ONLY,
    ("KLSRV_HOST_STATUS_CRITICAL", None): OFF,           # the Devices page shows KSC's status
    ("KLSRV_HOST_STATUS_WARNING", None): OFF,            # likewise (decided 12/13)
    ("KLSRV_UPD_BASES_UPDATED", None): OFF,              # Databases have been updated
    ("000000de", None): OFF,                             # Task stopped
    ("0000003c", None): OFF,                             # domain added to exclusions (encrypted connection)
    ("00000abe", None): OFF,                             # Connection blocked
    ("0000013a", None): OFF,                             # Object not processed
    # confirmed on production 12/13
    ("000007e6", None): OFF,                             # KSN servers available
    ("000007e4", None): OFF,                             # Participation in KSN enabled
    ("0000057a", None): OFF,                             # Application components successfully changed
    ("00000802", None): OFF,                             # Keyboard authorized (not 00000803 "not authorized")
    ("000000d4", None): SHOW_ONLY,                       # Task cannot be performed
    ("KLNAG_EV_DEVICE_ARRIVAL", None): SHOW_ONLY,        # New device has been added
    ("KLNAG_EV_DEVICE_REMOVE", None): SHOW_ONLY,         # Device has been removed
}
NAME_DEFAULTS: list[tuple[re.Pattern, tuple[bool, bool]]] = [(re.compile(p, re.I), v) for p, v in (
    (r"^device status is critical", OFF),
    (r"^ksn servers? (are |is )?available", OFF),        # not "unavailable"
    (r"participation in ksn .*enabled|^ksn participation enabled", OFF),
    (r"^application components? .*changed", OFF),
    (r"^databases (have been |are )?updated", OFF),
    (r"^keyboard authori[sz]ed$", OFF),                 # not "Keyboard not authorized"
    (r"^task (has been )?stopped", OFF),
    (r"^task cannot be performed", SHOW_ONLY),
    (r"^new device|device has been (added|removed)|device .*removed from", SHOW_ONLY),
)]

_PROGRESS = re.compile(r"\s*\(\d+%\)\s*$")

# The same type key in SQL (the Events page filters events by type): code + "|" + the name without "(NN%)",
# trailing dots and spaces, or the code when there is no name. Must match KasperskyRules.event_type.
TYPE_KEY_SQL = ("({a}event_type || '|' || COALESCE(NULLIF(btrim(rtrim(regexp_replace(btrim(COALESCE({a}event_name, '')), "
                "'\\s*\\(\\d+%%\\)\\s*$', ''), '.')), ''), {a}event_type))")


def _device_name(events: list[dict[str, Any]]) -> str:
    names = sorted({e["subject_device_name"] for e in events if e["subject_device_name"]})
    return ", ".join(names) or "unknown device"


def _distinct(events, key) -> list:
    out = []
    for e in events:
        v = e[key]
        if v and v not in out:
            out.append(v)
    return out


class KasperskyRules:
    def event_type(self, e: dict[str, Any]) -> EventType:
        """A type is KSC's code + name: task events share one code (KLPRCI_TaskState) and differ by name
        ("Running", "Failed"). Progress numbers ("Running (25%)") are left out (decided 12/10)."""
        code = e["event_type"] or "?"
        name = _PROGRESS.sub("", (e.get("event_name") or "").strip()).rstrip(".").strip() or code
        return EventType(f"{code}|{name}", code, name)

    def defaults(self, t: EventType, severity: int | None) -> tuple[bool, bool]:
        """A new type's starting switches: our list, else from KSC's severity (Info: off; Warning and above: on)."""
        for key in ((t.event_type, t.name), (t.event_type, None)):
            if key in DEFAULTS:
                return DEFAULTS[key]
        for pattern, value in NAME_DEFAULTS:
            if pattern.search(t.name):
                return value
        return OFF if (severity or 0) <= 1 else BOTH

    def match(self, e: dict[str, Any], t: EventType) -> Match | None:
        device = device_key(e)
        if e["event_type"] in THREAT_TYPES:
            if e["event_type"] == BACKUP and not e["sha256"]:
                return None  # supporting evidence only: without a hash it can't join its chain, and alone it is no alert
            if e["sha256"]:
                return Match("threat", f"{device}|sha256:{e['sha256']}")
            if e["threat_name"] and e["object_name"]:
                return Match("threat", f"{device}|{e['threat_name']}|{e['object_name']}")
            return Match("threat", f"{device}|event:{e['id']}")  # nothing to group by
        return Match("event", f"{device}|{t.key}")

    def judge(self, rule_id: str, events: list[dict[str, Any]], now: datetime) -> Verdict:
        device = _device_name(events)
        if rule_id == "threat":
            return self._threat(events, device, now)
        if rule_id == "event":
            return Verdict(title=self._event_title(events, device),
                           details={"event_type": events[0]["event_type"],
                                    "descriptions": _distinct(events, "description")[:5]})
        raise ValueError(f"unknown rule {rule_id}")

    @staticmethod
    def _event_title(events, device) -> str:
        """A short title (12/10): what happened, on which device, and one telling detail if the event has one
        ("… on PC-1: relay-1.net.anydesk.com", or "… on PC-1 (3 notices)"; no middle dots, batch 8). The full text stays in the events below the title."""
        e = events[0]
        texts = _distinct(events, "description")
        if e["event_type"] == "KLSRV_HOST_STATUS_CRITICAL" and texts:
            reason = texts[0].split("has changed to Critical:", 1)[-1].strip().rstrip(".")
            return _cut(f"KSC status Critical on {device}: {reason}", 200)
        name = _PROGRESS.sub("", e["event_name"] or e["event_type"]).rstrip(".")
        if e["event_type"] == "KLPRCI_TaskState" and e.get("task_name"):
            name = f"{e['task_name']}: {name}"  # "Update: Failed on PC-1"
        hints = [h for h in _distinct([{"h": _hint(t)} for t in texts], "h") if h.rstrip(".") != name]
        tail = f": {hints[0]}" if len(hints) == 1 else f" ({len(texts)} notices)" if len(texts) > 1 else ""
        return _cut(f"{name} on {device}{tail}", 200)

    def _threat(self, events, device, now) -> Verdict:
        types = {e["event_type"] for e in events}
        removed = bool(types & REMOVED_TYPES)
        names = _distinct([e for e in events if e["event_type"] != BACKUP], "threat_name")
        steps = [e["event_name"] or e["event_type"] for e in sorted(events, key=lambda e: (when(e), e["id"]))]
        return Verdict(
            title=f"{', '.join(names) or 'Threat'} on {device} ({'removed' if removed else 'NOT removed'})",
            details={
                "outcome": "removed" if removed else "not removed",
                "threat_names": names,
                "sha256": _distinct(events, "sha256"),
                "md5": _distinct(events, "md5"),
                "objects": _distinct([e for e in events if e["event_type"] != BACKUP], "object_name"),
                "users": _distinct(events, "user_name"),
                "found_by": _distinct(events, "task_name"),
                "steps": steps,
            },
        )


# The field of a KSC description that best tells one notice from another, in this order (12/10).
_HINT_FIELDS = ("Server address", "Object name", "Additional", "Error", "Invalid user name", "Name", "Application")


def _hint(text: str) -> str:
    fields = {}
    for line in (text or "").splitlines():
        key, sep, value = line.partition(": ")
        if sep and value.strip():
            fields.setdefault(key.strip(), value.strip())
    for key in _HINT_FIELDS:
        if key in fields:
            return _cut(fields[key], 60)
    return ""


def _cut(text: str, n: int) -> str:
    return text if len(text) <= n else text[: n - 1].rstrip() + "…"
