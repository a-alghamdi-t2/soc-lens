"""Kaspersky rules: which events open incidents, what they are grouped by, and their titles.

Only event types seen in the lab are used (docs/architecture.md, "Found in the lab"); no event
type names are guessed. Windows are starting values, to agree with the SOC and move to the
settings page.

No severity of our own (Decided 11/29): an incident shows Kaspersky's highest severity among its
events (soc_core.incidents) and, once reviewed, the agent's own judgement. Titles carry what the
rules work out, e.g. "(removed)" or "(NOT removed)", recomputed every time an incident gets events.

| Rule            | Events                                                     | Grouped by                          |
|-----------------|------------------------------------------------------------|-------------------------------------|
| threat          | detected, disinfection impossible, deleted, backup created (only with a hash) | device + SHA256 (else threat + object), 10 min |
| threat_spread   | the same SHA256 on 2+ devices                              | SHA256, 24 h                        |
| update_failed   | KES update errors (000003fa, 000003fd)                     | device, 60 min                      |
| vendor_critical | any other event Kaspersky marks Critical (severity 4)      | device + event type, 60 min         |
"""

from datetime import datetime, timedelta
from typing import Any

from soc_core.incidents import SPREAD_SUFFIX, Match, Verdict, when

# Lab: every chain (detected -> disinfection impossible -> backup -> deleted) took 14 s or less.
THREAT_WINDOW = timedelta(minutes=10)
SPREAD_WINDOW = timedelta(hours=24)
REPEAT_WINDOW = timedelta(minutes=60)

FOUND = "GNRL_EV_VIRUS_FOUND"
NOT_CURED = "GNRL_EV_OBJECT_NOTCURED"
DELETED = "GNRL_EV_OBJECT_DELETED"
BACKUP = "00000134"  # KES: "A backup copy of the object was created"
THREAT_TYPES = {FOUND, NOT_CURED, DELETED, BACKUP}
REMOVED_TYPES = {DELETED}  # quarantine etc. to add when seen in the lab

UPDATE_ERRORS = {
    "000003fa",  # KES: "Error verifying application databases and modules" (Update files are corrupted)
    "000003fd",  # KES: "Not all components were updated"
}


def _device_key(e: dict[str, Any]) -> str:
    if e["subject_device_id"]:
        return e["subject_device_id"]
    if e["subject_device_name"]:
        return f"name:{e['subject_device_name']}"
    return "unknown"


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
    def match(self, e: dict[str, Any]) -> Match | None:
        device = _device_key(e)
        if e["event_type"] in THREAT_TYPES:
            if e["event_type"] == BACKUP and not e["sha256"]:
                return None  # supporting evidence only: without a hash it can't join its chain, and alone it is no alert
            if e["sha256"]:
                return Match("threat", f"{device}|sha256:{e['sha256']}", "C", THREAT_WINDOW,
                             spread_key=e["sha256"], spread_window=SPREAD_WINDOW)
            if e["threat_name"] and e["object_name"]:
                return Match("threat", f"{device}|{e['threat_name']}|{e['object_name']}", "C", THREAT_WINDOW)
            return Match("threat", f"{device}|event:{e['id']}", "C", THREAT_WINDOW)  # nothing to group by
        if e["event_type"] in UPDATE_ERRORS:
            return Match("update_failed", device, "B", REPEAT_WINDOW, notify=True)  # a notification (12/03)
        if (e["vendor_severity"] or 0) >= 4:
            return Match("vendor_critical", f"{device}|{e['event_type']}", "C", REPEAT_WINDOW)
        return None

    def judge(self, rule_id: str, events: list[dict[str, Any]], now: datetime) -> Verdict:
        device = _device_name(events)
        if rule_id == "threat":
            return self._threat(events, device, now)
        if rule_id == "threat" + SPREAD_SUFFIX:
            devices = _distinct(events, "subject_device_name")
            sha = _distinct(events, "sha256")
            names = _distinct([e for e in events if e["event_type"] != BACKUP], "threat_name")
            return Verdict(
                title=f"Same file on {len(devices)} devices: {', '.join(names) or (sha[0][:12] if sha else '?')}",
                details={"devices": devices, "sha256": sha, "threat_names": names},
            )
        if rule_id == "update_failed":
            errors = []
            for e in events:
                for line in (e["description"] or "").splitlines():
                    if line.startswith("Error: ") and line[7:].strip() not in errors:
                        errors.append(line[7:].strip())
            title = f"Update failed on {device}" + (f": {'; '.join(errors)}" if errors else "")
            return Verdict(title=title,
                           details={"errors": errors, "event_types": _distinct(events, "event_type")})
        if rule_id == "vendor_critical":
            return Verdict(title=self._critical_title(events, device),
                           details={"event_type": events[0]["event_type"],
                                    "descriptions": _distinct(events, "description")[:5]})
        raise ValueError(f"unknown rule {rule_id}")

    @staticmethod
    def _critical_title(events, device) -> str:
        """A short title (12/10): what happened, on which device, and one telling detail if the event has one
        ("… on PC-1 · relay-1.net.anydesk.com"). The full text stays in the events below the title."""
        e = events[0]
        texts = _distinct(events, "description")
        if e["event_type"] == "KLSRV_HOST_STATUS_CRITICAL" and texts:
            reason = texts[0].split("has changed to Critical:", 1)[-1].strip().rstrip(".")
            return _cut(f"KSC status Critical on {device}: {reason}", 200)
        name = (e["event_name"] or e["event_type"]).rstrip(".")
        hints = _distinct([{"h": _hint(t)} for t in texts], "h")
        tail = f" · {hints[0]}" if len(hints) == 1 else f" · {len(texts)} notices" if len(texts) > 1 else ""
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
