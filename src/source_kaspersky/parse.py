"""Turn KSC Open API records into soc-lens shapes (source_kaspersky.schema).

Input: one record as a dict of KSC attribute -> value. Values can be what KlAkOAPI returns
(datetime without time zone, int, str, bytes) or what scripts/ksc_probe.py saved (ISO time
strings, hex strings). Both are handled, so the lab JSON files work as test fixtures.

Every mapping here is in docs/ksc-field-reference.md with its lab status.
"""

import json
import re
import socket
import struct
from collections.abc import Mapping, Sequence
from datetime import date, datetime, timezone
from ipaddress import IPv4Address
from typing import Any

from source_kaspersky.schema import Device, Event, SubjectMatch

SOURCE = "kaspersky"

# Threat events whose params were confirmed in the lab with EICAR:
# 1 SHA256, 2 full path, 5 threat name, 7 user, 8 detection type, 9 JSON with md5.
THREAT_EVENT_TYPES = {"GNRL_EV_VIRUS_FOUND", "GNRL_EV_OBJECT_NOTCURED", "GNRL_EV_OBJECT_DELETED"}

# KES's own backup event ("A backup copy of the object was created") has no params; its text has
# one "Field: value" per line. Only fields whose label appears once are read ("Name:" appears
# twice in real-time events: first the process, then the threat, so it is not used).
KES_BACKUP_EVENT = "00000134"
_TEXT_FIELD = re.compile(r"^(?P<label>SHA256|MD5|Path to object|Object name): (?P<value>.+?)\s*$", re.MULTILINE)

# Server events that are about another device (architecture: "Event device: reporter and subject").
_STATUS_TEXT = re.compile(r"device '(?P<name>[^']+)'")


# ---------- value helpers ----------

def to_utc(value: Any) -> datetime | None:
    """KSC times are UTC. KlAkOAPI gives them without a time zone; the probe saved ISO strings."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if not isinstance(value, datetime):
        raise TypeError(f"not a time: {value!r}")
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def ip_from_number(value: Any) -> IPv4Address | None:
    """KSC stores IPv4 as one number, read left to right (lab: 168430100 = 10.10.10.20).
    The docs say little-endian; the lab shows otherwise."""
    if value is None or value == "":
        return None
    return IPv4Address(socket.inet_ntoa(struct.pack(">I", int(value) & 0xFFFFFFFF)))


def text(value: Any) -> str | None:
    """Trim; empty text becomes None (KSC sends some text with leading spaces)."""
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def integer(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def json_safe(value: Any) -> Any:
    """For `raw`: keep everything, in a form JSON can hold."""
    if isinstance(value, datetime):
        return to_utc(value).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Mapping):
        return {str(k): json_safe(v) for k, v in value.items()}
    if hasattr(value, "GetNames"):  # KlAkParams
        return {k: json_safe(value[k]) for k in value.GetNames()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if hasattr(value, "data") and isinstance(value.data, list):  # KlAkArray
        return [json_safe(value[i]) for i in range(len(value))]
    return value


def _param9_md5(value: Any) -> str | None:
    """param_9 of threat events is JSON: {"engine":..,"method":..,"md5":"44D8..."}."""
    if not value:
        return None
    try:
        return text(json.loads(value).get("md5"))
    except (TypeError, ValueError, AttributeError):
        return None


def text_fields(description: Any) -> dict[str, str]:
    """Unambiguous "Field: value" lines from a KES event text."""
    return {m.group("label"): m.group("value") for m in _TEXT_FIELD.finditer(description or "")}


def _hex_or_none(value: Any, length: int) -> str | None:
    value = text(value)
    if value and len(value) == length and all(c in "0123456789abcdefABCDEF" for c in value):
        return value
    return None


# ---------- subject device ----------

def subject_name(record: Mapping[str, Any]) -> tuple[bool, str | None]:
    """(has a per-type rule, name found by it). Rules so far, from the lab:
    - KLSRV_HOST_MOVED_WITH_RULE_EX: param_1 is the device name.
    - KLSRV_HOST_STATUS_CRITICAL: the name in quotes in the text (fragile: the text is
      in the KSC console language).
    """
    event_type = record.get("event_type")
    if event_type == "KLSRV_HOST_MOVED_WITH_RULE_EX":
        return True, text(record.get("GNRL_EA_PARAM_1"))
    if event_type == "KLSRV_HOST_STATUS_CRITICAL":
        found = _STATUS_TEXT.search(record.get("GNRL_EA_DESCRIPTION") or "")
        return True, found.group("name") if found else None
    return False, None


def resolve_subject(
    record: Mapping[str, Any], device_ids_by_name: Mapping[str, Sequence[str]]
) -> tuple[str | None, str | None, SubjectMatch]:
    """(subject_device_id, subject_device_name, how it was found). Never guesses."""
    has_rule, name = subject_name(record)
    if not has_rule:
        device_id, device_name = text(record.get("hostname")), text(record.get("hostdn"))
        if device_id or not device_name:
            return device_id, device_name, SubjectMatch.REPORTER
        # Lab: after a task is deleted, its state events lose the device ID (hostname) but keep
        # the name (hostdn). Find the device by that name, with the same never-guess rule.
        name = device_name
    if name is None:
        return None, None, SubjectMatch.UNKNOWN
    ids = list(device_ids_by_name.get(name, ()))
    if len(ids) == 1:
        return ids[0], name, SubjectMatch.MATCHED
    return None, name, SubjectMatch.SEVERAL if ids else SubjectMatch.NO_MATCH


# ---------- records -> shapes ----------

def parse_event(
    record: Mapping[str, Any],
    *,
    source_instance: str,
    collected_at: datetime,
    device_ids_by_name: Mapping[str, Sequence[str]],
) -> Event:
    """One EventsSrvViewName record -> Event. `device_ids_by_name` maps device_name -> device_ids
    (from the devices table), used only for server events about another device."""
    subject_id, subject_dn, match = resolve_subject(record, device_ids_by_name)
    event_type = text(record.get("event_type"))
    threat = event_type in THREAT_EVENT_TYPES
    fields = text_fields(record.get("GNRL_EA_DESCRIPTION")) if event_type == KES_BACKUP_EVENT else {}
    backup_object = (
        f"{fields['Path to object']}\\{fields['Object name']}"
        if "Path to object" in fields and "Object name" in fields else None
    )

    return Event(
        source=SOURCE,
        source_instance=source_instance,
        collected_at=to_utc(collected_at),
        source_event_id=int(record["event_db_id"]),
        occurred_at=to_utc(record.get("rise_time")),
        registered_at=to_utc(record.get("registration_time")),
        reporter_device_id=text(record.get("hostname")),
        reporter_device_name=text(record.get("hostdn")),
        reporter_group=text(record.get("group_name")),
        reporter_ip=ip_from_number(record.get("KLEVP_EVENT_HOST_IP_ADDRESS")),
        subject_device_id=subject_id,
        subject_device_name=subject_dn,
        subject_match=match,
        product=text(record.get("product_name")),
        product_version=text(record.get("product_displ_version")),
        event_type=event_type,
        event_type_id=integer(record.get("event_type_id")),
        event_name=text(record.get("event_type_display_name")),
        vendor_severity=integer(record.get("GNRL_EA_SEVERITY")),
        description=text(record.get("GNRL_EA_DESCRIPTION")),
        task_name=text(record.get("task_display_name")),
        task_id=text(record.get("KLEVP_EVENT_GROUP_TASK_ID")),
        task_state=integer(record.get("task_new_state")),
        sha256=_hex_or_none(record.get("GNRL_EA_PARAM_1"), 64) if threat else _hex_or_none(fields.get("SHA256"), 64),
        md5=_hex_or_none(_param9_md5(record.get("GNRL_EA_PARAM_9")), 32) if threat else _hex_or_none(fields.get("MD5"), 32),
        object_name=text(record.get("GNRL_EA_PARAM_2")) if threat else backup_object,
        threat_name=text(record.get("GNRL_EA_PARAM_5")) if threat else None,
        user_name=text(record.get("GNRL_EA_PARAM_7")) if threat else None,
        detection_type=integer(record.get("GNRL_EA_PARAM_8")) if threat else None,
        raw=json_safe(dict(record)),
    )


def parse_device(record: Mapping[str, Any], *, source_instance: str, refreshed_at: datetime) -> Device:
    """One host record (HostGroup.FindHosts) -> Device."""
    return Device(
        source=SOURCE,
        source_instance=source_instance,
        refreshed_at=to_utc(refreshed_at),
        device_id=str(record["KLHST_WKS_HOSTNAME"]),
        agent_id=text(record.get("KLHST_INSTANCEID")),
        device_name=text(record.get("KLHST_WKS_DN")),
        netbios_name=text(record.get("KLHST_WKS_WINHOSTNAME")),
        fqdn=text(record.get("KLHST_WKS_FQDN")),
        windows_domain=text(record.get("KLHST_WKS_WINDOMAIN")),
        group_id=integer(record.get("KLHST_WKS_GROUPID")),
        group_name=text(record.get("name")),
        group_path=text(record.get("grp_full_name")),
        unassigned=record.get("KLHST_WKS_FROM_UNASSIGNED"),
        ip=ip_from_number(record.get("KLHST_WKS_IP_LONG")),
        connect_ip=ip_from_number(record.get("KLHST_WKS_CONNECT_IP_LONG")),
        last_visible=to_utc(record.get("KLHST_WKS_LAST_VISIBLE")),
        last_agent_contact=to_utc(record.get("KLHST_WKS_LAST_NAGENT_CONNECTED")),
        last_info_update=to_utc(record.get("KLHST_WKS_LAST_INFOUDATE")),
        status_bits=integer(record.get("KLHST_WKS_STATUS")),
        protection_state=integer(record.get("KLHST_WKS_RTP_STATE")),
        protection_error=integer(record.get("KLHST_WKS_RTP_ERROR_CODE")),
        bases_time=to_utc(record.get("KLHST_WKS_RTP_AV_BASES_TIME")),
        last_update=to_utc(record.get("KLHST_WKS_LAST_UPDATE")),
        last_full_scan=to_utc(record.get("KLHST_WKS_LAST_FULLSCAN")),
        virus_count=integer(record.get("KLHST_WKS_VIRUS_COUNT")),
        uncured_count=integer(record.get("KLHST_WKS_UNCURED_COUNT")),
        status_id=integer(record.get("KLHST_WKS_STATUS_ID")),
        status_mask=integer(record.get("KLHST_WKS_STATUS_MASK")),
        agent_version=text(record.get("KLHST_WKS_NAG_VERSION")),
        protection_version=text(record.get("KLHST_WKS_RTP_AV_VERSION")),
        os_name=text(record.get("KLHST_WKS_OS_NAME")),
        os_build=integer(record.get("KLHST_WKS_OS_BUILD_NUMBER")),
        reboot_required=record.get("KLHST_WKS_RBT_REQUIRED"),
        computer_type=integer(record.get("KLHST_WKS_CTYPE")),
        created_in_ksc=to_utc(record.get("KLHST_WKS_CREATED")),
        raw=json_safe(dict(record)),
    )


def device_ids_by_name(devices: Sequence[Device]) -> dict[str, list[str]]:
    """device_name -> device_ids, for resolve_subject."""
    out: dict[str, list[str]] = {}
    for d in devices:
        if d.device_name:
            out.setdefault(d.device_name, []).append(d.device_id)
    return out
