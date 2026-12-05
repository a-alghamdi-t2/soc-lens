"""Read-only probe of the KSC Open API, for the lab.

It connects to KSC, reads the device list and the latest events, prints them
using our schema's field names, and saves everything it received to a JSON
file so we can compare real values with docs/architecture.md.

It only calls functions that read:
  login, HostGroup.FindHosts, ChunkAccessor.GetItemsCount/GetItemsChunk/Release,
  SrvView.ResetIterator/GetRecordCount/GetRecordRange/ReleaseIterator.
Nothing on the server is changed.

Run on KSC-SRV (NTLM, no password):
  python scripts/ksc_probe.py

Options:
  --url      Open API address  (default: KASPERSKY_API_URL or https://ksc-srv.mshome.net:13299)
  --cert     server certificate (default: KASPERSKY_CERT_PATH or the KSC default path)
  --user     use basic auth with this account; the password is asked for, never typed on the command line
  --internal the --user account is a KSC internal user, not a Windows account
  --events   how many events to read (default 50)
  --after N  only events whose event_db_id is greater than N (tests the future checkpoint)
  --host ID  only events whose hostname (reporting device ID) is ID
"""

import argparse
import getpass
import json
import os
import socket
import struct
import sys
from datetime import date, datetime, timezone
from pathlib import Path

from KlAkOAPI.AdmServer import KlAkAdmServer
from KlAkOAPI.ChunkAccessor import KlAkChunkAccessor
from KlAkOAPI.Error import KlAkError
from KlAkOAPI.HostGroup import KlAkHostGroup
from KlAkOAPI.Params import KlAkArray, paramParams
from KlAkOAPI.SrvView import KlAkSrvView
from soc_core.console import utf8_output

DEFAULT_URL = "https://ksc-srv.mshome.net:13299"
DEFAULT_CERT = r"C:\ProgramData\KasperskyLab\adminkit\1093\cert\klserver.cer"

# --- Devices: our field name -> KSC host attribute (KSC 14.2 "List of host attributes") ---
DEVICE_FIELDS = {
    "device_id": "KLHST_WKS_HOSTNAME",
    "agent_id": "KLHST_INSTANCEID",
    "device_name": "KLHST_WKS_DN",
    "netbios_name": "KLHST_WKS_WINHOSTNAME",
    "fqdn": "KLHST_WKS_FQDN",
    "windows_domain": "KLHST_WKS_WINDOMAIN",
    "group_id": "KLHST_WKS_GROUPID",
    "group_name": "name",
    "group_path": "grp_full_name",
    "unassigned": "KLHST_WKS_FROM_UNASSIGNED",
    "ip": "KLHST_WKS_IP_LONG",
    "connect_ip": "KLHST_WKS_CONNECT_IP_LONG",
    "last_visible": "KLHST_WKS_LAST_VISIBLE",
    "last_agent_contact": "KLHST_WKS_LAST_NAGENT_CONNECTED",
    "last_info_update": "KLHST_WKS_LAST_INFOUDATE",
    "status_bits": "KLHST_WKS_STATUS",
    "protection_state": "KLHST_WKS_RTP_STATE",
    "protection_error": "KLHST_WKS_RTP_ERROR_CODE",
    "bases_time": "KLHST_WKS_RTP_AV_BASES_TIME",
    "last_update": "KLHST_WKS_LAST_UPDATE",
    "last_full_scan": "KLHST_WKS_LAST_FULLSCAN",
    "virus_count": "KLHST_WKS_VIRUS_COUNT",
    "uncured_count": "KLHST_WKS_UNCURED_COUNT",
    "status_id": "KLHST_WKS_STATUS_ID",
    "status_mask": "KLHST_WKS_STATUS_MASK",
    "agent_version": "KLHST_WKS_NAG_VERSION",
    "protection_version": "KLHST_WKS_RTP_AV_VERSION",
    "os_name": "KLHST_WKS_OS_NAME",
    "os_build": "KLHST_WKS_OS_BUILD_NUMBER",
    "reboot_required": "KLHST_WKS_RBT_REQUIRED",
    "computer_type": "KLHST_WKS_CTYPE",
    "created_in_ksc": "KLHST_WKS_CREATED",
}

# --- Events: our field name -> EventsSrvViewName attribute ---
EVENT_FIELDS = {
    "source_event_id": "event_db_id",
    "occurred_at": "rise_time",
    "registered_at": "registration_time",
    "reporter_device_id": "hostname",
    "reporter_device_name": "hostdn",
    "reporter_group": "group_name",
    "reporter_ip": "KLEVP_EVENT_HOST_IP_ADDRESS",
    "product": "product_name",
    "product_version": "product_displ_version",
    "event_type": "event_type",
    "event_type_id": "event_type_id",
    "event_name": "event_type_display_name",
    "vendor_severity": "GNRL_EA_SEVERITY",
    "task_name": "task_display_name",
    "task_id": "KLEVP_EVENT_GROUP_TASK_ID",
    "task_state": "task_new_state",
    "description": "GNRL_EA_DESCRIPTION",
}
# Extra parameters; their meaning depends on the event type (VIRUS_FOUND: 1 SHA256, 2 object, 5 threat, 7 user).
EVENT_FIELDS.update({f"param_{n}": f"GNRL_EA_PARAM_{n}" for n in range(1, 10)})
# The rest of the EventsSrvViewName attributes (KSC 14.2 docs), not mapped to our schema yet.
# Read them to see whether any of them names the device an event is about.
EVENT_FIELDS.update({
    "x_host_id": "host_id",
    "x_group_id": "group_id",
    "x_host_netbios": "KLEVP_EVENT_HOST_NETBIOSNAME",
    "x_host_conn_ip": "KLEVP_EVENT_HOST_CONN_IP_ADDRESS",
    "x_host_status": "KLEVP_EVENT_HOST_STATUS",
    "x_host_domain": "KLEVP_EVENT_DOMAIN",
    "x_domain_name": "domain_name",
    "x_event_id": "GNRL_EA_ID",
    "x_task_old_state": "task_old_state",
    "x_vserver_id": "KLVSRV_ID",
    "x_vserver_name": "KLVSRV_DN",
})

STATUS_BITS = {0: "visible", 2: "agent installed", 3: "agent alive", 4: "protection installed"}
RTP_STATES = {
    0: "Unknown", 1: "Stopped", 2: "Suspended", 3: "Starting", 4: "Running",
    5: "Running (max protection)", 6: "Running (max speed)", 7: "Running (recommended)",
    8: "Running (custom)", 9: "Failure",
}
SEVERITIES = {1: "Information", 2: "Warning", 3: "Error", 4: "Critical"}
# KLHST_WKS_STATUS_MASK bits ("Extended status mask" / "Host Status Mask Condition enum" in the KSC docs).
STATUS_MASK_BITS = {
    0: "agent online but inactive", 1: "real-time protection not running for too long",
    2: "antivirus installed but not running", 3: "too many viruses", 4: "protection level differs from policy",
    5: "antivirus not installed", 6: "full scan too long ago", 7: "bases too old",
    8: "agent inactive too long", 9: "old license", 10: "too many uncured objects",
    11: "reboot required", 12: "incompatible applications", 13: "vulnerabilities",
    14: "Windows Update data too old", 15: "encryption status", 16: "mobile policy not met",
    17: "unhandled incidents", 18: "status suggested by the product (HSDP)", 19: "out of disk space",
}
# KLHST_WKS_STATUS_ID: 0 OK, 1 Critical, 2 Warning (unofficial source; Critical matched the console in the lab).
STATUS_IDS = {0: "OK", 1: "Critical", 2: "Warning"}
# product_name is a code, not a readable name (seen in the lab).
PRODUCT_CODES = {"1093": "Administration Server", "1103": "Network Agent", "KES": "Kaspersky Endpoint Security"}
IP_FIELDS = {"KLHST_WKS_IP_LONG", "KLHST_WKS_CONNECT_IP_LONG", "KLEVP_EVENT_HOST_IP_ADDRESS", "KLEVP_EVENT_HOST_CONN_IP_ADDRESS"}


def to_json_value(value):
    """Turn KlAkOAPI values into something JSON can hold."""
    if isinstance(value, datetime):
        # KSC sends UTC; the library returns it without a time zone, so we add it back.
        return value.replace(tzinfo=timezone.utc).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.hex()
    if hasattr(value, "GetNames"):  # nested KlAkParams
        return {k: to_json_value(value[k]) for k in value.GetNames()}
    if hasattr(value, "data") and isinstance(value.data, list):  # KlAkArray
        return [to_json_value(value[i]) for i in range(len(value))]
    return value


def record_to_dict(record):
    return {name: to_json_value(record[name]) for name in record.GetNames()}


def ip_from_number(value):
    """KSC stores an IPv4 address as one number.

    The docs say "little-endian byte order", but the lab showed the number reads
    most-significant byte first: 2130706433 = 0x7F000001 = 127.0.0.1, and
    168430100 = 0x0A0A0A14 = 10.10.10.20.
    """
    try:
        return socket.inet_ntoa(struct.pack(">I", int(value) & 0xFFFFFFFF))
    except (TypeError, ValueError):
        return None


def explain(attr, value):
    """Short human note next to a value, where the docs give meanings."""
    if value is None or value == "":
        return ""
    if attr in IP_FIELDS:
        return f"  -> {ip_from_number(value)}"
    if attr == "KLHST_WKS_STATUS":
        on = [label for bit, label in STATUS_BITS.items() if int(value) >> bit & 1]
        return f"  -> {', '.join(on) or 'no known bits set'}"
    if attr == "KLHST_WKS_RTP_STATE":
        return f"  -> {RTP_STATES.get(int(value), 'not in 14.2 docs')}"
    if attr == "KLHST_WKS_STATUS_MASK":
        bits = [b for b in range(32) if int(value) >> b & 1]
        return "  -> " + ("; ".join(f"bit {b}: {STATUS_MASK_BITS.get(b, '?')}" for b in bits) or "no reasons")
    if attr == "KLHST_WKS_STATUS_ID":
        return f"  -> {STATUS_IDS.get(int(value), 'unknown')}"
    if attr == "product_name":
        return f"  -> {PRODUCT_CODES.get(str(value), 'unknown code')}"
    if attr == "GNRL_EA_SEVERITY":
        return f"  -> {SEVERITIES.get(int(value), 'unknown')}"
    return ""


def print_record(title, record, fields):
    print(f"\n--- {title} ---")
    for ours, attr in fields.items():
        if attr in record:
            value = record[attr]
            if value in ("", None):
                continue
            shown = str(value).strip()
            if len(shown) > 160:
                shown = shown[:157] + "..."
            print(f"  {ours:<20} {shown}{explain(attr, value)}")
    missing = [attr for attr in fields.values() if attr not in record]
    if missing:
        print(f"  (not returned: {', '.join(missing)})")


def connect(args):
    if args.user:
        password = getpass.getpass(f"Password for {args.user}: ")
        print(f"Connecting with basic auth to {args.url}")
        return KlAkAdmServer.Create(
            args.url, args.user, password, internal_user=args.internal, verify=args.cert
        )
    if sys.platform != "win32":
        sys.exit("NTLM works on Windows only. Use --user for basic auth.")
    print(f"Connecting with NTLM (current Windows account) to {args.url}")
    return KlAkAdmServer.CreateNTLM(args.url, verify=args.cert)


def read_devices(server):
    attrs = list(DEVICE_FIELDS.values())
    accessor = KlAkHostGroup(server).FindHosts(
        '(KLHST_WKS_HOSTNAME="*")', attrs, [], {"KLGRP_FIND_FROM_CUR_VS_ONLY": True}, 600
    ).OutPar("strAccessor")
    chunks = KlAkChunkAccessor(server)
    devices = []
    try:
        count = chunks.GetItemsCount(accessor).RetVal()
        start, step = 0, 100
        while start < count:
            chunk = chunks.GetItemsChunk(accessor, start, step).OutPar("pChunk")
            items = chunk["KLCSP_ITERATOR_ARRAY"]
            for i in range(len(items)):
                devices.append(items[i])
            start += step
    finally:
        chunks.Release(accessor)
    return devices


def read_events(server, how_many, after_id=None, host=None):
    view = KlAkSrvView(server)
    attrs = list(EVENT_FIELDS.values())
    # The sort order must be sent as an array of typed "params" objects (as in Kaspersky's
    # sample_task.py). A plain Python list made KSC answer "Field 'type' is not found".
    newest_first = KlAkArray([paramParams({"Name": "event_db_id", "Asc": False})])
    # Filters: only events after a known event_db_id (future checkpoint),
    # and/or only events whose hostname (reporting device ID) is the given one.
    parts = []
    if after_id is not None:
        parts.append(f"(event_db_id > {int(after_id)})")
    if host:
        safe = host.replace('"', "")
        parts.append(f'(hostname = "{safe}")')
    flt = parts[0] if len(parts) == 1 else (f"(&{''.join(parts)})" if parts else "")
    if flt:
        print(f"Event filter: {flt}")
    try:
        iterator = view.ResetIterator("EventsSrvViewName", flt, attrs, newest_first, {}, 600).OutPar("wstrIteratorId")
        ordered = True
    except KlAkError as err:
        print(f"Sorting by event_db_id failed: {err.data}")
        print("Reading in server order instead.")
        iterator = view.ResetIterator("EventsSrvViewName", flt, attrs, [], {}, 600).OutPar("wstrIteratorId")
        ordered = False
    try:
        total = view.GetRecordCount(iterator).RetVal()
        events = []
        if total:
            # The end index is included (lab: 0..3 returned 4 records), so ask for 0..n-1.
            records = view.GetRecordRange(iterator, 0, min(how_many, total) - 1).OutPar("pRecords")
            if records is not None and "KLCSP_ITERATOR_ARRAY" in records:
                items = records["KLCSP_ITERATOR_ARRAY"]
                events = [items[i] for i in range(len(items))]
    finally:
        view.ReleaseIterator(iterator)
    return total, ordered, events


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Read-only probe of the KSC Open API")
    parser.add_argument("--url", default=os.environ.get("KASPERSKY_API_URL", DEFAULT_URL))
    parser.add_argument("--cert", default=os.environ.get("KASPERSKY_CERT_PATH", DEFAULT_CERT))
    parser.add_argument("--user")
    parser.add_argument("--internal", action="store_true")
    parser.add_argument("--events", type=int, default=50)
    parser.add_argument("--after", type=int, help="only events with event_db_id greater than this")
    parser.add_argument("--host", help="only events whose hostname (device ID) is this")
    args = parser.parse_args()

    server = connect(args)
    print("Connected.")

    devices = read_devices(server)
    print(f"\n===== DEVICES: {len(devices)} =====")
    for d in devices:
        name = d["KLHST_WKS_DN"] if "KLHST_WKS_DN" in d else "?"
        print_record(f"Device {name}", d, DEVICE_FIELDS)

    total, ordered, events = read_events(server, args.events, args.after, args.host)
    if not ordered:
        ids = [e["event_db_id"] for e in events if "event_db_id" in e]
        if ids != sorted(ids):
            print("Note: server order is NOT the same as event_db_id order.")
    order_note = "newest first" if ordered else "server order"
    print(f"\n===== EVENTS: {total} on the server, showing {len(events)} ({order_note}) =====")
    for e in events:
        title = e["event_type_display_name"] if "event_type_display_name" in e else "event"
        print_record(title, e, EVENT_FIELDS)

    out_dir = Path("probe-output")
    out_dir.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out_file = out_dir / f"ksc_probe_{stamp}.json"
    out_file.write_text(
        json.dumps(
            {
                "probed_at": datetime.now(timezone.utc).isoformat(),
                "url": args.url,
                "devices": [record_to_dict(d) for d in devices],
                "events_total_on_server": total,
                "events_newest_first": ordered,
                "events": [record_to_dict(e) for e in events],
            },
            indent=2,
            ensure_ascii=False,
            default=str,
        ),
        encoding="utf-8",
    )
    print(f"\nSaved everything received to {out_file}")


if __name__ == "__main__":
    try:
        main()
    except KlAkError as err:
        sys.exit(f"KSC returned an error: {err.data}")
