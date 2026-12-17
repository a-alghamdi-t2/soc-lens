"""Read devices and events from KSC (Open API, KlAkOAPI), read only.

Same calls as scripts/ksc_probe.py, which were tested in the lab:
- devices: HostGroup.FindHosts + ChunkAccessor
- events:  SrvView "EventsSrvViewName", filter "(event_db_id > N)", sorted by event_db_id; with a start date
           (Settings -> Collection, 12/06) also "(rise_time > T"..."), KSC's documented UTC time syntax.
           Not lab-tested yet: if KSC refuses it, the date is dropped from the filter (logged once) and the
           collector skips the older events itself.
Records are returned as plain dicts (KSC attribute -> JSON-safe value) for parse.py.
"""

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from source_kaspersky.parse import json_safe

log = logging.getLogger("soc_lens.client")

HOST_ATTRIBUTES = [
    "KLHST_WKS_HOSTNAME", "KLHST_INSTANCEID", "KLHST_WKS_DN", "KLHST_WKS_WINHOSTNAME",
    "KLHST_WKS_FQDN", "KLHST_WKS_WINDOMAIN", "KLHST_WKS_GROUPID", "name", "grp_full_name",
    "KLHST_WKS_FROM_UNASSIGNED", "KLHST_WKS_IP_LONG", "KLHST_WKS_CONNECT_IP_LONG",
    "KLHST_WKS_LAST_VISIBLE", "KLHST_WKS_LAST_NAGENT_CONNECTED", "KLHST_WKS_LAST_INFOUDATE",
    "KLHST_WKS_STATUS", "KLHST_WKS_RTP_STATE", "KLHST_WKS_RTP_ERROR_CODE",
    "KLHST_WKS_RTP_AV_BASES_TIME", "KLHST_WKS_LAST_UPDATE", "KLHST_WKS_LAST_FULLSCAN",
    "KLHST_WKS_VIRUS_COUNT", "KLHST_WKS_UNCURED_COUNT", "KLHST_WKS_STATUS_ID",
    "KLHST_WKS_STATUS_MASK", "KLHST_WKS_NAG_VERSION", "KLHST_WKS_RTP_AV_VERSION",
    "KLHST_WKS_OS_NAME", "KLHST_WKS_OS_BUILD_NUMBER", "KLHST_WKS_RBT_REQUIRED",
    "KLHST_WKS_CTYPE", "KLHST_WKS_CREATED",
]

EVENT_ATTRIBUTES = [
    "event_db_id", "rise_time", "registration_time", "hostname", "hostdn", "group_name",
    "KLEVP_EVENT_HOST_IP_ADDRESS", "product_name", "product_displ_version", "event_type",
    "event_type_id", "event_type_display_name", "GNRL_EA_SEVERITY", "GNRL_EA_DESCRIPTION",
    "task_display_name", "KLEVP_EVENT_GROUP_TASK_ID", "task_new_state", "task_old_state",
    *[f"GNRL_EA_PARAM_{n}" for n in range(1, 10)],
    "host_id", "group_id", "KLEVP_EVENT_HOST_NETBIOSNAME", "KLEVP_EVENT_HOST_CONN_IP_ADDRESS",
    "KLEVP_EVENT_HOST_STATUS", "KLEVP_EVENT_DOMAIN", "domain_name", "GNRL_EA_ID",
    "KLVSRV_ID", "KLVSRV_DN",
]


# KSC hardware inventory (SrvView "HWInvStorageSrvViewName"), read with the device list (12/17).
HARDWARE_ATTRIBUTES = ["Id", "Type", "Name", "Manufacturer", "SerialNumber", "CPU", "MemorySize", "DiskSize",
                       "LastVisible", "IsWrittenOff"]


class EventSource(Protocol):
    """What the collector needs from KSC (the real API or the fake)."""

    def read_devices(self) -> list[dict[str, Any]]: ...

    def read_hardware(self) -> list[dict[str, Any]]:
        """KSC's hardware inventory records (serial numbers etc., see hardware.py)."""
        ...

    def highest_event_id(self) -> int | None: ...

    def read_events_after(self, after_id: int | None, limit: int, since: datetime | None = None) -> list[dict[str, Any]]:
        """Events with event_db_id > after_id (all if None), oldest first, at most `limit`; with `since`, only
        those that happened at or after it."""
        ...


def _plain(record) -> dict[str, Any]:
    return {name: json_safe(record[name]) for name in record.GetNames()}


class KscClient:
    """The real KSC Open API. KlAkOAPI comes from the KSC install folder (not on PyPI)."""

    def __init__(self, url: str, cert_path: str, username: str | None = None, password: str | None = None):
        from KlAkOAPI.AdmServer import KlAkAdmServer

        self._time_filter = True  # False once KSC refuses the start-date filter
        if username:
            self.server = KlAkAdmServer.Create(url, username, password or "", verify=cert_path)
        else:
            self.server = KlAkAdmServer.CreateNTLM(url, verify=cert_path)

    def read_devices(self) -> list[dict[str, Any]]:
        from KlAkOAPI.ChunkAccessor import KlAkChunkAccessor
        from KlAkOAPI.HostGroup import KlAkHostGroup

        accessor = KlAkHostGroup(self.server).FindHosts(
            '(KLHST_WKS_HOSTNAME="*")', HOST_ATTRIBUTES, [], {"KLGRP_FIND_FROM_CUR_VS_ONLY": True}, 600
        ).OutPar("strAccessor")
        chunks = KlAkChunkAccessor(self.server)
        devices = []
        try:
            count = chunks.GetItemsCount(accessor).RetVal()
            for start in range(0, count, 100):
                items = chunks.GetItemsChunk(accessor, start, 100).OutPar("pChunk")["KLCSP_ITERATOR_ARRAY"]
                devices.extend(_plain(items[i]) for i in range(len(items)))
        finally:
            chunks.Release(accessor)
        return devices

    def read_hardware(self) -> list[dict[str, Any]]:
        from KlAkOAPI.Params import KlAkArray, paramParams
        from KlAkOAPI.SrvView import KlAkSrvView

        view = KlAkSrvView(self.server)
        order = KlAkArray([paramParams({"Name": "Id", "Asc": True})])
        iterator = view.ResetIterator("HWInvStorageSrvViewName", "", HARDWARE_ATTRIBUTES, order, {}, 600).OutPar("wstrIteratorId")
        rows: list[dict[str, Any]] = []
        try:
            total = view.GetRecordCount(iterator).RetVal()
            for start in range(0, total, 200):
                block = view.GetRecordRange(iterator, start, min(start + 200, total) - 1).OutPar("pRecords")
                if block is None or "KLCSP_ITERATOR_ARRAY" not in block:
                    break
                records = block["KLCSP_ITERATOR_ARRAY"]
                rows.extend(_plain(records[i]) for i in range(len(records)))
        finally:
            view.ReleaseIterator(iterator)
        return rows

    def _events(self, flt: str, ascending: bool, limit: int) -> list[dict[str, Any]]:
        from KlAkOAPI.Params import KlAkArray, paramParams
        from KlAkOAPI.SrvView import KlAkSrvView

        view = KlAkSrvView(self.server)
        order = KlAkArray([paramParams({"Name": "event_db_id", "Asc": ascending})])
        iterator = view.ResetIterator("EventsSrvViewName", flt, EVENT_ATTRIBUTES, order, {}, 600).OutPar("wstrIteratorId")
        try:
            total = view.GetRecordCount(iterator).RetVal()
            if total == 0:
                return []
            # The end index is inclusive (lab finding).
            block = view.GetRecordRange(iterator, 0, min(limit, total) - 1).OutPar("pRecords")
            if block is None or "KLCSP_ITERATOR_ARRAY" not in block:
                return []
            records = block["KLCSP_ITERATOR_ARRAY"]  # same key as in the probe (lab-tested)
            return [_plain(records[i]) for i in range(len(records))]
        finally:
            view.ReleaseIterator(iterator)

    def highest_event_id(self) -> int | None:
        newest = self._events("", ascending=False, limit=1)
        return int(newest[0]["event_db_id"]) if newest else None

    def read_events_after(self, after_id: int | None, limit: int, since: datetime | None = None) -> list[dict[str, Any]]:
        by_id = None if after_id is None else f"(event_db_id > {int(after_id)})"
        if since is not None and self._time_filter:
            # KSC has no ">=": one second earlier and ">" (UTC, absolute format T"YYYY-MM-DD hh:mm:ss")
            t = (since.astimezone(timezone.utc) - timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S")
            by_time = f'(rise_time > T"{t}")'
            flt = by_time if by_id is None else f"(&{by_id}{by_time})"
            try:
                return self._events(flt, ascending=True, limit=limit)
            except Exception as exc:  # the date filter isn't accepted: the collector skips older events itself
                self._time_filter = False
                log.warning("KSC refused the start-date filter (%s); reading by number only and skipping older "
                            "events in soc-lens", exc)
        return self._events(by_id or "", ascending=True, limit=limit)
