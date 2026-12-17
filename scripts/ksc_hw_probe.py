"""Read-only check: can soc-lens get each device's serial number from KSC?

KSC keeps serial numbers in its hardware inventory (SrvView "HWInvStorageSrvViewName"),
not in the device list soc-lens reads. A hardware record has no KSC device ID, only a name,
a MAC address and an AD object, so soc-lens would have to match records to devices by name.
This script shows whether that works on this KSC before we build it.

It only calls functions that read:
  login, HostGroup.FindHosts, ChunkAccessor.GetItemsCount/GetItemsChunk/Release,
  SrvView.ResetIterator/GetRecordCount/GetRecordRange/ReleaseIterator.
Nothing on the server is changed, and nothing is saved.

Names and serial numbers are masked in the output (safe to share). --show prints them in full.

Run from the soc-lens folder:
  Lab (KSC-SRV, NTLM):  python scripts\\ksc_hw_probe.py
  Basic auth:           python scripts/ksc_hw_probe.py --url https://<ksc>:13299 --cert <klserver.cer> --user <account>
"""

import argparse
import sys
from collections import Counter

from KlAkOAPI.Params import KlAkArray, paramParams
from KlAkOAPI.SrvView import KlAkSrvView

from ksc_probe import DEFAULT_CERT, DEFAULT_URL, connect, read_devices, record_to_dict
from soc_core.console import utf8_output

HW_VIEW = "HWInvStorageSrvViewName"
HW_FIELDS = ["Id", "Type", "Name", "Manufacturer", "SerialNumber", "CPU", "OS", "StrMac", "AdObjectDN",
             "LastVisible", "IsWrittenOff"]
TYPES = {0: "PC or notebook", 1: "switch or router", 2: "printer or scanner", 3: "NAS", 4: "flash drive"}


def mask(text, show):
    if show or not text:
        return text or "-"
    text = str(text)
    return text[:2] + "*" * max(len(text) - 4, 1) + text[-2:] if len(text) > 4 else "*" * len(text)


def read_hardware(server):
    view = KlAkSrvView(server)
    # The sort order must be an array of typed params (see ksc_probe.read_events)
    order = KlAkArray([paramParams({"Name": "Id", "Asc": True})])
    iterator = view.ResetIterator(HW_VIEW, "", HW_FIELDS, order, {}, 600).OutPar("wstrIteratorId")
    rows = []
    try:
        total = view.GetRecordCount(iterator).RetVal()
        for start in range(0, total, 200):
            block = view.GetRecordRange(iterator, start, min(start + 200, total) - 1).OutPar("pRecords")
            if block is None or "KLCSP_ITERATOR_ARRAY" not in block:
                break
            records = block["KLCSP_ITERATOR_ARRAY"]
            rows.extend(record_to_dict(records[i]) for i in range(len(records)))
    finally:
        view.ReleaseIterator(iterator)
    return rows


def keys_of(device):
    """The names a device can go by, lower case: display name, NetBIOS name, FQDN and its short form."""
    names = {device.get(k) for k in ("KLHST_WKS_DN", "KLHST_WKS_WINHOSTNAME", "KLHST_WKS_FQDN")}
    fqdn = device.get("KLHST_WKS_FQDN") or ""
    names.add(fqdn.split(".")[0])
    return {str(n).strip().lower() for n in names if n}


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Read-only: match KSC hardware inventory (serial numbers) to devices")
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--cert", default=DEFAULT_CERT)
    parser.add_argument("--user")
    parser.add_argument("--internal", action="store_true")
    parser.add_argument("--show", action="store_true", help="print names and serial numbers unmasked")
    args = parser.parse_args()

    server = connect(args)
    devices = [record_to_dict(d) for d in read_devices(server)]
    try:
        hardware = read_hardware(server)
    except Exception as exc:  # e.g. the account may not read the hardware inventory
        sys.exit(f"Could not read the hardware inventory ({HW_VIEW}): {exc}")

    print(f"\nKSC devices: {len(devices)}")
    print(f"Hardware records: {len(hardware)}")
    for t, n in sorted(Counter(r.get("Type") for r in hardware).items(), key=lambda x: str(x[0])):
        print(f"  type {t} ({TYPES.get(t, 'other')}): {n}")
    pcs = [r for r in hardware if r.get("Type") == 0 and not r.get("IsWrittenOff")]
    with_serial = [r for r in pcs if (r.get("SerialNumber") or "").strip()]
    print(f"PCs and notebooks (not written off): {len(pcs)}, with a serial number: {len(with_serial)}")

    by_name = {}
    for d in devices:
        for k in keys_of(d):
            by_name.setdefault(k, set()).add(d.get("KLHST_WKS_HOSTNAME"))
    one, many, none = [], [], []
    for r in pcs:
        found = by_name.get(str(r.get("Name") or "").strip().lower(), set())
        (one if len(found) == 1 else many if found else none).append(r)
    matched_ids = {next(iter(by_name[str(r.get("Name")).strip().lower()])) for r in one}
    hw_per_device = Counter(next(iter(by_name[str(r.get("Name")).strip().lower()])) for r in one)

    print("\nMatching PCs to devices by name:")
    print(f"  match exactly one device: {len(one)}")
    print(f"  match more than one device (name used twice): {len(many)}")
    print(f"  match no device: {len(none)}")
    print(f"  devices with a hardware record: {len(matched_ids)} of {len(devices)}")
    print(f"  devices with more than one hardware record: {sum(1 for n in hw_per_device.values() if n > 1)}")

    print("\nSamples (matched):")
    for r in one[:3]:
        print(f"  name={mask(r.get('Name'), args.show)}  serial={mask(r.get('SerialNumber'), args.show)}  "
              f"maker={r.get('Manufacturer') or '-'}  mac={'yes' if r.get('StrMac') else 'no'}  "
              f"ad={'yes' if r.get('AdObjectDN') else 'no'}  last_seen={r.get('LastVisible')}")
    print("Samples (no match):")
    for r in none[:3]:
        print(f"  name={mask(r.get('Name'), args.show)}  serial={mask(r.get('SerialNumber'), args.show)}  "
              f"mac={'yes' if r.get('StrMac') else 'no'}  ad={'yes' if r.get('AdObjectDN') else 'no'}")


if __name__ == "__main__":
    main()
