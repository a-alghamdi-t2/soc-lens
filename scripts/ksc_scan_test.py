"""Lab-only test: create a scan task for ONE device from code, start it and follow it.

Why a template: the settings of a Kaspersky Endpoint Security scan task (what to scan, what
to do with threats) are KES-specific. The Open API docs describe them only for Administration
Server and Network Agent tasks ("TASK_ADDITIONAL_PARAMS ... task type-dependent"). So we do not
invent them. A KSC admin creates one scan task in the console with the approved settings (the
"template"). Our code copies it, points the copy at the chosen device, and starts it.

Steps (run from the soc-lens folder on KSC-SRV):
  0. List ALL tasks with their IDs (group tasks and tasks for specific devices), read only:
       python scripts\\ksc_scan_test.py --list
  1. Read the template (read only, saves it to probe-output/):
       python scripts\\ksc_scan_test.py --show 104
  2. Copy it for one device, start it and follow it (lab only):
       python scripts\\ksc_scan_test.py --clone 104 --device LAB-PC01 --yes
  3. Delete a copy we made (only tasks whose name starts with "soc-lens test"):
       python scripts\\ksc_scan_test.py --delete 110 --yes

What the copy changes (docs: "Task settings format"):
  - DisplayName            -> "soc-lens test scan <time>"
  - PRTS_TASK_GROUPID = -1 and HostList = [{HostName: <device_id>}]  (task for a set of devices)
  - PRTS_TASK_TARGET_COMPUTERS_TYPE = 0                               (console: "devices detected by KSC")
  - TASKSCH_TYPE = 0, klprts-TaskScheduleSubtype = 0x100            (manual start)
  - TASK_UNIQUE_ID and klprts-TaskStorageId removed                  (KSC gives the copy its own)
Everything else, including the scan settings, is the template's.
"""

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from KlAkOAPI.Error import KlAkError
from KlAkOAPI.Params import KlAkArray, KlAkParams, paramParams
from KlAkOAPI.Tasks import KlAkTasks

from ksc_action_test import LAB_HOSTS, follow_run
from ksc_probe import DEFAULT_CERT, DEFAULT_URL, connect, read_devices, to_json_value
from soc_core.console import utf8_output

NAME_PREFIX = "soc-lens test"
OUT_DIR = Path("probe-output")


def get(params, key, default=None):
    return params[key] if params is not None and key in params else default


def show_template(tasks, task_id):
    data = tasks.GetTaskData(str(task_id)).RetVal()
    info = get(data, "TASK_INFO_PARAMS")
    extra = get(data, "TASK_ADDITIONAL_PARAMS")
    print(f"\nTask {task_id}: {get(info, 'DisplayName', '?')}")
    print(f"  product {get(data, 'TASKID_PRODUCT_NAME')}  version {get(data, 'TASKID_VERSION')}  "
          f"component {get(data, 'TASKID_COMPONENT_NAME')}  type {get(data, 'TASK_NAME')}")
    print(f"  schedule type {get(data, 'TASKSCH_TYPE')}  subtype {get(info, 'klprts-TaskScheduleSubtype')}")
    print(f"  group {get(info, 'PRTS_TASK_GROUPID')}  target type {get(info, 'PRTS_TASK_TARGET_COMPUTERS_TYPE')}")
    hosts = get(info, "HostList")
    if hosts is not None:
        print(f"  devices: {to_json_value(hosts)}")
    if extra is not None:
        print(f"  scan settings (TASK_ADDITIONAL_PARAMS) keys: {sorted(extra.GetNames())}")
        print(f"  task storage ID (klprts-TaskStorageId): {get(extra, 'klprts-TaskStorageId')}")
    OUT_DIR.mkdir(exist_ok=True)
    path = OUT_DIR / f"task_{task_id}_{datetime.now():%Y%m%d-%H%M%S}.json"
    path.write_text(json.dumps(to_json_value(data), indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"  full settings saved to {path}")
    return data


def list_all_tasks(tasks):
    """All tasks the server knows: group tasks, tasks for specific devices, server tasks."""
    iterator = tasks.ResetTasksIterator(0, False, None, None, None, None, None, True).OutPar("strTaskIteratorId")
    try:
        while True:
            data = tasks.GetNextTask(iterator).OutPar("pTaskData")
            if data is None or len(data) == 0:
                break
            info = get(data, "TASK_INFO_PARAMS")
            print(f"  id {get(data, 'TASK_UNIQUE_ID'):<6} {get(info, 'DisplayName', '?')}  "
                  f"(product {get(data, 'TASKID_PRODUCT_NAME')}, type {get(data, 'TASK_NAME')}, "
                  f"group {get(info, 'PRTS_TASK_GROUPID')})")
    finally:
        tasks.ReleaseTasksIterator(iterator)


def find_device_id(server, name):
    """Exactly one device with this display name, or stop. Never guess."""
    matches = [d for d in read_devices(server) if get(d, "KLHST_WKS_DN") == name]
    if len(matches) != 1:
        sys.exit(f"Found {len(matches)} devices named '{name}'; need exactly one.")
    return get(matches[0], "KLHST_WKS_HOSTNAME")


def make_copy(template, device_id, device_name):
    copy = KlAkParams(template)  # deep copy
    if "TASK_UNIQUE_ID" in copy:
        del copy["TASK_UNIQUE_ID"]
    copy["TASKSCH_TYPE"] = 0

    info = copy["TASK_INFO_PARAMS"]
    info["DisplayName"] = f"{NAME_PREFIX} scan {datetime.now():%Y-%m-%d %H:%M}"
    info["PRTS_TASK_GROUPID"] = -1
    info["PRTS_TASK_TARGET_COMPUTERS_TYPE"] = 0  # docs: 0 = devices found by KSC (we pick by device ID)
    info["klprts-TaskScheduleSubtype"] = 0x100
    for key in ("klprts-TaskScheduleSubtypeEx", ".HstQueryId", "TASK_UNIQUE_ID"):
        if key in info:
            del info[key]
    # Same entry format the console wrote in the template (HostName, HostDispName, Preliminary).
    info.AddArray("HostList", KlAkArray([paramParams({"HostName": device_id, "HostDispName": device_name,
                                                      "Preliminary": False})]))
    copy.AddParams("TASK_INFO_PARAMS", info)

    # klprts-TaskStorageId is the template's own ID in the task storage (see "Host task state
    # attributes": taskStorageId). An ID belongs to one task, so the copy must not reuse it;
    # KSC gives the new task its own.
    extra = copy["TASK_ADDITIONAL_PARAMS"]
    if "klprts-TaskStorageId" in extra:
        del extra["klprts-TaskStorageId"]
        copy.AddParams("TASK_ADDITIONAL_PARAMS", extra)
    return copy


def require_lab(args):
    host = urlparse(args.url).hostname
    if host not in LAB_HOSTS:
        sys.exit(f"Refusing to change tasks on {host}: allowed on the lab server only.")
    if not args.yes:
        sys.exit("Add --yes to confirm.")


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Lab-only: copy a scan task for one device, run it, follow it")
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--cert", default=DEFAULT_CERT)
    parser.add_argument("--user")
    parser.add_argument("--internal", action="store_true")
    parser.add_argument("--list", action="store_true", help="list all tasks with their IDs (read only)")
    parser.add_argument("--show", metavar="TASK_ID", help="read a task's settings (read only)")
    parser.add_argument("--clone", metavar="TASK_ID", help="copy this template task for one device and run it")
    parser.add_argument("--device", help="display name of the device for --clone")
    parser.add_argument("--delete", metavar="TASK_ID", help="delete a task we created")
    parser.add_argument("--yes", action="store_true", help="confirm --clone or --delete")
    parser.add_argument("--wait", type=int, default=3600, help="seconds to follow the scan (default 3600)")
    args = parser.parse_args()

    server = connect(args)
    tasks = KlAkTasks(server)

    if args.list:
        print("\nAll tasks:")
        list_all_tasks(tasks)

    elif args.show:
        show_template(tasks, args.show)

    elif args.clone:
        if not args.device:
            sys.exit("--clone needs --device NAME")
        require_lab(args)
        template = show_template(tasks, args.clone)
        device_id = find_device_id(server, args.device)
        print(f"\nDevice {args.device} = {device_id}")
        new_id = tasks.AddTask(make_copy(template, device_id, args.device)).RetVal()
        print(f"Created task {new_id}")
        show_template(tasks, new_id)

        started_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        print(f"\nStarting task {new_id} at {datetime.now():%H:%M:%S} ...")
        tasks.RunTask(str(new_id))
        follow_run(tasks, new_id, started_at, args.wait)
        print(f"\nThe task stays in KSC. To remove it: python scripts\\ksc_scan_test.py --delete {new_id} --yes")

    elif args.delete:
        require_lab(args)
        info = get(tasks.GetTaskData(str(args.delete)).RetVal(), "TASK_INFO_PARAMS")
        name = get(info, "DisplayName", "")
        if not name.startswith(NAME_PREFIX):
            sys.exit(f"Task {args.delete} is '{name}', not one we created; not deleting.")
        tasks.DeleteTask(str(args.delete))
        print(f"Deleted task {args.delete} '{name}'.")

    else:
        parser.print_help()


if __name__ == "__main__":
    try:
        main()
    except KlAkError as err:
        sys.exit(f"KSC returned an error: {err.data}")
