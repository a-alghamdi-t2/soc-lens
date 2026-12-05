"""Lab-only test of an Action through the KSC Open API: start an existing task and follow it.

Without --run it only READS: it lists the group tasks of "Managed devices" with their IDs,
and each device's latest state for each task.
With --run TASK_ID --yes it starts that task (Tasks.RunTask) and then follows it per device.

How we know which run is ours: RunTask returns no run ID. Instead we read each device's
state for the task (Tasks.ResetHostIteratorForTaskStatusEx, "Host task state attributes"):
start_time, finish_time, state_code, state_descr and src_event_id (the event that set the
state). A device that is running or finished with a start_time later than our RunTask call
is running our run. Lab finding: the record keeps only the LATEST state (a later automatic
run overwrites it), and start_time is also filled for "scheduled".

It refuses to run a task on any server other than the lab KSC (LAB_HOSTS below).
Production stays read-only until the SOC agrees on how Actions are allowed.

Examples (run from the soc-lens folder on KSC-SRV):
  python scripts\\ksc_action_test.py
  python scripts\\ksc_action_test.py --run 102 --yes
"""

import argparse
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from KlAkOAPI.Error import KlAkError
from KlAkOAPI.Params import KlAkArray
from KlAkOAPI.Tasks import KlAkTasks

# Reuse the connection code and defaults of the read-only probe.
from ksc_probe import DEFAULT_CERT, DEFAULT_URL, connect, record_to_dict
from soc_core.console import utf8_output

LAB_HOSTS = {"ksc-srv.mshome.net"}

# Keys of Tasks.GetTaskStatistics (seen in Kaspersky's sample_create_task.py).
STAT_NAMES = {
    "1": "not distributed",
    "2": "running",
    "4": "completed OK",
    "8": "completed with warning",
    "16": "failed",
    "32": "scheduled",
    "64": "paused",
}


# "Host task state attributes" and "Bitmasks of host task states" (KSC 15.1 API docs a00180, a00179).
HOST_FIELDS = ["hostname", "hostdn", "state_code", "start_time", "finish_time",
               "state_descr", "completed_percent", "try_count", "src_event_id"]
STATE_CODES = {0x01: "pending", 0x02: "running", 0x04: "finished OK", 0x08: "finished with warning",
               0x10: "failed", 0x20: "scheduled", 0x40: "paused"}
FINISHED = 0x04 | 0x08 | 0x10
ALL_STATES = 0x7F


def value(params, key, default=None):
    return params[key] if params is not None and key in params else default


def list_group_tasks(tasks):
    """Group tasks of 'Managed devices' (group 0) and its parent groups."""
    found = []
    iterator = tasks.ResetTasksIterator(0, True, None, None, None, None, None, True).OutPar("strTaskIteratorId")
    try:
        while True:
            data = tasks.GetNextTask(iterator).OutPar("pTaskData")
            if data is None or len(data) == 0:
                break
            info = value(data, "TASK_INFO_PARAMS")
            found.append(
                {
                    "id": value(data, "TASK_UNIQUE_ID"),
                    "name": value(info, "DisplayName", "?"),
                    "product": value(data, "TASKID_PRODUCT_NAME", "?"),
                    "type": value(data, "TASK_NAME", "?"),
                }
            )
    finally:
        tasks.ReleaseTasksIterator(iterator)
    return found


def read_stats(tasks, task_id):
    stats = tasks.GetTaskStatistics(str(task_id)).RetVal()
    return {name: value(stats, key, 0) for key, name in STAT_NAMES.items()}


def first_array(params):
    """The records come inside one array in the result; its key name is not documented."""
    for name in params.GetNames():
        item = params[name]
        if isinstance(item, KlAkArray):
            return [item[i] for i in range(len(item))]
    raise RuntimeError(f"No array in the host status result; keys: {list(params.GetNames())}")


def read_host_states(tasks, task_id):
    """One record per device for this task: its latest state, start and finish time."""
    iterator = tasks.ResetHostIteratorForTaskStatusEx(
        str(task_id), KlAkArray(HOST_FIELDS), KlAkArray([]), ALL_STATES, 300
    ).OutPar("strHostIteratorId")
    try:
        count = tasks.GetHostStatusRecordsCount(iterator).RetVal()
        if not count:
            return []
        block = tasks.GetHostStatusRecordRange(iterator, 0, count).OutPar("pParHostStatus")
        return [record_to_dict(r) for r in first_array(block)]
    finally:
        tasks.ReleaseHostStatusIterator(iterator)


def state_name(code):
    names = [name for bit, name in STATE_CODES.items() if code and code & bit]
    return ", ".join(names) or f"unknown ({code})"


def when(text):
    return datetime.fromisoformat(text) if text else None


def show_host(rec):
    parts = [f"{rec.get('hostdn', rec.get('hostname'))}: {state_name(rec.get('state_code'))}"]
    for key in ("start_time", "finish_time", "completed_percent", "state_descr", "src_event_id"):
        if rec.get(key) not in (None, ""):
            parts.append(f"{key}={rec[key]}")
    return "  ".join(parts)


def follow_run(tasks, task_id, started_at, wait):
    """Print each device's state until every device has finished a run that started after started_at."""
    last = {}
    deadline = time.time() + wait
    while time.time() < deadline:
        time.sleep(5)
        records = read_host_states(tasks, task_id)
        ours = []
        for rec in records:
            line = show_host(rec)
            key = rec.get("hostname")
            if last.get(key) != line:
                print(f"  {datetime.now():%H:%M:%S}  {line}")
                last[key] = line
            # start_time is also set for "scheduled", so it only counts once the device is
            # running or finished. The record keeps only the latest state; history is in the events.
            start = when(rec.get("start_time"))
            code = rec.get("state_code") or 0
            if start and start >= started_at and code & (0x02 | FINISHED):
                ours.append(rec)
        # Done when every device has started our run and finished it.
        if records and len(ours) == len(records) and all((r.get("state_code") or 0) & FINISHED for r in ours):
            print("Our run has finished on every device.")
            return True
    else:
        print(f"Stopped following after {wait} seconds; the task may still be running.")
    return False


def show_stats(stats):
    return ", ".join(f"{name}: {count}" for name, count in stats.items() if count)


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Lab-only Action test: list tasks, or run one and follow it")
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--cert", default=DEFAULT_CERT)
    parser.add_argument("--user")
    parser.add_argument("--internal", action="store_true")
    parser.add_argument("--run", help="ID of the task to start")
    parser.add_argument("--yes", action="store_true", help="confirm starting the task")
    parser.add_argument("--wait", type=int, default=600, help="seconds to follow the task (default 600)")
    args = parser.parse_args()

    server = connect(args)
    tasks = KlAkTasks(server)

    print("\nGroup tasks for 'Managed devices':")
    group_tasks = list_group_tasks(tasks)
    for t in group_tasks:
        print(f"  id {t['id']:<6} {t['name']}  (product {t['product']}, type {t['type']})")
        # Read-only: each device's latest state for this task.
        for rec in read_host_states(tasks, t["id"]):
            print("           " + show_host(rec))

    if not args.run:
        print("\nNothing started. Use --run TASK_ID --yes to start one (lab only).")
        return

    host = urlparse(args.url).hostname
    if host not in LAB_HOSTS:
        sys.exit(f"Refusing to start a task on {host}: Actions are allowed on the lab server only.")
    if not args.yes:
        sys.exit("Add --yes to confirm starting the task.")

    task = next((t for t in group_tasks if str(t["id"]) == str(args.run)), None)
    if task is None:
        sys.exit(f"Task {args.run} is not one of the group tasks listed above.")

    print(f"\nBefore: {show_stats(read_stats(tasks, args.run)) or 'no device states'}")
    for rec in read_host_states(tasks, args.run):
        print("  " + show_host(rec))

    # A small margin in case the KSC clock is a little behind ours.
    started_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    print(f"\nStarting task {task['id']} '{task['name']}' at {datetime.now():%H:%M:%S} ...")
    tasks.RunTask(str(args.run))

    follow_run(tasks, args.run, started_at, args.wait)

    print("\nsrc_event_id is the event_db_id of the event that set the last state; read it with the probe, e.g.")
    print("  python scripts\\ksc_probe.py --after <last event_db_id> --events 50")


if __name__ == "__main__":
    try:
        main()
    except KlAkError as err:
        sys.exit(f"KSC returned an error: {err.data}")
