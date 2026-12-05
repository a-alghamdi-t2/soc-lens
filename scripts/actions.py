"""Actions on devices from the command line (the Actions page does the same): list, request, approve
(starts it at once), reject. The collector loop with --actions reads the templates from KSC, follows
running actions and cleans up.

Run from the soc-lens folder:
  python scripts\\actions.py --templates
  python scripts\\actions.py --list
  python scripts\\actions.py --show 3
  python scripts\\actions.py --request "soc-lens: Full scan" --device PC01 --reason "Threat found yesterday" --by Abdulmohsen
  python scripts\\actions.py --approve 3 --by Abdulmohsen
  python scripts\\actions.py --reject 4 --by Abdulmohsen --reason "Already scanned"
"""

import argparse
import json
import sys
from zoneinfo import ZoneInfo

from psycopg.rows import dict_row

from soc_core.console import utf8_output
from soc_core.agent_settings import load_agent_settings
from soc_core.db import connect
from soc_core.settings import get_settings
from source_kaspersky.actions import ActionError, approve, reject, request_action, start_action, templates
from source_kaspersky.agent_context import fmt_time
from source_kaspersky.ksc_tasks import KscTasks
from source_kaspersky.parse import SOURCE
from source_kaspersky.schema import utc_now
from source_kaspersky.settings import get_kaspersky_settings
from source_kaspersky.store import load_devices


def find_device(conn, instance, name):
    matches = [d for d in load_devices(conn, instance) if (d.device_name or "").lower() == name.lower()]
    if len(matches) != 1:
        sys.exit(f"Found {len(matches)} devices named '{name}'; need exactly one.")
    return matches[0].device_id, matches[0].device_name


def show_list(conn, instance, tz):
    with conn.cursor(row_factory=dict_row) as cur:
        rows = cur.execute(
            "(SELECT * FROM actions WHERE source = %s AND source_instance = %s AND status IN ('pending', 'approved', "
            "'in_progress')) UNION ALL (SELECT * FROM actions WHERE source = %s AND source_instance = %s AND status IN "
            "('done', 'failed', 'rejected') ORDER BY id DESC LIMIT 10) ORDER BY id",
            (SOURCE, instance, SOURCE, instance)).fetchall()
    print(f"Actions (open, and the last 10 closed), instance {instance}: {len(rows)}")
    for a in rows:
        decided = f", {a['status']} by {a['decided_by']}" if a["decided_by"] else ""
        print(f"  #{a['id']} {a['template_name']} on {', '.join(a['device_names'])} | {a['status']}{decided} | requested by "
              f"{a['requested_by']} {fmt_time(a['requested_at'], tz)}"
              f"{' | incident #' + str(a['incident_id']) if a['incident_id'] else ''}\n      {a['reason']}")


def show_one(conn, action_id, tz):
    with conn.cursor(row_factory=dict_row) as cur:
        a = cur.execute("SELECT * FROM actions WHERE id = %s", (action_id,)).fetchone()
    if a is None:
        sys.exit(f"No action {action_id}.")
    for key in ("template_name", "template_task_id", "status", "device_names", "reason", "requested_by", "agent_run_id", "incident_id",
                "decided_by", "decision_note", "ksc_task_id", "last_event_id", "error"):
        if a[key] not in (None, [], ""):
            print(f"{key}: {a[key]}")
    for key in ("requested_at", "decided_at", "started_at", "finished_at", "task_deleted_at"):
        if a[key]:
            print(f"{key}: {fmt_time(a[key], tz)}")
    if a["results"]:
        print("results per device:\n" + json.dumps(a["results"], indent=2, ensure_ascii=False))


def find_template(conn, instance, name):
    matches = [t for t in templates(conn, instance) if t["name"].lower() == name.strip().lower() or t["task_id"] == name.strip()]
    if len(matches) != 1:
        sys.exit(f"Found {len(matches)} templates named '{name}'; see --templates.")
    return matches[0]["task_id"]


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Actions on devices")
    parser.add_argument("--templates", action="store_true", help="the KSC tasks that can be requested")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--show", type=int, metavar="ID")
    parser.add_argument("--request", metavar="TEMPLATE", help="a template's name (or KSC task id)")
    parser.add_argument("--device", action="append", help="device name (repeat for several)")
    parser.add_argument("--approve", type=int, metavar="ID", help="approve and start now")
    parser.add_argument("--reject", type=int, metavar="ID")
    parser.add_argument("--reason")
    parser.add_argument("--note")
    parser.add_argument("--by", help="your name")
    a = parser.parse_args()
    k = get_kaspersky_settings()
    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        tz = ZoneInfo(load_agent_settings(conn).display_timezone)
        try:
            if a.templates:
                rows = templates(conn, k.instance)
                print(f"Templates: {len(rows)}")
                for t in rows:
                    print(f"  {t['name']} (KSC task {t['task_id']}){'' if t['agent_can_suggest'] else ', hidden from the agent'}")
            elif a.list:
                show_list(conn, k.instance, tz)
            elif a.show:
                show_one(conn, a.show, tz)
            elif a.request:
                if not a.device or not a.reason or not a.by:
                    sys.exit("--request needs --device, --reason and --by.")
                devices = [find_device(conn, k.instance, d) for d in a.device]
                action_id = request_action(conn, k.instance, find_template(conn, k.instance, a.request), devices,
                                           a.reason, a.by)
                conn.commit()
                print(f"Request #{action_id} created (pending)." if action_id else
                      "Not created: these devices already have an open request of this template.")
            elif a.approve:
                if not a.by:
                    sys.exit("--approve needs --by.")
                approve(conn, a.approve, a.by, a.note)
                from source_kaspersky.collect import make_source
                task_id = start_action(conn, KscTasks(make_source("kaspersky_api").server), a.approve, utc_now())
                print(f"Action #{a.approve} approved by {a.by} and started: KSC task {task_id}. "
                      f"The collector (--actions) follows it; see --show {a.approve}.")
            elif a.reject:
                if not a.by or not a.reason:
                    sys.exit("--reject needs --by and --reason.")
                reject(conn, a.reject, a.by, a.reason)
                print(f"Action #{a.reject} rejected.")
            else:
                parser.print_help()
        except ActionError as e:
            sys.exit(str(e))


if __name__ == "__main__":
    main()
