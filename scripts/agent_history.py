"""One-off: let the agent review a device's OLDER events, which live sweeps skip (a device seen for
the first time starts from "now"). Batches like a sweep; findings at or above the setting open
incidents; the review bookmark is NOT moved.

Run from the soc-lens folder (GROQ_API_KEY in .env):
  python scripts\\agent_history.py --device LAB-PC01           shows how many batches it would take
  python scripts\\agent_history.py --device LAB-PC01 --yes     runs them
  python scripts\\agent_history.py --device LAB-PC01 --yes --after 2900   continue after a stop
"""

import argparse
import sys

from soc_core.console import utf8_output
from soc_core.agent_settings import load_agent_settings
from soc_core.db import connect
from soc_core.settings import get_settings
from source_kaspersky.agent_context import context_for_device, review_bookmark
from source_kaspersky.agent_loop import StepSummary, grouping_bookmark, sweep_device
from source_kaspersky.collect import make_model
from source_kaspersky.schema import utc_now
from source_kaspersky.settings import get_kaspersky_settings


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Agent review of a device's older events")
    parser.add_argument("--device", required=True, help="device name (as in KSC)")
    parser.add_argument("--yes", action="store_true", help="run it (without: only show the size)")
    parser.add_argument("--after", type=int, default=0, help="start after this event id (to continue)")
    a = parser.parse_args()
    instance = get_kaspersky_settings().instance
    now = utc_now()
    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        settings = load_agent_settings(conn)
        try:
            key = context_for_device(conn, instance, a.device, settings, now, after=0).device_key
        except ValueError as e:
            sys.exit(str(e))
        up_to = review_bookmark(conn, instance, key) or grouping_bookmark(conn, instance)
        count = conn.execute("SELECT count(*) FROM events WHERE source = 'kaspersky' AND source_instance = %s "
                             "AND id > %s AND id <= %s AND COALESCE(subject_device_id, 'name:' || subject_device_name, 'unknown') = %s",
                             (instance, a.after, up_to, key)).fetchone()[0]
        batches = -(-count // settings.batch_size)
        print(f"{a.device}: {count} events after {a.after} up to event {up_to} -> about {batches} agent runs "
              f"(batches of {settings.batch_size}).")
        if not a.yes:
            print("Add --yes to run them.")
            return
        settings = settings.model_copy(update={"max_runs_per_cycle": batches + 5})
        summary = StepSummary()
        reached = sweep_device(conn, make_model(), instance, key, a.after, up_to, settings, now, summary,
                               move_bookmark=False)
    print(f"{summary.sweep_runs} runs, {summary.failed} failed, incidents opened {summary.incidents_opened or 'none'}")
    if reached < up_to:
        print(f"Stopped after event {reached} (a run failed). Continue with: --yes --after {reached}")


if __name__ == "__main__":
    main()
