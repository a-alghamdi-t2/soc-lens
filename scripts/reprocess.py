"""Apply parser or rule changes to what is already stored.

Run from the soc-lens folder, with the collector loop stopped (Ctrl+C in its window):
  python scripts\\reprocess.py --rejudge   keep the incidents; recompute titles, severities, details
  python scripts\\reprocess.py --yes       lab only: re-parse every event from raw and rebuild all
                                         incidents (new ids; analyst decisions on them would be lost)
"""

import argparse
import sys

from soc_core.console import utf8_output
from soc_core.db import connect
from soc_core.incidents import group_new_events, rejudge, reset_grouping
from soc_core.settings import get_settings
from source_kaspersky.store import reparse_events
from source_kaspersky.parse import SOURCE
from source_kaspersky.rules import KasperskyRules
from source_kaspersky.settings import get_kaspersky_settings


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Re-parse stored events and rebuild incidents (lab only)")
    parser.add_argument("--yes", action="store_true", help="confirm: incidents are deleted and rebuilt")
    parser.add_argument("--rejudge", action="store_true", help="keep incidents; recompute titles and severities")
    args = parser.parse_args()
    instance = get_kaspersky_settings().instance
    if args.rejudge:
        with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
            print(f"Instance {instance}: rejudged {rejudge(conn, KasperskyRules(), SOURCE, instance)} incidents")
        return
    if not args.yes:
        sys.exit("--yes deletes and rebuilds all incidents of this instance (or use --rejudge to keep them).")
    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        print(f"Instance {instance}: re-parsed {reparse_events(conn, instance)} events")
        print(f"Deleted {reset_grouping(conn, SOURCE, instance)} incidents")
        g = group_new_events(conn, KasperskyRules(), SOURCE, instance)
        print(f"Grouping: {g.events_checked} events checked, {len(g.incidents_opened)} incidents opened")


if __name__ == "__main__":
    main()
