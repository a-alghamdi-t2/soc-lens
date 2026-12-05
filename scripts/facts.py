"""List a device's memory facts, or retire one as an analyst (until the UI exists).

Run from the soc-lens folder:
  python scripts\\facts.py --device LAB-PC01
  python scripts\\facts.py --retire 7 --reason "Only restates the incident" --by sara

Retiring keeps the fact and its history (who, when, why); it just stops being shown to the agent.
"""

import argparse
import sys

from soc_core.console import utf8_output
from soc_core.db import connect
from soc_core.memory import AGENT, FactError, active_facts, retire_fact
from soc_core.settings import get_settings
from source_kaspersky.parse import SOURCE
from source_kaspersky.schema import utc_now
from source_kaspersky.settings import get_kaspersky_settings
from source_kaspersky.store import load_devices


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Device memory facts")
    parser.add_argument("--device", help="device name (as in KSC): list its active facts")
    parser.add_argument("--retire", type=int, help="fact id to retire")
    parser.add_argument("--reason", help="why (required with --retire)")
    parser.add_argument("--by", help="your name (required with --retire)")
    a = parser.parse_args()
    instance = get_kaspersky_settings().instance
    now = utc_now()
    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        if a.retire:
            if not a.reason or not a.by:
                sys.exit("--retire needs --reason and --by.")
            if a.by.strip().lower() == AGENT:
                sys.exit("--by must be your name, not 'agent'.")
            try:
                retire_fact(conn, a.retire, a.reason, [], a.by.strip(), now)
            except FactError as e:
                sys.exit(str(e))
            conn.commit()
            print(f"Fact {a.retire} retired by {a.by.strip()}.")
            return
        if not a.device:
            sys.exit("Give --device NAME or --retire ID.")
        matches = [d.device_id for d in load_devices(conn, instance) if (d.device_name or "").lower() == a.device.lower()]
        key = matches[0] if len(matches) == 1 else f"name:{a.device}"
        facts = active_facts(conn, SOURCE, instance, key, now)
    print(f"Active facts for {a.device} (instance {instance}): {len(facts)}")
    for f in facts:
        expires = f.expires_at.strftime("%Y-%m-%d") if f.expires_at else "never"
        print(f"  #{f.id} {f.kind}{', locked' if f.locked else ''} | added by {f.added_by} | expires {expires} | "
              f"events {f.source_event_ids}\n      {f.text}")


if __name__ == "__main__":
    main()
