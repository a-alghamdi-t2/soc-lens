"""Print exactly what the investigation agent would be given (read only; nothing is sent or moved).

Run from the soc-lens folder:
  python scripts\\agent_context.py --device LAB-PC01            next sweep batch for a device
  python scripts\\agent_context.py --device KSC-SRV --after 400 batch after a given event id (ours)
  python scripts\\agent_context.py --incident 17                an incident
"""

import argparse
import sys

from soc_core.console import utf8_output
from soc_core.agent_settings import load_agent_settings
from soc_core.db import connect
from soc_core.settings import get_settings
from source_kaspersky.agent_context import context_for_device, context_for_incident
from source_kaspersky.schema import utc_now
from source_kaspersky.settings import get_kaspersky_settings


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Show what the investigation agent would see")
    parser.add_argument("--device", help="device name (as in KSC)")
    parser.add_argument("--incident", type=int, help="incident id")
    parser.add_argument("--after", type=int, help="our events.id to start after (default: the review bookmark, else 0)")
    args = parser.parse_args()
    if not args.device and not args.incident:
        sys.exit("Give --device NAME or --incident ID.")

    instance = get_kaspersky_settings().instance
    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        settings = load_agent_settings(conn)
        try:
            ctx = (context_for_incident(conn, instance, args.incident, settings, utc_now()) if args.incident else
                   context_for_device(conn, instance, args.device, settings, utc_now(), args.after))
        except ValueError as e:
            sys.exit(str(e))
    text = ctx.render()
    print(text)
    print(f"\n--- {len(ctx.events)} events, {len(text)} characters (about {len(text) // 4} tokens) ---")


if __name__ == "__main__":
    main()
