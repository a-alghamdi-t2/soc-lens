"""Print exactly what the investigation agent would be given (read only; nothing is sent or moved).

Run from the soc-lens folder:
  python scripts\\agent_context.py --incident 17
"""

import argparse
import sys

from soc_core.console import utf8_output
from soc_core.agent_settings import load_agent_settings
from soc_core.db import connect
from soc_core.settings import get_settings
from source_kaspersky.agent_context import context_for_incident
from source_kaspersky.schema import utc_now
from source_kaspersky.settings import get_kaspersky_settings


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Show what the investigation agent would see")
    parser.add_argument("--incident", type=int, required=True, help="incident id")
    args = parser.parse_args()

    instance = get_kaspersky_settings().instance
    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        settings = load_agent_settings(conn)
        try:
            ctx = context_for_incident(conn, instance, args.incident, settings, utc_now())
        except ValueError as e:
            sys.exit(str(e))
    text = ctx.render()
    print(text)
    print(f"\n--- {len(ctx.events)} events, {len(text)} characters (about {len(text) // 4} tokens) ---")


if __name__ == "__main__":
    main()
