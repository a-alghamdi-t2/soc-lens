"""Call one of the agent's tools by hand and print its answer (read only), e.g.:

  python scripts\\agent_tool.py --list
  python scripts\\agent_tool.py get_events device=LAB-PC01 start=2026-11-25 end=2026-11-26
  python scripts\\agent_tool.py get_device device=KSC-SRV
  python scripts\\agent_tool.py get_incidents device=LAB-PC01 status=open
  python scripts\\agent_tool.py find_related value=EICAR-Test-File
  python scripts\\agent_tool.py get_fleet_stats event_type=GNRL_EV_VIRUS_FOUND
  python scripts\\agent_tool.py get_event_raw event_id=546
"""

import argparse
import json
from zoneinfo import ZoneInfo

from soc_core.console import utf8_output
from soc_core.agent_settings import load_agent_settings
from soc_core.db import connect
from soc_core.settings import get_settings
from source_kaspersky.agent_tools import ToolEnv, run_tool, tool_schemas
from source_kaspersky.schema import utc_now
from source_kaspersky.settings import get_kaspersky_settings


def value(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return text


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Call an agent tool")
    parser.add_argument("tool", nargs="?")
    parser.add_argument("args", nargs="*", help="name=value pairs")
    parser.add_argument("--list", action="store_true", help="show the tools as sent to the model")
    a = parser.parse_args()
    if a.list or not a.tool:
        print(json.dumps(tool_schemas(), indent=2))
        return
    arguments = dict(pair.split("=", 1) for pair in a.args)
    arguments = {k: (v if k in ("device", "value", "event_type", "start", "end", "since") else value(v))
                 for k, v in arguments.items()}
    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        env = ToolEnv(conn, get_kaspersky_settings().instance, ZoneInfo(load_agent_settings(conn).display_timezone),
                      utc_now())
        text, ok = run_tool(env, a.tool, arguments)
    print(text)
    print(f"\n--- {'ok' if ok else 'error'}, {len(text)} characters (about {len(text) // 4} tokens) ---")


if __name__ == "__main__":
    main()
