"""Show or change the investigation agent's settings (until the settings page exists).

Run from the soc-lens folder:
  python scripts\\settings.py --show
  python scripts\\settings.py --set batch_size 50
  python scripts\\settings.py --add ignored_login_accounts "KSC-SRV\\Administrator"
  python scripts\\settings.py --remove ignored_login_accounts "KSC-SRV\\Administrator"
Every change is recorded in settings_changes.
"""

import argparse
import getpass
import json

from soc_core.console import utf8_output
from soc_core.agent_settings import load_agent_settings, save_agent_settings
from soc_core.db import connect
from soc_core.settings import get_settings


def parse(value: str):
    try:
        return json.loads(value)
    except ValueError:
        return value


def main():
    utf8_output()
    parser = argparse.ArgumentParser(description="Agent settings")
    parser.add_argument("--show", action="store_true")
    parser.add_argument("--set", nargs=2, metavar=("NAME", "VALUE"))
    parser.add_argument("--add", nargs=2, metavar=("LIST", "VALUE"))
    parser.add_argument("--remove", nargs=2, metavar=("LIST", "VALUE"))
    args = parser.parse_args()
    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        s = load_agent_settings(conn).model_dump()
        changed = False
        if args.set:
            s[args.set[0]] = parse(args.set[1])
            changed = True
        if args.add and args.add[1] not in s[args.add[0]]:
            s[args.add[0]].append(args.add[1])
            changed = True
        if args.remove and args.remove[1] in s[args.remove[0]]:
            s[args.remove[0]].remove(args.remove[1])
            changed = True
        if changed:
            from soc_core.agent_settings import AgentSettings

            save_agent_settings(conn, AgentSettings.model_validate(s), changed_by=getpass.getuser())
            s = load_agent_settings(conn).model_dump()
        print(json.dumps(s, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
