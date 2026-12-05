"""Web app users from the command line (run where .env is, e.g. on KSC-SRV):

  python scripts\\web_users.py list                 who can sign in
  python scripts\\web_users.py reset-link EMAIL     print a one-time password-reset link (2 hours)

Use reset-link when the admin forgot the password: it does not need email to work.
"""

import argparse
import sys

from soc_core.console import utf8_output
from soc_core.db import connect
from soc_core.settings import get_settings
from soc_web import users as U
from soc_web.settings import get_web_settings


def main() -> int:
    utf8_output()
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    reset = sub.add_parser("reset-link")
    reset.add_argument("email")
    args = parser.parse_args()

    with connect(get_settings().database_url_pooled.get_secret_value()) as conn:
        conn.autocommit = True
        if args.command == "list":
            for u in U.list_users(conn):
                state = "admin" if u.is_admin else "user"
                if u.disabled:
                    state += ", turned off"
                print(f"{u.id:>4}  {u.email:<40} {state:<20} pages: {', '.join(u.pages)}")
            return 0
        try:
            link, secret = U.create_link(conn, "reset", args.email, "command line")
        except U.UserError as exc:
            print(exc)
            return 1
        url = f"{get_web_settings().web_public_url.rstrip('/')}/invite/{secret}"
        print(f"Open this link within {U.LINK_HOURS['reset']} hours to set a new password for {link.email}:\n{url}")
        return 0


if __name__ == "__main__":
    sys.exit(main())
