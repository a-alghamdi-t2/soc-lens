"""Create or update the soc-lens tables in the database from .env (DATABASE_URL).

Run from the soc-lens folder:
  python scripts\\migrate.py
"""

from soc_core.console import utf8_output
from soc_core.db import apply_migrations
from soc_core.settings import get_settings


def main():
    utf8_output()
    applied = apply_migrations(get_settings().database_url.get_secret_value())
    print("Applied: " + ", ".join(applied) if applied else "Nothing to apply: the database is up to date.")


if __name__ == "__main__":
    main()
