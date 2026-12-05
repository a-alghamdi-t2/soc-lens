"""Settings page values stored in the database (table `settings`), with every change recorded in
`settings_changes` (who, when, old and new value). Connections stay in .env (soc_core.settings)."""

from typing import Any

import psycopg
from psycopg.types.json import Jsonb


def get_setting(conn: psycopg.Connection, key: str) -> Any | None:
    row = conn.execute("SELECT value FROM settings WHERE key = %s", (key,)).fetchone()
    return row[0] if row else None


def set_setting(conn: psycopg.Connection, key: str, value: Any, changed_by: str) -> None:
    """Save a value and record the change, in one transaction."""
    with conn.transaction():
        old = get_setting(conn, key)
        conn.execute(
            "INSERT INTO settings (key, value, updated_at, updated_by) VALUES (%s, %s, now(), %s) "
            "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by",
            (key, Jsonb(value), changed_by),
        )
        conn.execute(
            "INSERT INTO settings_changes (key, old_value, new_value, changed_by) VALUES (%s, %s, %s, %s)",
            (key, Jsonb(old) if old is not None else None, Jsonb(value), changed_by),
        )
