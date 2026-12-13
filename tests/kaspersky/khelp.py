"""Small helpers for the Kaspersky tests."""

from typing import Any

from psycopg.rows import dict_row

from source_kaspersky.agent_context import DEVICE_KEY_SQL, event_select


def device_events(conn, instance: str, device_key: str, after: int = 0, limit: int = 500) -> list[dict[str, Any]]:
    """A device's events (by subject) after our events.id `after`, oldest first: what the agent's context and
    tools render. (The sweep used to pick its batches like this; sweeps were removed on 12/10.)"""
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(f"SELECT {event_select()} FROM events WHERE source = 'kaspersky' AND source_instance = %s "
                    f"AND id > %s AND {DEVICE_KEY_SQL} = %s ORDER BY id LIMIT %s", (instance, after, device_key, limit))
        return cur.fetchall()
