"""Database connections and migrations (PostgreSQL; Neon in the lab)."""

from pathlib import Path

import psycopg

MIGRATIONS = Path(__file__).resolve().parents[2] / "migrations"


def connect(url: str) -> psycopg.Connection:
    """Open a connection. prepare_threshold=None because Neon's pooled URL goes through
    PgBouncer, which does not keep prepared statements between transactions."""
    return psycopg.connect(url, prepare_threshold=None)


def apply_migrations(direct_url: str) -> list[str]:
    """Apply new migrations from migrations/ with yoyo; returns the IDs applied.
    Uses the direct URL (not the pooled one), as Neon advises for schema changes."""
    from yoyo import get_backend, read_migrations

    url = direct_url
    for prefix in ("postgresql://", "postgres://"):
        if url.startswith(prefix):
            url = "postgresql+psycopg://" + url[len(prefix):]  # yoyo's name for psycopg 3
    backend = get_backend(url)
    migrations = read_migrations(str(MIGRATIONS))
    with backend.lock():
        todo = backend.to_apply(migrations)
        backend.apply_migrations(todo)
    return [m.id for m in todo]
