"""The Database page: browse tables and run read-only SQL (batch 1).

Every query gets its own short connection, so nothing it does can stay behind in the web pool:
- the transaction is READ ONLY (PostgreSQL refuses INSERT, UPDATE, DELETE, CREATE, DROP, ...);
- only one statement that returns rows (SELECT / WITH / VALUES / TABLE). It is sent as a prepared
  statement inside `SELECT * FROM (...) LIMIT`, so a second statement after ";" cannot run;
- statement_timeout stops it after QUERY_SECONDS, and at most MAX_ROWS rows come back;
- the transaction is always rolled back, then the connection is closed.
Queries typed in the SQL box are written to the Change log (key "database:query").
"""

import re
import time
from datetime import date, datetime, time as dtime, timedelta
from decimal import Decimal
from typing import Any
from uuid import UUID

import psycopg
from psycopg import sql

from .users import UserError, log_change

QUERY_SECONDS = 10
MAX_ROWS = 500
PREVIEW_ROWS = 50
MAX_SQL = 20_000
MAX_CELL = 5_000  # characters of one value sent to the browser

_STARTS = ("select", "with", "values", "table")
_COMMENTS = re.compile(r"(--[^\n]*)|(/\*.*?\*/)", re.S)


def _first_word(text: str) -> str:
    bare = _COMMENTS.sub(" ", text).strip().lstrip("(").strip()
    return bare.split(None, 1)[0].lower() if bare else ""


def _cell(v: Any) -> Any:
    """A value the browser can show (JSON)."""
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, (datetime, date, dtime)):
        return v.isoformat()
    if isinstance(v, (Decimal, UUID, timedelta)):
        return str(v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        return "\\x" + b[:MAX_CELL // 2].hex() + ("…" if len(b) > MAX_CELL // 2 else "")
    if isinstance(v, (list, tuple)):
        return [_cell(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _cell(x) for k, x in v.items()}
    text = str(v)
    return text if len(text) <= MAX_CELL else text[:MAX_CELL] + "…"


def _read_only(db_url: str, query: sql.Composable | str, limit: int) -> dict[str, Any]:
    started = time.monotonic()
    conn = psycopg.connect(db_url, autocommit=False)
    try:
        conn.read_only = True  # the next BEGIN is BEGIN READ ONLY
        with conn.cursor() as cur:
            cur.execute(f"SET LOCAL statement_timeout = {QUERY_SECONDS * 1000}")
            cur.execute("SELECT 1")  # after a first query the transaction can no longer become read-write
            cur.execute(query, prepare=True)
            columns = [d.name for d in cur.description] if cur.description else []
            rows = cur.fetchmany(limit + 1)
    except psycopg.errors.QueryCanceled:
        raise UserError(f"The query took longer than {QUERY_SECONDS} seconds and was stopped.") from None
    except psycopg.Error as exc:
        text = (exc.diag.message_primary or str(exc)).strip()
        if "multiple commands" in text or 'at or near ";"' in text:
            text = "Run one statement at a time (no \";\" between statements)."
        raise UserError(text) from None
    finally:
        try:
            conn.rollback()
        finally:
            conn.close()
    return {"columns": columns, "rows": [[_cell(v) for v in r] for r in rows[:limit]],
            "truncated": len(rows) > limit, "ms": round((time.monotonic() - started) * 1000)}


def run_query(conn: psycopg.Connection, db_url: str, text: str, by: str) -> dict[str, Any]:
    """Run one read-only statement from the SQL box and log it (also when it fails)."""
    text = (text or "").strip().rstrip(";").strip()
    if not text:
        raise UserError("Type a query first.")
    if len(text) > MAX_SQL:
        raise UserError(f"The query is too long (over {MAX_SQL:,} characters).")
    if _first_word(text) not in _STARTS:
        raise UserError("Only queries that return rows can run here: SELECT, WITH, VALUES or TABLE.")
    wrapped = f"SELECT * FROM (\n{text}\n) AS soc_lens_query LIMIT {MAX_ROWS + 1}"
    try:
        result = _read_only(db_url, wrapped, MAX_ROWS)
    except UserError as exc:
        log_change(conn, "database:query", None, {"sql": text, "error": str(exc)[:300]}, by)
        raise
    log_change(conn, "database:query", None, {"sql": text, "rows": len(result["rows"])}, by)
    return result


def tables(conn: psycopg.Connection) -> list[dict[str, Any]]:
    """The tables in the public schema, with an approximate row count (PostgreSQL's statistics)."""
    rows = conn.execute(
        "SELECT c.relname, GREATEST(COALESCE(s.n_live_tup, 0), 0) "
        "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid "
        "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') ORDER BY c.relname").fetchall()
    return [{"name": r[0], "rows": r[1]} for r in rows]


def table(conn: psycopg.Connection, db_url: str, name: str) -> dict[str, Any]:
    """One table: its columns, and its newest PREVIEW_ROWS rows (ordered by the first column)."""
    if name not in {t["name"] for t in tables(conn)}:
        raise UserError("No such table.")
    columns = conn.execute(
        "SELECT column_name, data_type, is_nullable = 'YES', column_default FROM information_schema.columns "
        "WHERE table_schema = 'public' AND table_name = %s ORDER BY ordinal_position", (name,)).fetchall()
    preview = _read_only(db_url, sql.SQL("SELECT * FROM {} ORDER BY 1 DESC LIMIT {}").format(
        sql.Identifier(name), sql.Literal(PREVIEW_ROWS)), PREVIEW_ROWS)
    return {"name": name,
            "columns": [{"name": c[0], "type": c[1], "nullable": c[2], "default": c[3]} for c in columns],
            "preview": preview,
            "sql": f'SELECT * FROM {name} ORDER BY 1 DESC LIMIT {PREVIEW_ROWS}'}
