"""The Database page: browse tables and run read-only SQL (batch 1).

Every query gets its own short connection, so nothing it does can stay behind in the web pool:
- the transaction is READ ONLY (PostgreSQL refuses INSERT, UPDATE, DELETE, CREATE, DROP, ...);
- only one statement that returns rows (SELECT / WITH / VALUES / TABLE). It is sent as a prepared
  statement inside `SELECT * FROM (...) LIMIT`, so a second statement after ";" cannot run;
- statement_timeout stops it after QUERY_SECONDS; results come PAGE_SIZE rows at a time (12/10), and a CSV
  download takes up to EXPORT_ROWS;
- the transaction is always rolled back, then the connection is closed.
Queries typed in the SQL box are written to the Change log (key "database:query"), once: not for every page.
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
COUNT_SECONDS = 3  # counting all rows is a nicety: if it is slow, the page shows "more" instead of a total
PAGE_SIZE = 50
EXPORT_ROWS = 10_000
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


def _read_only(db_url: str, query: sql.Composable | str, limit: int, offset: int = 0,
               count: bool = True) -> dict[str, Any]:
    """Run `query` (one statement returning rows) read-only and return one page of it, with the total if it is quick."""
    paged = sql.SQL("SELECT * FROM (\n{}\n) AS soc_lens_query LIMIT {} OFFSET {}").format(
        sql.SQL(query) if isinstance(query, str) else query, sql.Literal(limit + 1), sql.Literal(offset))
    counted = sql.SQL("SELECT count(*) FROM (\n{}\n) AS soc_lens_query").format(
        sql.SQL(query) if isinstance(query, str) else query)
    started = time.monotonic()
    total = None
    conn = psycopg.connect(db_url, autocommit=False)
    try:
        conn.read_only = True  # the next BEGIN is BEGIN READ ONLY
        with conn.cursor() as cur:
            cur.execute(f"SET LOCAL statement_timeout = {QUERY_SECONDS * 1000}")
            cur.execute("SELECT 1")  # after a first query the transaction can no longer become read-write
            cur.execute(paged, prepare=True)
            columns = [d.name for d in cur.description] if cur.description else []
            rows = cur.fetchall()
            if count:
                try:
                    with conn.transaction():  # a savepoint: a slow count must not spoil the rows already read
                        cur.execute(f"SET LOCAL statement_timeout = {COUNT_SECONDS * 1000}")
                        cur.execute(counted, prepare=True)
                        total = cur.fetchone()[0]
                except psycopg.Error:
                    total = None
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
            "more": len(rows) > limit, "total": total, "offset": offset,
            "ms": round((time.monotonic() - started) * 1000)}


def _clean(text: str) -> str:
    text = (text or "").strip().rstrip(";").strip()
    if not text:
        raise UserError("Type a query first.")
    if len(text) > MAX_SQL:
        raise UserError(f"The query is too long (over {MAX_SQL:,} characters).")
    if _first_word(text) not in _STARTS:
        raise UserError("Only queries that return rows can run here: SELECT, WITH, VALUES or TABLE.")
    return text


def run_query(conn: psycopg.Connection, db_url: str, text: str, by: str, page: int = 1,
              export: bool = False) -> dict[str, Any]:
    """One page (50 rows) of a read-only statement from the SQL box, or up to EXPORT_ROWS for a CSV download.
    The first page is logged (also when it fails); later pages and downloads are not."""
    text = _clean(text)
    log = page <= 1 and not export
    try:
        if export:
            result = _read_only(db_url, text, EXPORT_ROWS, count=False)
        else:
            result = _read_only(db_url, text, PAGE_SIZE, (max(1, page) - 1) * PAGE_SIZE)
    except UserError as exc:
        if log:
            log_change(conn, "database:query", None, {"sql": text, "error": str(exc)[:300]}, by)
        raise
    if log:
        log_change(conn, "database:query", None,
                   {"sql": text, "rows": result["total"] if result["total"] is not None else len(result["rows"])}, by)
    return result


def tables(conn: psycopg.Connection) -> list[dict[str, Any]]:
    """The tables in the public schema, with an approximate row count (PostgreSQL's statistics)."""
    rows = conn.execute(
        "SELECT c.relname, GREATEST(COALESCE(s.n_live_tup, 0), 0) "
        "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid "
        "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') ORDER BY c.relname").fetchall()
    return [{"name": r[0], "rows": r[1]} for r in rows]


def table(conn: psycopg.Connection, db_url: str, name: str, page: int = 1) -> dict[str, Any]:
    """One table: its columns, and one page of its rows, newest first (ordered by the first column)."""
    if name not in {t["name"] for t in tables(conn)}:
        raise UserError("No such table.")
    columns = conn.execute(
        "SELECT column_name, data_type, is_nullable = 'YES', column_default FROM information_schema.columns "
        "WHERE table_schema = 'public' AND table_name = %s ORDER BY ordinal_position", (name,)).fetchall()
    rows = _read_only(db_url, sql.SQL("SELECT * FROM {} ORDER BY 1 DESC").format(sql.Identifier(name)),
                      PAGE_SIZE, (max(1, page) - 1) * PAGE_SIZE)
    return {"name": name,
            "columns": [{"name": c[0], "type": c[1], "nullable": c[2], "default": c[3]} for c in columns],
            "preview": rows,
            "sql": f"SELECT * FROM {name} ORDER BY 1 DESC"}
