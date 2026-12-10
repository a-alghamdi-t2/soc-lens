"""API for the Database page (batch 1): tables, one table, and read-only SQL."""

import psycopg
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from . import database
from .app import db, need_page
from .users import User

router = APIRouter(prefix="/api/database")


class QueryBody(BaseModel):
    sql: str
    page: int = 1
    export: bool = False  # True: up to database.EXPORT_ROWS rows for a CSV download


@router.get("/tables")
def get_tables(_: User = Depends(need_page("database")), conn: psycopg.Connection = Depends(db)):
    return {"items": database.tables(conn), "page_size": database.PAGE_SIZE, "export_rows": database.EXPORT_ROWS,
            "seconds": database.QUERY_SECONDS}


@router.get("/tables/{name}")
def get_table(name: str, request: Request, page: int = 1, _: User = Depends(need_page("database")),
              conn: psycopg.Connection = Depends(db)):
    return database.table(conn, request.app.state.database_url, name, page)


@router.post("/query")
def post_query(body: QueryBody, request: Request, user: User = Depends(need_page("database")),
               conn: psycopg.Connection = Depends(db)):
    return database.run_query(conn, request.app.state.database_url, body.sql, user.email, body.page, body.export)
