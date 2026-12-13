"""Shared test database for collector and grouping tests.

Needs a throwaway database: set TEST_DATABASE_URL (all soc-lens tables are dropped and re-created).
Tests using `conn` are skipped when it is not set. Never point it at Neon's main branch.
"""

import os

import pytest

from soc_core.db import apply_migrations, connect

URL = os.environ.get("TEST_DATABASE_URL")


@pytest.fixture()
def conn():
    if not URL:
        pytest.skip("TEST_DATABASE_URL not set")
    with connect(URL) as c:
        c.autocommit = True
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    apply_migrations(URL)
    with connect(URL) as c:
        c.autocommit = True
        yield c
