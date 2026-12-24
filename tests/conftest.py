"""Shared fixtures for LogWatch tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from logwatch.database import Database


@pytest.fixture
def db(tmp_path: Path) -> Database:
    """Provide an initialized temporary SQLite database."""
    database = Database(tmp_path / "test_logwatch.db")
    database.init_schema()
    yield database
    database.close()
