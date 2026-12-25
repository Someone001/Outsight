"""Pytest fixtures for SurfaceShift backend tests."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from surfaceshift.api.app import create_app
from surfaceshift.config import Settings
from surfaceshift.db import models  # noqa: F401
from surfaceshift.db.base import Base, get_db


def _make_sqlite_engine(db_path: Path):
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_conn, _record):
        cursor = dbapi_conn.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()

    return engine


@pytest.fixture()
def temp_db_path(tmp_path: Path) -> Path:
    return tmp_path / "test_surfaceshift.db"


@pytest.fixture()
def test_client(temp_db_path: Path) -> Generator[TestClient, None, None]:
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{temp_db_path}",
        cors_origins="http://localhost:5173,http://127.0.0.1:5173",
        log_level="WARNING",
    )
    engine = _make_sqlite_engine(temp_db_path)
    Base.metadata.create_all(engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app(settings)

    def _override_get_db() -> Generator[Session, None, None]:
        session = TestingSession()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = _override_get_db

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()
    engine.dispose()
