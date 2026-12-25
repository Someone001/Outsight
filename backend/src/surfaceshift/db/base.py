"""Database base, SQLite engine, and session management."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool

from surfaceshift.config import Settings, get_settings


class Base(DeclarativeBase):
    """Declarative base for all SurfaceShift ORM models."""


def _enable_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
    finally:
        cursor.close()


def create_db_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine configured for local SQLite."""
    kwargs: dict[str, Any] = {
        "connect_args": {"check_same_thread": False},
        "future": True,
    }
    if database_url in ("sqlite://", "sqlite:///:memory:"):
        kwargs["poolclass"] = StaticPool

    engine = create_engine(database_url, **kwargs)
    event.listen(engine, "connect", _enable_sqlite_pragmas)
    return engine


_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


def init_db_runtime(settings: Settings | None = None) -> tuple[Engine, sessionmaker[Session]]:
    """Initialise global engine and session factory for the configured SQLite DB."""
    global _engine, _session_factory
    cfg = settings or get_settings()
    cfg.ensure_sqlite_parent_dir()
    _engine = create_db_engine(cfg.database_url)
    _session_factory = sessionmaker(bind=_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    return _engine, _session_factory


def get_engine() -> Engine:
    global _engine
    if _engine is None:
        init_db_runtime()
    assert _engine is not None
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    global _session_factory
    if _session_factory is None:
        init_db_runtime()
    assert _session_factory is not None
    return _session_factory


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()
