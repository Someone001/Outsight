"""Configuration and database schema tests (Phase 0)."""

from __future__ import annotations

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from surfaceshift.config import Settings


def test_rejects_wildcard_cors_origin() -> None:
    settings = Settings(cors_origins="*")
    with pytest.raises(ValueError, match="Wildcard CORS"):
        _ = settings.cors_origins_list


def test_rejects_non_local_cors_origin() -> None:
    settings = Settings(cors_origins="https://example.com")
    with pytest.raises(ValueError, match="Non-local CORS"):
        _ = settings.cors_origins_list


def test_rejects_non_sqlite_database_url() -> None:
    with pytest.raises(ValueError, match="Only local SQLite"):
        Settings(database_url="postgresql://user:pass@localhost/db")


def test_alembic_initial_migration_creates_expected_tables(tmp_path: Path) -> None:
    db_path = tmp_path / "migrated.db"
    backend_dir = Path(__file__).resolve().parents[1]
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "src" / "surfaceshift" / "db" / "migrations"))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path}")

    command.upgrade(alembic_cfg, "head")

    engine = create_engine(f"sqlite:///{db_path}")
    tables = set(inspect(engine).get_table_names())
    engine.dispose()

    expected = {
        "projects",
        "domains",
        "ownership_verifications",
        "assets",
        "dns_records",
        "scan_runs",
        "snapshots",
        "findings",
        "evidence",
        "asset_relationships",
    }
    assert expected.issubset(tables)
