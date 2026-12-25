"""Tests for SQLite Online Backup, integrity validation, schema checks, and safe restore."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from surfaceshift.engine.backup_service import (
    BackupError,
    create_backup,
    get_backup_dir,
    list_backups,
    restore_backup,
    validate_backup_file,
)


def _create_sample_db(db_path: Path, revision: str = "0008_notifications", note: str = "v1") -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS alembic_version (version_num VARCHAR(32) NOT NULL)")
        conn.execute("DELETE FROM alembic_version")
        conn.execute("INSERT INTO alembic_version (version_num) VALUES (?)", (revision,))
        conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, label TEXT NOT NULL)")
        conn.execute("DELETE FROM items")
        conn.execute("INSERT INTO items (id, label) VALUES (1, ?)", (note,))
        conn.commit()
    finally:
        conn.close()


def test_backup_validate_and_restore_with_safety_backup(tmp_path: Path) -> None:
    db_path = tmp_path / "live.db"
    _create_sample_db(db_path, revision="0008_notifications", note="before-change")

    meta = create_backup(db_path)
    assert meta["valid"] is True
    assert meta["schema_revision"] == "0008_notifications"
    assert meta["size_bytes"] > 0
    assert len(meta["sha256"]) == 64

    # Modify live DB
    _create_sample_db(db_path, revision="0008_notifications", note="after-change")

    # Restore without explicit confirmation must fail
    with pytest.raises(BackupError) as exc_info:
        restore_backup(db_path, meta["filename"], confirm=False)
    assert exc_info.value.code == "confirmation_required"

    # Restore with confirmation creates pre-restore safety backup & restores state
    res = restore_backup(db_path, meta["filename"], confirm=True)
    assert res["restored"] is True
    assert res["safety_backup"].startswith("pre-restore-")

    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute("SELECT label FROM items WHERE id = 1").fetchone()
        assert row == ("before-change",)
    finally:
        conn.close()

    backups = list_backups(db_path)
    assert len(backups) == 2


def test_corrupt_backup_and_incompatible_schema_rejected(tmp_path: Path) -> None:
    db_path = tmp_path / "live.db"
    _create_sample_db(db_path)
    backup_dir = get_backup_dir(db_path)

    corrupt = backup_dir / "corrupt.db"
    corrupt.write_bytes(b"not a valid sqlite database file" * 10)
    val = validate_backup_file(corrupt)
    assert val["valid"] is False
    assert val["integrity_ok"] is False

    with pytest.raises(BackupError) as exc_corrupt:
        restore_backup(db_path, "corrupt.db", confirm=True)
    assert exc_corrupt.value.code == "invalid_backup"

    future = backup_dir / "future-schema.db"
    _create_sample_db(future, revision="9999_future_incompatible")
    val_future = validate_backup_file(future)
    assert val_future["valid"] is False
    assert val_future["schema_compatible"] is False

    with pytest.raises(BackupError) as exc_future:
        restore_backup(db_path, "future-schema.db", confirm=True)
    assert exc_future.value.code == "invalid_backup"


def test_path_traversal_rejected(tmp_path: Path) -> None:
    db_path = tmp_path / "live.db"
    _create_sample_db(db_path)

    with pytest.raises(BackupError) as exc_info:
        restore_backup(db_path, "../live.db", confirm=True)
    assert exc_info.value.code == "invalid_backup_name"
