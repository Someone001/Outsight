"""Safe local-only SQLite Online Backup and Restore service.

Uses Python's sqlite3 online backup API (`Connection.backup`) instead of raw file copies
so backups remain consistent even with WAL mode and active connections.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

KNOWN_SCHEMA_REVISIONS: frozenset[str] = frozenset(
    {
        "0001_initial_schema",
        "0002_snapshots_and_drift",
        "0003_http_tls_observations",
        "0004_investigations",
        "0005_background_jobs",
        "0006_monitoring_schedules",
        "0007_finding_lifecycle",
        "0008_notifications",
        "0009_scope_management",
        "0010_audit_events",
    }
)


class BackupError(Exception):
    """Raised when backup validation, creation, or restoration fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def resolve_sqlite_path(database_url: str) -> Path:
    if not database_url.startswith("sqlite:///"):
        raise BackupError("unsupported_db", "Backups are only supported for file-backed SQLite databases.")
    raw = database_url.removeprefix("sqlite:///")
    if not raw or raw == ":memory:":
        raise BackupError("unsupported_db", "In-memory SQLite databases cannot be backed up to disk.")
    return Path(raw).resolve()


def get_backup_dir(db_path: Path) -> Path:
    backup_dir = db_path.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    return backup_dir


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sanitize_filename(filename: str) -> str:
    if not filename or "/" in filename or "\\" in filename or ".." in filename or not filename.endswith(".db"):
        raise BackupError("invalid_backup_name", "Invalid backup filename.")
    return filename


def _read_schema_revision(sqlite_path: Path) -> str | None:
    try:
        conn = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT version_num FROM alembic_version LIMIT 1").fetchone()
            return str(row[0]) if row else None
        finally:
            conn.close()
    except sqlite3.Error:
        return None


def validate_backup_file(backup_path: Path) -> dict[str, Any]:
    """Run SQLite PRAGMA integrity_check and Alembic schema compatibility check."""
    if not backup_path.exists() or backup_path.stat().st_size == 0:
        return {
            "valid": False,
            "integrity_ok": False,
            "schema_compatible": False,
            "schema_revision": None,
            "error": "Backup file is missing or empty.",
        }

    try:
        conn = sqlite3.connect(f"file:{backup_path}?mode=ro", uri=True)
        try:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            integrity_ok = bool(row and str(row[0]).lower() == "ok")
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {
            "valid": False,
            "integrity_ok": False,
            "schema_compatible": False,
            "schema_revision": None,
            "error": f"SQLite integrity check failed: {exc}",
        }

    if not integrity_ok:
        return {
            "valid": False,
            "integrity_ok": False,
            "schema_compatible": False,
            "schema_revision": None,
            "error": "SQLite database reported integrity corruption.",
        }

    revision = _read_schema_revision(backup_path)
    if revision is not None and revision not in KNOWN_SCHEMA_REVISIONS:
        return {
            "valid": False,
            "integrity_ok": True,
            "schema_compatible": False,
            "schema_revision": revision,
            "error": f"Incompatible schema revision '{revision}'.",
        }

    return {
        "valid": True,
        "integrity_ok": True,
        "schema_compatible": True,
        "schema_revision": revision,
        "error": None,
    }


def create_backup(db_path: Path, *, prefix: str = "outsight-backup") -> dict[str, Any]:
    """Create a consistent SQLite backup using the Online Backup API."""
    if not db_path.exists():
        raise BackupError("db_missing", f"Database file not found at '{db_path}'.")

    backup_dir = get_backup_dir(db_path)
    ts = datetime.now(timezone.utc)
    filename = f"{prefix}-{ts.strftime('%Y%m%dT%H%M%SZ')}-{ts.microsecond:06d}.db"
    target_path = backup_dir / filename

    src_conn = sqlite3.connect(str(db_path))
    dst_conn = sqlite3.connect(str(target_path))
    try:
        src_conn.backup(dst_conn)
    except sqlite3.Error as exc:
        dst_conn.close()
        src_conn.close()
        if target_path.exists():
            target_path.unlink(missing_ok=True)
        raise BackupError("backup_failed", f"SQLite online backup failed: {exc}") from exc
    finally:
        dst_conn.close()
        src_conn.close()

    validation = validate_backup_file(target_path)
    meta = {
        "filename": filename,
        "path": str(target_path),
        "created_at": ts.isoformat(),
        "size_bytes": target_path.stat().st_size,
        "sha256": _sha256_file(target_path),
        "schema_revision": validation["schema_revision"],
        "valid": validation["valid"],
        "integrity_ok": validation["integrity_ok"],
        "schema_compatible": validation["schema_compatible"],
        "error": validation["error"],
    }
    meta_path = backup_dir / f"{filename}.meta.json"
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def list_backups(db_path: Path) -> list[dict[str, Any]]:
    backup_dir = get_backup_dir(db_path)
    items: list[dict[str, Any]] = []
    for path in sorted(backup_dir.glob("*.db"), reverse=True):
        meta_path = backup_dir / f"{path.name}.meta.json"
        if meta_path.exists():
            try:
                items.append(json.loads(meta_path.read_text(encoding="utf-8")))
                continue
            except (OSError, json.JSONDecodeError):
                pass
        val = validate_backup_file(path)
        items.append(
            {
                "filename": path.name,
                "path": str(path),
                "created_at": datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat(),
                "size_bytes": path.stat().st_size,
                "sha256": _sha256_file(path),
                "schema_revision": val["schema_revision"],
                "valid": val["valid"],
                "integrity_ok": val["integrity_ok"],
                "schema_compatible": val["schema_compatible"],
                "error": val["error"],
            }
        )
    return items


def restore_backup(db_path: Path, backup_filename: str, *, confirm: bool) -> dict[str, Any]:
    """Validate target backup, create a pre-restore safety backup, and restore atomically."""
    if not confirm:
        raise BackupError("confirmation_required", "Explicit confirmation (confirm=true) is required to restore.")

    safe_name = _sanitize_filename(backup_filename)
    backup_dir = get_backup_dir(db_path)
    source_path = (backup_dir / safe_name).resolve()
    if source_path.parent != backup_dir.resolve() or not source_path.exists():
        raise BackupError("backup_not_found", f"Backup '{safe_name}' not found.")

    validation = validate_backup_file(source_path)
    if not validation["valid"]:
        raise BackupError(
            "invalid_backup",
            validation["error"] or "Backup failed integrity or schema compatibility checks.",
        )

    # Always create a safety backup of the current live database before overwriting
    safety_backup = create_backup(db_path, prefix="pre-restore")

    src_conn = sqlite3.connect(str(source_path))
    dst_conn = sqlite3.connect(str(db_path))
    try:
        src_conn.backup(dst_conn)
    except sqlite3.Error as exc:
        dst_conn.close()
        src_conn.close()
        # Attempt automatic rollback from safety backup
        rb_src = sqlite3.connect(safety_backup["path"])
        rb_dst = sqlite3.connect(str(db_path))
        try:
            rb_src.backup(rb_dst)
        finally:
            rb_dst.close()
            rb_src.close()
        raise BackupError("restore_failed", f"Restore failed and rolled back from safety backup: {exc}") from exc
    finally:
        dst_conn.close()
        src_conn.close()

    return {
        "restored": True,
        "restored_from": safe_name,
        "safety_backup": safety_backup["filename"],
        "schema_revision": validation["schema_revision"],
        "restored_at": datetime.now(timezone.utc).isoformat(),
    }
