"""Local SQLite backup and restore API endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel

from surfaceshift.config import Settings, get_settings
from surfaceshift.db.base import get_engine
from surfaceshift.engine.backup_service import (
    BackupError,
    _sanitize_filename,
    create_backup,
    get_backup_dir,
    list_backups,
    resolve_sqlite_path,
    restore_backup,
    validate_backup_file,
)
from surfaceshift.exceptions import SurfaceShiftError

router = APIRouter(tags=["backups"])


class RestoreRequest(BaseModel):
    confirm: bool = False


def _map_backup_error(exc: BackupError) -> SurfaceShiftError:
    status_code = (
        status.HTTP_404_NOT_FOUND
        if exc.code in ("backup_not_found", "db_missing")
        else status.HTTP_400_BAD_REQUEST
    )
    return SurfaceShiftError(exc.message, code=exc.code, status_code=status_code)


@router.get("/backups")
def get_backups(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    try:
        db_path = resolve_sqlite_path(settings.database_url)
        items = list_backups(db_path)
        return {
            "database_path": str(db_path),
            "backup_directory": str(get_backup_dir(db_path)),
            "backups": items,
        }
    except BackupError as exc:
        raise _map_backup_error(exc) from exc


@router.post("/backups", status_code=status.HTTP_201_CREATED)
def trigger_backup(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    try:
        db_path = resolve_sqlite_path(settings.database_url)
        return create_backup(db_path)
    except BackupError as exc:
        raise _map_backup_error(exc) from exc


@router.post("/backups/{filename}/validate")
def validate_backup(filename: str, settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    try:
        safe_name = _sanitize_filename(filename)
        db_path = resolve_sqlite_path(settings.database_url)
        backup_path = (get_backup_dir(db_path) / safe_name).resolve()
        if backup_path.parent != get_backup_dir(db_path).resolve():
            raise BackupError("invalid_backup_name", "Invalid backup filename.")
        return {"filename": safe_name, **validate_backup_file(backup_path)}
    except BackupError as exc:
        raise _map_backup_error(exc) from exc


@router.post("/backups/{filename}/restore")
def restore_from_backup(
    filename: str,
    payload: RestoreRequest,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    try:
        db_path = resolve_sqlite_path(settings.database_url)
        get_engine().dispose()
        result = restore_backup(db_path, filename, confirm=payload.confirm)
        get_engine().dispose()
        return result
    except BackupError as exc:
        raise _map_backup_error(exc) from exc
