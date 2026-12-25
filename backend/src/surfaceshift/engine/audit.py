"""Append-only immutable audit logger with recursive sensitive-data redaction."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from surfaceshift.db.models import AuditEvent

_SENSITIVE_KEY_PARTS = (
    "token",
    "secret",
    "password",
    "authorization",
    "cookie",
    "api_key",
    "apikey",
    "credential",
    "challenge",
)
_TOKEN_RE = re.compile(r"surfaceshift-verification=[A-Za-z0-9_-]+")


def redact_value(value: Any) -> Any:
    """Recursively scrub secrets, tokens, passwords, and sensitive header values."""
    if isinstance(value, str):
        return _TOKEN_RE.sub("surfaceshift-verification=[REDACTED]", value)
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if any(part in key_lower for part in _SENSITIVE_KEY_PARTS):
                cleaned[str(k)] = "[REDACTED]"
            else:
                cleaned[str(k)] = redact_value(v)
        return cleaned
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    return value


def record_audit_event(
    db: Session,
    *,
    event_type: str,
    summary: str,
    actor: str = "local-user",
    object_type: str | None = None,
    object_id: str | int | None = None,
    result: str = "success",
    metadata: dict[str, Any] | None = None,
    commit: bool = False,
) -> AuditEvent:
    """Append an immutable, redacted audit event."""
    safe_meta = redact_value(metadata or {})
    event = AuditEvent(
        event_type=event_type,
        actor=actor,
        object_type=object_type,
        object_id=str(object_id) if object_id is not None else None,
        result=result,
        summary=redact_value(summary),
        metadata_json=json.dumps(safe_meta, default=str),
        created_at=datetime.now(timezone.utc),
    )
    db.add(event)
    if commit:
        db.commit()
        db.refresh(event)
    return event
