"""Local-first notification engine with extensible provider interfaces.

Guarantees:
- Idempotency via `event_key` (prevents duplicate alerts for repeated unchanged issues)
- Never exposes verification tokens in notification content
- Optional Email/Webhook providers remain disabled unless explicitly configured
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from surfaceshift.db.models import AlertPreference, Notification

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

ALERT_EVENT_TYPES: tuple[str, ...] = (
    "new_asset",
    "asset_removed",
    "dns_changed",
    "tls_expiring",
    "tls_expired",
    "high_finding",
    "scheduled_scan_failed",
    "ownership_revoked",
)

_TOKEN_RE = re.compile(r"surfaceshift-verification=[A-Za-z0-9_-]+")


def _redact_sensitive(text: str) -> str:
    return _TOKEN_RE.sub("surfaceshift-verification=[REDACTED]", text)


class NotificationProvider(Protocol):
    """Extensible interface for optional Email, Webhook, or in-app providers."""

    def deliver(self, notification: Notification) -> bool: ...


class EmailNotificationProvider:
    """Optional SMTP provider interface (disabled unless explicitly configured)."""

    def deliver(self, notification: Notification) -> bool:  # pragma: no cover - optional integration
        _ = notification
        return False


class WebhookNotificationProvider:
    """Optional webhook provider interface (disabled unless explicitly configured)."""

    def deliver(self, notification: Notification) -> bool:  # pragma: no cover - optional integration
        _ = notification
        return False


def emit_notification(
    db: Session,
    *,
    event_key: str,
    event_type: str,
    severity: str,
    title: str,
    message: str,
    domain_id: int | None = None,
    target_link: str | None = None,
    commit: bool = False,
) -> Notification | None:
    """Persist an idempotent in-app notification if preferences allow."""
    pref = db.execute(
        select(AlertPreference).where(AlertPreference.event_type == event_type)
    ).scalar_one_or_none()
    if pref is not None:
        if not pref.enabled:
            return None
        if SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK.get(pref.min_severity, 0):
            return None

    existing = db.execute(
        select(Notification).where(Notification.event_key == event_key)
    ).scalar_one_or_none()
    if existing is not None:
        return None

    notif = Notification(
        domain_id=domain_id,
        event_key=event_key,
        event_type=event_type,
        severity=severity,
        title=_redact_sensitive(title)[:255],
        message=_redact_sensitive(message),
        target_link=target_link,
        is_read=False,
        created_at=datetime.now(timezone.utc),
    )
    db.add(notif)
    if commit:
        db.commit()
        db.refresh(notif)
    return notif
