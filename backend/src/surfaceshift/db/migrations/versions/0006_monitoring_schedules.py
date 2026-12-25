"""Add monitoring_schedules table.

Revision ID: 0006_monitoring_schedules
Revises: 0005_background_jobs
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_monitoring_schedules"
down_revision: str | Sequence[str] | None = "0005_background_jobs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "monitoring_schedules",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain_id", sa.Integer(), nullable=False),
        sa.Column("schedule_type", sa.String(length=64), nullable=False),
        sa.Column("cadence", sa.String(length=32), nullable=False),
        sa.Column("interval_minutes", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_job_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["domain_id"], ["domains.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_monitoring_schedules_domain_id", "monitoring_schedules", ["domain_id"])
    op.create_index("ix_monitoring_schedules_enabled", "monitoring_schedules", ["enabled"])
    op.create_index("ix_monitoring_schedules_next_run_at", "monitoring_schedules", ["next_run_at"])
    op.create_index("ix_monitoring_schedules_schedule_type", "monitoring_schedules", ["schedule_type"])


def downgrade() -> None:
    op.drop_table("monitoring_schedules")
