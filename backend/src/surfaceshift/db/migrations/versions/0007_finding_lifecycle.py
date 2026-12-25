"""Extend findings table and add finding_events table.

Revision ID: 0007_finding_lifecycle
Revises: 0006_monitoring_schedules
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_finding_lifecycle"
down_revision: str | Sequence[str] | None = "0006_monitoring_schedules"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(sa.Column("confidence", sa.String(length=16), nullable=False, server_default="high"))
        batch_op.add_column(sa.Column("observation_state", sa.String(length=32), nullable=False, server_default="observed"))
        batch_op.add_column(sa.Column("potential_impact", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("remediation", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("resolution_note", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        "finding_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("finding_id", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("previous_status", sa.String(length=32), nullable=True),
        sa.Column("new_status", sa.String(length=32), nullable=True),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_finding_events_finding_id", "finding_events", ["finding_id"])


def downgrade() -> None:
    op.drop_table("finding_events")
    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_column("resolved_at")
        batch_op.drop_column("resolution_note")
        batch_op.drop_column("remediation")
        batch_op.drop_column("potential_impact")
        batch_op.drop_column("observation_state")
        batch_op.drop_column("confidence")
