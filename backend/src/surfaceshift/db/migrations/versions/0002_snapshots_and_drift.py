"""Add snapshot metadata columns and drift_events table.

Revision ID: 0002_snapshots_and_drift
Revises: 0001_initial_schema
Create Date: 2026-12-25
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_snapshots_and_drift"
down_revision: str | Sequence[str] | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("snapshots") as batch_op:
        batch_op.add_column(sa.Column("tool_version", sa.String(length=32), nullable=False, server_default="0.1.0"))
        batch_op.add_column(sa.Column("scan_started_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("scan_finished_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("discovery_source_status", sa.String(length=32), nullable=False, server_default="ok"))
        batch_op.add_column(sa.Column("is_complete", sa.Boolean(), nullable=False, server_default=sa.true()))
        batch_op.add_column(sa.Column("config_json", sa.Text(), nullable=False, server_default="{}"))
        batch_op.add_column(sa.Column("errors_json", sa.Text(), nullable=False, server_default="[]"))
        batch_op.add_column(sa.Column("snapshot_payload_json", sa.Text(), nullable=False, server_default="{}"))

    op.create_table(
        "drift_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain_id", sa.Integer(), nullable=False),
        sa.Column("base_snapshot_id", sa.Integer(), nullable=False),
        sa.Column("target_snapshot_id", sa.Integer(), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("observation_state", sa.String(length=32), nullable=False),
        sa.Column("conclusive", sa.Boolean(), nullable=False),
        sa.Column("previous_value_json", sa.Text(), nullable=True),
        sa.Column("current_value_json", sa.Text(), nullable=True),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["base_snapshot_id"], ["snapshots.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["domain_id"], ["domains.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_snapshot_id"], ["snapshots.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_drift_events_base_snapshot_id", "drift_events", ["base_snapshot_id"])
    op.create_index("ix_drift_events_domain_id", "drift_events", ["domain_id"])
    op.create_index("ix_drift_events_event_type", "drift_events", ["event_type"])
    op.create_index("ix_drift_events_hostname", "drift_events", ["hostname"])
    op.create_index("ix_drift_events_target_snapshot_id", "drift_events", ["target_snapshot_id"])


def downgrade() -> None:
    op.drop_table("drift_events")
    with op.batch_alter_table("snapshots") as batch_op:
        batch_op.drop_column("snapshot_payload_json")
        batch_op.drop_column("errors_json")
        batch_op.drop_column("config_json")
        batch_op.drop_column("is_complete")
        batch_op.drop_column("discovery_source_status")
        batch_op.drop_column("scan_finished_at")
        batch_op.drop_column("scan_started_at")
        batch_op.drop_column("tool_version")
