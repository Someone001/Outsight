"""Add scope_rules, scope_events, and domains.permitted_assessments_json.

Revision ID: 0009_scope_management
Revises: 0008_notifications
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_scope_management"
down_revision: str | Sequence[str] | None = "0008_notifications"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("domains") as batch_op:
        batch_op.add_column(
            sa.Column(
                "permitted_assessments_json",
                sa.Text(),
                nullable=False,
                server_default='["http","https","tls"]',
            )
        )

    op.create_table(
        "scope_rules",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain_id", sa.Integer(), nullable=False),
        sa.Column("rule_type", sa.String(length=32), nullable=False),
        sa.Column("pattern", sa.String(length=255), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=120), nullable=False, server_default="local-user"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["domain_id"], ["domains.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scope_rules_domain_id", "scope_rules", ["domain_id"])

    op.create_table(
        "scope_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("domain_id", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("actor", sa.String(length=120), nullable=False, server_default="local-user"),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["domain_id"], ["domains.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scope_events_domain_id", "scope_events", ["domain_id"])


def downgrade() -> None:
    op.drop_table("scope_events")
    op.drop_table("scope_rules")
    with op.batch_alter_table("domains") as batch_op:
        batch_op.drop_column("permitted_assessments_json")
