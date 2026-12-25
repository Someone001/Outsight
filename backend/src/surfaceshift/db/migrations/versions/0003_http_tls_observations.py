"""Add http_observations and tls_observations tables.

Revision ID: 0003_http_tls_observations
Revises: 0002_snapshots_and_drift
Create Date: 2026-12-25
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_http_tls_observations"
down_revision: str | Sequence[str] | None = "0002_snapshots_and_drift"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "http_observations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Integer(), nullable=False),
        sa.Column("scheme", sa.String(length=8), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("target_ip", sa.String(length=64), nullable=True),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("final_url", sa.Text(), nullable=True),
        sa.Column("response_time_ms", sa.Integer(), nullable=True),
        sa.Column("redirect_chain_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("headers_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("security_headers_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["snapshot_id"], ["snapshots.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_http_observations_asset_id", "http_observations", ["asset_id"])
    op.create_index("ix_http_observations_snapshot_id", "http_observations", ["snapshot_id"])

    op.create_table(
        "tls_observations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Integer(), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("target_ip", sa.String(length=64), nullable=True),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("validation_passed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("hostname_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("tls_version", sa.String(length=32), nullable=True),
        sa.Column("subject", sa.Text(), nullable=True),
        sa.Column("issuer", sa.Text(), nullable=True),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=True),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("remaining_days", sa.Integer(), nullable=True),
        sa.Column("san_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("sha256_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("is_self_signed", sa.Boolean(), nullable=True),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["snapshot_id"], ["snapshots.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_tls_observations_asset_id", "tls_observations", ["asset_id"])
    op.create_index("ix_tls_observations_snapshot_id", "tls_observations", ["snapshot_id"])


def downgrade() -> None:
    op.drop_table("tls_observations")
    op.drop_table("http_observations")
