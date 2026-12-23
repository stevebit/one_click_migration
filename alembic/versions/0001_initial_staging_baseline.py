"""Initial staging schema baseline (idempotent).

Revision ID: 0001_initial_staging_baseline
Revises:
Create Date: 2026-12-22
"""

from __future__ import annotations

from pathlib import Path

from alembic import op

revision = "0001_initial_staging_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    schema_path = (
        Path(__file__).resolve().parents[2]
        / "app"
        / "db"
        / "schema"
        / "staging"
        / "001_staging_schema.sql"
    )
    op.execute(schema_path.read_text(encoding="utf-8"))


def downgrade() -> None:
    # Intentionally non-destructive: audit_logs and staging history cannot be dropped via downgrade.
    pass
