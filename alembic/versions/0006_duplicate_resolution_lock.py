"""Add duplicate_resolution column to migration_patients to lock duplicate decisions.

Revision ID: 0006_duplicate_resolution_lock
Revises: 0005_cutover_requested_flag
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op

revision = "0006_duplicate_resolution_lock"
down_revision = "0005_cutover_requested_flag"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.migration_patients
            ADD COLUMN IF NOT EXISTS duplicate_resolution text
            CHECK (duplicate_resolution IN ('skip_duplicate', 'keep_separate'));
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.migration_patients
            DROP COLUMN IF EXISTS duplicate_resolution;
        """
    )
