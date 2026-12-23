"""Add explicit cutover_requested flag to migration_jobs so Sign-Off 1 never auto-triggers cutover.

Revision ID: 0005_cutover_requested_flag
Revises: 0004_per_job_staging_key_purge_verification
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op

revision = "0005_cutover_requested_flag"
down_revision = "0004_per_job_staging_key_purge_verification"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.migration_jobs
            ADD COLUMN IF NOT EXISTS cutover_requested boolean DEFAULT false NOT NULL,
            ADD COLUMN IF NOT EXISTS cutover_requested_at timestamp with time zone;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.migration_jobs
            DROP COLUMN IF EXISTS cutover_requested_at,
            DROP COLUMN IF EXISTS cutover_requested;
        """
    )
