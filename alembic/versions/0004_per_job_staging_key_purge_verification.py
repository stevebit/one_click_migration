"""Add key purge verification tracking columns to migration_destruction_records.

Revision ID: 0004_per_job_staging_key_purge_verification
Revises: 0003_staging_key_separation
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op

revision = "0004_per_job_staging_key_purge_verification"
down_revision = "0003_staging_key_separation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Alembic's default version table stores revision ids in varchar(32); this revision id is
    # 43 chars, so widen the column first or the version stamp fails with StringDataRightTruncation.
    op.execute(
        """
        ALTER TABLE public.alembic_version
            ALTER COLUMN version_num TYPE varchar(64);
        """
    )
    op.execute(
        """
        ALTER TABLE public.migration_destruction_records
            ADD COLUMN IF NOT EXISTS key_purge_verified boolean DEFAULT false NOT NULL,
            ADD COLUMN IF NOT EXISTS key_purge_verified_at timestamp with time zone,
            ADD COLUMN IF NOT EXISTS key_purge_error text;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.migration_destruction_records
            DROP COLUMN IF EXISTS key_purge_error,
            DROP COLUMN IF EXISTS key_purge_verified_at,
            DROP COLUMN IF EXISTS key_purge_verified;
        """
    )
