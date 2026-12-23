"""Add staging key scope and separate key-purge / backup-retention-expiry timestamps to migration_destruction_records.

Revision ID: 0003_staging_key_separation
Revises: 0002_hardening_and_queue_columns
Create Date: 2026-12-23
"""

from __future__ import annotations

from alembic import op

revision = "0003_staging_key_separation"
down_revision = "0002_hardening_and_queue_columns"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.migration_destruction_records
            ADD COLUMN IF NOT EXISTS key_purged_at timestamp with time zone,
            ADD COLUMN IF NOT EXISTS backup_retention_expired boolean DEFAULT false NOT NULL,
            ADD COLUMN IF NOT EXISTS backup_retention_expired_at timestamp with time zone,
            ADD COLUMN IF NOT EXISTS staging_key_scope text;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.migration_destruction_records
            DROP COLUMN IF EXISTS staging_key_scope,
            DROP COLUMN IF EXISTS backup_retention_expired_at,
            DROP COLUMN IF EXISTS backup_retention_expired,
            DROP COLUMN IF EXISTS key_purged_at;
        """
    )
