"""Add queued_dry_run status, enable_ai_suggestions, auth lockout/idle columns, upload tracking, and audit_logs BEFORE TRUNCATE trigger.

Revision ID: 0002_hardening_and_queue_columns
Revises: 0001_initial_staging_baseline
Create Date: 2026-12-22
"""

from __future__ import annotations

from alembic import op

revision = "0002_hardening_and_queue_columns"
down_revision = "0001_initial_staging_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.migration_users
            ADD COLUMN IF NOT EXISTS failed_login_attempts integer DEFAULT 0 NOT NULL,
            ADD COLUMN IF NOT EXISTS locked_until timestamp with time zone;

        ALTER TABLE public.migration_sessions
            ADD COLUMN IF NOT EXISTS last_activity_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL;

        ALTER TABLE public.migration_jobs
            ADD COLUMN IF NOT EXISTS enable_ai_suggestions boolean DEFAULT false NOT NULL;

        ALTER TABLE public.migration_jobs
            DROP CONSTRAINT IF EXISTS migration_jobs_status_check;
        ALTER TABLE public.migration_jobs
            ADD CONSTRAINT migration_jobs_status_check CHECK (
                status IN (
                    'uploaded',
                    'queued_dry_run',
                    'scanned',
                    'parsed',
                    'mapped',
                    'awaiting_signoff',
                    'approved',
                    'cutting_over',
                    'cut_over',
                    'accepted',
                    'wiped',
                    'failed',
                    'rejected',
                    'rolled_back'
                )
            );

        ALTER TABLE public.migration_upload_sessions
            ADD COLUMN IF NOT EXISTS received_bytes bigint DEFAULT 0 NOT NULL,
            ADD COLUMN IF NOT EXISTS storage_path text;

        CREATE OR REPLACE FUNCTION public.prevent_audit_logs_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only; UPDATE, DELETE, and TRUNCATE are prohibited'
                USING ERRCODE = '42501';
        END;
        $$;

        DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON public.audit_logs;
        CREATE TRIGGER trg_audit_logs_no_truncate
            BEFORE TRUNCATE ON public.audit_logs
            FOR EACH STATEMENT
            EXECUTE FUNCTION public.prevent_audit_logs_mutation();
        """
    )


def downgrade() -> None:
    # Keep audit_logs append-only trigger intact; drop only additive non-audit columns if ever downgraded.
    op.execute(
        """
        ALTER TABLE public.migration_upload_sessions
            DROP COLUMN IF EXISTS storage_path,
            DROP COLUMN IF EXISTS received_bytes;
        ALTER TABLE public.migration_jobs
            DROP COLUMN IF EXISTS enable_ai_suggestions;
        ALTER TABLE public.migration_sessions
            DROP COLUMN IF EXISTS last_activity_at;
        ALTER TABLE public.migration_users
            DROP COLUMN IF EXISTS locked_until,
            DROP COLUMN IF EXISTS failed_login_attempts;
        """
    )
