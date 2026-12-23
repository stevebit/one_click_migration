-- Migration service staging database schema.
-- Owned exclusively by one_click_migration; zero coupling to northstar-backend.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS public.migration_clinics (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    slug text NOT NULL UNIQUE,
    name text NOT NULL,
    enclave_identifier text NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS public.migration_users (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    clinic_id uuid REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    email text NOT NULL UNIQUE,
    full_name text NOT NULL,
    role text NOT NULL CHECK (role IN ('clinic_uploader', 'clinic_clinician', 'northstar_operator')),
    password_hash text NOT NULL,
    active boolean DEFAULT true NOT NULL,
    failed_login_attempts integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

-- Server-side session & CSRF token store supporting real revocation on logout and idle timeout.
CREATE TABLE IF NOT EXISTS public.migration_sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES public.migration_users(id) ON DELETE CASCADE,
    csrf_token text NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    last_activity_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone
);

CREATE INDEX IF NOT EXISTS idx_migration_sessions_user ON public.migration_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_migration_sessions_expires ON public.migration_sessions (expires_at);

CREATE TABLE IF NOT EXISTS public.migration_jobs (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    clinic_id uuid NOT NULL REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    adapter_name text NOT NULL DEFAULT 'ps_suite',
    mode text NOT NULL DEFAULT 'initial' CHECK (mode IN ('initial', 'delta', 'bulk_pdf')),
    status text NOT NULL DEFAULT 'uploaded' CHECK (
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
    ),
    last_stable_status text,
    enable_ai_suggestions boolean DEFAULT false NOT NULL,
    cutover_requested boolean DEFAULT false NOT NULL,
    cutover_requested_at timestamp with time zone,
    mapper_version text NOT NULL,
    staged_data_hash text,
    cutover_signoff_hash text,
    current_batch_id uuid,
    manifest_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    reconciliation_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    error_code text,
    created_by uuid REFERENCES public.migration_users(id),
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_migration_jobs_clinic ON public.migration_jobs (clinic_id);

CREATE TABLE IF NOT EXISTS public.migration_batches (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES public.migration_jobs(id) ON DELETE CASCADE,
    clinic_id uuid NOT NULL REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    batch_number integer NOT NULL,
    mode text NOT NULL DEFAULT 'initial' CHECK (mode IN ('initial', 'delta')),
    status text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed', 'rolled_back')),
    rows_written integer DEFAULT 0 NOT NULL,
    rows_updated integer DEFAULT 0 NOT NULL,
    blobs_written integer DEFAULT 0 NOT NULL,
    started_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    completed_at timestamp with time zone,
    rolled_back_at timestamp with time zone,
    UNIQUE (job_id, batch_number)
);

CREATE TABLE IF NOT EXISTS public.migration_files (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES public.migration_jobs(id) ON DELETE CASCADE,
    clinic_id uuid NOT NULL REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    file_role text NOT NULL CHECK (
        file_role IN (
            'cds_zip',
            'patient_list_csv',
            'appointments_csv',
            'address_book_csv',
            'chart_pdf',
            'bulk_pdf_zip',
            'chr_json_zip',
            'other'
        )
    ),
    original_filename text NOT NULL,
    storage_path text NOT NULL,
    size_bytes bigint NOT NULL,
    sha256 text NOT NULL,
    scan_status text NOT NULL DEFAULT 'pending' CHECK (scan_status IN ('pending', 'clean', 'rejected')),
    scan_reason_code text,
    uploaded_by uuid REFERENCES public.migration_users(id),
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_migration_files_job ON public.migration_files (job_id);

CREATE TABLE IF NOT EXISTS public.migration_upload_sessions (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES public.migration_jobs(id) ON DELETE CASCADE,
    clinic_id uuid NOT NULL REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    file_role text NOT NULL,
    original_filename text NOT NULL,
    total_chunks integer DEFAULT 0 NOT NULL,
    received_chunks jsonb DEFAULT '[]'::jsonb NOT NULL,
    received_bytes bigint DEFAULT 0 NOT NULL,
    storage_path text,
    status text NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress', 'completed', 'aborted')),
    created_by uuid REFERENCES public.migration_users(id),
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

-- Holds encrypted PHI payloads for staged patients; wiped in Stage 6.
CREATE TABLE IF NOT EXISTS public.migration_patients (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES public.migration_jobs(id) ON DELETE CASCADE,
    clinic_id uuid NOT NULL REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    source_file text NOT NULL,
    source_patient_key text NOT NULL,
    source_content_hash text NOT NULL,
    parse_status text NOT NULL DEFAULT 'parsed' CHECK (parse_status IN ('parsed', 'failed', 'accepted_failed')),
    error_code text,
    dedup_status text NOT NULL DEFAULT 'new' CHECK (dedup_status IN ('new', 'exact_match', 'probable_match', 'conflict')),
    duplicate_resolution text CHECK (duplicate_resolution IN ('skip_duplicate', 'keep_separate')),
    matched_enclave_patient_id uuid,
    hin_blind_index text,
    demographic_match_key text,
    risk_score integer DEFAULT 0 NOT NULL,
    risk_reasons jsonb DEFAULT '[]'::jsonb NOT NULL,
    sample_selected boolean DEFAULT false NOT NULL,
    sample_reviewed boolean DEFAULT false NOT NULL,
    encrypted_demographics text,
    encrypted_raw_xml_path text,
    archive_blob_path text,
    archive_sha256 text,
    archive_source text CHECK (archive_source IN ('clinic_supplied', 'generated')),
    element_counts_json jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    UNIQUE (job_id, source_patient_key)
);

CREATE INDEX IF NOT EXISTS idx_migration_patients_job ON public.migration_patients (job_id);

-- Staged FHIR R4 target rows (encrypted JSON payloads) ready for cutover.
CREATE TABLE IF NOT EXISTS public.migration_records (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES public.migration_jobs(id) ON DELETE CASCADE,
    clinic_id uuid NOT NULL REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    patient_staging_id uuid REFERENCES public.migration_patients(id) ON DELETE CASCADE,
    target_table text NOT NULL,
    source_system text NOT NULL,
    source_record_key text NOT NULL,
    source_content_hash text NOT NULL,
    encrypted_row_json text NOT NULL,
    blob_staging_path text,
    blob_target_path text,
    blob_content_type text,
    blob_sha256 text,
    cutover_batch_id uuid,
    cutover_status text NOT NULL DEFAULT 'staged' CHECK (cutover_status IN ('staged', 'written', 'updated', 'rolled_back', 'skipped')),
    enclave_row_id text,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    UNIQUE (job_id, target_table, source_record_key)
);

CREATE INDEX IF NOT EXISTS idx_migration_records_job_table ON public.migration_records (job_id, target_table);

-- Zero-drop unmapped elements and clinical warnings. Contains PHI -> encrypted at rest, copied to enclave at cutover.
CREATE TABLE IF NOT EXISTS public.migration_warnings (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES public.migration_jobs(id) ON DELETE CASCADE,
    clinic_id uuid NOT NULL REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    patient_staging_id uuid REFERENCES public.migration_patients(id) ON DELETE CASCADE,
    clinical_category text NOT NULL,
    warning_code text NOT NULL,
    severity text NOT NULL DEFAULT 'warning' CHECK (severity IN ('info', 'warning', 'blocking')),
    source_path text,
    encrypted_raw_text text NOT NULL,
    resolved boolean DEFAULT false NOT NULL,
    resolved_by uuid REFERENCES public.migration_users(id),
    enclave_copied boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_migration_warnings_job ON public.migration_warnings (job_id);

CREATE TABLE IF NOT EXISTS public.migration_signoffs (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES public.migration_jobs(id) ON DELETE CASCADE,
    clinic_id uuid NOT NULL REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    signoff_type text NOT NULL CHECK (signoff_type IN ('cutover_authorization', 'final_acceptance')),
    signed_by_user_id uuid NOT NULL REFERENCES public.migration_users(id),
    signer_role text NOT NULL,
    staged_data_hash text NOT NULL,
    mapper_version text NOT NULL,
    sample_patient_ids jsonb DEFAULT '[]'::jsonb NOT NULL,
    acknowledged_scope_limits jsonb DEFAULT '[]'::jsonb NOT NULL,
    notes text,
    signed_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_migration_signoffs_job ON public.migration_signoffs (job_id);

-- Prior-version snapshots for Milestone 2 delta updates so rollback restores previous state cleanly.
CREATE TABLE IF NOT EXISTS public.migration_prior_versions (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES public.migration_jobs(id) ON DELETE CASCADE,
    batch_id uuid NOT NULL REFERENCES public.migration_batches(id) ON DELETE CASCADE,
    target_table text NOT NULL,
    enclave_row_id text NOT NULL,
    encrypted_prior_row_json text NOT NULL,
    captured_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

-- Milestone 3 optional clinician-gated AI/OCR suggestions (never written to active clinical tables without approval).
CREATE TABLE IF NOT EXISTS public.migration_ai_suggestions (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES public.migration_jobs(id) ON DELETE CASCADE,
    clinic_id uuid NOT NULL REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    patient_staging_id uuid REFERENCES public.migration_patients(id) ON DELETE CASCADE,
    document_record_id uuid REFERENCES public.migration_records(id) ON DELETE CASCADE,
    suggestion_type text NOT NULL CHECK (suggestion_type IN ('document_category', 'screening_recall_date')),
    encrypted_suggestion_json text NOT NULL,
    source_page integer DEFAULT 1 NOT NULL,
    confidence numeric(4, 3) DEFAULT 0.0 NOT NULL,
    status text NOT NULL DEFAULT 'unverified' CHECK (status IN ('unverified', 'approved', 'rejected')),
    reviewed_by uuid REFERENCES public.migration_users(id),
    reviewed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS public.migration_destruction_records (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES public.migration_jobs(id) ON DELETE CASCADE,
    clinic_id uuid NOT NULL REFERENCES public.migration_clinics(id) ON DELETE CASCADE,
    status text NOT NULL CHECK (status IN ('deletion_requested', 'destruction_confirmed')),
    requested_by uuid REFERENCES public.migration_users(id),
    requested_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    confirmed_at timestamp with time zone,
    blobs_deleted integer DEFAULT 0 NOT NULL,
    rows_deleted integer DEFAULT 0 NOT NULL,
    key_purged boolean DEFAULT false NOT NULL,
    key_purged_at timestamp with time zone,
    key_purge_verified boolean DEFAULT false NOT NULL,
    key_purge_verified_at timestamp with time zone,
    key_purge_error text,
    backup_retention_expired boolean DEFAULT false NOT NULL,
    backup_retention_expired_at timestamp with time zone,
    staging_key_scope text,
    verification_json jsonb DEFAULT '{}'::jsonb NOT NULL
);

-- Append-only, strictly PHI-free audit log. Survives staging wipe.
CREATE TABLE IF NOT EXISTS public.audit_logs (
    id bigserial PRIMARY KEY,
    clinic_id uuid,
    job_id uuid,
    event_type text NOT NULL,
    severity text NOT NULL DEFAULT 'info',
    actor_id uuid,
    actor_role text,
    resource_type text NOT NULL,
    resource_id text NOT NULL,
    action text NOT NULL,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_clinic_job ON public.audit_logs (clinic_id, job_id);

-- Enforce append-only immutability on audit_logs at trigger level (blocks UPDATE, DELETE, and TRUNCATE even for superuser/table owner).
CREATE OR REPLACE FUNCTION public.prevent_audit_logs_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only; UPDATE, DELETE, and TRUNCATE are prohibited'
        USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_append_only
    BEFORE UPDATE OR DELETE ON public.audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION public.prevent_audit_logs_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_no_truncate
    BEFORE TRUNCATE ON public.audit_logs
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.prevent_audit_logs_mutation();

-- Least-privilege application role creation and grants are injected at container init via
-- app/db/init/099_init_staging_roles.sh using environment variables (never hardcoded in schema SQL).
