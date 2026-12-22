-- Local test overlay only.
-- These columns and type changes are required before a pilot.
-- They are NOT present on northstar-stg-psql-6e47 as of 2026-12-22.
-- This service must not apply this file to a real enclave.

ALTER TABLE public.fhir_patients
    ALTER COLUMN phone TYPE text,
    ALTER COLUMN phone_residence TYPE text,
    ALTER COLUMN phone_cell TYPE text,
    ALTER COLUMN phone_work TYPE text,
    ALTER COLUMN emergency_contact_phone TYPE text,
    ALTER COLUMN emergency_contact_cell TYPE text,
    ALTER COLUMN emergency_contact_work TYPE text,
    ADD COLUMN health_card_blind_index text;

ALTER TABLE public.fhir_diagnostic_reports
    ADD COLUMN review_status text DEFAULT 'unreviewed' NOT NULL;

ALTER TABLE public.fhir_encounters
    ADD COLUMN is_historical_import boolean DEFAULT false NOT NULL;

-- Provenance columns for every table the importer inserts into.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'fhir_patients',
        'fhir_allergies',
        'fhir_medications',
        'fhir_medication_requests',
        'fhir_conditions',
        'fhir_procedures',
        'fhir_family_history',
        'fhir_immunizations',
        'fhir_encounters',
        'fhir_diagnostic_reports',
        'fhir_observations',
        'fhir_documents',
        'fhir_appointments',
        'fhir_organizations',
        'fhir_locations',
        'fhir_coverage',
        'cdm_flowsheet_entries'
    ]
    LOOP
        EXECUTE format('ALTER TABLE public.%I ADD COLUMN migration_job_id uuid', t);
        EXECUTE format('ALTER TABLE public.%I ADD COLUMN migration_batch_id uuid', t);
        EXECUTE format('ALTER TABLE public.%I ADD COLUMN source_system text', t);
        EXECUTE format('ALTER TABLE public.%I ADD COLUMN source_record_key text', t);
        EXECUTE format('ALTER TABLE public.%I ADD COLUMN source_content_hash text', t);
        EXECUTE format(
            'CREATE UNIQUE INDEX %I ON public.%I (source_system, source_record_key) WHERE source_record_key IS NOT NULL',
            t || '_migration_source_key',
            t
        );
    END LOOP;
END $$;

-- Enclave copy of migration_warnings so wiping staging does not destroy the only copy of unmapped clinical text.
CREATE TABLE IF NOT EXISTS public.migration_warnings (
    id uuid DEFAULT gen_random_uuid() PRIMARY KEY,
    patient_id uuid REFERENCES public.fhir_patients(id) ON DELETE CASCADE,
    clinical_category text NOT NULL,
    warning_code text NOT NULL,
    severity text NOT NULL DEFAULT 'warning',
    source_path text,
    encrypted_raw_text text NOT NULL,
    migration_job_id uuid NOT NULL,
    migration_batch_id uuid NOT NULL,
    source_system text NOT NULL,
    source_record_key text NOT NULL,
    source_content_hash text NOT NULL,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    UNIQUE (source_system, source_record_key)
);

