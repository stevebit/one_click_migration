-- Northstar staging chart-table subset. SCHEMA ONLY. No row data.
-- Source: northstar-stg-psql-6e47.postgres.database.azure.com / database northstar
-- Captured: 2026-12-22 by schema-only pg_dump
-- This is the current shared staging schema, not a per-clinic enclave.
-- Foreign keys to tables outside this subset are omitted and listed in docs/target-schema-map.md.
-- Sequence start values were reset to 1. They are not the live staging counters.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SEQUENCE public.audit_logs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

CREATE SEQUENCE public.cdm_flowsheet_entries_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

CREATE SEQUENCE public.appointment_types_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

CREATE SEQUENCE public.healthcare_providers_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

CREATE TABLE public.fhir_patients (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    email character varying(255),
    password_hash character varying(255),
    family_name character varying(255),
    given_name character varying(255),
    phone character varying(50),
    birth_date date,
    gender character varying(20),
    address_line character varying(255),
    address_city character varying(100),
    address_state character varying(50),
    address_postal_code character varying(20),
    address_country character varying(100) DEFAULT 'CA'::character varying,
    emergency_contact_name character varying(255),
    emergency_contact_phone character varying(50),
    emergency_contact_relationship character varying(100),
    active boolean DEFAULT true,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    mfa_secret character varying(255),
    mfa_enabled boolean DEFAULT false,
    blood_type character varying(10),
    height_inches integer,
    weight_lbs integer,
    smoking_status character varying(50),
    alcohol_use character varying(50),
    exercise_habits character varying(50),
    dietary_restrictions text,
    health_card_number text,
    health_card_version text,
    primary_care_provider_id uuid,
    middle_name character varying(255),
    name_prefix character varying(50),
    name_suffix character varying(50),
    health_card_province character varying(10) DEFAULT 'ON'::character varying,
    health_card_expiry_date date,
    health_card_validation_status character varying(40) DEFAULT 'not_provided'::character varying,
    health_card_validation_source character varying(50),
    health_card_last_validated_at timestamp with time zone,
    health_card_validation_note text,
    preferred_language character varying(50),
    contact_note text,
    communication_preference character varying(50),
    phone_residence character varying(50),
    phone_cell character varying(50),
    phone_work character varying(50),
    phone_work_extension character varying(10),
    emergency_contact_cell character varying(50),
    emergency_contact_work character varying(50),
    emergency_contact_work_ext character varying(10),
    emergency_contact_email character varying(255),
    status_change_date timestamp with time zone,
    sin character varying(20),
    deceased_boolean boolean DEFAULT false,
    deceased_datetime timestamp with time zone,
    enrolment_status character varying(50) DEFAULT 'unrostered'::character varying,
    enrollment_termination_date date,
    preferred_pharmacy_name character varying(255),
    preferred_pharmacy_fax character varying(50),
    preferred_pharmacy_address text,
    preferred_lab_name character varying(255),
    preferred_lab_fax character varying(50),
    preferred_lab_address text,
    sms_notifications boolean DEFAULT true,
    email_notifications boolean DEFAULT true,
    medical_history_completed_at timestamp with time zone,
    email_verified boolean DEFAULT false NOT NULL,
    email_verified_at timestamp with time zone,
    email_verification_token character varying(128),
    email_verification_token_expires_at timestamp with time zone,
    email_verification_sent_at timestamp with time zone,
    biological_sex_at_birth character varying(10),
    stripe_customer_id character varying(255),
    stripe_default_payment_method_id character varying(255),
    display_id text NOT NULL,
    push_notifications boolean DEFAULT true,
    health_card_no_version_declared boolean DEFAULT false NOT NULL,
    pronouns_subject text[],
    pronouns_object text[],
    pronouns_other character varying(100),
    account_status character varying(20),
    closed_at timestamp with time zone,
    retain_until timestamp with time zone,
    marketing_opt_out boolean DEFAULT false NOT NULL,
    marketing_opt_out_at timestamp with time zone,
    retention_hold boolean DEFAULT false NOT NULL,
    retention_hold_reason text,
    retention_hold_note text,
    is_test boolean DEFAULT false NOT NULL,
    test_created_at timestamp with time zone,
    test_created_by_internal_user_id bigint,
    CONSTRAINT fhir_patients_account_status_check CHECK (((account_status IS NULL) OR ((account_status)::text = ANY ((ARRAY['active'::character varying, 'closed'::character varying])::text[])))),
    CONSTRAINT fhir_patients_retention_hold_note_check CHECK (((retention_hold_note IS NULL) OR (char_length(retention_hold_note) <= 500))),
    CONSTRAINT fhir_patients_retention_hold_reason_check CHECK (((retention_hold_reason IS NULL) OR (retention_hold_reason = ANY (ARRAY['legal_hold'::text, 'records_request'::text, 'investigation'::text, 'other'::text]))))
);

CREATE TABLE public.fhir_allergies (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    encounter_id uuid,
    clinical_status character varying(50) DEFAULT 'active'::character varying,
    verification_status character varying(50) DEFAULT 'unconfirmed'::character varying,
    allergy_type character varying(50),
    category character varying(50),
    criticality character varying(50),
    substance_code_system character varying(255),
    substance_code_value character varying(100),
    substance_code_display character varying(500),
    substance_text text NOT NULL,
    reaction_manifestation text,
    reaction_severity character varying(50),
    reaction_description text,
    onset_datetime timestamp with time zone,
    onset_string character varying(255),
    recorded_date timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    recorder_type character varying(50),
    recorder_reference character varying(255),
    notes text,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    original_text text,
    coded_display text,
    needs_reconciliation boolean DEFAULT false,
    severity character varying(20),
    reaction_code_system character varying(255),
    reaction_code_value character varying(100),
    reaction_code_display character varying(500),
    ingredient_concept_id integer,
    target_type character varying(20) DEFAULT 'ingredient'::character varying NOT NULL,
    target_class character varying(100),
    CONSTRAINT fhir_allergies_severity_check CHECK (((severity IS NULL) OR ((severity)::text = ANY (ARRAY[('mild'::character varying)::text, ('moderate'::character varying)::text, ('severe'::character varying)::text])))),
    CONSTRAINT fhir_allergies_target_polymorphism_check CHECK (((((target_type)::text = 'ingredient'::text) AND (target_class IS NULL)) OR (((target_type)::text = 'class'::text) AND (target_class IS NOT NULL) AND (ingredient_concept_id IS NULL)))),
    CONSTRAINT fhir_allergies_target_type_check CHECK (((target_type)::text = ANY (ARRAY[('ingredient'::character varying)::text, ('class'::character varying)::text])))
);

CREATE TABLE public.fhir_medications (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    encounter_id uuid,
    status character varying(50) DEFAULT 'active'::character varying,
    medication_code_system character varying(255),
    medication_code_value character varying(100),
    medication_code_display character varying(500),
    medication_text text NOT NULL,
    dosage_text text,
    dosage_route character varying(100),
    dosage_timing character varying(255),
    effective_start timestamp with time zone,
    effective_end timestamp with time zone,
    source_type character varying(50),
    source_reference character varying(255),
    notes text,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    drug_strength character varying(100),
    drug_form character varying(100),
    din character varying(8),
    is_long_term boolean DEFAULT false,
    is_past_medication boolean DEFAULT false,
    prescriber_id uuid,
    original_text text,
    coded_display text,
    needs_reconciliation boolean DEFAULT false,
    is_prn boolean DEFAULT false,
    prn_reason text,
    medication_concept_id integer,
    gate_skipped_at timestamp with time zone,
    dose_amount numeric,
    dose_unit_override character varying(20),
    frequency_code character varying(40),
    route_code character varying(40),
    treatment_length_days integer,
    dispense_quantity integer,
    dispense_unit character varying(40),
    reconciliation_reason character varying(40),
    pharmacist_instructions text,
    dose_entry_mode character varying(20),
    dose_total_value numeric,
    dose_total_unit character varying(10),
    dose_mg_per_kg numeric,
    dose_weight_kg numeric,
    allotment_exact boolean
);

CREATE TABLE public.fhir_medication_requests (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid,
    encounter_id uuid,
    medication_name character varying(500) NOT NULL,
    dosage character varying(255),
    frequency character varying(255),
    duration character varying(255),
    route character varying(100),
    status character varying(50) DEFAULT 'active'::character varying,
    intent character varying(50) DEFAULT 'order'::character varying,
    priority character varying(50) DEFAULT 'routine'::character varying,
    ordered_by character varying(50),
    reason text,
    clinical_reasoning text,
    visible_to_patient boolean DEFAULT false,
    authored_on timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    quantity numeric,
    quantity_unit character varying(50),
    refill_quantity numeric,
    number_of_refills integer DEFAULT 0,
    refill_duration character varying(100),
    substitution_not_allowed boolean DEFAULT false,
    prescription_identifier character varying(100),
    dispense_interval character varying(100),
    din character varying(8),
    drug_strength character varying(100),
    target_pharmacy_id uuid,
    target_pharmacy_name character varying(255),
    is_long_term boolean DEFAULT false,
    is_past_medication boolean DEFAULT false,
    patient_compliance character varying(100),
    prior_prescription_id uuid,
    treatment_type character varying(100),
    pickup_datetime timestamp with time zone,
    notes text,
    validity_start_date date,
    target_pharmacy_address text,
    protocol_identifier character varying(100),
    recipient_provider_id integer,
    recipient_fax character varying(50),
    fax_status character varying(50) DEFAULT 'draft'::character varying,
    fax_job_id character varying(255),
    fax_sent_at timestamp with time zone,
    fax_delivered_at timestamp with time zone,
    rendered_html text,
    rendered_at timestamp with time zone,
    rendered_by integer,
    dispense_status character varying(50) DEFAULT 'pending'::character varying,
    dispense_method character varying(50),
    dispensed_at timestamp with time zone,
    pharmacy_fax character varying(50),
    pharmacy_name character varying(255),
    is_prn boolean DEFAULT false NOT NULL,
    prn_reason text,
    pharmacist_instructions text,
    medication_concept_id integer,
    treatment_length_days integer,
    submission_token uuid,
    consumed_at timestamp with time zone,
    consumed_via text,
    consumed_by_user_id uuid,
    lu_code character varying(10),
    needs_reconciliation boolean DEFAULT false,
    order_id integer DEFAULT 0,
    fulfill_status character varying(50) DEFAULT 'pending'::character varying,
    dose_entry_mode character varying(20),
    dose_total_value numeric,
    dose_total_unit character varying(10),
    dose_mg_per_kg numeric,
    dose_weight_kg numeric,
    allotment_exact boolean,
    dispense_quantity integer,
    dispense_unit character varying(40),
    ordering_practitioner_id uuid,
    curated_vaccine_ids text[],
    vaccine_followup_status character varying(30),
    vaccine_followup_resolved_at timestamp with time zone,
    CONSTRAINT fhir_medication_requests_vaccine_followup_status_check CHECK (((vaccine_followup_status IS NULL) OR ((vaccine_followup_status)::text = ANY ((ARRAY['pending'::character varying, 'confirmed_given'::character varying, 'declined_or_not_given'::character varying, 'dismissed'::character varying])::text[]))))
);

CREATE TABLE public.fhir_conditions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    encounter_id uuid,
    clinical_status character varying(50) DEFAULT 'active'::character varying,
    verification_status character varying(50) DEFAULT 'unconfirmed'::character varying,
    category character varying(100) DEFAULT 'problem-list-item'::character varying,
    severity character varying(50),
    code_system character varying(255),
    code_value character varying(100),
    code_display character varying(500),
    code_text text NOT NULL,
    onset_datetime timestamp with time zone,
    onset_string character varying(255),
    recorded_date timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    recorder_type character varying(50),
    recorder_reference character varying(255),
    notes text,
    confidence_level numeric,
    visible_to_patient boolean DEFAULT true,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    physician_approved boolean DEFAULT false,
    physician_approved_by uuid,
    physician_approved_at timestamp with time zone,
    resolution_date timestamp with time zone,
    life_stage character varying(50),
    onset_age character varying(50),
    icd10_code text,
    original_text text,
    coded_display text,
    needs_reconciliation boolean DEFAULT false,
    reconciliation_reason character varying(40)
);

CREATE TABLE public.fhir_procedures (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    encounter_id uuid,
    status character varying(50) DEFAULT 'completed'::character varying,
    category character varying(100) DEFAULT 'surgical'::character varying,
    code_system character varying(255),
    code_value character varying(100),
    code_display character varying(500),
    code_text text NOT NULL,
    performed_datetime timestamp with time zone,
    performed_string character varying(255),
    outcome_text text,
    notes text,
    recorder_type character varying(50),
    recorder_reference character varying(255),
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    original_text text,
    coded_display text,
    needs_reconciliation boolean DEFAULT false,
    reconciliation_reason character varying(40)
);

CREATE TABLE public.fhir_family_history (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    status character varying(50) DEFAULT 'completed'::character varying,
    relationship_code character varying(50),
    relationship_text character varying(100),
    condition_code_text text,
    condition_outcome character varying(100),
    age_at_onset integer,
    notes text,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    life_stage character varying(50),
    onset_age_string character varying(100),
    treatment text,
    encounter_id uuid,
    recorder_type text,
    relationship_display text,
    conditions jsonb,
    age_of_onset integer
);

CREATE TABLE public.fhir_immunizations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    vaccine_name character varying(255) NOT NULL,
    vaccine_code character varying(100),
    administered_date date,
    status character varying(50) DEFAULT 'completed'::character varying,
    lot_number character varying(100),
    expiration_date date,
    route character varying(100),
    site character varying(100),
    dose_quantity numeric,
    dose_unit character varying(50),
    performer_name character varying(255),
    notes text,
    fhir_resource jsonb,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    vaccine_text character varying(500),
    immunization_type character varying(100),
    manufacturer character varying(255),
    refused_date timestamp with time zone,
    refused_reason text,
    vaccine_din character varying(8),
    refusal_reason character varying(100),
    public_health_org_code character varying(50),
    public_health_unit character varying(10),
    curated_vaccine_ids text[],
    coded_display text,
    original_text text,
    needs_reconciliation boolean DEFAULT false NOT NULL,
    reconciliation_reason character varying(40),
    medication_concept_id integer,
    source_medication_request_id uuid,
    record_origin character varying(30),
    administered_date_precision text DEFAULT 'day'::text NOT NULL,
    CONSTRAINT fhir_immunizations_administered_date_precision_check CHECK ((administered_date_precision = ANY (ARRAY['day'::text, 'month'::text, 'year'::text]))),
    CONSTRAINT fhir_immunizations_record_origin_check CHECK (((record_origin IS NULL) OR ((record_origin)::text = ANY ((ARRAY['clinician_recorded'::character varying, 'patient_chart'::character varying, 'patient_reported_series'::character varying, 'rx_confirmed'::character varying])::text[]))))
);

CREATE TABLE public.fhir_encounters (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    practitioner_id uuid,
    status character varying(50) DEFAULT 'in-progress'::character varying NOT NULL,
    class_code character varying(20) DEFAULT 'VR'::character varying,
    class_display character varying(100) DEFAULT 'virtual'::character varying,
    type_code character varying(100) DEFAULT 'enhanced-diagnostic'::character varying,
    type_display character varying(255) DEFAULT 'Enhanced Diagnostic Session'::character varying,
    priority character varying(50) DEFAULT 'routine'::character varying,
    reason_code_text text,
    period_start timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    period_end timestamp with time zone,
    current_phase integer DEFAULT 1,
    phase_1_complete boolean DEFAULT false,
    phase_2_complete boolean DEFAULT false,
    phase_3_complete boolean DEFAULT false,
    phase_4_complete boolean DEFAULT false,
    phase_5_complete boolean DEFAULT false,
    overall_progress_percentage integer DEFAULT 0,
    service_provider_reference character varying(255) DEFAULT 'Organization/ai-doctor-platform'::character varying,
    can_resume boolean DEFAULT true,
    expires_at timestamp with time zone DEFAULT (CURRENT_TIMESTAMP + '48:00:00'::interval),
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    completed_at timestamp with time zone,
    orders_finished_at timestamp with time zone,
    provider_ready_for_next_at timestamp with time zone,
    billing_started_at timestamp with time zone,
    billing_completed_at timestamp with time zone,
    physician_review_required boolean DEFAULT true,
    physician_review_status character varying(50) DEFAULT 'pending'::character varying,
    physician_reviewer_id uuid,
    physician_review_started_at timestamp with time zone,
    physician_review_completed_at timestamp with time zone,
    diagnosis_released_to_patient boolean DEFAULT false,
    diagnosis_released_at timestamp with time zone,
    phase_1_ai_complete boolean DEFAULT false,
    phase_1_forms_complete boolean DEFAULT false,
    phase_2_ai_complete boolean DEFAULT false,
    phase_2_forms_complete boolean DEFAULT false,
    doctor_status character varying(50) DEFAULT 'pending_review'::character varying,
    treatment_provided_at timestamp with time zone,
    flow_type character varying(20) DEFAULT 'acute'::character varying,
    ai_processing_error text,
    followup_id integer DEFAULT 0,
    parent_encounter_id uuid,
    followup_requested boolean DEFAULT false,
    followup_requested_at timestamp with time zone,
    followup_notes text,
    followup_appointment_id integer,
    sign_and_send_opened_at timestamp with time zone,
    queue_depth_at_ready integer,
    display_id text NOT NULL,
    flow_subtype text,
    patient_is_minor boolean DEFAULT false,
    minor_capacity_assessed boolean DEFAULT false,
    minor_deemed_capable boolean,
    capacity_assessed_by uuid,
    capacity_assessed_at timestamp with time zone,
    parent_access_restricted boolean DEFAULT false,
    anchor_encounter_id uuid,
    anchor_flow_type text,
    anchor_flow_subtype text,
    measurement_epoch_id uuid,
    sdm_identity_verified boolean DEFAULT false,
    sdm_identity_verified_by uuid,
    sdm_identity_verified_at timestamp with time zone,
    sdm_identity_verification_notes text,
    continuation_of_encounter_id uuid,
    workspace_wrapup_seconds double precision DEFAULT 0 NOT NULL,
    workspace_focus_last_ping_at timestamp with time zone,
    workspace_focus_owner_token text,
    workspace_focus_segment_started_at timestamp with time zone,
    document_generation_error text
);

CREATE TABLE public.fhir_diagnostic_reports (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    encounter_id uuid,
    accession_number character varying(100),
    source_facility_report_number character varying(100),
    status character varying(50) DEFAULT 'final'::character varying,
    category character varying(100),
    report_class character varying(100),
    report_sub_class character varying(100),
    code_system character varying(255),
    code_value character varying(100),
    code_display character varying(500),
    emr_test_name character varying(255),
    performing_lab_id uuid,
    performing_lab_name character varying(255),
    issued_date timestamp with time zone,
    effective_date timestamp with time zone,
    collection_datetime timestamp with time zone,
    receive_date timestamp with time zone,
    requisition_datetime timestamp with time zone,
    ordering_practitioner_id uuid,
    ordering_practitioner_name character varying(255),
    results_interpreter_id uuid,
    results_interpreter_name character varying(255),
    review_datetime timestamp with time zone,
    conclusion text,
    notes text,
    result_copied_to text,
    presented_form_url text,
    presented_form_content_type character varying(100),
    visible_to_patient boolean DEFAULT false,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    accompanying_sub_class character varying(255),
    accompanying_mnemonic character varying(100),
    accompanying_description text,
    observation_datetime timestamp with time zone,
    date_entered_in_emr timestamp with time zone DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE public.fhir_observations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    encounter_id uuid,
    status character varying(50) DEFAULT 'final'::character varying,
    category character varying(100),
    code_system character varying(255),
    code_value character varying(100),
    code_display character varying(500),
    code_text text NOT NULL,
    effective_datetime timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    value_quantity_value numeric,
    value_quantity_unit character varying(50),
    value_quantity_system character varying(255),
    value_string text,
    value_boolean boolean,
    value_integer integer,
    value_type character varying(50),
    interpretation character varying(50),
    notes text,
    performer_type character varying(50),
    performer_reference character varying(255),
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    reference_range_low numeric,
    reference_range_high numeric,
    reference_range_text character varying(255),
    lab_notes text,
    abnormal_flag character varying(50),
    diagnostic_report_id uuid,
    patient_note text,
    blocked_test_result boolean DEFAULT false,
    data_absent_reason character varying(100)
);

CREATE TABLE public.fhir_documents (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid,
    encounter_id uuid,
    status character varying(50) DEFAULT 'current'::character varying,
    type_code character varying(100),
    type_display character varying(255),
    category character varying(100),
    document_date timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    description text,
    content_type character varying(100),
    content_url text,
    content_size bigint,
    content_data text,
    content_title character varying(500),
    author_type character varying(50),
    author_reference character varying(255),
    document_type character varying(100),
    generation_time_ms integer,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    result_copied_to text,
    date_entered_in_emr timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    source_author_id uuid,
    source_author_name character varying(255),
    receive_date timestamp with time zone,
    report_content_text text,
    report_content_type character varying(50),
    entry_source character varying(100),
    visible_to_doctor boolean DEFAULT true,
    visible_to_patient boolean DEFAULT false,
    published_to_patient_at timestamp with time zone,
    patient_folder_url text,
    uploader_type character varying(20),
    uploader_id uuid,
    urgency character varying(20) DEFAULT 'normal'::character varying,
    notify_patient_on_release boolean DEFAULT true,
    patient_notified_at timestamp with time zone,
    patient_viewed_at timestamp with time zone,
    reviewed_by uuid,
    reviewed_at timestamp with time zone,
    review_action character varying(50),
    review_notes text,
    followup_requested boolean DEFAULT false,
    followup_requested_at timestamp with time zone,
    followup_requested_by uuid,
    followup_notes text,
    followup_appointment_id uuid,
    consumed_at timestamp with time zone,
    consumed_via text,
    consumed_by_user_id uuid,
    service_performed_at timestamp with time zone,
    recall_severity character varying(20),
    recall_severity_id integer,
    linked_order_id uuid,
    linked_order_type character varying(50),
    linked_order_table_id uuid,
    document_subtype text,
    doctor_review_opened_at timestamp with time zone
);

CREATE TABLE public.fhir_appointments (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    practitioner_id uuid,
    encounter_id uuid,
    status character varying(50) DEFAULT 'proposed'::character varying,
    appointment_type character varying(100),
    reason_code_text text,
    start_datetime timestamp with time zone,
    end_datetime timestamp with time zone,
    patient_notes text,
    preferred_time_slots jsonb,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    appointment_type_id integer,
    auto_assigned_doctor boolean DEFAULT true,
    requires_payment boolean DEFAULT true,
    payment_required_before boolean DEFAULT false,
    video_room_url text,
    video_room_generated_at timestamp with time zone,
    appointment_completed_at timestamp with time zone,
    connected_at timestamp with time zone,
    completed_by_practitioner_id uuid,
    reminder_sent_24h boolean DEFAULT false,
    reminder_sent_1h boolean DEFAULT false,
    cancellation_reason text,
    cancelled_at timestamp with time zone,
    cancelled_by_patient boolean,
    video_platform character varying(50) DEFAULT 'zoom'::character varying,
    video_started_at timestamp with time zone,
    video_patient_joined_at timestamp with time zone,
    video_ended_at timestamp with time zone,
    video_duration_minutes integer,
    video_no_show boolean DEFAULT false,
    video_session_notes text,
    phone_call_status character varying(50),
    phone_call_duration_seconds integer,
    phone_call_recording_url text,
    phone_call_transcription text,
    phone_call_uuid character varying(255),
    phone_call_started_at timestamp with time zone,
    phone_call_ended_at timestamp with time zone,
    phone_call_no_show boolean DEFAULT false,
    phone_call_duration_minutes integer,
    phone_call_recording_blob_url text,
    phone_call_to character varying(50),
    video_archive_id character varying(255),
    video_recording_url text,
    video_recording_blob_url text,
    video_status character varying(50),
    video_duration_seconds integer,
    video_transcription text,
    phone_call_doctor_connected_at timestamp with time zone,
    phone_call_conversation_uuid character varying(100),
    cancelled_by_doctor boolean DEFAULT false,
    minutes_duration integer,
    service_category character varying(255),
    appointment_notes text,
    recurrence_rule character varying(255),
    checked_in_at timestamp with time zone,
    followup_id integer DEFAULT 0,
    doctor_notes text,
    messaging_thread_id uuid,
    messaging_started_at timestamp with time zone,
    messaging_ended_at timestamp with time zone,
    messaging_duration_minutes integer,
    messaging_message_count integer DEFAULT 0,
    messaging_no_show boolean DEFAULT false,
    messaging_parked_at timestamp with time zone,
    messaging_parked_by uuid,
    messaging_last_patient_reply_at timestamp with time zone,
    phone_parked_at timestamp with time zone,
    phone_park_expires_at timestamp with time zone,
    phone_park_patient_ready_at timestamp with time zone,
    phone_park_resumed_at timestamp with time zone,
    display_id text NOT NULL,
    reminder_email_sent_24h boolean DEFAULT false,
    reminder_email_sent_1h boolean DEFAULT false,
    reminder_push_sent_24h boolean DEFAULT false,
    reminder_push_sent_1h boolean DEFAULT false,
    messaging_first_reply_seconds integer,
    messaging_avg_reply_seconds integer,
    messaging_avg_read_seconds integer,
    messaging_avg_typing_seconds integer,
    messaging_reply_turn_count integer,
    messaging_last_provider_reply_at timestamp with time zone,
    messaging_park_count integer,
    messaging_park_seconds integer,
    messaging_ended_as_provider_no_show boolean DEFAULT false NOT NULL,
    messaging_ended_as_patient_silence boolean DEFAULT false NOT NULL,
    messaging_chat_functional_end_at timestamp with time zone,
    messaging_signoff_wrapup_seconds integer,
    messaging_read_turn_count integer,
    video_park_count integer,
    video_park_seconds integer,
    video_patient_disconnect_count integer,
    video_provider_disconnect_count integer,
    video_ended_as_provider_no_show boolean DEFAULT false NOT NULL,
    video_ended_as_implicit_no_show boolean DEFAULT false NOT NULL,
    video_ended_as_park_expiry boolean DEFAULT false NOT NULL,
    phone_park_count integer,
    phone_park_seconds integer,
    phone_ended_as_provider_no_show boolean DEFAULT false NOT NULL,
    phone_ended_as_park_expiry boolean DEFAULT false NOT NULL,
    rescheduled_at timestamp with time zone
);

CREATE TABLE public.fhir_organizations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    identifier_value character varying(100),
    identifier_system character varying(255) DEFAULT 'https://fhir.infoway-inforoute.ca/NamingSystem/ca-on-organization-id'::character varying,
    organization_type character varying(100),
    name character varying(255) NOT NULL,
    telecom_phone character varying(50),
    telecom_fax character varying(50),
    telecom_email character varying(255),
    address_line text,
    address_city character varying(100),
    address_state character varying(50) DEFAULT 'ON'::character varying,
    address_postal_code character varying(20),
    address_country character varying(50) DEFAULT 'CA'::character varying,
    active boolean DEFAULT true,
    part_of_organization_id uuid,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    alias character varying(255)
);

CREATE TABLE public.fhir_locations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    identifier character varying(100),
    location_type character varying(100),
    name character varying(255) NOT NULL,
    alias character varying(255),
    telecom_phone character varying(50),
    telecom_fax character varying(50),
    telecom_email character varying(255),
    address_line text,
    address_city character varying(100),
    address_state character varying(50) DEFAULT 'ON'::character varying,
    address_postal_code character varying(20),
    address_country character varying(50) DEFAULT 'CA'::character varying,
    latitude numeric,
    longitude numeric,
    status character varying(50) DEFAULT 'active'::character varying,
    managing_organization_id uuid,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE public.fhir_practitioners (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    email character varying(255) NOT NULL,
    password_hash character varying(255) NOT NULL,
    family_name character varying(255),
    given_name character varying(255),
    phone character varying(50),
    provider_type character varying(50) DEFAULT 'physician'::character varying,
    qualification_code character varying(50),
    qualification_display character varying(255),
    specialization character varying(255),
    license_number character varying(100),
    hospital_affiliation character varying(255),
    years_experience integer,
    certifications text,
    active boolean DEFAULT true,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    cpso_license_number character varying(20),
    cpso_license_verified boolean DEFAULT false,
    cpso_verification_date date,
    license_expiry_date date,
    license_status character varying(50) DEFAULT 'active'::character varying,
    clinic_address text,
    clinician_practitioner_number character varying(50),
    urgent_contact_number character varying(50),
    queue_available boolean DEFAULT false,
    queue_available_since timestamp with time zone,
    video_room_url text,
    emr_training_version character varying(20),
    emr_training_method character varying(50),
    emr_training_completed_at timestamp with time zone,
    cpso_number character varying(10),
    cno_number character varying(10),
    licensing_body character varying(100),
    ohip_billing_number character varying(6),
    video_url text,
    ohip_billing_eligible boolean DEFAULT false,
    mfa_secret character varying(255),
    mfa_enabled boolean DEFAULT false,
    email_verified boolean DEFAULT false NOT NULL,
    email_verified_at timestamp with time zone,
    email_verification_token character varying(128),
    email_verification_token_expires_at timestamp with time zone,
    email_verification_sent_at timestamp with time zone,
    must_change_password boolean DEFAULT false,
    ohip_specialty_code character varying(4),
    ohip_specialty_description character varying(255),
    registered_by_ops_user_id bigint,
    registered_at timestamp with time zone,
    display_id text NOT NULL,
    queue_join_sms_enabled boolean DEFAULT true NOT NULL,
    signature_blob_path text,
    signature_content_type character varying(50),
    signature_original_filename text,
    signature_uploaded_at timestamp with time zone,
    signature_uploaded_by_ops_user_id bigint,
    patient_booking_visible boolean DEFAULT false NOT NULL,
    patient_bio text,
    patient_photo_blob_path text,
    patient_photo_content_type character varying(50),
    patient_photo_original_filename text,
    patient_photo_uploaded_at timestamp with time zone,
    patient_photo_uploaded_by_ops_user_id bigint,
    provider_training_twin boolean DEFAULT false NOT NULL,
    is_test boolean DEFAULT false NOT NULL,
    test_created_at timestamp with time zone,
    test_created_by_internal_user_id bigint,
    pending_patient_bio text,
    pending_patient_bio_submitted_at timestamp with time zone,
    pending_patient_photo_blob_path text,
    pending_patient_photo_content_type character varying(50),
    pending_patient_photo_original_filename text,
    pending_patient_photo_uploaded_at timestamp with time zone,
    pending_patient_photo_delete boolean DEFAULT false NOT NULL,
    patient_profile_approved_at timestamp with time zone,
    patient_profile_approved_by_ops_user_id bigint
);

CREATE TABLE public.fhir_coverage (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    patient_id uuid NOT NULL,
    identifier character varying(100),
    status character varying(50) DEFAULT 'active'::character varying,
    coverage_type character varying(100),
    period_start date,
    period_end date,
    termination_reason character varying(255),
    enrolled_practitioner_id uuid,
    enrolled_organization_id uuid,
    meta_version_id integer DEFAULT 1,
    meta_last_updated timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fhir_resource jsonb,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE public.cdm_flowsheet_entries (
    id integer DEFAULT nextval('public.cdm_flowsheet_entries_id_seq'::regclass) NOT NULL,
    patient_id uuid NOT NULL,
    encounter_id uuid,
    flowsheet_type character varying(50) NOT NULL,
    element_code character varying(50) NOT NULL,
    element_name character varying(255) NOT NULL,
    value_string text,
    value_numeric numeric,
    value_boolean boolean,
    value_date date,
    entry_date timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    recorded_by_id uuid,
    notes text,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE public.audit_logs (
    id integer DEFAULT nextval('public.audit_logs_id_seq'::regclass) NOT NULL,
    event_type character varying(50) NOT NULL,
    severity character varying(20) NOT NULL,
    user_email character varying(255),
    user_role character varying(50),
    resource_type character varying(50),
    resource_id text,
    action character varying(50),
    details jsonb,
    ip_address character varying(45),
    user_agent text,
    session_id character varying(100),
    "timestamp" timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    actor_id uuid,
    actor_type text,
    description text,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE public.fhir_schema_version (
    version character varying(20) NOT NULL,
    description text,
    applied_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE public.appointment_types (
    id integer DEFAULT nextval('public.appointment_types_id_seq'::regclass) NOT NULL,
    name character varying(100) NOT NULL,
    description text,
    requires_diagnostic boolean DEFAULT true,
    default_duration_minutes integer DEFAULT 30,
    default_price_cents integer DEFAULT 2500,
    color character varying(7) DEFAULT '#3B82F6'::character varying,
    is_active boolean DEFAULT true,
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    billing_channel text,
    provider_type text,
    modality text,
    fee_code character varying(10),
    service_fee_cents integer,
    CONSTRAINT appointment_types_billing_channel_check CHECK (((billing_channel IS NULL) OR (billing_channel = ANY (ARRAY['stripe_patient_pay'::text, 'native_ohip'::text, 'third_party_bridge'::text, 'no_bill'::text, 'member_covered'::text])))),
    CONSTRAINT appointment_types_modality_check CHECK (((modality IS NULL) OR (modality = ANY (ARRAY['video'::text, 'phone'::text, 'messaging'::text, 'in_person'::text, 'other'::text])))),
    CONSTRAINT appointment_types_provider_type_check CHECK (((provider_type IS NULL) OR (provider_type = ANY (ARRAY['physician'::text, 'nurse_practitioner'::text, 'any'::text]))))
);

CREATE TABLE public.healthcare_providers (
    id integer DEFAULT nextval('public.healthcare_providers_id_seq'::regclass) NOT NULL,
    provider_name character varying(500) NOT NULL,
    service_type character varying(300) NOT NULL,
    service_category character varying(100) NOT NULL,
    address_line_1 text,
    address_line_2 text,
    community character varying(200),
    postal_code character varying(20),
    phone character varying(200),
    latitude numeric,
    longitude numeric,
    region character varying(200),
    specialty text,
    cpso_number character varying(50),
    source_dataset character varying(50) NOT NULL,
    source_id character varying(200),
    created_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    updated_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP,
    fax_number character varying(50)
);

ALTER TABLE ONLY public.appointment_types
    ADD CONSTRAINT appointment_types_name_key UNIQUE (name);

ALTER TABLE ONLY public.appointment_types
    ADD CONSTRAINT appointment_types_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.audit_logs
    ADD CONSTRAINT audit_logs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.cdm_flowsheet_entries
    ADD CONSTRAINT cdm_flowsheet_entries_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_allergies
    ADD CONSTRAINT fhir_allergies_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_allergies
    ADD CONSTRAINT fhir_allergies_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_appointments
    ADD CONSTRAINT fhir_appointments_display_id_key UNIQUE (display_id);

ALTER TABLE ONLY public.fhir_appointments
    ADD CONSTRAINT fhir_appointments_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_appointments
    ADD CONSTRAINT fhir_appointments_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_conditions
    ADD CONSTRAINT fhir_conditions_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_conditions
    ADD CONSTRAINT fhir_conditions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_coverage
    ADD CONSTRAINT fhir_coverage_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_diagnostic_reports
    ADD CONSTRAINT fhir_diagnostic_reports_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_documents
    ADD CONSTRAINT fhir_documents_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_documents
    ADD CONSTRAINT fhir_documents_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_encounters
    ADD CONSTRAINT fhir_encounters_display_id_key UNIQUE (display_id);

ALTER TABLE ONLY public.fhir_encounters
    ADD CONSTRAINT fhir_encounters_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_encounters
    ADD CONSTRAINT fhir_encounters_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_family_history
    ADD CONSTRAINT fhir_family_history_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_family_history
    ADD CONSTRAINT fhir_family_history_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_immunizations
    ADD CONSTRAINT fhir_immunizations_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_immunizations
    ADD CONSTRAINT fhir_immunizations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_locations
    ADD CONSTRAINT fhir_locations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_medication_requests
    ADD CONSTRAINT fhir_medication_requests_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_medication_requests
    ADD CONSTRAINT fhir_medication_requests_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_medications
    ADD CONSTRAINT fhir_medications_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_medications
    ADD CONSTRAINT fhir_medications_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_observations
    ADD CONSTRAINT fhir_observations_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_observations
    ADD CONSTRAINT fhir_observations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_organizations
    ADD CONSTRAINT fhir_organizations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_patients
    ADD CONSTRAINT fhir_patients_display_id_key UNIQUE (display_id);

ALTER TABLE ONLY public.fhir_patients
    ADD CONSTRAINT fhir_patients_email_key UNIQUE (email);

ALTER TABLE ONLY public.fhir_patients
    ADD CONSTRAINT fhir_patients_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_patients
    ADD CONSTRAINT fhir_patients_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_practitioners
    ADD CONSTRAINT fhir_practitioners_display_id_key UNIQUE (display_id);

ALTER TABLE ONLY public.fhir_practitioners
    ADD CONSTRAINT fhir_practitioners_email_key UNIQUE (email);

ALTER TABLE ONLY public.fhir_practitioners
    ADD CONSTRAINT fhir_practitioners_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_practitioners
    ADD CONSTRAINT fhir_practitioners_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_procedures
    ADD CONSTRAINT fhir_procedures_fhir_id_key UNIQUE (id);

ALTER TABLE ONLY public.fhir_procedures
    ADD CONSTRAINT fhir_procedures_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.fhir_schema_version
    ADD CONSTRAINT fhir_schema_version_pkey PRIMARY KEY (version);

ALTER TABLE ONLY public.healthcare_providers
    ADD CONSTRAINT healthcare_providers_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.cdm_flowsheet_entries
    ADD CONSTRAINT cdm_flowsheet_entries_encounter_id_fkey FOREIGN KEY (encounter_id) REFERENCES public.fhir_encounters(id);

ALTER TABLE ONLY public.cdm_flowsheet_entries
    ADD CONSTRAINT cdm_flowsheet_entries_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id);

ALTER TABLE ONLY public.cdm_flowsheet_entries
    ADD CONSTRAINT cdm_flowsheet_entries_recorded_by_id_fkey FOREIGN KEY (recorded_by_id) REFERENCES public.fhir_practitioners(id);

ALTER TABLE ONLY public.fhir_allergies
    ADD CONSTRAINT fhir_allergies_encounter_id_fkey FOREIGN KEY (encounter_id) REFERENCES public.fhir_encounters(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_allergies
    ADD CONSTRAINT fhir_allergies_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.fhir_appointments
    ADD CONSTRAINT fhir_appointments_appointment_type_id_fkey FOREIGN KEY (appointment_type_id) REFERENCES public.appointment_types(id);

ALTER TABLE ONLY public.fhir_appointments
    ADD CONSTRAINT fhir_appointments_completed_by_practitioner_id_fkey FOREIGN KEY (completed_by_practitioner_id) REFERENCES public.fhir_practitioners(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_appointments
    ADD CONSTRAINT fhir_appointments_encounter_id_fkey FOREIGN KEY (encounter_id) REFERENCES public.fhir_encounters(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_appointments
    ADD CONSTRAINT fhir_appointments_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.fhir_appointments
    ADD CONSTRAINT fhir_appointments_practitioner_id_fkey FOREIGN KEY (practitioner_id) REFERENCES public.fhir_practitioners(id);

ALTER TABLE ONLY public.fhir_conditions
    ADD CONSTRAINT fhir_conditions_encounter_id_fkey FOREIGN KEY (encounter_id) REFERENCES public.fhir_encounters(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_conditions
    ADD CONSTRAINT fhir_conditions_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.fhir_conditions
    ADD CONSTRAINT fhir_conditions_physician_approved_by_fkey FOREIGN KEY (physician_approved_by) REFERENCES public.fhir_practitioners(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_coverage
    ADD CONSTRAINT fhir_coverage_enrolled_organization_id_fkey FOREIGN KEY (enrolled_organization_id) REFERENCES public.fhir_organizations(id);

ALTER TABLE ONLY public.fhir_diagnostic_reports
    ADD CONSTRAINT fhir_diagnostic_reports_performing_lab_id_fkey FOREIGN KEY (performing_lab_id) REFERENCES public.fhir_organizations(id);

ALTER TABLE ONLY public.fhir_documents
    ADD CONSTRAINT fhir_documents_encounter_id_fkey FOREIGN KEY (encounter_id) REFERENCES public.fhir_encounters(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_documents
    ADD CONSTRAINT fhir_documents_followup_appointment_id_fkey FOREIGN KEY (followup_appointment_id) REFERENCES public.fhir_appointments(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_documents
    ADD CONSTRAINT fhir_documents_followup_requested_by_fkey FOREIGN KEY (followup_requested_by) REFERENCES public.fhir_practitioners(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_documents
    ADD CONSTRAINT fhir_documents_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.fhir_documents
    ADD CONSTRAINT fhir_documents_reviewed_by_fkey FOREIGN KEY (reviewed_by) REFERENCES public.fhir_practitioners(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_encounters
    ADD CONSTRAINT fhir_encounters_continuation_of_encounter_id_fkey FOREIGN KEY (continuation_of_encounter_id) REFERENCES public.fhir_encounters(id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.fhir_encounters
    ADD CONSTRAINT fhir_encounters_parent_encounter_id_fkey FOREIGN KEY (parent_encounter_id) REFERENCES public.fhir_encounters(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_encounters
    ADD CONSTRAINT fhir_encounters_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.fhir_encounters
    ADD CONSTRAINT fhir_encounters_physician_reviewer_id_fkey FOREIGN KEY (physician_reviewer_id) REFERENCES public.fhir_practitioners(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_encounters
    ADD CONSTRAINT fhir_encounters_practitioner_id_fkey FOREIGN KEY (practitioner_id) REFERENCES public.fhir_practitioners(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_family_history
    ADD CONSTRAINT fhir_family_history_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.fhir_immunizations
    ADD CONSTRAINT fhir_immunizations_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.fhir_locations
    ADD CONSTRAINT fhir_locations_managing_organization_id_fkey FOREIGN KEY (managing_organization_id) REFERENCES public.fhir_organizations(id);

ALTER TABLE ONLY public.fhir_medication_requests
    ADD CONSTRAINT fhir_medication_requests_ordering_practitioner_id_fkey FOREIGN KEY (ordering_practitioner_id) REFERENCES public.fhir_practitioners(id);

ALTER TABLE ONLY public.fhir_medication_requests
    ADD CONSTRAINT fhir_medication_requests_recipient_provider_id_fkey FOREIGN KEY (recipient_provider_id) REFERENCES public.healthcare_providers(id);

ALTER TABLE ONLY public.fhir_medication_requests
    ADD CONSTRAINT fhir_medication_requests_target_pharmacy_id_fkey FOREIGN KEY (target_pharmacy_id) REFERENCES public.fhir_organizations(id);

ALTER TABLE ONLY public.fhir_medications
    ADD CONSTRAINT fhir_medications_encounter_id_fkey FOREIGN KEY (encounter_id) REFERENCES public.fhir_encounters(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_medications
    ADD CONSTRAINT fhir_medications_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.fhir_medications
    ADD CONSTRAINT fhir_medications_prescriber_id_fkey FOREIGN KEY (prescriber_id) REFERENCES public.fhir_practitioners(id);

ALTER TABLE ONLY public.fhir_observations
    ADD CONSTRAINT fhir_observations_diagnostic_report_id_fkey FOREIGN KEY (diagnostic_report_id) REFERENCES public.fhir_diagnostic_reports(id);

ALTER TABLE ONLY public.fhir_observations
    ADD CONSTRAINT fhir_observations_encounter_id_fkey FOREIGN KEY (encounter_id) REFERENCES public.fhir_encounters(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_observations
    ADD CONSTRAINT fhir_observations_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.fhir_organizations
    ADD CONSTRAINT fhir_organizations_part_of_organization_id_fkey FOREIGN KEY (part_of_organization_id) REFERENCES public.fhir_organizations(id);

ALTER TABLE ONLY public.fhir_patients
    ADD CONSTRAINT fhir_patients_primary_care_provider_id_fkey FOREIGN KEY (primary_care_provider_id) REFERENCES public.fhir_practitioners(id);

ALTER TABLE ONLY public.fhir_procedures
    ADD CONSTRAINT fhir_procedures_encounter_id_fkey FOREIGN KEY (encounter_id) REFERENCES public.fhir_encounters(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.fhir_procedures
    ADD CONSTRAINT fhir_procedures_patient_id_fkey FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.fhir_appointments
    ADD CONSTRAINT fk_appointments_messaging_parked_by FOREIGN KEY (messaging_parked_by) REFERENCES public.fhir_practitioners(id);

ALTER TABLE ONLY public.fhir_coverage
    ADD CONSTRAINT fk_coverage_patient FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id);

ALTER TABLE ONLY public.fhir_coverage
    ADD CONSTRAINT fk_coverage_practitioner FOREIGN KEY (enrolled_practitioner_id) REFERENCES public.fhir_practitioners(id);

ALTER TABLE ONLY public.fhir_diagnostic_reports
    ADD CONSTRAINT fk_diagnostic_reports_encounter FOREIGN KEY (encounter_id) REFERENCES public.fhir_encounters(id);

ALTER TABLE ONLY public.fhir_diagnostic_reports
    ADD CONSTRAINT fk_diagnostic_reports_interpreter FOREIGN KEY (results_interpreter_id) REFERENCES public.fhir_practitioners(id);

ALTER TABLE ONLY public.fhir_diagnostic_reports
    ADD CONSTRAINT fk_diagnostic_reports_ordering_pract FOREIGN KEY (ordering_practitioner_id) REFERENCES public.fhir_practitioners(id);

ALTER TABLE ONLY public.fhir_diagnostic_reports
    ADD CONSTRAINT fk_diagnostic_reports_patient FOREIGN KEY (patient_id) REFERENCES public.fhir_patients(id);

ALTER TABLE ONLY public.fhir_medication_requests
    ADD CONSTRAINT fk_prior_prescription FOREIGN KEY (prior_prescription_id) REFERENCES public.fhir_medication_requests(id);

