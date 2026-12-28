-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Regulatory
-- SPDX-License-Identifier: Apache-2.0

-- Chain8:Regulatory - schema `regulatory`: jurisdictions, return templates,
-- filing runs, incidents, significant changes, policies, complaints and records.

CREATE SCHEMA IF NOT EXISTS regulatory;

CREATE TABLE IF NOT EXISTS regulatory.jurisdictions (
    env_id          UUID NOT NULL,
    jurisdiction_id BIGINT NOT NULL,
    name            TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, jurisdiction_id)
);

CREATE TABLE IF NOT EXISTS regulatory.regulators (
    env_id          UUID NOT NULL,
    regulator_id    BIGINT NOT NULL,
    jurisdiction_id BIGINT NOT NULL,
    name            TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, regulator_id)
);

-- Per-jurisdiction deadline profile: one row per (jurisdiction, rule version).
-- Every notice window, complaint clock and review period the service applies
-- is read from here, never from a constant in code. A second jurisdiction is
-- another profile row, not a release.
CREATE TABLE IF NOT EXISTS regulatory.rule_profiles (
    env_id                      UUID NOT NULL,
    jurisdiction_id             BIGINT NOT NULL,
    rule_version                BIGINT NOT NULL CHECK (rule_version > 0),
    complaint_ack_days          INTEGER NOT NULL CHECK (complaint_ack_days >= 0),
    complaint_resolution_days   INTEGER NOT NULL CHECK (complaint_resolution_days >= 0),
    fee_notice_days             INTEGER NOT NULL CHECK (fee_notice_days >= 0),
    standard_change_days        INTEGER NOT NULL CHECK (standard_change_days >= 0),
    data_change_days            INTEGER NOT NULL CHECK (data_change_days >= 0),
    location_change_days        INTEGER NOT NULL CHECK (location_change_days >= 0),
    annual_review_months        INTEGER NOT NULL CHECK (annual_review_months >= 0),
    independent_review_months   INTEGER NOT NULL CHECK (independent_review_months >= 0),
    retention_months            INTEGER NOT NULL CHECK (retention_months >= 0),
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, jurisdiction_id, rule_version)
);

CREATE TABLE IF NOT EXISTS regulatory.return_templates (
    env_id          UUID NOT NULL,
    template_id     BIGINT NOT NULL,
    jurisdiction_id BIGINT NOT NULL,
    asset_id        BIGINT NOT NULL,
    version         BIGINT NOT NULL,
    fields          TEXT[] NOT NULL,
    captions        JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, template_id)
);

CREATE TABLE IF NOT EXISTS regulatory.filing_obligations (
    env_id          UUID NOT NULL,
    obligation_id   UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    jurisdiction_id BIGINT NOT NULL,
    template_id     BIGINT NOT NULL,
    rule_version    BIGINT NOT NULL,
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, obligation_id)
);

CREATE TABLE IF NOT EXISTS regulatory.filing_runs (
    env_id          UUID NOT NULL,
    run_id          UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    jurisdiction_id BIGINT NOT NULL,
    period_start    DATE NOT NULL,
    period_end      DATE NOT NULL,
    state           TEXT NOT NULL DEFAULT 'generated'
                    CHECK (state IN ('generated', 'submitted', 'rejected')),
    issued          BIGINT NOT NULL DEFAULT 0,
    redeemed        BIGINT NOT NULL DEFAULT 0,
    breaches        BIGINT NOT NULL DEFAULT 0,
    accountant_ref  BIGINT NOT NULL,
    artifact_ref    UUID,
    submitted_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, run_id),
    UNIQUE (env_id, asset_id, jurisdiction_id, period_start, period_end)
);

CREATE TABLE IF NOT EXISTS regulatory.incidents (
    env_id          UUID NOT NULL,
    incident_id     UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    occurred_at     TIMESTAMPTZ NOT NULL,
    description     TEXT NOT NULL,
    impact          TEXT,
    state           TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'notified', 'closed')),
    notified_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, incident_id)
);

CREATE TABLE IF NOT EXISTS regulatory.significant_changes (
    env_id          UUID NOT NULL,
    change_id       UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    category        TEXT NOT NULL,
    effective_day   DATE NOT NULL,
    due_day         DATE NOT NULL,
    description     TEXT NOT NULL,
    state           TEXT NOT NULL DEFAULT 'planned' CHECK (state IN ('planned', 'noticed', 'effective')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, change_id)
);

CREATE TABLE IF NOT EXISTS regulatory.policy_records (
    env_id          UUID NOT NULL,
    policy_id       UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('governance', 'risk', 'data-security', 'recovery')),
    version         BIGINT NOT NULL,
    senior_officer  TEXT NOT NULL,
    summary         JSONB,
    reviewed_on     DATE,
    independent_on  DATE,
    published_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, policy_id)
);

CREATE TABLE IF NOT EXISTS regulatory.complaints (
    env_id          UUID NOT NULL,
    complaint_id    UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    holder_id       BIGINT NOT NULL,
    received_on     DATE NOT NULL,
    acknowledged_on DATE,
    resolved_on     DATE,
    outcome         TEXT,
    corrective_action TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, complaint_id)
);

CREATE TABLE IF NOT EXISTS regulatory.records (
    env_id          UUID NOT NULL,
    record_id       UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    record_class    TEXT NOT NULL,
    ceased_on       DATE,
    retain_until    DATE,
    held            BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, record_id)
);

ALTER TABLE regulatory.jurisdictions ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.jurisdictions FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_jurisdictions_tenant ON regulatory.jurisdictions
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE regulatory.regulators ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.regulators FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_regulators_tenant ON regulatory.regulators
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE regulatory.rule_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.rule_profiles FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_rule_profiles_tenant ON regulatory.rule_profiles
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE regulatory.return_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.return_templates FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_return_templates_tenant ON regulatory.return_templates
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE regulatory.filing_obligations ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.filing_obligations FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_filing_obligations_tenant ON regulatory.filing_obligations
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE regulatory.filing_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.filing_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_filing_runs_tenant ON regulatory.filing_runs
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE regulatory.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.incidents FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_incidents_tenant ON regulatory.incidents
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE regulatory.significant_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.significant_changes FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_significant_changes_tenant ON regulatory.significant_changes
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE regulatory.policy_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.policy_records FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_policy_records_tenant ON regulatory.policy_records
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE regulatory.complaints ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.complaints FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_complaints_tenant ON regulatory.complaints
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE regulatory.records ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.records FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_records_tenant ON regulatory.records
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE TABLE IF NOT EXISTS regulatory.outbox (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              UUID NOT NULL,
    event_type          TEXT NOT NULL,
    stream_family       TEXT NOT NULL,
    payload             JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed             BOOLEAN NOT NULL DEFAULT false,
    relayed_at          TIMESTAMPTZ,
    relay_attempts      INTEGER NOT NULL DEFAULT 0,
    next_retry_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_regulatory_outbox_unrelayed
    ON regulatory.outbox (created_at) WHERE relayed = false;
ALTER TABLE regulatory.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_outbox_select ON regulatory.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE POLICY regulatory_outbox_insert ON regulatory.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE POLICY regulatory_outbox_update ON regulatory.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE OR REPLACE FUNCTION regulatory.regulatory_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('regulatory_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS regulatory_outbox_notify ON regulatory.outbox;
CREATE TRIGGER regulatory_outbox_notify AFTER INSERT ON regulatory.outbox
    FOR EACH ROW EXECUTE FUNCTION regulatory.regulatory_notify_outbox();

CREATE TABLE IF NOT EXISTS regulatory.audit_journal (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_regulatory_audit_journal_unpushed
    ON regulatory.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE regulatory.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE regulatory.audit_journal FORCE ROW LEVEL SECURITY;
CREATE POLICY regulatory_audit_journal_dml ON regulatory.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chain8_regulatory_service') THEN
        ALTER ROLE chain8_regulatory_service SET search_path = regulatory, public;
        GRANT USAGE ON SCHEMA regulatory TO chain8_regulatory_service;
        GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA regulatory TO chain8_regulatory_service;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA regulatory TO chain8_regulatory_service;
    END IF;
END $$;
