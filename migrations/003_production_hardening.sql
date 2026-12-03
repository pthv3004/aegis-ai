-- Phase 1 Production Hardening: True WORM Audit, Keyring HMAC, Actor Identity, Residency, RBAC, Appeals, Providers

-- SEC-01: True WORM on audit_logs (aegis_app can NEVER UPDATE or DELETE audit history!)
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM aegis_app;
GRANT SELECT, INSERT ON audit_logs TO aegis_app;

-- Tenants: Data Residency, ZDR & Emergency Freeze
ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS allowed_regions TEXT[] NOT NULL DEFAULT ARRAY['global', 'us', 'eu', 'vn'],
    ADD COLUMN IF NOT EXISTS require_zdr     BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS frozen          BOOLEAN NOT NULL DEFAULT false;

-- Virtual Keys: Real Employee Identity, Expiry, Auto-Quarantine
ALTER TABLE virtual_keys
    ADD COLUMN IF NOT EXISTS actor_email          TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS actor_name           TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS actor_pseudonym      TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS expires_at           TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS suspended            BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS quarantine_threshold INT NOT NULL DEFAULT 50;

-- Audit Logs: Severity, Activity Type, Provider, Pseudonym, HMAC Key ID, Retention TTL
ALTER TABLE audit_logs
    ADD COLUMN IF NOT EXISTS severity          TEXT NOT NULL DEFAULT 'LOW',
    ADD COLUMN IF NOT EXISTS activity_type     TEXT NOT NULL DEFAULT 'chat',
    ADD COLUMN IF NOT EXISTS provider          TEXT NOT NULL DEFAULT 'primary',
    ADD COLUMN IF NOT EXISTS actor_pseudonym   TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS department        TEXT NOT NULL DEFAULT 'general',
    ADD COLUMN IF NOT EXISTS hmac_key_id       TEXT NOT NULL DEFAULT 'k1',
    ADD COLUMN IF NOT EXISTS snippet_expires_at TIMESTAMPTZ;

-- SEC-03: Clearance-Scoped Cache + TTL
ALTER TABLE response_cache
    ADD COLUMN IF NOT EXISTS department TEXT NOT NULL DEFAULT 'general',
    ADD COLUMN IF NOT EXISTS clearance  INT  NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '1 hour');

-- SEC-02: Admin RBAC Users (4 distinct enterprise roles)
CREATE TABLE IF NOT EXISTS admin_users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('super_admin', 'secops_manager', 'dept_manager', 'auditor')),
    department    TEXT NOT NULL DEFAULT 'all',
    token_hash    TEXT NOT NULL,
    active        BOOLEAN NOT NULL DEFAULT true,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Multi-Provider Registry (Residency & ZDR aware)
CREATE TABLE IF NOT EXISTS providers (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('openai', 'gemini', 'anthropic', 'ollama')),
    base_url   TEXT NOT NULL,
    region     TEXT NOT NULL DEFAULT 'global',
    is_zdr     BOOLEAN NOT NULL DEFAULT false,
    priority   INT  NOT NULL DEFAULT 1,
    enabled    BOOLEAN NOT NULL DEFAULT true
);

-- Employee Quarantine Appeals (False-Positive Unblock Workflow)
CREATE TABLE IF NOT EXISTS exception_appeals (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    key_id          UUID NOT NULL REFERENCES virtual_keys(id) ON DELETE CASCADE,
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_pseudonym TEXT NOT NULL,
    reason          TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')) DEFAULT 'PENDING',
    reviewer        TEXT NOT NULL DEFAULT '',
    decision_note   TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Alert & SIEM Webhooks
CREATE TABLE IF NOT EXISTS alert_webhooks (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  UUID REFERENCES tenants(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    url        TEXT NOT NULL,
    events     TEXT[] NOT NULL DEFAULT ARRAY['CRITICAL_LEAK', 'AUTO_QUARANTINE', 'TOOL_PENDING', 'BUDGET_80'],
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Seed default providers (including local Ollama for real local model execution)
INSERT INTO providers (id, name, kind, base_url, region, is_zdr, priority, enabled) VALUES
    ('openai-primary',   'OpenAI US',        'openai',    'https://api.openai.com/v1',                     'us',     false, 1, true),
    ('gemini-primary',   'Google Gemini',    'gemini',    'https://generativelanguage.googleapis.com/v1beta', 'global', false, 2, true),
    ('anthropic-zdr',    'Anthropic ZDR',    'anthropic', 'https://api.anthropic.com/v1',                  'us',     true,  3, true),
    ('ollama-local',     'Ollama On-Premise','ollama',    'http://host.docker.internal:11434',             'vn',     true,  4, true)
ON CONFLICT (id) DO NOTHING;

-- Seed 4 RBAC admin personas (token_hash = SHA-256 of dev login tokens)
-- super@aegis.local  -> aegis-super-dev
-- secops@aegis.local -> aegis-secops-admin-dev
-- sales.mgr@aegis.local -> aegis-sales-mgr-dev
-- auditor@aegis.local -> aegis-auditor-dev
INSERT INTO admin_users (email, name, role, department, token_hash) VALUES
    ('super@aegis.local',     'Platform Super Admin', 'super_admin',    'all',   encode(sha256('aegis-super-dev'::bytea), 'hex')),
    ('secops@aegis.local',    'SecOps Manager',       'secops_manager', 'all',   encode(sha256('aegis-secops-admin-dev'::bytea), 'hex')),
    ('sales.mgr@aegis.local', 'Sales Dept Manager',   'dept_manager',   'sales', encode(sha256('aegis-sales-mgr-dev'::bytea), 'hex')),
    ('auditor@aegis.local',   'Compliance Auditor',   'auditor',        'all',   encode(sha256('aegis-auditor-dev'::bytea), 'hex'))
ON CONFLICT (email) DO NOTHING;

GRANT SELECT, INSERT, UPDATE, DELETE ON admin_users, providers, exception_appeals, alert_webhooks TO aegis_app;
