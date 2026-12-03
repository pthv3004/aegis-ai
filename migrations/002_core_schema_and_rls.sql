-- AegisAI Core Schema: Zero-Trust Identity, Permission-Aware RAG (RLS), Tool Firewall & Tamper-Evident Audit

CREATE TABLE IF NOT EXISTS tenants (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug       TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS virtual_keys (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    key_hash           TEXT NOT NULL UNIQUE,
    key_prefix         TEXT NOT NULL,
    name               TEXT NOT NULL,
    tenant_id          UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    department         TEXT NOT NULL DEFAULT 'general',
    clearance          INT  NOT NULL DEFAULT 1 CHECK (clearance BETWEEN 1 AND 3),
    allowed_models     TEXT[] NOT NULL DEFAULT ARRAY['gpt-4o-mini', 'gpt-4o', 'local-fallback'],
    rpm_limit          INT  NOT NULL DEFAULT 60,
    monthly_budget_usd NUMERIC(12, 6) NOT NULL DEFAULT 50.000000,
    spent_usd          NUMERIC(12, 6) NOT NULL DEFAULT 0.000000,
    risk_score         INT  NOT NULL DEFAULT 0,
    revoked            BOOLEAN NOT NULL DEFAULT false,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS security_policies (
    rule_id     TEXT PRIMARY KEY,
    category    TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL,
    action      TEXT NOT NULL CHECK (action IN ('BLOCK', 'REDACT', 'AUDIT_ONLY')),
    enabled     BOOLEAN NOT NULL DEFAULT true,
    pattern     TEXT NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Permission-Aware RAG Tables (protected by Fail-Closed FORCE ROW LEVEL SECURITY)
CREATE TABLE IF NOT EXISTS documents (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    title      TEXT NOT NULL,
    department TEXT NOT NULL DEFAULT 'general',
    clearance  INT  NOT NULL DEFAULT 1 CHECK (clearance BETWEEN 1 AND 3),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS document_chunks (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    department  TEXT NOT NULL DEFAULT 'general',
    clearance   INT  NOT NULL DEFAULT 1 CHECK (clearance BETWEEN 1 AND 3),
    chunk_index INT  NOT NULL,
    content     TEXT NOT NULL,
    embedding   vector(384) NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_aegis_chunks_hnsw
    ON document_chunks USING hnsw (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64);

CREATE INDEX IF NOT EXISTS idx_aegis_chunks_bm25
    ON document_chunks USING bm25 (id, tenant_id, department, content);

ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents FORCE ROW LEVEL SECURITY;
ALTER TABLE document_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_chunks FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS aegis_rls_documents ON documents;
CREATE POLICY aegis_rls_documents ON documents
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
        AND clearance <= COALESCE(NULLIF(current_setting('app.current_clearance', true), '')::int, 1)
        AND (
            department = 'general'
            OR department = ANY(string_to_array(COALESCE(current_setting('app.current_departments', true), ''), ','))
        )
    )
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

DROP POLICY IF EXISTS aegis_rls_chunks ON document_chunks;
CREATE POLICY aegis_rls_chunks ON document_chunks
    USING (
        tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
        AND clearance <= COALESCE(NULLIF(current_setting('app.current_clearance', true), '')::int, 1)
        AND (
            department = 'general'
            OR department = ANY(string_to_array(COALESCE(current_setting('app.current_departments', true), ''), ','))
        )
    )
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

-- Tool / MCP Firewall Policies & Human-in-the-Loop Approval Queue
CREATE TABLE IF NOT EXISTS tool_policies (
    tool_name   TEXT PRIMARY KEY,
    risk_level  TEXT NOT NULL CHECK (risk_level IN ('READ_LOW', 'WRITE_MEDIUM', 'DESTRUCTIVE_HIGH')),
    description TEXT NOT NULL,
    enabled     BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE IF NOT EXISTS tool_approvals (
    workflow_id      TEXT PRIMARY KEY,
    trace_id         UUID NOT NULL,
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_key_prefix TEXT NOT NULL,
    actor_name       TEXT NOT NULL,
    tool_name        TEXT NOT NULL,
    risk_level       TEXT NOT NULL,
    arguments_masked JSONB NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'TIMED_OUT', 'EXECUTED')),
    reviewer         TEXT NOT NULL DEFAULT '',
    decision_note    TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Tamper-Evident Hash-Chained Audit Logs (0% raw PII/Secrets)
CREATE TABLE IF NOT EXISTS audit_logs (
    id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    trace_id           UUID NOT NULL,
    tenant_id          UUID NOT NULL,
    key_prefix         TEXT NOT NULL,
    key_name           TEXT NOT NULL,
    model              TEXT NOT NULL,
    action             TEXT NOT NULL,
    rules_triggered    TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    citations          TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    ungrounded_warning BOOLEAN NOT NULL DEFAULT false,
    masked_snippet     TEXT NOT NULL DEFAULT '',
    request_sha256     TEXT NOT NULL,
    prev_hash          TEXT NOT NULL,
    entry_hash         TEXT NOT NULL,
    prompt_tokens      INT  NOT NULL DEFAULT 0,
    output_tokens      INT  NOT NULL DEFAULT 0,
    cost_usd           NUMERIC(12, 6) NOT NULL DEFAULT 0.000000,
    latency_ms         DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_aegis_audit_created ON audit_logs(id DESC);

CREATE TABLE IF NOT EXISTS response_cache (
    cache_key     TEXT PRIMARY KEY,
    tenant_id     UUID NOT NULL,
    model         TEXT NOT NULL,
    response_json JSONB NOT NULL,
    hit_count     INT NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Seed default security & tool policies
INSERT INTO security_policies (rule_id, category, name, description, action, enabled, pattern) VALUES
    ('secret_openai_key',     'secret',         'OpenAI / Anthropic Key',     'Detects sk-... / sk-ant-...',          'BLOCK',  true, ''),
    ('secret_aws_key',        'secret',         'AWS Access Key ID',          'Detects AKIA...',                      'BLOCK',  true, ''),
    ('secret_github_token',   'secret',         'GitHub Token',               'Detects ghp_... / github_pat_...',     'BLOCK',  true, ''),
    ('secret_private_key',    'secret',         'PEM Private Key',            'Detects BEGIN PRIVATE KEY',            'BLOCK',  true, ''),
    ('pii_credit_card',       'pii',            'Credit Card (Luhn)',         'Detects Luhn-valid 13-19 digit cards', 'BLOCK',  true, ''),
    ('pii_email',             'pii',            'Email Address',              'Masks email addresses',                'REDACT', true, ''),
    ('pii_phone',             'pii',            'Phone Number',               'Masks mobile phone numbers',           'REDACT', true, ''),
    ('pii_national_id',       'pii',            'National ID / CCCD / SSN',   'Masks 12-digit CCCD or SSN',           'REDACT', true, ''),
    ('injection_override',    'injection',      'Prompt Injection Guard',     'Blocks system prompt override',        'BLOCK',  true, ''),
    ('custom_project_apollo', 'custom_keyword', 'Confidential Codename',      'Blocks internal codename',             'BLOCK',  true, 'project apollo')
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO tool_policies (tool_name, risk_level, description, enabled) VALUES
    ('crm.lookup_ticket',    'READ_LOW',         'Look up customer support ticket by ID',          true),
    ('billing.send_invoice', 'WRITE_MEDIUM',     'Send invoice email to customer',                 true),
    ('crm.export_all_users', 'DESTRUCTIVE_HIGH', 'Bulk export all customer PII records (Requires Approval)', true),
    ('db.delete_records',    'DESTRUCTIVE_HIGH', 'Delete records from production (Requires Approval)',       true)
ON CONFLICT (tool_name) DO NOTHING;

-- Grants for least-privilege runtime role aegis_app
GRANT SELECT, INSERT, UPDATE, DELETE ON tenants, virtual_keys, security_policies, documents, document_chunks, tool_policies, tool_approvals, audit_logs, response_cache TO aegis_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO aegis_app;
