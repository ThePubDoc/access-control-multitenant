-- +goose Up
-- +goose StatementBegin

-- ABAC policy schema (D-10/D-11). Phase 2 introduces the fine-grained policy
-- store the PDP evaluates: policy heads, their typed condition rows, and the
-- subject attributes resolved SERVER-SIDE (never trusted from the caller, D-07).
-- This migration is schema ONLY; the evaluation engine and the recursive RBAC
-- CTE land in later waves.
--
-- Every table mirrors the three-layer isolation proven in 00001/00003: a
-- tenant_id column, ENABLE + FORCE ROW LEVEL SECURITY, a tenant_isolation policy
-- reading NULLIF(current_setting('app.tenant_id', true), '')::uuid (unset GUC =>
-- NULL => zero rows, fail-closed, PITFALLS 3), and a non-owner GRANT to app_user.
-- UUIDv7 PKs are generated application-side (uuid.NewV7, D-15), so columns carry
-- no DB default — matching 00001/00003.

-- policies: one ABAC rule head per (resource_type, action, effect). Conditions
-- live in policy_conditions and are AND'd within a policy; OR across rules =
-- multiple policies. priority orders policies when several match (higher first).
CREATE TABLE policies (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    resource_type text NOT NULL,                 -- 'expense'
    action        text NOT NULL,                 -- 'approve'
    effect        text NOT NULL CHECK (effect IN ('allow', 'deny')),
    priority      int  NOT NULL DEFAULT 0,        -- ordering when multiple match
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX policies_tenant_id_idx ON policies (tenant_id);
CREATE INDEX policies_lookup_idx ON policies (tenant_id, resource_type, action);

-- policy_conditions: typed condition rows. operator + value_type are constrained
-- to the fixed enums (D-12). attribute_key is namespaced: 'subject.department',
-- 'resource.amount', 'env.*'. value holds the comparison RHS as text; value_type
-- drives coercion at eval time. A '@'-prefixed value is a live attribute
-- reference (e.g. '@resource.department'), resolved at eval time so a condition
-- can compare two attributes (the demo expense rule); a plain value is a literal.
CREATE TABLE policy_conditions (
    id            uuid PRIMARY KEY,
    policy_id     uuid NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    attribute_key text NOT NULL,                 -- 'subject.department' | 'resource.amount'
    operator      text NOT NULL
                      CHECK (operator IN ('eq', 'neq', 'lt', 'lte', 'gt', 'gte', 'in', 'contains')),
    value         text NOT NULL,                 -- literal RHS, or '@attr' reference
    value_type    text NOT NULL CHECK (value_type IN ('string', 'number', 'bool')),
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX policy_conditions_tenant_id_idx ON policy_conditions (tenant_id);
CREATE INDEX policy_conditions_policy_id_idx ON policy_conditions (policy_id);

-- user_attributes: subject attributes resolved SERVER-SIDE only (D-07/D-11).
-- (tenant_id, user_id, key) is unique. Seed sets department + approval_limit.
CREATE TABLE user_attributes (
    id         uuid PRIMARY KEY,
    user_id    uuid NOT NULL REFERENCES users (id),
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    key        text NOT NULL,                    -- 'department' | 'approval_limit'
    value      text NOT NULL,
    value_type text NOT NULL CHECK (value_type IN ('string', 'number', 'bool')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id, key)
);

CREATE INDEX user_attributes_tenant_id_idx ON user_attributes (tenant_id);
CREATE INDEX user_attributes_user_idx ON user_attributes (tenant_id, user_id);

-- Row-Level Security on every new table.
--   ENABLE : policy applies to the non-owner app_user.
--   FORCE  : policy ALSO applies to the table owner (migrations_user), closing
--            the owner bypass (PITFALLS 2).
-- Policy reads current_setting('app.tenant_id', true): unset GUC => NULL =>
-- comparison NULL => zero rows, fail-closed (PITFALLS 3).
ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON policies
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE policy_conditions ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_conditions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON policy_conditions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE user_attributes ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_attributes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_attributes
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- app_user is a NON-OWNER. Grant only the runtime DML it needs on each table.
GRANT SELECT, INSERT, UPDATE, DELETE ON policies TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON policy_conditions TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON user_attributes TO app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS user_attributes;
DROP TABLE IF EXISTS policy_conditions;
DROP TABLE IF EXISTS policies;
-- +goose StatementEnd
