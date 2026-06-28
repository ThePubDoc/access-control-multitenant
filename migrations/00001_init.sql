-- +goose Up
-- +goose StatementBegin

-- Tenants. UUIDv7 PKs are generated application-side (uuid.NewV7, D-15) and
-- passed in, so the column has no DB default. Soft delete via deleted_at (D-25).
CREATE TABLE tenants (
    id          uuid PRIMARY KEY,
    slug        text NOT NULL UNIQUE,                       -- 'acme', 'globex'
    status      text NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'suspended')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    deleted_at  timestamptz
);

-- Users. Per-tenant email uniqueness (D-05): the same email may exist in
-- different tenants as distinct identities. password_hash holds an argon2id
-- PHC string (populated in a later plan).
CREATE TABLE users (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    email         text NOT NULL,
    password_hash text NOT NULL DEFAULT '',
    status        text NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active', 'suspended', 'invited')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    deleted_at    timestamptz,
    UNIQUE (tenant_id, email)
);

CREATE INDEX users_tenant_id_idx ON users (tenant_id);

-- Row-Level Security on every tenant-scoped table.
--   ENABLE  : policies apply to non-owner roles (app_user).
--   FORCE   : policies ALSO apply to the table owner (migrations_user), closing
--             the table-owner bypass (PITFALLS 2).
-- Policy uses current_setting('app.tenant_id', true): the `true` (missing_ok)
-- arg means an unset GUC yields NULL, the comparison is NULL, and the row is
-- filtered out — fail-closed, zero rows, no error (PITFALLS 3).
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenants
    USING (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON users
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- app_user is a NON-OWNER. Grant only the runtime DML it needs; it owns nothing.
GRANT SELECT, INSERT, UPDATE, DELETE ON tenants TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON users TO app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS tenants;
-- +goose StatementEnd
