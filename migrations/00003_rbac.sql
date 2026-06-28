-- +goose Up
-- +goose StatementBegin

-- RBAC schema (D-21). Phase 1 defines the FULL role/permission model so the
-- JWT `roles[]` claim is populated from real rows and later phases never have to
-- reshape these tables. The evaluation/enforcement ENGINE is Phase 2 — this
-- migration is schema ONLY (tables, the role hierarchy column, RLS, grants).
--
-- Every table is tenant-scoped and mirrors the three-layer isolation from
-- 00001/00002: a tenant_id column, ENABLE + FORCE ROW LEVEL SECURITY, a
-- tenant_isolation policy reading NULLIF(current_setting('app.tenant_id', true), '')::uuid
-- (unset GUC => NULL => zero rows, fail-closed, PITFALLS 3), and a non-owner
-- GRANT to app_user. UUIDv7 PKs are generated application-side (uuid.NewV7,
-- D-15), so columns carry no DB default — matching 00001/00002.

-- roles: a named role within a tenant. parent_role_id models the role hierarchy
-- (D-21): a role may inherit from a parent role in the same tenant. The
-- self-reference is NULL for top-level roles (e.g. tenant_admin).
CREATE TABLE roles (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES tenants (id),
    name           text NOT NULL,                 -- 'tenant_admin' | 'member' | ...
    parent_role_id uuid REFERENCES roles (id),    -- NULL = no parent (hierarchy root)
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE INDEX roles_tenant_id_idx ON roles (tenant_id);

-- permissions: a named permission within a tenant. The PDP (Phase 2) resolves
-- these live; they are never embedded in the token (AUTH-05).
CREATE TABLE permissions (
    id         uuid PRIMARY KEY,
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    name       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE INDEX permissions_tenant_id_idx ON permissions (tenant_id);

-- role_permissions: many-to-many between roles and permissions. tenant_id is
-- carried so the join table is itself RLS-scoped (a cross-tenant link is
-- impossible under the policy).
CREATE TABLE role_permissions (
    role_id       uuid NOT NULL REFERENCES roles (id),
    permission_id uuid NOT NULL REFERENCES permissions (id),
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    PRIMARY KEY (role_id, permission_id)
);

CREATE INDEX role_permissions_tenant_id_idx ON role_permissions (tenant_id);

-- user_roles: assigns a role to a user within a tenant. tenant_id is carried so
-- this table is RLS-scoped too; the role-name lookup at login joins through here.
CREATE TABLE user_roles (
    user_id    uuid NOT NULL REFERENCES users (id),
    role_id    uuid NOT NULL REFERENCES roles (id),
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);

CREATE INDEX user_roles_tenant_id_idx ON user_roles (tenant_id);

-- Row-Level Security on every RBAC table.
--   ENABLE : policy applies to the non-owner app_user.
--   FORCE  : policy ALSO applies to the table owner (migrations_user), closing
--            the owner bypass (PITFALLS 2).
-- Policy reads current_setting('app.tenant_id', true): unset GUC => NULL =>
-- comparison NULL => zero rows, fail-closed (PITFALLS 3).
ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE roles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON roles
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE permissions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON permissions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE role_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE role_permissions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON role_permissions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE user_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_roles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_roles
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- app_user is a NON-OWNER. Grant only the runtime DML it needs on each table.
GRANT SELECT, INSERT, UPDATE, DELETE ON roles TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON permissions TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON role_permissions TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON user_roles TO app_user;

-- Tenant routing/resolution policy.
--
-- Login is tenant-SCOPED but tenant context does not yet exist when a request
-- arrives bearing only a slug ("acme") — the slug -> id mapping is the routing
-- step that PRECEDES the per-tenant RLS context. The base tenant_isolation
-- policy on `tenants` (00001) filters by `id = current_setting('app.tenant_id')`,
-- which yields zero rows before the GUC is set, so a slug lookup cannot run
-- under it. This additional PERMISSIVE policy lets app_user read a tenant row
-- for resolution. PostgreSQL OR-combines permissive policies, so `tenants`
-- SELECT becomes readable for routing.
--
-- Scope of the tradeoff (documented deliberately): this widens read access for
-- the `tenants` table ONLY (id, slug, status, timestamps — non-sensitive
-- routing metadata). It does NOT touch users, roles, permissions, user_roles,
-- or audit_events, all of which remain strictly id/tenant-scoped under their
-- own FORCE-RLS tenant_isolation policies. Cross-tenant DATA isolation
-- (the core invariant) is unaffected.
--
-- Coherence with the refresh/revoke path: those carry tenant_id inside the
-- opaque token, so they enter the per-tenant RLS context directly and need no
-- permissive policy. Login cannot — the client presents only a slug, with no
-- prior credential — so the slug->id routing read is unavoidable here. Both
-- paths share the same principle: establish the correct tenant context before
-- touching any tenant-scoped business data.
--
-- Hardened: scope the permissive read to LIVE routing records (deleted_at IS
-- NULL). Suspended tenants still resolve so login can apply the D-25 denial;
-- soft-deleted tenants are not enumerable.
CREATE POLICY tenant_slug_lookup ON tenants
    FOR SELECT
    USING (deleted_at IS NULL);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS role_permissions;
DROP TABLE IF EXISTS permissions;
DROP TABLE IF EXISTS roles;
-- +goose StatementEnd
