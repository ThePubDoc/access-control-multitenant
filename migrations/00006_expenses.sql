-- +goose Up
-- +goose StatementBegin

-- Expense data model (D-02). Phase 4 introduces the single new business table the
-- Expense domain service owns: an expense belongs to one tenant, names a
-- department, carries an amount, and moves pending -> approved (ABAC-gated) or
-- rejected. amount is numeric in WHOLE units, matching the seeded approval_limit
-- scale (D-02/A1) so the demo policy "resource.amount lte subject.approval_limit"
-- compares like for like.
--
-- The table mirrors the three-layer isolation proven in 00001/00003/00005: a
-- tenant_id column, ENABLE + FORCE ROW LEVEL SECURITY, a tenant_isolation policy
-- reading NULLIF(current_setting('app.tenant_id', true), '')::uuid (unset GUC =>
-- NULL => zero rows, fail-closed, PITFALLS 3), and a non-owner GRANT to app_user.
-- FORCE closes the table-owner (migrations_user) RLS bypass (PITFALLS 2) — the
-- prohibition this migration must not violate. UUIDv7 PKs are generated
-- application-side (uuid.NewV7, D-15), so the id column carries no DB default,
-- matching every prior table.

-- expenses: one expense per (tenant, department, amount, status, creator). status
-- is CHECK-constrained to the three lifecycle states and defaults to 'pending';
-- created_by references the user who recorded it (FK to users). The
-- (tenant_id, status) index backs the common "list pending expenses for a tenant"
-- read; the tenant_id index backs the generic tenant-scoped list.
CREATE TABLE expenses (
    id         uuid PRIMARY KEY,                       -- UUIDv7, app-side (no DB default)
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    department text NOT NULL,                          -- ABAC resource attribute
    amount     numeric NOT NULL,                       -- whole units (A1)
    status     text NOT NULL
                   CHECK (status IN ('pending', 'approved', 'rejected'))
                   DEFAULT 'pending',
    created_by uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX expenses_tenant_id_idx ON expenses (tenant_id);
CREATE INDEX expenses_tenant_status_idx ON expenses (tenant_id, status);

-- Row-Level Security on the new table.
--   ENABLE : policy applies to the non-owner app_user.
--   FORCE  : policy ALSO applies to the table owner (migrations_user), closing
--            the owner bypass (PITFALLS 2).
-- Policy reads current_setting('app.tenant_id', true): unset GUC => NULL =>
-- comparison NULL => zero rows, fail-closed (PITFALLS 3).
ALTER TABLE expenses ENABLE ROW LEVEL SECURITY;
ALTER TABLE expenses FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON expenses
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- app_user is a NON-OWNER. Grant only the runtime DML it needs.
GRANT SELECT, INSERT, UPDATE, DELETE ON expenses TO app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS expenses;
-- +goose StatementEnd
