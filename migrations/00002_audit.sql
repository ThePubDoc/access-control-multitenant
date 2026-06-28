-- +goose Up
-- +goose StatementBegin

-- Append-only audit log (D-16 synchronous write, D-17 columns). Every auth event
-- (login, login_failed, refresh, revoke) writes one row through the synchronous
-- audit.Writer. The table is IMMUTABLE for the runtime role: app_user may append
-- and read but can never alter or erase history (T-03-TAMPER), so an insider with
-- the runtime credentials cannot tamper with the evidence trail.
--
-- The column set deliberately has NO place for a raw token, password, or secret
-- (T-03-TOKENLEAK / PITFALLS 14): correlation across rows is by request_id and,
-- where a token must be referenced, by its jti carried in `reason` — never the
-- token itself. id is a UUIDv7 generated application-side (uuid.NewV7, D-15),
-- matching how 00001 handles PKs, so the column has no DB default.
CREATE TABLE audit_events (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL,
    actor_id      uuid,                      -- nullable: a failed login has no known actor
    action        text NOT NULL,             -- 'login' | 'login_failed' | 'refresh' | 'revoke'
    resource_type text,
    resource_id   uuid,
    verdict       text NOT NULL,             -- 'ALLOW' | 'DENY'
    reason        text,                       -- generic reason / jti — never a token
    request_id    text NOT NULL,             -- correlates login -> token -> later decision
    ip            inet,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_events_tenant_id_idx ON audit_events (tenant_id);

-- Row-Level Security mirrors the tenant tables in 00001:
--   ENABLE : policy applies to the non-owner app_user.
--   FORCE  : policy ALSO applies to the table owner (migrations_user), closing
--            the owner bypass (PITFALLS 2).
-- The policy reads current_setting('app.tenant_id', true): an unset GUC yields
-- NULL, the comparison is NULL, and the row is filtered out — fail-closed
-- (PITFALLS 3). Audit writes happen inside RunInTenantTx so the GUC is set.
ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_events
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Append-only for the runtime role (T-03-TAMPER, AUDIT-02): app_user may INSERT
-- and SELECT, but UPDATE and DELETE are REVOKEd so history cannot be altered or
-- erased. These two statements are the load-bearing immutability guarantee and
-- are asserted directly by TestAuditAppendOnly (UPDATE/DELETE must fail 42501).
GRANT INSERT, SELECT ON audit_events TO app_user;
REVOKE UPDATE, DELETE ON audit_events FROM app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS audit_events;
-- +goose StatementEnd
