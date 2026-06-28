-- Audit query source. Generated into internal/auth/db (package db).
-- The INSERT runs through a pgx.Tx bound by RunInTenantTx, which has already
-- issued set_config('app.tenant_id', $1, true); RLS scopes the row to the
-- tenant. tenant_id is still passed explicitly as defense-in-depth. There is
-- deliberately NO query that UPDATEs or DELETEs audit_events — the table is
-- append-only for the runtime role (AUDIT-02), and the absence of such a query
-- mirrors that immutability at the code layer.

-- name: InsertAuditEvent :exec
INSERT INTO audit_events (
    id, tenant_id, actor_id, action, resource_type,
    resource_id, verdict, reason, request_id, ip
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);
