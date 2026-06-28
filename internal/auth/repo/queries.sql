-- sqlc query source. Generated into internal/auth/db (package db).
-- Every query runs through a pgx.Tx bound by RunInTenantTx, which has already
-- issued set_config('app.tenant_id', $1, true); RLS scopes the rows. Queries
-- that touch tenant data still pass tenant_id explicitly as defense-in-depth.

-- name: CreateTenant :one
INSERT INTO tenants (id, slug, status)
VALUES ($1, $2, $3)
RETURNING id, slug, status, created_at, deleted_at;

-- name: CreateUser :one
INSERT INTO users (id, tenant_id, email, password_hash, status)
VALUES ($1, $2, $3, $4, $5)
RETURNING id, tenant_id, email, password_hash, status, created_at, deleted_at;

-- name: GetUserByTenantAndEmail :one
SELECT id, tenant_id, email, password_hash, status, created_at, deleted_at
FROM users
WHERE tenant_id = $1
  AND email = $2
  AND deleted_at IS NULL;

-- CountUsers is the RLS guarantee-test seam: a bare count with NO WHERE
-- tenant_id. Inside RunInTenantTx the RLS policy is the only thing filtering
-- the rows, so this proves isolation is enforced by the database, not the query.
-- name: CountUsers :one
SELECT count(*) FROM users;

-- CountUserByID counts a user by primary key alone (the classic IDOR shape:
-- no tenant predicate). Inside another tenant's context RLS must return 0.
-- name: CountUserByID :one
SELECT count(*) FROM users WHERE id = $1;
