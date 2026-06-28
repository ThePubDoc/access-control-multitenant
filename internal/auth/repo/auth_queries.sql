-- Auth query source (RBAC + login). Generated into internal/auth/db (package db).
-- Every query runs through a pgx.Tx bound by RunInTenantTx, which has already
-- issued set_config('app.tenant_id', $1, true); RLS scopes the rows to the
-- tenant. Queries that touch tenant data still pass tenant_id explicitly as
-- defense-in-depth (PITFALLS 13).

-- GetTenantBySlug resolves the tenant routing record by slug. This runs OUTSIDE
-- a tenant RLS context (the slug -> id mapping precedes tenant context); the
-- tenant_slug_lookup policy (00003) permits the SELECT. Excludes soft-deleted
-- tenants (D-25). The status column is returned so login can deny a suspended
-- tenant.
-- name: GetTenantBySlug :one
SELECT id, slug, status, created_at, deleted_at
FROM tenants
WHERE slug = $1
  AND deleted_at IS NULL;

-- CreateRole inserts a role within a tenant. parent_role_id may be NULL for a
-- hierarchy root (e.g. tenant_admin). Used by the tenant+admin seed (D-10).
-- name: CreateRole :one
INSERT INTO roles (id, tenant_id, name, parent_role_id)
VALUES ($1, $2, $3, $4)
RETURNING id, tenant_id, name, parent_role_id, created_at;

-- GetRoleByName resolves a role by (tenant_id, name) so the seed can assign an
-- already-existing base role idempotently.
-- name: GetRoleByName :one
SELECT id, tenant_id, name, parent_role_id, created_at
FROM roles
WHERE tenant_id = $1
  AND name = $2;

-- AssignUserRole links a user to a role within a tenant. The composite PK
-- (user_id, role_id) makes re-assignment a conflict the caller can ignore.
-- name: AssignUserRole :exec
INSERT INTO user_roles (user_id, role_id, tenant_id)
VALUES ($1, $2, $3)
ON CONFLICT (user_id, role_id) DO NOTHING;

-- GetUserRoleNames returns the role NAMES assigned to a user within a tenant.
-- This is the source of the access-token roles[] claim (AUTH-05) — names only,
-- never permissions. The join through user_roles -> roles is RLS-scoped on both
-- sides, so a cross-tenant role can never surface here.
-- name: GetUserRoleNames :many
SELECT r.name
FROM user_roles ur
JOIN roles r ON r.id = ur.role_id
WHERE ur.user_id = $1
  AND ur.tenant_id = $2
ORDER BY r.name;

-- GetUserAndTenantStatus reads the user's status and its tenant's status in one
-- row so refresh can re-check both (D-25): a suspended/deleted user OR a
-- suspended/deleted tenant must be denied refresh even with a valid token. The
-- join + the deleted_at IS NULL guards mean a soft-deleted user or tenant yields
-- zero rows (treated as not-active). Runs inside the tenant RLS context.
-- name: GetUserAndTenantStatus :one
SELECT u.status AS user_status, t.status AS tenant_status
FROM users u
JOIN tenants t ON t.id = u.tenant_id
WHERE u.id = $1
  AND u.tenant_id = $2
  AND u.deleted_at IS NULL
  AND t.deleted_at IS NULL;
