-- User-management query source (D-03/D-06). Generated into internal/auth/db
-- (package db). Every query runs through a pgx.Tx bound by RunInTenantTx, which
-- has already issued set_config('app.tenant_id', $1, true); RLS scopes the rows
-- to the tenant. tenant_id is still passed explicitly as defense-in-depth atop
-- RLS (the CountUserByID precedent, PITFALLS 13). All queries are
-- sqlc-parameterized — no string-built SQL (V5/SQLi prohibition).
--
-- The user lifecycle reads/writes here back the User Management service (D-03):
-- CreateUser/GetUserByTenantAndEmail/AssignUserRole/GetRoleByName already exist
-- (queries.sql, auth_queries.sql) and are reused; this file adds the list/get/
-- deactivate operations plus the escalation-guard role-set query.

-- ListUsers returns a page of LIVE users in the tenant (deleted_at IS NULL),
-- ordered by email for a stable page. tenant_id scopes the read; RLS is the
-- backstop. password_hash is deliberately NOT selected — the projection carries
-- no secret material.
-- name: ListUsers :many
SELECT id, tenant_id, email, status, created_at
FROM users
WHERE tenant_id = $1
  AND deleted_at IS NULL
ORDER BY email
LIMIT $2 OFFSET $3;

-- GetUserByID loads one LIVE user by (id, tenant_id). A foreign-tenant id (or a
-- soft-deleted user) yields zero rows (pgx.ErrNoRows -> NotFound, the IDOR
-- backstop, PITFALLS 4). No password_hash in the projection.
-- name: GetUserByID :one
SELECT id, tenant_id, email, status, created_at
FROM users
WHERE id = $1
  AND tenant_id = $2
  AND deleted_at IS NULL;

-- DeactivateUser suspends (soft-deletes) a LIVE user: status -> 'suspended' and
-- deleted_at -> now(). The deleted_at IS NULL guard makes it idempotent — a
-- second deactivation affects zero rows. Returns the affected row count so the
-- service distinguishes "deactivated" from "already-gone / not found".
-- name: DeactivateUser :execrows
UPDATE users
SET status = 'suspended',
    deleted_at = now()
WHERE id = $1
  AND tenant_id = $2
  AND deleted_at IS NULL;

-- GetEffectiveRolesForUser resolves a user's effective role SET — the ids AND
-- names of the user's directly-assigned roles plus every ancestor role reached
-- via parent_role_id (D-06, Pattern 4). It is the sibling of GetEffectivePermissions
-- (pdp_queries.sql): same recursive CTE shape over the role hierarchy, but it
-- returns the ROLES themselves (for the privilege-escalation guard's role-rank
-- comparison) rather than the permissions they grant. The CYCLE clause (PG14+)
-- detects a revisited role id and stops, so a bad parent edge forming a cycle can
-- never loop forever (PITFALLS 6). Runs inside RunInTenantTx(tenantID): RLS scopes
-- user_roles / roles to the tenant, so a cross-tenant role can never surface.
-- name: GetEffectiveRolesForUser :many
WITH RECURSIVE effective_roles AS (
    SELECT r.id, r.parent_role_id
    FROM user_roles ur
    JOIN roles r ON r.id = ur.role_id
    WHERE ur.user_id = $1 AND ur.tenant_id = $2
  UNION
    SELECT pr.id, pr.parent_role_id
    FROM roles pr
    JOIN effective_roles er ON pr.id = er.parent_role_id
) CYCLE id SET is_cycle USING path
SELECT DISTINCT r.id, r.name
FROM effective_roles er
JOIN roles r ON r.id = er.id;
