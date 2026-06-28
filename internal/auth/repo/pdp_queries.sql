-- PDP query source (RBAC eval + ABAC policy/attribute reads + PAP mutations).
-- Generated into internal/auth/db (package db). Every query runs through a
-- pgx.Tx bound by RunInTenantTx, which has already issued
-- set_config('app.tenant_id', $1, true); RLS scopes every row to the tenant.
-- tenant_id is still passed explicitly as defense-in-depth (PITFALLS 13).
--
-- The read queries here back the closed-world decision pipeline:
--   GetEffectivePermissions   -> RBAC gate (recursive CTE over parent_role_id)
--   GetPoliciesForResourceAction / GetConditionsForPolicies -> ABAC policies
--   GetUserAttributes         -> server-resolved subject attributes (D-07)
-- The PAP mutations back the runtime admin CRUD (D-17); each is followed by a
-- Redis version INCR in Go (D-16). Engine wiring for these arrives in later
-- waves; this wave lands the schema-checked query layer.

-- GetEffectivePermissions resolves a user's effective permission NAMES: the
-- permissions of the user's directly-assigned roles plus every ancestor role
-- reached via parent_role_id (D-09, RBAC-03). The CYCLE clause (PG14+) detects a
-- revisited role id and stops recursing, so a bad parent edge that forms a cycle
-- can never loop forever (PITFALLS 6). Runs inside RunInTenantTx(tenantID): RLS
-- scopes user_roles / roles / role_permissions / permissions to the tenant, so a
-- cross-tenant role can never surface.
-- name: GetEffectivePermissions :many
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
SELECT DISTINCT p.name AS permission_name
FROM effective_roles er
JOIN role_permissions rp ON rp.role_id = er.id
JOIN permissions p ON p.id = rp.permission_id;

-- GetPoliciesForResourceAction returns the applicable ABAC policy heads for a
-- (resource_type, action) within the tenant, highest priority first (tie-broken
-- by id for determinism). The engine evaluates each policy's AND'd conditions
-- with deny-overrides (D-06).
-- name: GetPoliciesForResourceAction :many
SELECT id, effect, priority
FROM policies
WHERE tenant_id = $1
  AND resource_type = $2
  AND action = $3
ORDER BY priority DESC, id;

-- GetConditionsForPolicies loads the typed condition rows for a set of policy
-- ids. The Go layer groups them by policy_id; a policy matches iff all its
-- conditions evaluate true (AND). tenant_id is passed so the read stays scoped
-- even though the policy_id FK already constrains the rows.
-- name: GetConditionsForPolicies :many
SELECT policy_id, attribute_key, operator, value, value_type
FROM policy_conditions
WHERE tenant_id = $1
  AND policy_id = ANY($2::uuid[]);

-- GetUserAttributes returns the SERVER-RESOLVED subject attributes for a user
-- (D-07/D-11). These are the only source of subject facts; caller-supplied
-- subject.* context keys are ignored by the engine.
-- name: GetUserAttributes :many
SELECT key, value, value_type
FROM user_attributes
WHERE tenant_id = $1
  AND user_id = $2;

-- CreatePermission inserts a permission named resource_type:action (D-08).
-- name: CreatePermission :one
INSERT INTO permissions (id, tenant_id, name)
VALUES ($1, $2, $3)
RETURNING id, tenant_id, name, created_at;

-- AssignPermissionToRole attaches a permission to a role. The composite PK
-- (role_id, permission_id) makes re-attachment a conflict the caller can ignore.
-- name: AssignPermissionToRole :exec
INSERT INTO role_permissions (role_id, permission_id, tenant_id)
VALUES ($1, $2, $3)
ON CONFLICT (role_id, permission_id) DO NOTHING;

-- CreatePolicy inserts an ABAC policy head; conditions are inserted separately.
-- name: CreatePolicy :one
INSERT INTO policies (id, tenant_id, resource_type, action, effect, priority)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id, tenant_id, resource_type, action, effect, priority, created_at;

-- CreatePolicyCondition inserts one typed condition row under a policy.
-- name: CreatePolicyCondition :exec
INSERT INTO policy_conditions (id, policy_id, tenant_id, attribute_key, operator, value, value_type)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- UpsertUserAttribute sets or updates one subject attribute, keyed by
-- (tenant_id, user_id, key). The seed and PAP both use it idempotently.
-- name: UpsertUserAttribute :exec
INSERT INTO user_attributes (id, user_id, tenant_id, key, value, value_type)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (tenant_id, user_id, key)
DO UPDATE SET value = EXCLUDED.value, value_type = EXCLUDED.value_type;

-- GetPermissionByName resolves a permission id by (tenant_id, name) so the seed
-- can ensure a permission idempotently (permissions has no unique-name
-- constraint, so the seed checks existence before inserting).
-- name: GetPermissionByName :one
SELECT id, tenant_id, name, created_at
FROM permissions
WHERE tenant_id = $1
  AND name = $2
LIMIT 1;

-- CountPoliciesForResourceAction reports how many policies already exist for a
-- (resource_type, action) in the tenant, letting the seed insert the demo policy
-- only once (idempotent re-run).
-- name: CountPoliciesForResourceAction :one
SELECT count(*)
FROM policies
WHERE tenant_id = $1
  AND resource_type = $2
  AND action = $3;

-- SetRoleParent sets a role's parent_role_id, establishing a hierarchy edge. The
-- seed uses it to make approver inherit from member idempotently (re-running just
-- re-sets the same parent).
-- name: SetRoleParent :exec
UPDATE roles
SET parent_role_id = $3
WHERE tenant_id = $1
  AND id = $2;
