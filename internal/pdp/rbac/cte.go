// Package rbac is the coarse-grained half of the PDP decision: it turns a
// subject's effective permission set — the permission NAMES resolved by the
// recursive-CTE walk over the role hierarchy (parent_role_id, D-09/RBAC-03) —
// into a single grant/deny boolean for a (resource_type, action) pair.
//
// The CTE itself lives in the generated sqlc query GetEffectivePermissions
// (internal/auth/db) and is invoked tenant-scoped by internal/pdp/store under
// RunInTenantTx. This package owns only the membership rule on the resulting
// set, kept separate so it stays a pure, table-testable function with no DB or
// RLS concerns.
//
// Permission naming (D-08): permissions are structured "resource_type:action"
// strings (e.g. "expense:approve", "user:create"). A CheckPermission for
// (resource_type, action) is granted iff the effective set contains an exact
// match OR a matching wildcard. RBAC is a GATE, not a deny source: an empty or
// non-matching set yields false (no ALLOW is ever synthesized from emptiness),
// which the engine combiner turns into the closed-world default-deny.
package rbac

// wildcard is the segment that matches any resource_type or any action in a
// permission name (D-08), e.g. "expense:*" or the admin "*:*".
const wildcard = "*"

// HasPermission reports whether the effective permission set grants the action
// on the resource type. It is true iff set contains any of:
//
//	"{resourceType}:{action}"  — the exact permission
//	"{resourceType}:*"         — every action on the resource type
//	"*:*"                      — every action on every resource type (admin)
//
// Wildcard and exact grants are equivalent — there is no ordering or precedence,
// because RBAC only ever GRANTS here (deny-overrides is the ABAC layer's job, in
// the engine combiner). An empty set, or any set lacking all three forms, yields
// false: the closed-world default-deny is preserved (no ALLOW from an empty set).
//
// resourceType and action are matched literally; this function does not itself
// treat a "*" passed AS resourceType/action specially — wildcards live in the
// granted permission names, not in the checked request.
func HasPermission(set []string, resourceType, action string) bool {
	exact := resourceType + ":" + action
	resourceAny := resourceType + ":" + wildcard
	all := wildcard + ":" + wildcard

	for _, perm := range set {
		switch perm {
		case exact, resourceAny, all:
			return true
		}
	}
	return false
}

// PermissionName builds the canonical "resource_type:action" permission name
// (D-08) from its parts. It is the single place that defines the separator, so
// the matcher above and any caller that needs to render a permission name agree.
func PermissionName(resourceType, action string) string {
	return resourceType + ":" + action
}
