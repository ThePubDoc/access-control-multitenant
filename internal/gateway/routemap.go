// Package gateway holds the gateway's declarative routing policy: the static
// route→required-role table the coarse-RBAC middleware consults (D-10) and the
// tenant-addressable route table the tenant guard parses {tid} from (D-11).
//
// These tables are pure data + pure helpers with no HTTP or PDP dependency
// (SC-4): the gateway decides coarse authz from the user-JWT claims and this
// static map alone. They live here (not in the middleware package) so they are
// unit-testable without standing up a router and so the cmd/gateway wiring owns
// the single source of route policy.
package gateway

import (
	"net/http"
	"strings"
)

// tenantPathPrefix is the fixed prefix that marks a tenant-addressable route.
// A request path of the form /api/v1/tenants/{tid}/... carries the tenant id in
// the segment immediately after this prefix (D-11).
const tenantPathPrefix = "/api/v1/tenants/"

// RoleTenantAdmin is the coarse role required for the administrative subtree
// (D-10). It mirrors the auth service's tenant_admin role name; kept local so
// the gateway carries no import dependency on the auth service package.
const RoleTenantAdmin = "tenant_admin"

// RouteRule is one entry in the static coarse-RBAC table (D-10): a request whose
// method matches Method (empty Method = any method) AND whose path satisfies the
// rule's path predicate requires RequiredRole in the caller's JWT roles[]. The
// first matching rule wins; a request matching no rule needs only a valid token
// (authenticated-by-default, D-12).
//
// The path predicate is: the path must begin with PathPrefix (when PathPrefix is
// non-empty) AND contain PathContains (when PathContains is non-empty). PathContains
// exists because tenant-addressable routes embed a variable {tid} segment
// (/api/v1/tenants/{tid}/users), so a fixed prefix alone cannot target a
// sub-resource verb across arbitrary tenant ids; a substring match on the
// sub-resource ("/users") can, without over-matching a sibling ("/expenses").
type RouteRule struct {
	Method string
	// PathPrefix matches the start of the path (strings.HasPrefix). Empty = no
	// prefix constraint.
	PathPrefix string
	// PathContains matches anywhere in the path (strings.Contains). Empty = no
	// substring constraint. It is the tenant-route-aware predicate (D-14).
	PathContains string
	RequiredRole string
}

// DefaultRouteRules returns the static route→required-role table the gateway
// enforces (D-10/D-14). It is the coarse, fast pre-filter (SC-4); the domain
// service PEP→PDP check is the authoritative fine-grained decision (D-05), so the
// edge gates only the clearly-administrative WRITE verbs and lets reads through to
// the service.
//
// The user-management WRITE verbs are tenant_admin-only at the edge:
//   - POST   /api/v1/tenants/{tid}/users            (create user)
//   - POST   /api/v1/tenants/{tid}/users/{uid}/roles (assign role)
//   - DELETE /api/v1/tenants/{tid}/users/{uid}       (deactivate user)
//
// GET user routes and ALL expense routes are authenticated-only at the edge (the
// service PEP authorizes them). The legacy /api/v1/admin/ subtree rule is kept.
// Extend by adding rows, never by branching in the middleware (OCP).
func DefaultRouteRules() []RouteRule {
	return []RouteRule{
		// User-management write verbs under any tenant: tenant_admin (D-14). POST
		// matches create-user (.../users) AND assign-role (.../users/{uid}/roles),
		// both of which contain "/users"; DELETE matches deactivate (.../users/{uid}).
		{Method: http.MethodPost, PathPrefix: tenantPathPrefix, PathContains: "/users", RequiredRole: RoleTenantAdmin},
		{Method: http.MethodDelete, PathPrefix: tenantPathPrefix, PathContains: "/users/", RequiredRole: RoleTenantAdmin},
		// Legacy administrative subtree (D-10).
		{Method: "", PathPrefix: "/api/v1/admin/", RequiredRole: RoleTenantAdmin},
	}
}

// TenantRoutePrefix describes a family of tenant-addressable routes (D-11): any
// path under Prefix carries a tenant id in the segment immediately after it. The
// tenant guard compares that {tid} to the caller's JWT tenant_id.
type TenantRoutePrefix struct {
	Prefix string
}

// DefaultTenantRoutePrefixes returns the tenant-addressable route prefixes the
// gateway guards (D-11). All tenant-scoped resources live under
// /api/v1/tenants/{tid}/...; a path that does not match is treated as implicitly
// JWT-tenant-scoped (no path tenant to compare).
func DefaultTenantRoutePrefixes() []TenantRoutePrefix {
	return []TenantRoutePrefix{
		{Prefix: tenantPathPrefix},
	}
}

// TenantIDFromPath extracts the {tid} segment from a tenant-addressable path of
// the form /api/v1/tenants/{tid}/... It returns (tid, true) when the path is
// tenant-addressed with a non-empty id, or ("", false) for any non-tenant path
// (which the guard lets through as implicitly JWT-scoped, D-11).
//
// It is a pure function so the path-parsing edge cases (trailing slash, missing
// id, exact-prefix-only) are unit-testable without HTTP.
func TenantIDFromPath(path string) (tid string, isTenantAddressed bool) {
	rest, ok := strings.CutPrefix(path, tenantPathPrefix)
	if !ok {
		return "", false
	}
	// The tenant id is the first segment of the remainder; anything after the
	// next slash is the sub-resource path and is ignored here.
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	if rest == "" {
		return "", false
	}
	return rest, true
}
