package middleware

import (
	"net/http"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/handler"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// verdictCrossTenant is the structured-log verdict for a cross-tenant denial
// (D-14), distinct from a coarse-RBAC forbidden so edge logs separate IDOR
// attempts from role failures.
const verdictCrossTenant = "cross_tenant"

// TenantGuard returns middleware that rejects cross-tenant path addressing
// (D-11/SC-2). For a tenant-addressable route (/api/v1/tenants/{tid}/...) it
// compares the path {tid} to the caller's JWT tenant_id; a mismatch yields the
// D-19 403 envelope and the request is rejected BEFORE it reaches any handler or
// proxy — RLS downstream stays a defense-in-depth net, not the primary check.
// A non-tenant-addressed path is implicitly JWT-tenant-scoped and passes through.
//
// Identity comes exclusively from the validated claims on ctx (S2S-02): the
// tenant is NEVER read from a request header. Absent claims fail closed (401).
func TenantGuard(prefixes []gateway.TenantRoutePrefix) func(http.Handler) http.Handler {
	// The default prefix table addresses tenant routes via TenantIDFromPath;
	// the prefixes argument documents the guarded families and keeps the
	// signature stable for future per-prefix policy. Reference it so the
	// declarative table is the single source of guarded routes (D-11).
	_ = prefixes
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				denyUnauthenticated(w, r, "missing authenticated identity")
				return
			}

			tid, addressed := gateway.TenantIDFromPath(r.URL.Path)
			if addressed && tid != claims.TenantID {
				denyCrossTenant(w, r, claims.TenantID)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// denyCrossTenant writes the D-19 403 envelope and logs a structured cross-tenant
// denial (D-14): verdict, route, the caller's own tenant, and request_id. The
// message is non-secret and does not echo the target tenant id back.
func denyCrossTenant(w http.ResponseWriter, r *http.Request, callerTenant string) {
	log := logging.FromContext(r.Context())
	log.Info().
		Str("verdict", verdictCrossTenant).
		Str("route", r.URL.Path).
		Str(logging.FieldTenantID, callerTenant).
		Str(logging.FieldRequestID, logging.RequestIDFromContext(r.Context())).
		Msg("gateway: edge denial")
	handler.WriteForbidden(w, r, "cross-tenant access denied")
}
