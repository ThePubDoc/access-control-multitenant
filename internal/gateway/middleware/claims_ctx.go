// Package middleware holds the gateway's REST edge guards as net/http
// middleware (D-13): user-JWT validation (auth.go), coarse route→role RBAC
// (rbac.go), and the path-tenant vs claim-tenant guard (tenantguard.go). The
// chain order request-id → auth → coarse-RBAC → tenant-guard → handler is
// assembled in cmd/gateway/router.go.
//
// The package is deliberately stateless and depends on NO PDP/authz client
// (SC-4): coarse RBAC and the tenant guard read identity exclusively from the
// validated user-JWT claims placed on the request context here, never from a
// request header (S2S-02).
package middleware

import (
	"context"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// claimsCtxKey is the unexported context key the validated user claims are
// stored under. Using an unexported named type (mirroring logging's ctxKey
// idiom) prevents any other package from colliding with or overwriting the key.
type claimsCtxKey struct{}

// WithClaims returns a copy of ctx carrying the validated user-JWT claims. The
// auth middleware calls it after a successful verify; downstream guards
// (CoarseRBAC, TenantGuard) and handlers read the claims back via
// ClaimsFromContext. The claims pointer is the single source of identity at the
// edge — no header is ever consulted for tenant/role/subject.
func WithClaims(ctx context.Context, claims *jwt.Claims) context.Context {
	return context.WithValue(ctx, claimsCtxKey{}, claims)
}

// ClaimsFromContext returns the validated user-JWT claims bound by WithClaims
// and ok=true, or (nil, false) when no claims are present (e.g. a public route,
// or a bug where a guard ran outside the protected subtree). Callers MUST treat
// ok=false as "no authenticated identity" and fail closed.
func ClaimsFromContext(ctx context.Context) (*jwt.Claims, bool) {
	claims, ok := ctx.Value(claimsCtxKey{}).(*jwt.Claims)
	return claims, ok
}
