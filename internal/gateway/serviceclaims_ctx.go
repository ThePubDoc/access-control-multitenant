package gateway

import (
	"context"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// serviceClaimsCtxKey is the unexported context key the validated service-JWT
// claims are stored under on the RECEIVING side. An unexported named type
// (mirroring the middleware claimsCtxKey idiom) prevents any other package from
// colliding with or overwriting the key.
type serviceClaimsCtxKey struct{}

// withServiceClaims returns a copy of ctx carrying the validated service-JWT
// claims. The receiving ServiceAuthMiddleware calls it after a successful
// VerifyService; the handler reads the claims back via ServiceClaimsFromContext.
//
// These claims are the SOLE source of the acting tenant/subject/roles downstream
// (S2S-02/D-06): tenant_id is read from here, never from a request header.
func withServiceClaims(ctx context.Context, claims *jwt.ServiceClaims) context.Context {
	return context.WithValue(ctx, serviceClaimsCtxKey{}, claims)
}

// ContextWithServiceClaims is the EXPORTED, symmetric setter to
// ServiceClaimsFromContext. Production identity is always bound by
// ServiceAuthMiddleware after a real token verification (it calls the unexported
// withServiceClaims), so this exported form exists for RECEIVING-SERVICE UNIT
// TESTS that exercise a handler/business method directly and need to simulate a
// validated service identity on ctx without standing up the middleware + a minted
// token. It carries no verification of its own — callers (tests) are asserting
// behavior GIVEN a validated identity, exactly as the middleware would have left
// the ctx. It MUST NOT be used on any request path to bypass verification.
func ContextWithServiceClaims(ctx context.Context, claims *jwt.ServiceClaims) context.Context {
	return withServiceClaims(ctx, claims)
}

// ServiceClaimsFromContext returns the validated service-JWT claims the
// service-auth layer (ServiceAuthMiddleware) bound on the ctx and ok=true, or
// (nil, false) when none are present. It is the SINGLE accessor a receiving
// handler (every domain service) uses to read the acting tenant/subject/roles: a
// handler reads tenant_id from claims.TenantID here and feeds RunInTenantTx,
// NEVER from a request header or body (S2S-02/D-06).
//
// A handler fronted by ServiceAuthMiddleware can rely on ok=true; ok=false means
// the middleware did not run (a programming error) and the handler MUST fail
// closed rather than proceed without an authenticated service identity.
func ServiceClaimsFromContext(ctx context.Context) (*jwt.ServiceClaims, bool) {
	claims, ok := ctx.Value(serviceClaimsCtxKey{}).(*jwt.ServiceClaims)
	return claims, ok
}
