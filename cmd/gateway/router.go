// Command gateway is the API gateway: the single validated REST choke point in
// front of the platform (DOM-01). This file assembles the chi router and the
// D-13 middleware chain — request-id → auth → coarse-RBAC → tenant-guard →
// handler — with the public auth/JWKS/health routes mounted OUTSIDE the
// protected subtree (D-02/D-12).
//
// The public passthrough is fully wired (plan 03-04): /.well-known/jwks.json is
// served by the gateway's own merged two-key handler (D-07) and the auth REST
// endpoints are reverse-proxied to the auth service (D-02). The protected
// REST→HTTP translation + token exchange (OBO) are injected via
// RouterDeps.ProtectedHandler (plan 03-03). Any dep left nil falls back to a
// `notWiredYet` 503 placeholder (deliberately never 401) so the chain stays
// exercisable end-to-end.
package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway/middleware"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// RouterDeps carries the gateway router's dependencies. It is intentionally
// extensible: plans 03-03/03-04 add the per-backend HTTP clients and the
// token-exchange signer as fields here without changing NewRouter's signature.
// The gateway is stateless (D-14) — there is no DB or Redis handle.
type RouterDeps struct {
	// Log is the base structured logger; request-scoped loggers are derived
	// from it by the logging middleware.
	Log zerolog.Logger

	// UserVerifier validates inbound user JWTs (D-13). In production it is the
	// JWKS-cache-backed verifier; tests inject an in-process keypair verifier.
	UserVerifier middleware.UserVerifier

	// Rules is the static route→required-role table the coarse-RBAC middleware
	// consults (D-10). nil falls back to gateway.DefaultRouteRules().
	Rules []gateway.RouteRule

	// TenantPrefixes is the tenant-addressable route table the tenant guard
	// parses {tid} from (D-11). nil falls back to
	// gateway.DefaultTenantRoutePrefixes().

	TenantPrefixes []gateway.TenantRoutePrefix

	// PublicProxy reverse-proxies the public auth REST routes
	// (/api/v1/auth/{login,refresh,revoke}) to the auth service (D-02/D-03). nil
	// installs the notWiredYet placeholder, which returns 503 — never 401 — so the
	// routes stay public. It does NOT serve /.well-known/jwks.json: that path is
	// served by PublicJWKS (the gateway-published merged set, D-07).
	PublicProxy http.Handler

	// PublicJWKS serves the gateway's OWN /.well-known/jwks.json — the merged
	// two-key set publishing the user AND service public keys (D-07). nil installs
	// the notWiredYet placeholder (503, never 401). It is mounted OUTSIDE the
	// protected group: a validator must fetch keys without a token.
	PublicJWKS http.Handler

	// ProtectedHandler serves the authenticated /api/v1 subtree once the
	// REST→HTTP translation is wired in plan 03-03. nil installs the
	// notWiredYet placeholder so the protected chain is exercisable.
	ProtectedHandler http.Handler
}

// NewRouter assembles the gateway's HTTP handler: the request-id + logger
// middleware, the gateway-local health endpoint, the public passthrough routes
// (outside the auth chain), and the protected /api/v1 subtree behind the D-13
// guard chain.
func NewRouter(deps RouterDeps) http.Handler {
	rules := deps.Rules
	if rules == nil {
		rules = gateway.DefaultRouteRules()
	}
	tenantPrefixes := deps.TenantPrefixes
	if tenantPrefixes == nil {
		tenantPrefixes = gateway.DefaultTenantRoutePrefixes()
	}
	publicProxy := deps.PublicProxy
	if publicProxy == nil {
		publicProxy = notWiredYet("auth reverse proxy attached in plan 03-04")
	}
	publicJWKS := deps.PublicJWKS
	if publicJWKS == nil {
		publicJWKS = notWiredYet("merged JWKS handler attached in plan 03-04")
	}
	protectedHandler := deps.ProtectedHandler
	if protectedHandler == nil {
		protectedHandler = notWiredYet("REST→HTTP translation attached in plan 03-03")
	}

	r := chi.NewRouter()
	// Request-id first so every downstream log line and the D-19 envelopes
	// carry a correlation id (D-14); then bind the request-scoped logger.
	r.Use(logging.RequestID)
	r.Use(logging.Inject(deps.Log))

	// Gateway-local liveness — always 200 once the process is up. Not proxied
	// (D-02/A3): the edge answers its own health independent of backends.
	r.Get("/healthz", liveness)

	// Public passthrough (D-02): no JWT required. Mounted OUTSIDE the protected
	// group so the auth middleware never runs for them.
	//
	// JWKS is served by the GATEWAY itself (the merged two-key set, D-07), NOT
	// reverse-proxied to the auth service — the gateway is the publisher of the
	// service-token public key, so it owns this path. The auth REST endpoints are
	// reverse-proxied to the auth service (path preserved).
	r.Method(http.MethodGet, "/.well-known/jwks.json", publicJWKS)
	r.Handle("/api/v1/auth/login", publicProxy)
	r.Handle("/api/v1/auth/refresh", publicProxy)
	r.Handle("/api/v1/auth/revoke", publicProxy)

	// Protected subtree (authenticated-by-default, D-12). The chain order is
	// auth → coarse-RBAC → tenant-guard → handler (D-13); request-id/logger
	// already applied above, so the full order is request-id → auth →
	// coarse-RBAC → tenant-guard → handler.
	r.Group(func(pr chi.Router) {
		pr.Use(middleware.Auth(deps.UserVerifier))
		pr.Use(middleware.CoarseRBAC(rules))
		pr.Use(middleware.TenantGuard(tenantPrefixes))
		pr.Mount("/api/v1", protectedHandler)
	})

	return r
}

// liveness is the gateway-local health handler (D-02).
func liveness(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// notWiredYet returns a handler that responds 503 Service Unavailable with the
// given reason. It is the explicit placeholder for routes whose real handler
// (reverse proxy / edge-to-service translation) lands in a later plan. It returns 503
// — deliberately NOT 401 — so a public route mounted with it is provably outside
// the auth chain (a smoke test asserts it is not a 401).
func notWiredYet(reason string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = encodeNotWired(w, reason, logging.RequestIDFromContext(r.Context()))
	}
}
