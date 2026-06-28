package gateway_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway/middleware"
	"github.com/thepubdoc/access-control-multitenant/internal/gatewaytest"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

const (
	userTestKID    = "dev-ed25519-1"
	userTestIssuer = "auth-service"
)

// roundtripEnv bundles the in-process gateway router and the httptest backend stub
// it proxies to, so a test can issue an httptest REST request and then assert what
// crossed the gateway→backend HTTP hop via the stub's recording. The SC-1
// propagation round-trip rides a REAL tenant-addressable route (GET .../expenses)
// backed by the expense backend stub.
type roundtripEnv struct {
	router http.Handler
	stub   *gatewaytest.BackendStub
	userKM jwt.KeyMaterial
	svcPub ed25519.PublicKey
}

// newRoundtripEnv wires the FULL S2S round-trip in-process, with NO live services
// and NO containers:
//
//	ephemeral user key + ephemeral service key
//	  -> merged gateway JWKS served over httptest (feeds BOTH the user verifier
//	     and the receiving service verifier, by distinct kid)
//	  -> httptest expense backend stub fronted by the production service-auth
//	     middleware (aud=expense-svc)
//	  -> gateway router: request-id -> auth -> coarse-RBAC -> tenant-guard ->
//	     protected handler (token exchange -> backend over HTTP)
//
// The chain mirrors cmd/gateway/router.go NewRouter exactly (same middleware, same
// order); it is assembled here so the test can substitute ephemeral keys and the
// in-process backend stub without standing up the binary.
func newRoundtripEnv(t *testing.T) roundtripEnv {
	t.Helper()

	userKM := gatewaytest.NewUserKeyMaterial(t, userTestKID)

	svcPub, svcPriv := genServiceKey(t)
	signer := jwt.NewServiceSigner(jwt.KeyMaterial{Private: svcPriv, Public: svcPub, KID: svcTestKID}, jwt.ServiceIssuer)

	// One merged JWKS endpoint carries the user key + the service key (distinct
	// kids, D-07); a single cache over it resolves both.
	jwks := gatewaytest.NewGatewayJWKS(t, userKM, signer)
	jwksCache, err := jwt.NewJWKSCache(context.Background(), jwks.URL)
	require.NoError(t, err)

	// Receiving expense backend stub with the service-auth middleware pinned to
	// expense-svc (the real per-backend audience, A5). It returns one synthetic
	// expense whose department carries the claim tenant, so the round-trip oracle
	// can assert the tenant that crossed the hop.
	svcVerifier, err := gateway.NewServiceVerifier(jwksCache, jwt.ServiceIssuer, gateway.DefaultExpenseSvcAudience)
	require.NoError(t, err)
	stub := gatewaytest.NewBackendStub(t, svcVerifier, http.StatusOK, map[string]any{
		"expenses": []map[string]any{{"id": "stub-expense", "department": tenantA, "status": "pending"}},
	})

	// The gateway's user verifier resolves the user key from the SAME JWKS by kid.
	userVerifier := middleware.NewUserVerifier(jwksCache, userTestIssuer)

	// The protected handler points its Expense backend at the stub's httptest URL
	// (the in-process test seam, NewBackendClientsForURLs) and mints aud=expense-svc
	// OBO tokens via the service signer (token exchange). The user backend is unused
	// by this test (the round-trip drives the expense route), so it points at an
	// unused placeholder URL.
	protected := gateway.NewProtectedHandler(gateway.ProtectedHandlerDeps{
		Clients:            gateway.NewBackendClientsForURLs("http://user.invalid", stub.URL()),
		Signer:             signer,
		Claims:             middleware.ClaimsFromContext,
		ExpenseSvcAudience: gateway.DefaultExpenseSvcAudience,
	})

	return roundtripEnv{
		router: buildRouter(userVerifier, protected),
		stub:   stub,
		userKM: userKM,
		svcPub: svcPub,
	}
}

// genServiceKey generates a fresh in-process Ed25519 keypair for the service signer
// (no disk key files).
func genServiceKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	return pub, priv
}

// buildRouter assembles the exact edge chain cmd/gateway/router.go NewRouter wires
// (request-id -> logger -> auth -> coarse-RBAC -> tenant-guard -> handler), using
// the default route/tenant tables. Keeping it identical to NewRouter means the
// round-trip exercises the real guard ordering, not a shortcut.
func buildRouter(userVerifier middleware.UserVerifier, protected http.Handler) http.Handler {
	r := chi.NewRouter()
	r.Use(logging.RequestID)
	r.Use(logging.Inject(zerolog.Nop()))
	r.Group(func(pr chi.Router) {
		pr.Use(middleware.Auth(userVerifier))
		pr.Use(middleware.CoarseRBAC(gateway.DefaultRouteRules()))
		pr.Use(middleware.TenantGuard(gateway.DefaultTenantRoutePrefixes()))
		pr.Mount("/api/v1", protected)
	})
	return r
}

// TestTenantPropagationRoundTrip is the SC-1 guarantee test over HTTP. It proves
// the full token-exchange round-trip: a valid user request reaches the backend
// carrying its tenant/sub/roles/act FROM THE VALIDATED SERVICE-JWT claims (not the
// user token, not a header), and a cross-tenant path is stopped at the edge before
// any backend hop.
func TestTenantPropagationRoundTrip(t *testing.T) {
	t.Run("valid user request propagates tenant via the minted service token", func(t *testing.T) {
		env := newRoundtripEnv(t)

		// A valid user JWT for tenant tA, subject u1, role member.
		userTok := gatewaytest.MintUserToken(t, env.userKM, userTestIssuer, "u1", tenantA, []string{"member"})

		// GET .../expenses is a read verb — authenticated-only at the edge (no
		// tenant_admin), so a member token reaches the backend through the exchange.
		req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/"+tenantA+"/expenses", nil)
		req.Header.Set("Authorization", "Bearer "+userTok)
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, "valid request must reach the backend and return 200")

		// REST response carries the page the backend returned; the stub echoes the
		// tenant it observed (from the validated claims) in the department.
		var body struct {
			Expenses []struct {
				Department string `json:"department"`
			} `json:"expenses"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		require.Len(t, body.Expenses, 1)
		require.Equal(t, tenantA, body.Expenses[0].Department, "backend observed the claim tenant")

		// The backend was actually reached (positive path — not a no-op).
		require.Equal(t, 1, env.stub.Calls(), "the backend must be reached on the positive path")

		rec2, ok := env.stub.LastRecording()
		require.True(t, ok)

		// SC-1 oracle: the backend's VALIDATED service-JWT claims carry the OBO
		// context, sourced from the minted service token.
		claims := rec2.ServiceClaims
		require.NotNil(t, claims)
		require.Equal(t, tenantA, claims.TenantID, "tenant came from the validated service token")
		require.Equal(t, "u1", claims.Subject)
		require.Equal(t, []string{"member"}, claims.Roles)
		require.Equal(t, jwt.ServiceActor, claims.Act, "act=gateway marks the OBO token")

		// The token the backend validated is the SERVICE token (iss=gateway,
		// aud=expense-svc) — NOT the user token (iss=auth-service, aud=platform-api).
		// This proves the user token was discarded, not forwarded (D-04).
		require.Equal(t, jwt.ServiceIssuer, claims.Issuer, "backend saw iss=gateway, not the user iss")
		require.Contains(t, claims.Audience, gateway.DefaultExpenseSvcAudience)
		require.NotContains(t, claims.Audience, jwt.Audience, "the user audience must never reach the backend")

		// T-03-USERTOKENLEAK: the raw Authorization header the backend received must
		// be the minted SERVICE token, NOT the inbound user token. Decode the bearer
		// out of the header the stub recorded and assert it differs from the user
		// token and is a valid aud-bound service token under the service key.
		gotBearer := strings.TrimPrefix(rec2.AuthorizationHeader, "Bearer ")
		require.NotEqual(t, userTok, gotBearer, "the inbound USER token must never reach the backend")
		verified, err := jwt.VerifyService(gotBearer, env.svcPub, jwt.ServiceIssuer, gateway.DefaultExpenseSvcAudience)
		require.NoError(t, err, "the header token must be a valid aud-bound service token")
		require.Equal(t, tenantA, verified.TenantID)

		// D-14: the X-Request-Id propagated across the hop so the edge log and the
		// downstream audit row share one correlation id.
		require.NotEmpty(t, rec2.RequestID, "the request id must propagate to the backend")
		require.Equal(t, rec.Header().Get("X-Request-Id"), rec2.RequestID,
			"the backend must observe the same request id the edge response carries")

		// No plaintext tenant header was trusted (none was even sent by the exchange
		// path); identity came exclusively from the claim (S2S-02).
		require.False(t, rec2.SawTenantHeader, "the exchange must not inject a plaintext tenant header")
		require.Equal(t, tenantA, rec2.ObservedTenantID)
	})

	t.Run("cross-tenant path is rejected at the edge with zero backend calls", func(t *testing.T) {
		env := newRoundtripEnv(t)

		// User belongs to tA but addresses tB's resource.
		userTok := gatewaytest.MintUserToken(t, env.userKM, userTestIssuer, "u1", tenantA, []string{"member"})

		req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/tenant-B/expenses", nil)
		req.Header.Set("Authorization", "Bearer "+userTok)
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusForbidden, rec.Code, "cross-tenant path must be 403 at the edge (SC-2)")
		require.Equal(t, 0, env.stub.Calls(), "a cross-tenant request must never reach the backend hop")
	})
}
