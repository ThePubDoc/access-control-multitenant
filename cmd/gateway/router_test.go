package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/gatewaytest"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// stubVerifier rejects every token. The smoke test never sends a token (it
// asserts routing + middleware order, not verification), so Verify is only a
// safety net: if a protected route somehow bypassed the missing-token check it
// would still be denied.
type stubVerifier struct{}

func (stubVerifier) Verify(string) (*jwt.Claims, error) {
	return nil, assertErr{}
}

type assertErr struct{}

func (assertErr) Error() string { return "stub: no token accepted" }

// newTestRouter builds the gateway router with a REAL merged-JWKS handler (so the
// public JWKS route serves a genuine 200) but with the auth proxy + protected
// handler left as notWiredYet placeholders: the auth reverse proxy would attempt a
// live connection, and this smoke test asserts routing + middleware order, not
// downstream behaviour. The JWKS handler runs over an ephemeral in-process keypair
// pair (distinct kids), wired exactly as cmd/gateway/main does.
func newTestRouter(t *testing.T) http.Handler {
	t.Helper()

	userKM := gatewaytest.NewUserKeyMaterial(t, mergedUserKID)
	userKeySet, err := userKM.JWKSet()
	require.NoError(t, err)

	serviceKM := gatewaytest.NewUserKeyMaterial(t, mergedServiceKID)
	serviceSigner := jwt.NewServiceSigner(serviceKM, jwt.ServiceIssuer)

	return NewRouter(RouterDeps{
		Log:          zerolog.Nop(),
		UserVerifier: stubVerifier{},
		PublicJWKS:   gateway.JWKSHandler(userKeySet, serviceSigner),
	})
}

// TestRouter is the routing/order smoke test: it asserts the public routes are
// reachable without a token (outside the auth group) and a protected route
// without a token is rejected with 401 (the auth middleware is engaged). It does
// NOT re-test middleware internals — those are covered in the middleware package.
func TestRouter(t *testing.T) {
	router := newTestRouter(t)

	tests := []struct {
		name        string
		method      string
		path        string
		wantStatus  int
		wantNot401  bool // for public routes: prove they are outside the auth chain
		description string
	}{
		{
			name:        "healthz is 200 without a token",
			method:      http.MethodGet,
			path:        "/healthz",
			wantStatus:  http.StatusOK,
			description: "gateway-local liveness, never proxied (D-02)",
		},
		{
			name:        "jwks is 200 without a token",
			method:      http.MethodGet,
			path:        "/.well-known/jwks.json",
			wantStatus:  http.StatusOK,
			description: "gateway-served merged JWKS, mounted outside the auth group (D-02/D-07)",
		},
		{
			name:        "public auth login is reachable without a token",
			method:      http.MethodPost,
			path:        "/api/v1/auth/login",
			wantNot401:  true,
			description: "public auth reverse-proxy passthrough, placeholder in this smoke router (D-02)",
		},
		{
			name:        "protected route without a token is 401",
			method:      http.MethodGet,
			path:        "/api/v1/tenants/" + "tenant-A" + "/users",
			wantStatus:  http.StatusUnauthorized,
			description: "auth middleware engaged on the protected subtree (D-13)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if tt.wantNot401 {
				// The auth reverse-proxy is not wired in this smoke router (a real
				// proxy would dial a live auth backend), so it serves the notWiredYet
				// 503 placeholder. The load-bearing assertion is that the route is NOT
				// 401, proving it sits OUTSIDE the auth-protected group (D-02).
				require.NotEqual(t, http.StatusUnauthorized, rec.Code,
					"%s: public route must not require a token", tt.description)
				assert.Equal(t, http.StatusServiceUnavailable, rec.Code,
					"%s: auth-proxy placeholder returns 503 in the smoke router", tt.description)
				return
			}
			assert.Equalf(t, tt.wantStatus, rec.Code, tt.description)
		})
	}
}
