package gateway_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// rejectAllVerifier is a ServiceVerifier that fails EVERY token. With it wired into
// the gate, any route that actually runs the service-auth middleware is guaranteed
// to be rejected — so a handler that nonetheless runs proves the route was mounted
// OUTSIDE the middleware group (the health exemption), not that a token slipped
// through.
type rejectAllVerifier struct{}

func (rejectAllVerifier) Verify(string) (*jwt.ServiceClaims, error) {
	return nil, errors.New("reject-all: no valid token")
}

// TestServiceAuthMiddlewareRouterHealthExemption proves the health-exemption
// guarantee. The HTTP middleware has NO path logic, so the exemption
// is expressed at the ROUTER level: a service registers /healthz OUTSIDE the
// ServiceAuthMiddleware group and its /v1 routes INSIDE it.
//
// The verifier rejects all tokens and no token is presented, so the ONLY way a
// route returns 200 is if it sits outside the gated group. /healthz must be
// reachable unauthenticated; a /v1 route must be 401 without a valid token. This
// mirrors the receiving services' real router composition (internal/user/router.go,
// internal/expense/router.go).
func TestServiceAuthMiddlewareRouterHealthExemption(t *testing.T) {
	t.Parallel()

	router := newGatedRouter(rejectAllVerifier{})

	tests := []struct {
		name        string
		method      string
		path        string
		wantStatus  int
		description string
	}{
		{
			name:        "healthz is exempt and reachable without a token",
			method:      http.MethodGet,
			path:        "/healthz",
			wantStatus:  http.StatusOK,
			description: "health is mounted outside the service-auth group (router-level exemption)",
		},
		{
			name:        "a /v1 route stays gated and is rejected without a token",
			method:      http.MethodPost,
			path:        "/v1/users",
			wantStatus:  http.StatusUnauthorized,
			description: "the protected subtree requires a valid aud==self service token",
		},
		{
			name:        "another /v1 route stays gated and is rejected without a token",
			method:      http.MethodPost,
			path:        "/v1/expenses/abc/approve",
			wantStatus:  http.StatusUnauthorized,
			description: "every /v1 route under the group fails closed without a token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequest(tt.method, tt.path, nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			require.Equalf(t, tt.wantStatus, rec.Code, tt.description)
		})
	}
}

// newGatedRouter builds a chi router shaped like a receiving service's router: a
// public /healthz mounted OUTSIDE the ServiceAuthMiddleware group, and the /v1
// surface mounted INSIDE it. It is the minimal composition that proves the health
// exemption is a routing decision, not middleware path logic.
func newGatedRouter(verifier gateway.ServiceVerifier) http.Handler {
	r := chi.NewRouter()

	// Public liveness — outside the gate, reachable without a token.
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	// Protected subtree — every /v1 route requires a valid service token.
	r.Group(func(pr chi.Router) {
		pr.Use(gateway.ServiceAuthMiddleware(verifier))
		pr.HandleFunc("/v1/*", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		})
	})

	return r
}
