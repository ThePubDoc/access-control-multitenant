package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway/middleware"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// claimsHandler seeds the given claims on the request context (standing in for
// the auth middleware) and then runs h. It lets the RBAC/tenant-guard tests
// exercise the guard in isolation with controlled claims.
func withSeededClaims(claims *jwt.Claims, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := middleware.WithClaims(r.Context(), claims)
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

// sentinel records whether the wrapped next handler ran. The guarantee tests
// assert next did NOT run on a denial (the request is rejected before it).
type sentinel struct{ ran bool }

func (s *sentinel) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		s.ran = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
}

// TestCoarseRBACRouteRole is the SC-4 guarantee: a role-gated route enforces its
// required role from the JWT roles[] alone — pass with the role, 403 without —
// and the gateway constructs no PDP client to make that decision.
func TestCoarseRBACRouteRole(t *testing.T) {
	rules := gateway.DefaultRouteRules()

	tests := []struct {
		name       string
		method     string
		path       string
		roles      []string
		wantStatus int
		wantNext   bool
	}{
		{
			name:       "admin route with tenant_admin passes",
			method:     http.MethodPost,
			path:       "/api/v1/admin/roles",
			roles:      []string{"tenant_admin"},
			wantStatus: http.StatusOK,
			wantNext:   true,
		},
		{
			name:       "admin route without tenant_admin is forbidden",
			method:     http.MethodPost,
			path:       "/api/v1/admin/roles",
			roles:      []string{"member"},
			wantStatus: http.StatusForbidden,
			wantNext:   false,
		},
		{
			name:       "non-gated route passes with any valid claims",
			method:     http.MethodGet,
			path:       "/api/v1/tenants/" + testTenantA + "/users",
			roles:      []string{"member"},
			wantStatus: http.StatusOK,
			wantNext:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := &sentinel{}
			claims := &jwt.Claims{TenantID: testTenantA, Roles: tt.roles}
			handler := withSeededClaims(claims, middleware.CoarseRBAC(rules)(next.handler()))

			req := httptest.NewRequest(tt.method, tt.path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)
			assert.Equal(t, tt.wantNext, next.ran, "next-handler run state mismatch")
			if tt.wantStatus == http.StatusForbidden {
				assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
				assert.Contains(t, rec.Body.String(), "request_id")
			}
		})
	}
}

// TestGatewayImportsNoPDPClient is the compile-time SC-4 invariant: neither the
// gateway middleware package nor the gateway policy package may depend on the
// PDP/authz client (internal/authz). Coarse RBAC is a claim membership check only —
// a PDP dependency would add the latency SC-4 forbids.
//
// It uses `go list -deps` to walk the full transitive import graph, so the
// assertion holds even for an indirect dependency, not just a direct import.
func TestGatewayImportsNoPDPClient(t *testing.T) {
	pkgs := []string{
		"github.com/thepubdoc/access-control-multitenant/internal/gateway",
		"github.com/thepubdoc/access-control-multitenant/internal/gateway/middleware",
	}
	forbidden := []string{
		"github.com/thepubdoc/access-control-multitenant/internal/authz",
	}

	for _, pkg := range pkgs {
		out, err := exec.Command("go", "list", "-deps", pkg).CombinedOutput() //nolint:gosec // fixed args, package path is a test constant
		require.NoErrorf(t, err, "go list -deps %s: %s", pkg, out)
		deps := string(out)
		for _, bad := range forbidden {
			for _, line := range strings.Split(deps, "\n") {
				assert.NotEqualf(t, bad, strings.TrimSpace(line),
					"%s must not import PDP client %s (SC-4)", pkg, bad)
			}
		}
	}
}
