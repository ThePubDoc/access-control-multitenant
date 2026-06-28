package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway/middleware"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

const testTenantB = "22222222-2222-2222-2222-222222222222"

// TestCrossTenantPath403 is the SC-2 guarantee: a request whose path tenant id
// differs from the JWT tenant_id is rejected with a 403 BEFORE any handler runs
// (the sentinel records zero calls), while a matching path tenant reaches the
// handler — proving the guard is not deny-all. A non-tenant-addressed path
// passes through (implicitly JWT-scoped, D-11).
func TestCrossTenantPath403(t *testing.T) {
	prefixes := gateway.DefaultTenantRoutePrefixes()

	tests := []struct {
		name       string
		path       string
		tenant     string
		wantStatus int
		wantNext   bool
	}{
		{
			name:       "cross-tenant path is forbidden before next",
			path:       "/api/v1/tenants/" + testTenantB + "/users",
			tenant:     testTenantA,
			wantStatus: http.StatusForbidden,
			wantNext:   false,
		},
		{
			name:       "matching tenant path reaches handler",
			path:       "/api/v1/tenants/" + testTenantA + "/users",
			tenant:     testTenantA,
			wantStatus: http.StatusOK,
			wantNext:   true,
		},
		{
			name:       "non-tenant path passes through",
			path:       "/api/v1/profile",
			tenant:     testTenantA,
			wantStatus: http.StatusOK,
			wantNext:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := &sentinel{}
			claims := &jwt.Claims{TenantID: tt.tenant, Roles: []string{"member"}}
			handler := withSeededClaims(claims, middleware.TenantGuard(prefixes)(next.handler()))

			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			assert.Equal(t, tt.wantStatus, rec.Code)
			assert.Equal(t, tt.wantNext, next.ran, "next-handler run state mismatch (must be rejected BEFORE proxy)")
			if tt.wantStatus == http.StatusForbidden {
				assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
				assert.Contains(t, rec.Body.String(), "request_id")
			}
		})
	}
}
