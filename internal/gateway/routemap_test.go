package gateway_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
)

// TestTenantIDFromPath covers the pure path-parsing edge cases the tenant guard
// relies on (D-11): a well-formed tenant path, the prefix with no id, a trailing
// slash, deep sub-resources, and non-tenant paths.
func TestTenantIDFromPath(t *testing.T) {
	tests := []struct {
		name          string
		path          string
		wantTID       string
		wantAddressed bool
	}{
		{
			name:          "tenant path with sub-resource",
			path:          "/api/v1/tenants/tenant-A/users",
			wantTID:       "tenant-A",
			wantAddressed: true,
		},
		{
			name:          "tenant path with deep sub-resource",
			path:          "/api/v1/tenants/tenant-A/users/u1/roles",
			wantTID:       "tenant-A",
			wantAddressed: true,
		},
		{
			name:          "tenant path id only, no trailing slash",
			path:          "/api/v1/tenants/tenant-A",
			wantTID:       "tenant-A",
			wantAddressed: true,
		},
		{
			name:          "tenant path id with trailing slash",
			path:          "/api/v1/tenants/tenant-A/",
			wantTID:       "tenant-A",
			wantAddressed: true,
		},
		{
			name:          "prefix only, no id",
			path:          "/api/v1/tenants/",
			wantTID:       "",
			wantAddressed: false,
		},
		{
			name:          "non-tenant path",
			path:          "/api/v1/profile",
			wantTID:       "",
			wantAddressed: false,
		},
		{
			name:          "admin path is not tenant-addressed",
			path:          "/api/v1/admin/roles",
			wantTID:       "",
			wantAddressed: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tid, addressed := gateway.TenantIDFromPath(tt.path)
			assert.Equal(t, tt.wantAddressed, addressed)
			assert.Equal(t, tt.wantTID, tid)
		})
	}
}

// TestDefaultRouteRules asserts the static coarse-RBAC table gates the right
// method+path families on tenant_admin and lets everything else through
// authenticated-only (D-10/D-12/D-14). It exercises the table through the same
// first-match prefix+contains predicate the middleware uses, so it asserts
// behaviour (which verb on which path needs which role) rather than a brittle
// row index.
func TestDefaultRouteRules(t *testing.T) {
	rules := gateway.DefaultRouteRules()

	// firstMatch mirrors middleware.matchRule: first rule whose method matches
	// (empty = any) AND whose PathPrefix prefixes the path AND whose PathContains
	// is a substring of the path.
	firstMatch := func(method, path string) (gateway.RouteRule, bool) {
		for _, r := range rules {
			if r.Method != "" && r.Method != method {
				continue
			}
			if r.PathPrefix != "" && !strings.HasPrefix(path, r.PathPrefix) {
				continue
			}
			if r.PathContains != "" && !strings.Contains(path, r.PathContains) {
				continue
			}
			return r, true
		}
		return gateway.RouteRule{}, false
	}

	tests := []struct {
		name      string
		method    string
		path      string
		wantRole  string // "" => no rule should match (authenticated-only)
		wantMatch bool
	}{
		{
			name:      "create user requires tenant_admin",
			method:    http.MethodPost,
			path:      "/api/v1/tenants/tenant-A/users",
			wantRole:  gateway.RoleTenantAdmin,
			wantMatch: true,
		},
		{
			name:      "assign role requires tenant_admin",
			method:    http.MethodPost,
			path:      "/api/v1/tenants/tenant-A/users/u1/roles",
			wantRole:  gateway.RoleTenantAdmin,
			wantMatch: true,
		},
		{
			name:      "deactivate user requires tenant_admin",
			method:    http.MethodDelete,
			path:      "/api/v1/tenants/tenant-A/users/u1",
			wantRole:  gateway.RoleTenantAdmin,
			wantMatch: true,
		},
		{
			name:      "list users is authenticated-only at the edge",
			method:    http.MethodGet,
			path:      "/api/v1/tenants/tenant-A/users",
			wantMatch: false,
		},
		{
			name:      "get user is authenticated-only at the edge",
			method:    http.MethodGet,
			path:      "/api/v1/tenants/tenant-A/users/u1",
			wantMatch: false,
		},
		{
			name:      "create expense is authenticated-only at the edge",
			method:    http.MethodPost,
			path:      "/api/v1/tenants/tenant-A/expenses",
			wantMatch: false,
		},
		{
			name:      "approve expense is authenticated-only at the edge",
			method:    http.MethodPost,
			path:      "/api/v1/tenants/tenant-A/expenses/e1/approve",
			wantMatch: false,
		},
		{
			name:      "list expenses is authenticated-only at the edge",
			method:    http.MethodGet,
			path:      "/api/v1/tenants/tenant-A/expenses",
			wantMatch: false,
		},
		{
			name:      "legacy admin subtree requires tenant_admin under any method",
			method:    http.MethodGet,
			path:      "/api/v1/admin/roles",
			wantRole:  gateway.RoleTenantAdmin,
			wantMatch: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule, matched := firstMatch(tt.method, tt.path)
			assert.Equal(t, tt.wantMatch, matched)
			if tt.wantMatch {
				assert.Equal(t, tt.wantRole, rule.RequiredRole)
			}
		})
	}
}
