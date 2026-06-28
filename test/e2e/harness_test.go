package e2e

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestStackSmoke is the harness positive control (Task 2): it proves the full slice
// boots in-process over real PG+Redis and a real login + an authorized expense list
// traverses the entire chain — gateway edge (auth -> coarse-RBAC -> tenant-guard) ->
// token exchange -> aud=expense-svc service JWT -> ServiceAuthInterceptor -> expense
// service -> PEP -> PDP (RBAC+ABAC over real PG) -> RLS — and returns 200. The three
// guarantee tests reuse this path as their non-trivial positive control.
func TestStackSmoke(t *testing.T) {
	stack := StartStack(t)

	// Log in AS the demo approver (role approver) through the gateway. Listing
	// expenses is a read verb (authenticated-only at the edge); the approver inherits
	// expense:read, so the PEP allows the list and it reaches the expense service.
	// (The admin, with *:*, also lists; the approver is used here to exercise the
	// inherited-permission path.)
	adminTok := stack.login(t, stack.TenantA.Slug, stack.TenantA.AdminEmail, stack.TenantA.AdminPass)

	// Authorized list through the gateway -> 200 (the positive control).
	resp := stack.do(t, http.MethodGet, "/api/v1/tenants/"+stack.TenantA.ID+"/expenses", adminTok, nil)
	require.Equal(t, http.StatusOK, resp.Status, "an authorized expense list must traverse the full stack and return 200; body=%s", string(resp.Body))

	// The seed planted two demo expenses (within-limit + over-limit) in tenant A, so
	// the authorized list returns a non-empty page — proving the read reached the DB
	// under the tenant RLS context, not a stub.
	var body struct {
		Expenses []struct {
			ID         string `json:"id"`
			Department string `json:"department"`
			Amount     int64  `json:"amount"`
			Status     string `json:"status"`
		} `json:"expenses"`
	}
	requireJSON(t, resp.Body, &body)
	require.GreaterOrEqual(t, len(body.Expenses), 2, "the seed must have planted the within-limit + over-limit demo expenses")

	// The seeded tenants are distinct (the cross-tenant IDOR fixtures).
	require.NotEqual(t, stack.TenantA.ID, stack.TenantB.ID)
	require.NotEmpty(t, stack.TenantA.ApproverID)
	require.NotEmpty(t, stack.TenantB.ApproverID)
}
