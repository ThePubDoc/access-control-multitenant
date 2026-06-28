package e2e

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/authz"
)

// TestCacheIsolation is the OPS-02(c) guarantee test (D-09, Pitfall 7). It proves
// the versioned, tenant-scoped decision cache:
//
//	invalidation       : a PAP attribute change in tenant A (which INCRs A's user
//	                     version) is reflected for user X WITHIN ONE CYCLE — no sleep
//	                     — because the next decision is computed under a new cache key
//	non-collision      : a DIFFERENT user in tenant B is UNAFFECTED by A's change, and
//	                     A's cached ALLOW never resolves for B (distinct authz:{tenant}
//	                     key prefix)
//
// The decision is driven through the REAL PEP -> PDP (HTTP) over real PG+Redis, and
// the change is driven through the REAL PAP (so the version INCR is genuine), exactly
// as the live system would invalidate.
func TestCacheIsolation(t *testing.T) {
	stack := StartStack(t)
	a, b := stack.TenantA, stack.TenantB
	ctx := context.Background()

	// The approve decision for each tenant's demo approver on its WITHIN-LIMIT
	// expense (department=sales, amount=500, approval_limit=1000) is ALLOW. The PEP
	// resource context is sourced exactly as the expense service does (from the row):
	// here we pass the within-limit values directly to warm the decision.
	aExpense := stack.expenseIDByAmount(t, a.ID, 500)
	bExpense := stack.expenseIDByAmount(t, b.ID, 500)
	withinLimitCtx := map[string]string{"resource.department": "sales", "resource.amount": "500"}

	checkA := func() authz.Decision {
		return stack.PEP.CheckPermission(ctx, authz.Request{
			TenantID: a.ID, SubjectID: a.ApproverID,
			ResourceType: "expense", ResourceID: aExpense, Action: "approve",
			Context: withinLimitCtx,
		})
	}
	checkB := func() authz.Decision {
		return stack.PEP.CheckPermission(ctx, authz.Request{
			TenantID: b.ID, SubjectID: b.ApproverID,
			ResourceType: "expense", ResourceID: bExpense, Action: "approve",
			Context: withinLimitCtx,
		})
	}

	// 1. Warm both tenants' decisions to ALLOW (now cached under their distinct,
	//    tenant-prefixed, versioned keys).
	require.True(t, checkA().Allowed, "A's within-limit approve must warm to ALLOW")
	require.True(t, checkB().Allowed, "B's within-limit approve must warm to ALLOW")

	// 2. PAP change in tenant A ONLY: lower approver-A's approval_limit to 100 (below
	//    the 500 amount). This runs RunInTenantTx and INCRs A's USER version counter
	//    (the genuine invalidation), driven through the real PAP as tenant_admin.
	adminA := stack.login(t, a.Slug, a.AdminEmail, a.AdminPass)
	rec := stack.callPAP(t, http.MethodPut, "/api/v1/admin/users/"+a.ApproverID+"/attributes", adminA,
		map[string]string{"key": "approval_limit", "value": "100", "value_type": "number"})
	require.Equal(t, http.StatusNoContent, rec.Code, "PAP attribute upsert must succeed; body=%s", rec.Body.String())

	// 3. Invalidation: A's next decision re-evaluates under the bumped version and now
	//    DENIES (amount 500 > new limit 100) — reflected within one cycle, NO sleep.
	require.False(t, checkA().Allowed,
		"the PAP change must be reflected for A's user within one cycle (cache invalidated, no sleep)")

	// 4. Non-collision: B is UNAFFECTED. B's decision is still ALLOW — A's bumped
	//    version and A's (now stale) cached entry never touch B's tenant-prefixed key.
	require.True(t, checkB().Allowed,
		"a change in tenant A must NEVER affect tenant B (distinct authz:{tenant} key prefix) — no stale cross-tenant ALLOW")
}
