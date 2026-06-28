package e2e

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestExpenseLifecycle is the DOM-03 lifecycle through the gateway: create -> list ->
// approve, each a REST call + PEP-gated. The admin (tenant_admin, *:*) creates and
// lists (pure-RBAC, no ABAC policy for those actions); the demo approver (dept=sales,
// limit=1000) approves the within-limit expense (ABAC ALLOW). All hops are real.
func TestExpenseLifecycle(t *testing.T) {
	stack := StartStack(t)
	a := stack.TenantA

	adminTok := stack.login(t, a.Slug, a.AdminEmail, a.AdminPass)
	approverTok := stack.login(t, a.Slug, a.ApproverEmail, a.ApproverPass)

	// create (admin) -> 201, pending.
	created := stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/expenses", adminTok,
		map[string]any{"department": "sales", "amount": 300})
	require.Equal(t, http.StatusCreated, created.Status, "create must 201; body=%s", string(created.Body))
	var createdBody struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	requireJSON(t, created.Body, &createdBody)
	require.NotEmpty(t, createdBody.ID)
	require.Equal(t, "pending", createdBody.Status)

	// list (admin) -> 200, includes the new expense.
	listed := stack.do(t, http.MethodGet, "/api/v1/tenants/"+a.ID+"/expenses", adminTok, nil)
	require.Equal(t, http.StatusOK, listed.Status)
	var listBody struct {
		Expenses []struct {
			ID string `json:"id"`
		} `json:"expenses"`
	}
	requireJSON(t, listed.Body, &listBody)
	found := false
	for _, e := range listBody.Expenses {
		if e.ID == createdBody.ID {
			found = true
		}
	}
	require.True(t, found, "the created expense must appear in the list")

	// approve (approver, within the 1000 limit) -> 200, status approved.
	approved := stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/expenses/"+createdBody.ID+"/approve", approverTok, nil)
	require.Equal(t, http.StatusOK, approved.Status, "within-limit approve must 200; body=%s", string(approved.Body))
	require.Equal(t, "approved", stack.expenseStatus(t, a.ID, createdBody.ID), "an ALLOWed approve must flip status to approved")
}

// TestExpenseApproveABAC is the SC-3 headline through the gateway: within-limit +
// dept-match approve -> 200 (audit ALLOW + matched_policy); over-limit -> 403 (audit
// DENY whose reason is NOT the amount value). Both audit rows are the expense
// service's own (AUDIT-01), read via the owner oracle.
func TestExpenseApproveABAC(t *testing.T) {
	stack := StartStack(t)
	a := stack.TenantA
	approverTok := stack.login(t, a.Slug, a.ApproverEmail, a.ApproverPass)

	withinID := stack.expenseIDByAmount(t, a.ID, 500)
	overID := stack.expenseIDByAmount(t, a.ID, 5000)

	t.Run("within limit + dept match -> 200 ALLOW with matched_policy", func(t *testing.T) {
		resp := stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/expenses/"+withinID+"/approve", approverTok, nil)
		require.Equal(t, http.StatusOK, resp.Status, "within-limit approve must 200; body=%s", string(resp.Body))
		require.Equal(t, "approved", stack.expenseStatus(t, a.ID, withinID))

		row, ok := stack.lastAuditFor(t, a.ID, "expense:approve", withinID)
		require.True(t, ok, "an expense:approve audit row must exist for the approved expense")
		require.Equal(t, "ALLOW", row.Verdict)
		require.Contains(t, row.Reason, "matched_policy=", "an ALLOW approve audit must carry matched_policy")
		assertNoAmountLeak(t, row.Reason)
	})

	t.Run("over limit -> 403 DENY, reason not the amount", func(t *testing.T) {
		resp := stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/expenses/"+overID+"/approve", approverTok, nil)
		require.Equal(t, http.StatusForbidden, resp.Status, "over-limit approve must 403; body=%s", string(resp.Body))
		require.Equal(t, "permission_denied", resp.ErrorTag, "the D-19 envelope must carry the permission_denied tag")
		require.Equal(t, "pending", stack.expenseStatus(t, a.ID, overID), "a DENYed approve must NOT change status")

		row, ok := stack.lastAuditFor(t, a.ID, "expense:approve", overID)
		require.True(t, ok, "a DENY audit row must exist for the over-limit expense")
		require.Equal(t, "DENY", row.Verdict)
		assertNoAmountLeak(t, row.Reason)
	})
}

// TestApproveResourceAttrFromRow is the D-04 anti-spoof proof through the gateway:
// the approve request carries ONLY the {eid} (the gateway sends no body, and the
// ApproveExpenseRequest has no amount field), yet the over-limit expense cannot be
// approved because the decision sources the amount from the PERSISTED ROW (5000),
// not the request. There is structurally nothing for the client to understate.
func TestApproveResourceAttrFromRow(t *testing.T) {
	stack := StartStack(t)
	a := stack.TenantA
	approverTok := stack.login(t, a.Slug, a.ApproverEmail, a.ApproverPass)

	overID := stack.expenseIDByAmount(t, a.ID, 5000)

	// Even though the request cannot carry a smaller amount, the row's 5000 reaches
	// the PDP and exceeds the 1000 limit -> 403.
	resp := stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/expenses/"+overID+"/approve", approverTok, nil)
	require.Equal(t, http.StatusForbidden, resp.Status,
		"the persisted row amount (5000) must decide the approve -> 403, regardless of the request; body=%s", string(resp.Body))
	require.Equal(t, "pending", stack.expenseStatus(t, a.ID, overID), "the over-limit expense must remain pending")
}

// assertNoAmountLeak verifies an audit reason carries no attribute VALUE (AUDIT-02 /
// T-04-AUDITLEAK): the seed amounts/departments must never appear. The
// matched_policy=<uuid> fragment is non-secret and stripped before the scan.
func assertNoAmountLeak(t *testing.T, reason string) {
	t.Helper()
	scan := reason
	if i := strings.Index(scan, "matched_policy="); i >= 0 {
		scan = scan[:i]
	}
	for _, secret := range []string{"sales", "500", "5000", "300", "1000", "100"} {
		require.NotContains(t, scan, secret, "audit reason %q leaked an attribute value %q (AUDIT-02)", reason, secret)
	}
}
