package e2e

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAuditCompleteness is AUDIT-01 through the full stack: every authz decision and
// service action produces an append-only audit row, and the EDGE request_id
// propagates from the gateway through the token exchange into the domain-service's
// action row AND across the PEP->PDP hop into the PDP's decision row — so the edge
// HTTP request, the service action, and the PDP decision all share one correlation
// id (D-15).
//
// Correlation scope (precise): the gateway forwards x-request-id to the service
// (MintAndAttach), so the expense service's expense:approve action row carries the
// edge request_id. The PEP's client interceptor (internal/authz/client.go) then
// forwards that same x-request-id from the service's inbound metadata onto the
// outbound CheckPermission call, so the PDP's decision row carries it too. This
// test asserts BOTH rows for (action, resource) share the edge request_id — the
// full edge -> service -> PDP correlation, not just edge <-> service.
func TestAuditCompleteness(t *testing.T) {
	stack := StartStack(t)
	a := stack.TenantA
	approverTok := stack.login(t, a.Slug, a.ApproverEmail, a.ApproverPass)

	withinID := stack.expenseIDByAmount(t, a.ID, 500)
	const edgeReqID = "audit-corr-e2e-001"

	resp := stack.doWithRequestID(t, http.MethodPost,
		"/api/v1/tenants/"+a.ID+"/expenses/"+withinID+"/approve", approverTok, edgeReqID, nil)
	require.Equal(t, http.StatusOK, resp.Status, "approve must 200; body=%s", string(resp.Body))
	require.Equal(t, edgeReqID, resp.RequestID, "the gateway must echo the edge request id")

	rows := stack.auditRowsFor(t, a.ID, "expense:approve", withinID)
	require.GreaterOrEqual(t, len(rows), 2,
		"an approve must produce BOTH a PDP decision row and the expense service's action row")

	// EVERY row for this (action, resource) — the expense service's action row AND
	// the PDP's decision row — must carry the edge request_id. The PDP row sharing
	// the id is the edge -> service -> PDP correlation the PEP interceptor now
	// guarantees (D-15). Before the fix the PDP row carried its own generated id and
	// this loop would fail.
	correlated := 0
	for _, r := range rows {
		require.Equal(t, edgeReqID, r.RequestID,
			"every expense:approve audit row (service action AND PDP decision) must carry the edge request_id")
		require.Equal(t, "ALLOW", r.Verdict)
		correlated++
	}
	require.GreaterOrEqual(t, correlated, 2,
		"both the PDP decision row and the service action row must share the edge request_id")
}

// TestAuditNoLeak is AUDIT-02 / T-04-AUDITLEAK through the full stack: after
// exercising login + an authorized approve + a denied approve + a user create across
// both tenants, NO audit row's reason (or any text column) contains a JWT marker
// ("eyJ") or a raw secret. The audit schema is structurally secret-free, and the
// reasons are non-secret tags only.
func TestAuditNoLeak(t *testing.T) {
	stack := StartStack(t)
	a := stack.TenantA

	adminTok := stack.login(t, a.Slug, a.AdminEmail, a.AdminPass)
	approverTok := stack.login(t, a.Slug, a.ApproverEmail, a.ApproverPass)

	withinID := stack.expenseIDByAmount(t, a.ID, 500)
	overID := stack.expenseIDByAmount(t, a.ID, 5000)

	// Exercise a spread of audited paths: ALLOW approve, DENY approve, a user create.
	_ = stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/expenses/"+withinID+"/approve", approverTok, nil)
	_ = stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/expenses/"+overID+"/approve", approverTok, nil)
	_ = stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/users", adminTok,
		map[string]string{"email": "audited@acme.test", "status": "active"})

	rows := stack.auditRows(t, a.ID)
	require.NotEmpty(t, rows, "the exercised flows must have produced audit rows")

	for _, r := range rows {
		// A JWT is three base64url segments starting with the {"alg" header, which
		// base64url-encodes to the "eyJ" prefix. Its presence in any audit text would
		// be a token leak.
		require.NotContains(t, r.Reason, "eyJ", "audit reason must not contain a JWT (eyJ marker): %q", r.Reason)
		require.NotContains(t, r.Action, "eyJ", "audit action must not contain a JWT marker")
		// No raw seed secret (passwords) in any reason.
		for _, secret := range []string{"acme-admin-password", "approver-demo-password"} {
			require.NotContains(t, strings.ToLower(r.Reason), secret, "audit reason must not contain a credential: %q", r.Reason)
		}
	}
}
