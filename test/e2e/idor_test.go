package e2e

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCrossTenantIDOR is the OPS-02(a) guarantee test (D-09). It proves cross-tenant
// access is denied across BOTH domain services AND BOTH enforcement paths, with a
// non-trivial positive control:
//
//	gateway tenant-guard : tenant A's resource addressed under {tid}=A by tenant B's
//	                       token -> 403 at the edge (before any backend hop)
//	RLS backstop (edge)  : tenant B's token addressing its OWN {tid}=B but a tenant-A
//	                       resource id -> 404 (RLS zero rows)
//	RLS backstop (direct): a DIRECT mis-tenant'd HTTP call (service token minted for
//	                       tenant B, authorized subject) straight to the service at a
//	                       tenant-A resource id -> 404, proving RLS is the backstop
//	                       independent of the gateway guard
//	positive control     : tenant A accessing tenant A's OWN resource -> 200/visible
//	                       (NOT a deny-all)
func TestCrossTenantIDOR(t *testing.T) {
	stack := StartStack(t)
	a, b := stack.TenantA, stack.TenantB

	adminA := stack.login(t, a.Slug, a.AdminEmail, a.AdminPass)
	adminB := stack.login(t, b.Slug, b.AdminEmail, b.AdminPass)

	// A tenant-A expense id (a seeded demo expense) and the tenant-A admin user id —
	// the cross-tenant targets B will try to reach.
	aExpenseID := stack.expenseIDByAmount(t, a.ID, 500)
	aUserID := a.AdminID

	t.Run("expense: positive control — A lists A's own expenses (200)", func(t *testing.T) {
		resp := stack.do(t, http.MethodGet, "/api/v1/tenants/"+a.ID+"/expenses", adminA, nil)
		require.Equal(t, http.StatusOK, resp.Status, "A must see A's own expenses (not deny-all); body=%s", string(resp.Body))
		var body struct {
			Expenses []struct {
				ID string `json:"id"`
			} `json:"expenses"`
		}
		requireJSON(t, resp.Body, &body)
		found := false
		for _, e := range body.Expenses {
			if e.ID == aExpenseID {
				found = true
			}
		}
		require.True(t, found, "A's own seeded expense must be visible to A")
	})

	t.Run("expense via gateway: B addressing A's tenant path -> 403 (tenant-guard)", func(t *testing.T) {
		// {tid}=A but B's token: the tenant-guard rejects at the edge before any hop.
		resp := stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/expenses/"+aExpenseID+"/approve", adminB, nil)
		require.Equal(t, http.StatusForbidden, resp.Status,
			"B addressing A's tenant path must be 403 at the edge; body=%s", string(resp.Body))
	})

	t.Run("expense via gateway: B's own tenant path + A's expense id -> 404 (RLS)", func(t *testing.T) {
		// {tid}=B (passes the tenant-guard) but the expense id belongs to A: the
		// approve flow loads the row under B's RLS context -> zero rows -> NotFound.
		resp := stack.do(t, http.MethodPost, "/api/v1/tenants/"+b.ID+"/expenses/"+aExpenseID+"/approve", adminB, nil)
		require.Equal(t, http.StatusNotFound, resp.Status,
			"a foreign expense id under B's tenant must be 404 via RLS; body=%s", string(resp.Body))
	})

	t.Run("expense via DIRECT HTTP: B service-token at A's expense id -> 404 (RLS backstop)", func(t *testing.T) {
		// Bypass the gateway entirely: mint a service token for tenant B (subject =
		// B's admin, so RBAC would allow), call the expense service's own approve route
		// directly with A's expense id. The row load under B's RLS returns zero rows
		// BEFORE the PEP runs -> NotFound (404). This proves RLS — not just the edge
		// guard — is the backstop. The token is aud=expense-svc so the production
		// ServiceAuthMiddleware accepts it; only RLS denies the cross-tenant access.
		token := mintServiceToken(t, stack.ServiceSigner, expenseSvcAudience, b.AdminID, b.ID, []string{"tenant_admin"})
		resp := stack.directBackend(t, stack.ExpenseSvcURL, http.MethodPost,
			"/v1/expenses/"+aExpenseID+"/approve", token, nil)
		require.Equal(t, http.StatusNotFound, resp.Status,
			"a mis-tenant'd direct HTTP approve at A's expense id must be 404 (RLS backstop); body=%s", string(resp.Body))
	})

	t.Run("user: positive control — A gets A's own user (200)", func(t *testing.T) {
		resp := stack.do(t, http.MethodGet, "/api/v1/tenants/"+a.ID+"/users/"+aUserID, adminA, nil)
		require.Equal(t, http.StatusOK, resp.Status, "A must see A's own user (not deny-all); body=%s", string(resp.Body))
	})

	t.Run("user via gateway: B addressing A's tenant path -> 403 (tenant-guard)", func(t *testing.T) {
		resp := stack.do(t, http.MethodGet, "/api/v1/tenants/"+a.ID+"/users/"+aUserID, adminB, nil)
		require.Equal(t, http.StatusForbidden, resp.Status,
			"B addressing A's user under A's tenant path must be 403 at the edge; body=%s", string(resp.Body))
	})

	t.Run("user via gateway: B's own tenant path + A's user id -> 404 (RLS)", func(t *testing.T) {
		resp := stack.do(t, http.MethodGet, "/api/v1/tenants/"+b.ID+"/users/"+aUserID, adminB, nil)
		require.Equal(t, http.StatusNotFound, resp.Status,
			"a foreign user id under B's tenant must be 404 via RLS; body=%s", string(resp.Body))
	})

	t.Run("user via DIRECT HTTP: B service-token at A's user id -> 404 (RLS backstop)", func(t *testing.T) {
		// Subject = B's admin (RBAC user:read allowed via *:*), tenant = B; the row
		// load under B's RLS at A's user id returns zero rows -> NotFound (404). RLS is
		// the backstop even when the caller is authorized for the action. The token is
		// aud=user-svc so the production ServiceAuthMiddleware accepts it.
		token := mintServiceToken(t, stack.ServiceSigner, userSvcAudience, b.AdminID, b.ID, []string{"tenant_admin"})
		resp := stack.directBackend(t, stack.UserSvcURL, http.MethodGet, "/v1/users/"+aUserID, token, nil)
		require.Equal(t, http.StatusNotFound, resp.Status,
			"a mis-tenant'd direct HTTP GetUser at A's user id must be 404 (RLS backstop); body=%s", string(resp.Body))
	})
}
