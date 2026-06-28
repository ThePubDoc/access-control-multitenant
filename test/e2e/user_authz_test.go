package e2e

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gatewaytest"
)

// TestUserCRUDAuthz is the DOM-02 user-management authz through the full stack: an
// admin (tenant_admin, *:*) can create / list / get / deactivate users and assign a
// held-or-lower role; a member is rejected at the edge for an admin write verb; and
// the privilege-escalation guard (D-06) rejects self-modification AND an over-rank
// grant — the latter proven through a DIRECT mis-ranked HTTP call so the guard (not
// just the edge or the PEP) is what fires.
func TestUserCRUDAuthz(t *testing.T) {
	stack := StartStack(t)
	a := stack.TenantA
	adminTok := stack.login(t, a.Slug, a.AdminEmail, a.AdminPass)

	t.Run("admin create -> list -> get -> deactivate (200/201)", func(t *testing.T) {
		created := stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/users", adminTok,
			map[string]string{"email": "newhire@acme.test", "status": "active"})
		require.Equal(t, http.StatusCreated, created.Status, "admin create user must 201; body=%s", string(created.Body))
		var cu struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		}
		requireJSON(t, created.Body, &cu)
		require.NotEmpty(t, cu.ID)
		require.Equal(t, "newhire@acme.test", cu.Email)

		listed := stack.do(t, http.MethodGet, "/api/v1/tenants/"+a.ID+"/users", adminTok, nil)
		require.Equal(t, http.StatusOK, listed.Status)

		got := stack.do(t, http.MethodGet, "/api/v1/tenants/"+a.ID+"/users/"+cu.ID, adminTok, nil)
		require.Equal(t, http.StatusOK, got.Status, "admin get user must 200; body=%s", string(got.Body))

		deactivated := stack.do(t, http.MethodDelete, "/api/v1/tenants/"+a.ID+"/users/"+cu.ID, adminTok, nil)
		require.Equal(t, http.StatusOK, deactivated.Status, "admin deactivate must 200; body=%s", string(deactivated.Body))
	})

	t.Run("admin assigns a held-or-lower role (member) -> 200 (positive control)", func(t *testing.T) {
		// The admin holds tenant_admin (the root), so granting member (a strict
		// descendant) is allowed by the escalation guard, and the PEP grants
		// user:assign_role via *:*. The target is the demo approver (not the admin —
		// self-mod is rejected, asserted below).
		resp := stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/users/"+a.ApproverID+"/roles", adminTok,
			map[string]string{"role_name": "member"})
		require.Equal(t, http.StatusOK, resp.Status, "admin granting a held-or-lower role must 200; body=%s", string(resp.Body))
	})

	t.Run("member attempting an admin write verb -> 403 at the edge (coarse RBAC)", func(t *testing.T) {
		// A member-role user token: the gateway's coarse RBAC requires tenant_admin
		// for POST .../users, so the request is rejected at the EDGE before any hop.
		memberTok := gatewaytest.MintUserToken(t, stack.userKM, authIssuer, a.ApproverID, a.ID, []string{"member"})
		resp := stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/users", memberTok,
			map[string]string{"email": "x@acme.test", "status": "active"})
		require.Equal(t, http.StatusForbidden, resp.Status,
			"a member must be 403 at the edge for an admin write verb; body=%s", string(resp.Body))
	})

	t.Run("escalation guard: admin self-modification -> 403 through the full stack", func(t *testing.T) {
		// The admin CAN assign roles (passes coarse RBAC + the PEP), but targeting
		// THEIR OWN user id trips the self-modification guard (D-06) -> PermissionDenied
		// -> 403. This proves the guard, not the edge, is what fires.
		resp := stack.do(t, http.MethodPost, "/api/v1/tenants/"+a.ID+"/users/"+a.AdminID+"/roles", adminTok,
			map[string]string{"role_name": "member"})
		require.Equal(t, http.StatusForbidden, resp.Status,
			"a self-role-modification must be 403 (escalation guard); body=%s", string(resp.Body))
	})

	t.Run("escalation guard: over-rank grant -> 403 (direct HTTP)", func(t *testing.T) {
		// Grant the approver role the user:assign_role permission via the real PAP so
		// an approver-subject passes the PEP; then a DIRECT HTTP call with
		// roles=["approver"] tries to grant tenant_admin (a role it does NOT outrank).
		// The PEP allows (it now has user:assign_role) but the guard DENIES
		// (role_escalation_blocked) -> PermissionDenied -> 403. This exercises the
		// guard's over-rank path through the assembled stack, bypassing the gateway so
		// the guard — not the edge — is provably what fires.
		grantApproverAssignRolePermission(t, stack, a.ID, adminTok)

		token := mintServiceToken(t, stack.ServiceSigner, userSvcAudience, a.ApproverID, a.ID, []string{"approver"})
		resp := stack.directBackend(t, stack.UserSvcURL, http.MethodPost,
			"/v1/users/"+a.AdminID+"/roles", token, // a different user (so self-mod does not pre-empt)
			map[string]string{"role_name": "tenant_admin"})
		require.Equal(t, http.StatusForbidden, resp.Status,
			"an over-rank grant must be 403 via the escalation guard; body=%s", string(resp.Body))
		require.Equal(t, "permission_denied", resp.ErrorTag,
			"the D-19 envelope must carry the permission_denied tag for the over-rank grant")
	})
}

// grantApproverAssignRolePermission creates the user:assign_role permission and
// attaches it to the approver role via the REAL PAP (admin-driven), so an
// approver-subject passes the PEP user:assign_role gate and the escalation guard
// becomes the deciding check for the over-rank case.
func grantApproverAssignRolePermission(t *testing.T, stack *Stack, tenantID, adminTok string) {
	t.Helper()

	// Create the permission.
	permRec := stack.callPAP(t, http.MethodPost, "/api/v1/admin/permissions", adminTok,
		map[string]string{"name": "user:assign_role"})
	require.Equal(t, http.StatusCreated, permRec.Code, "create permission must 201; body=%s", permRec.Body.String())
	var perm struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(permRec.Body.Bytes(), &perm))
	require.NotEmpty(t, perm.ID)

	// Attach it to the approver role.
	approverRoleID := stack.roleID(t, tenantID, "approver")
	assignRec := stack.callPAP(t, http.MethodPost, "/api/v1/admin/roles/"+approverRoleID+"/permissions", adminTok,
		map[string]string{"permission_id": perm.ID})
	require.Equal(t, http.StatusNoContent, assignRec.Code, "assign permission to role must 204; body=%s", assignRec.Body.String())
}
