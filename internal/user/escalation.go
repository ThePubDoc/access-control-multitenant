// Package user is the User Management domain service implementation (D-01/D-03).
// It is a thin JSON-over-HTTP adapter over the reused Phase 1-3 primitives: the
// receiving service-auth middleware supplies the acting identity
// (gateway.ServiceClaimsFromContext), every operation consults the shared PEP
// (authz.Client.CheckPermission) fail-closed before touching tenant data, all data
// access runs through db.RunInTenantTx, and every verdict is audited via
// audit.Writer. The headline elevation-of-privilege defense — the AssignRole
// escalation guard — lives in escalation.go (D-06) and is a PURE function.
package user

import (
	"github.com/thepubdoc/access-control-multitenant/internal/auth/service"
)

// Escalation-guard deny reasons (D-06). These are NON-SECRET tags written to the
// audit Reason column — they name the rule that fired, never an attribute value
// or any caller-supplied data (AUDIT-02).
const (
	// ReasonSelfRoleModification is the verdict when the caller tries to change
	// their OWN role set (target == caller). Self-modification is always rejected,
	// independent of rank, so a caller can never bootstrap their own privileges.
	ReasonSelfRoleModification = "self_role_modification"

	// ReasonRoleEscalationBlocked is the verdict when the caller tries to grant a
	// role they neither hold nor outrank in the documented hierarchy.
	ReasonRoleEscalationBlocked = "role_escalation_blocked"
)

// roleHierarchy is the documented coarse role ordering (D-06), highest privilege
// first. A caller may grant a role they directly hold OR any role strictly LOWER
// than a role they hold (a descendant in this ordering): tenant_admin outranks
// approver outranks member. The list reuses the canonical role-name constants so
// the guard and the seed agree on the names. Roles NOT in this list (custom
// roles) are only grantable when the caller holds them by name — they have no
// defined rank to outrank.
var roleHierarchy = []string{
	service.RoleTenantAdmin,
	service.RoleApprover,
	service.RoleMember,
}

// GuardDecision is the escalation guard's typed verdict. Allowed is true only
// when the grant passes both checks; otherwise Reason carries the non-secret tag
// of the rule that fired (for the audit DENY row and the PermissionDenied status).
type GuardDecision struct {
	Allowed bool
	Reason  string
}

// CheckEscalation is the pure privilege-escalation guard (D-06). It is a total
// function with NO I/O: the caller resolves callerRoles via
// GetEffectiveRolesForUser under RunInTenantTx first, then this decides. Keeping
// it pure makes it exhaustively table-testable and keeps the DB read out of the
// rank logic.
//
// Inputs:
//   - callerSubject: the acting subject id (from the validated service claims).
//   - targetUserID:  the user the role would be granted to (from the request).
//   - roleToGrant:   the role NAME being granted (from the request).
//   - callerRoles:   the caller's EFFECTIVE role-name set (own + inherited).
//
// Rules, in order:
//  1. Self-modification: targetUserID == callerSubject -> DENY
//     (ReasonSelfRoleModification). Checked FIRST and unconditionally — a caller
//     may never edit their own roles even to grant a role they already hold.
//  2. Held-or-outranked: the grant is allowed iff the caller directly holds
//     roleToGrant, OR roleToGrant is strictly lower in roleHierarchy than some
//     role the caller holds. Anything else -> DENY (ReasonRoleEscalationBlocked):
//     a member can grant nothing above it, tenant_admin (root) can grant anything
//     below it.
//
// This is composed with — never a replacement for — the standard
// PEP.CheckPermission(subject,"user",target,"assign_role") which the handler also
// runs (defense-in-depth, D-06 step 3).
func CheckEscalation(callerSubject, targetUserID, roleToGrant string, callerRoles []string) GuardDecision {
	// 1. Self-modification reject (unconditional, rank-independent).
	if targetUserID == callerSubject {
		return GuardDecision{Allowed: false, Reason: ReasonSelfRoleModification}
	}

	// 2. Held-or-outranked check.
	if callerMayGrant(roleToGrant, callerRoles) {
		return GuardDecision{Allowed: true}
	}
	return GuardDecision{Allowed: false, Reason: ReasonRoleEscalationBlocked}
}

// callerMayGrant reports whether a caller holding callerRoles may grant
// roleToGrant: true if the caller directly holds it, or if it is strictly lower
// in roleHierarchy than a role the caller holds (a descendant the caller
// outranks).
func callerMayGrant(roleToGrant string, callerRoles []string) bool {
	grantRank, grantRanked := hierarchyRank(roleToGrant)

	for _, held := range callerRoles {
		// Directly held role: always grantable (covers custom/unranked roles too).
		if held == roleToGrant {
			return true
		}
		// Outrank via the documented hierarchy: a lower rank value is HIGHER
		// privilege, so the caller outranks the grant when heldRank < grantRank.
		if !grantRanked {
			continue
		}
		if heldRank, heldRanked := hierarchyRank(held); heldRanked && heldRank < grantRank {
			return true
		}
	}
	return false
}

// hierarchyRank returns the index of name in roleHierarchy (0 == highest
// privilege) and ok=true, or (0, false) when the role is not part of the
// documented ordering (a custom role with no defined rank).
func hierarchyRank(name string) (int, bool) {
	for i, r := range roleHierarchy {
		if r == name {
			return i, true
		}
	}
	return 0, false
}
