package redis

import "fmt"

// Key-builder functions are the ONLY sanctioned way to construct a Redis key in
// this codebase (PITFALLS 7). Building keys inline risks omitting the tenant id
// and colliding two tenants' state onto one key (cross-tenant poisoning). Every
// key here is composed as `<prefix>:{tenant}:{...}` so the tenant scope is
// structural, never optional.
//
// Both brute-force keys are scoped per (tenant, email): the same email in two
// tenants is two distinct identities (D-05), so their failed-attempt counters
// and lockout state must never share a key.

// BruteForceKey returns the key for the failed-login counter for (tenantID,
// email): `bf:{tenant}:{email}`. The counter is INCR'd on each failed attempt
// and reset on success.
func BruteForceKey(tenantID, email string) string {
	return fmt.Sprintf("bf:%s:%s", tenantID, email)
}

// LockoutKey returns the key for the temporary lockout flag for (tenantID,
// email): `lockout:{tenant}:{email}`. Its presence (within TTL) means further
// login attempts are rejected as locked out (D-06).
func LockoutKey(tenantID, email string) string {
	return fmt.Sprintf("lockout:%s:%s", tenantID, email)
}

// The authz decision cache + version counters (D-13/D-14/D-16). These three
// builders are the ONLY sanctioned constructors of an authz cache key or a
// version-counter key — there is no inline `fmt.Sprintf("authz:...")` anywhere
// in the codebase (PITFALLS 7). Centralising construction here is what makes
// cross-tenant isolation STRUCTURAL: AuthzDecisionKey puts tenant_id as the
// FIRST segment after the prefix, so tenant A's decision can never collide with
// (and therefore can never be served to) tenant B.

// AuthzDecisionKey returns the composite, tenant-scoped, VERSIONED key under
// which one CheckPermission decision is cached (D-13):
//
//	authz:{tenant_id}:vt{tenantVer}:vu{userVer}:{subject_id}:{resource_type}:{resource_id}:{action}
//
// tenant_id is the first segment — cross-tenant collision is structurally
// impossible (PITFALLS 4/7). The vt/vu version segments are the SCAN-free
// invalidation mechanism (D-14): when the auth service (PAP) INCRs the tenant or
// user version counter, the very next decision is computed under a NEW key, so
// every stale entry becomes unreachable instantly (old keys simply expire via
// their short TTL backstop). The PDP only READS the version counters into the
// key; it never INCRs on a read path (D-16).
func AuthzDecisionKey(tenantID string, tenantVer, userVer int64, subjectID, resourceType, resourceID, action string) string {
	return fmt.Sprintf("authz:%s:vt%d:vu%d:%s:%s:%s:%s",
		tenantID, tenantVer, userVer, subjectID, resourceType, resourceID, action)
}

// TenantVersionKey returns the counter key for a tenant's decision version
// (`authz:ver:t:{tenant}`). The auth service (PAP) INCRs it on any
// role/permission/policy DEFINITION change, logically invalidating ALL of that
// tenant's cached decisions in one O(1) operation (D-14/D-16). The PDP reads it
// (missing key => version 0) into AuthzDecisionKey.
func TenantVersionKey(tenantID string) string {
	return fmt.Sprintf("authz:ver:t:%s", tenantID)
}

// UserVersionKey returns the counter key for a single user's decision version
// (`authz:ver:u:{tenant}:{user}`). The auth service (PAP) INCRs it on that
// user's role ASSIGNMENT or attribute change, invalidating just that user's
// cached decisions (D-14/D-16). The PDP reads it (missing key => version 0) into
// AuthzDecisionKey. It is tenant-prefixed so the same user id under two tenants
// (it never is, but defense-in-depth) cannot collide.
func UserVersionKey(tenantID, userID string) string {
	return fmt.Sprintf("authz:ver:u:%s:%s", tenantID, userID)
}
