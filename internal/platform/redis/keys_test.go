package redis

import (
	"strings"
	"testing"
)

// TestAuthzDecisionKeyTenantFirst asserts the structural isolation invariant
// (PITFALLS 4/7, threat T-02-CACHEPOISON): AuthzDecisionKey places tenant_id as
// the FIRST segment after the "authz:" prefix, and two tenants asking the
// identical question produce two DIFFERENT keys. Because the builder is the only
// constructor of this key, cross-tenant collision is impossible by construction.
func TestAuthzDecisionKeyTenantFirst(t *testing.T) {
	const (
		tenantA = "11111111-1111-1111-1111-111111111111"
		tenantB = "22222222-2222-2222-2222-222222222222"
		subject = "33333333-3333-3333-3333-333333333333"
		rtype   = "expense"
		rid     = "44444444-4444-4444-4444-444444444444"
		action  = "approve"
	)

	keyA := AuthzDecisionKey(tenantA, 0, 0, subject, rtype, rid, action)
	keyB := AuthzDecisionKey(tenantB, 0, 0, subject, rtype, rid, action)

	// tenant_id is the first segment after the prefix.
	wantPrefixA := "authz:" + tenantA + ":"
	if !strings.HasPrefix(keyA, wantPrefixA) {
		t.Fatalf("tenant_id must be the first segment: got %q, want prefix %q", keyA, wantPrefixA)
	}

	// Same subject/resource/action, different tenant => different key.
	if keyA == keyB {
		t.Fatalf("two tenants must produce different keys; both were %q", keyA)
	}

	// tenant B's key must NOT begin with tenant A's prefix (no cross-tenant reach).
	if strings.HasPrefix(keyB, wantPrefixA) {
		t.Fatalf("tenant B key %q must not carry tenant A prefix %q", keyB, wantPrefixA)
	}
}

// TestAuthzDecisionKeyVersionSegments asserts the vt/vu version segments are
// part of the key and that bumping either version yields a fresh key (D-14): a
// higher tenant or user version produces a key the PDP has never written under,
// guaranteeing a cache miss after an INCR without any SCAN/DEL.
func TestAuthzDecisionKeyVersionSegments(t *testing.T) {
	const (
		tenant  = "11111111-1111-1111-1111-111111111111"
		subject = "33333333-3333-3333-3333-333333333333"
		rtype   = "expense"
		rid     = "44444444-4444-4444-4444-444444444444"
		action  = "approve"
	)

	base := AuthzDecisionKey(tenant, 0, 0, subject, rtype, rid, action)
	bumpTenant := AuthzDecisionKey(tenant, 1, 0, subject, rtype, rid, action)
	bumpUser := AuthzDecisionKey(tenant, 0, 1, subject, rtype, rid, action)

	if !strings.Contains(base, ":vt0:vu0:") {
		t.Fatalf("expected vt0:vu0 version segments in %q", base)
	}
	if base == bumpTenant {
		t.Fatalf("bumping the tenant version must change the key: %q == %q", base, bumpTenant)
	}
	if base == bumpUser {
		t.Fatalf("bumping the user version must change the key: %q == %q", base, bumpUser)
	}
}

// TestVersionKeysTenantScoped asserts the version-counter keys are namespaced
// and tenant-scoped: a tenant counter and a user counter never collide, and the
// user counter carries the tenant id (D-16).
func TestVersionKeysTenantScoped(t *testing.T) {
	const (
		tenant = "11111111-1111-1111-1111-111111111111"
		user   = "33333333-3333-3333-3333-333333333333"
	)

	tenantKey := TenantVersionKey(tenant)
	userKey := UserVersionKey(tenant, user)

	if tenantKey == userKey {
		t.Fatalf("tenant and user version keys must differ: both %q", tenantKey)
	}
	if !strings.HasPrefix(tenantKey, "authz:ver:t:") {
		t.Fatalf("tenant version key must use the authz:ver:t: prefix: %q", tenantKey)
	}
	if !strings.HasPrefix(userKey, "authz:ver:u:") {
		t.Fatalf("user version key must use the authz:ver:u: prefix: %q", userKey)
	}
	if !strings.Contains(userKey, tenant) {
		t.Fatalf("user version key must carry the tenant id: %q", userKey)
	}
}
