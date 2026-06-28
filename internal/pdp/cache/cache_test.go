package cache_test

import (
	"context"
	"testing"

	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/pdp/cache"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/engine"
	platformredis "github.com/thepubdoc/access-control-multitenant/internal/platform/redis"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// TestCacheIsolation is the ABAC-04 / SC-5 guarantee (threat T-02-CACHEPOISON):
// tenant A's cached ALLOW must NEVER resolve under tenant B's computed key.
// Against a real Redis, it writes A's ALLOW via Cache.Write, then performs a
// Cache.Read with tenant B's id (same subject/resource/action) and asserts a
// MISS. It also asserts the two key STRINGS differ by tenant prefix and that B's
// read, on a miss, returns the zero decision (not A's ALLOW). Cross-tenant reach
// is structurally impossible because AuthzDecisionKey injects the caller tenant
// as the first segment.
func TestCacheIsolation(t *testing.T) {
	rdb := newRedis(t)
	c := cache.New(rdb)
	ctx := context.Background()

	const (
		tenantA = "11111111-1111-1111-1111-111111111111"
		tenantB = "22222222-2222-2222-2222-222222222222"
		subject = "33333333-3333-3333-3333-333333333333"
		rtype   = "expense"
		rid     = "44444444-4444-4444-4444-444444444444"
		action  = "approve"
	)

	keyA := cache.Key{TenantID: tenantA, SubjectID: subject, ResourceType: rtype, ResourceID: rid, Action: action}
	keyB := cache.Key{TenantID: tenantB, SubjectID: subject, ResourceType: rtype, ResourceID: rid, Action: action}

	// Tenant A caches an ALLOW (an attacker's best case: A is permitted).
	allow := engine.Decision{Allowed: true, Reason: engine.ReasonRBACGrant}
	require.NoError(t, c.Write(ctx, keyA, allow))

	// Sanity: tenant A reads its own ALLOW back (hit).
	gotA, okA := c.Read(ctx, keyA)
	require.True(t, okA, "tenant A must read back its own cached ALLOW")
	require.True(t, gotA.Allowed)

	// THE GUARANTEE: tenant B's read for the identical question is a MISS — A's
	// ALLOW does not leak across the tenant boundary.
	gotB, okB := c.Read(ctx, keyB)
	require.False(t, okB, "tenant B must MISS — tenant A's cached ALLOW must never resolve under B's key")
	require.False(t, gotB.Allowed, "a miss must return the zero (DENY-safe) decision, never A's ALLOW")

	// The key strings differ structurally by the tenant_id-first prefix.
	versionedA := platformredis.AuthzDecisionKey(tenantA, 0, 0, subject, rtype, rid, action)
	versionedB := platformredis.AuthzDecisionKey(tenantB, 0, 0, subject, rtype, rid, action)
	require.NotEqual(t, versionedA, versionedB, "the two tenants' computed keys must differ")

	// Belt-and-suspenders: a raw GET of B's key returns nothing in Redis.
	_, err := rdb.Get(ctx, versionedB).Result()
	require.ErrorIs(t, err, goredis.Nil, "tenant B's key must not exist in Redis")
}

// TestCacheNegativeAndVersionInvalidation asserts the two remaining cache
// behaviors the guarantee tests lean on: (1) a DENY is cached and returned on a
// hit just like an ALLOW (negative caching, D-15); (2) bumping the user version
// counter (the PAP's job, simulated here with INCR) makes the next Read miss,
// because the decision key now carries a higher vu segment (D-14) — no SCAN, no
// sleep, no stale read.
func TestCacheNegativeAndVersionInvalidation(t *testing.T) {
	rdb := newRedis(t)
	c := cache.New(rdb)
	ctx := context.Background()

	const (
		tenant  = "11111111-1111-1111-1111-111111111111"
		subject = "33333333-3333-3333-3333-333333333333"
		rtype   = "expense"
		rid     = "44444444-4444-4444-4444-444444444444"
		action  = "approve"
	)
	k := cache.Key{TenantID: tenant, SubjectID: subject, ResourceType: rtype, ResourceID: rid, Action: action}

	// Negative caching: a DENY is stored and returned on a hit.
	deny := engine.Decision{Allowed: false, Reason: engine.ReasonNoRoleGrant}
	require.NoError(t, c.Write(ctx, k, deny))

	got, ok := c.Read(ctx, k)
	require.True(t, ok, "a cached DENY must be a hit (negative caching)")
	require.False(t, got.Allowed)
	require.Equal(t, engine.ReasonNoRoleGrant, got.Reason)

	// Simulate a PAP user-version bump: INCR the user version counter.
	require.NoError(t, rdb.Incr(ctx, platformredis.UserVersionKey(tenant, subject)).Err())

	// The next Read computes a key with vu1 — a guaranteed miss against the vu0
	// entry. No stale DENY is served.
	_, ok = c.Read(ctx, k)
	require.False(t, ok, "after a user-version INCR the next read must miss (versioned invalidation)")
}

// newRedis starts a real Redis container and returns a flushed client. The test
// is skipped automatically when Docker is unavailable.
func newRedis(t *testing.T) *goredis.Client {
	t.Helper()
	env := testsupport.StartRedis(t)
	opt, err := goredis.ParseURL(env.URL())
	require.NoError(t, err)
	rdb := goredis.NewClient(opt)
	t.Cleanup(func() { _ = rdb.Close() })
	require.NoError(t, rdb.Ping(context.Background()).Err())
	return rdb
}
