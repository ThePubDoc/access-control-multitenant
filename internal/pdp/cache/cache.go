// Package cache is the PDP's versioned, tenant-scoped decision cache (ABAC-04,
// D-13/D-14/D-15/D-16). It sits in front of the Decider: a CheckPermission first
// reads the cache; on a hit it returns the cached decision WITHOUT re-evaluating
// and WITHOUT a second audit row (audit is the evaluating path's job, D-19); on a
// miss it evaluates, then writes the decision under the composite versioned key.
//
// # Structural tenant isolation (the first invariant)
//
// Every key is built ONLY via redis.AuthzDecisionKey, which puts tenant_id as the
// first segment (authz:{tenant}:...). Two tenants asking the identical question
// produce two different keys, so tenant A's cached ALLOW can never resolve under
// tenant B's lookup (threat T-02-CACHEPOISON, TestCacheIsolation).
//
// # SCAN-free versioned invalidation
//
// The key carries a tenant version (vt) and a per-user version (vu) read from two
// shared Redis counters (D-16). The PDP only READS those counters (a missing key
// is version 0; it never INCRs on a read path). The auth service (PAP) INCRs them
// on a mutation, so the next decision is computed under a NEW key — a guaranteed
// miss that forces a fresh evaluation within one cache cycle (D-14,
// TestRuntimeChangeReflected). The ~30s TTL is only a backstop for keys never
// re-read.
//
// # Fail-safe Redis errors
//
// A Redis READ error degrades to a cache MISS (re-evaluate) — the cache never
// fabricates or serves a wrong decision (threat T-02-CACHEERR-ALLOW). A Redis
// WRITE error is logged and ignored: the decision is already computed and must
// not be flipped or blocked by a cache hiccup.
package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/thepubdoc/access-control-multitenant/internal/pdp/engine"
	platformredis "github.com/thepubdoc/access-control-multitenant/internal/platform/redis"
)

// DefaultTTL is the short backstop expiry for a cached decision (D-15). It is the
// only fallback for keys that are never re-read after a version bump; correctness
// (a grant/revoke reflecting immediately) comes from the versioned key, not this
// TTL. ~30s keeps the negative-cache window small while still absorbing bursts.
const DefaultTTL = 30 * time.Second

// entry is the JSON shape stored under a decision key. It mirrors
// engine.Decision exactly (both ALLOW and DENY are cached, D-15) so a hit
// reconstructs the same {allowed, reason, matched_policy} the engine produced —
// negative caching included. No attribute value is ever stored (D-19): the engine
// already guarantees reason/matched_policy carry only tags/ids.
type entry struct {
	Allowed       bool   `json:"allowed"`
	Reason        string `json:"reason"`
	MatchedPolicy string `json:"matched_policy"`
}

// Cache wraps the shared go-redis client with the versioned read/write path. It
// holds no per-request state and is safe to share across goroutines (the client
// is). Keys are constructed ONLY via the platform redis builders.
type Cache struct {
	rdb *goredis.Client
	ttl time.Duration
}

// New returns a Cache over the shared Redis client with the default TTL.
func New(rdb *goredis.Client) *Cache {
	return &Cache{rdb: rdb, ttl: DefaultTTL}
}

// NewWithTTL returns a Cache with an explicit TTL (used by tests). A non-positive
// ttl falls back to DefaultTTL so a cached decision is never written without an
// expiry.
func NewWithTTL(rdb *goredis.Client, ttl time.Duration) *Cache {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Cache{rdb: rdb, ttl: ttl}
}

// Key holds the parameters that identify one decision. It is the input to both
// Read and Write so the SAME versioned key is computed on the hit-check and the
// store — there is exactly one place (Cache.key) that calls the builder.
type Key struct {
	TenantID     string
	SubjectID    string
	ResourceType string
	ResourceID   string
	Action       string
}

// Read returns the cached decision for k, or ok=false on a miss. It first reads
// the current tenant + user version counters (a missing counter is version 0; no
// INCR happens on this path, D-16), builds the versioned key via
// redis.AuthzDecisionKey, and GETs the decision JSON.
//
// A Redis error (version read OR decision read) degrades to ok=false so the
// caller re-evaluates: the cache never serves a wrong or forged decision on an
// error (threat T-02-CACHEERR-ALLOW). A malformed cached payload is likewise
// treated as a miss.
func (c *Cache) Read(ctx context.Context, k Key) (engine.Decision, bool) {
	tenantVer, userVer, err := c.versions(ctx, k.TenantID, k.SubjectID)
	if err != nil {
		// Treat any version-read failure as a miss — re-evaluate, never serve stale.
		return engine.Decision{}, false
	}

	redisKey := c.key(k, tenantVer, userVer)
	raw, err := c.rdb.Get(ctx, redisKey).Bytes()
	if err != nil {
		// redis.Nil (key absent) and any transport error both degrade to a miss.
		return engine.Decision{}, false
	}

	var e entry
	if unmarshalErr := json.Unmarshal(raw, &e); unmarshalErr != nil {
		// A corrupt payload is a miss, not a fabricated decision.
		return engine.Decision{}, false
	}
	return engine.Decision{
		Allowed:       e.Allowed,
		Reason:        e.Reason,
		MatchedPolicy: e.MatchedPolicy,
	}, true
}

// Write caches the decision for k under the same versioned key Read computes,
// with the configured TTL. BOTH ALLOW and DENY are cached (D-15). It returns an
// error only so callers can log it; the caller MUST NOT change the decision on a
// write failure — the decision is already computed (threat T-02-CACHEERR-ALLOW).
func (c *Cache) Write(ctx context.Context, k Key, decision engine.Decision) error {
	tenantVer, userVer, err := c.versions(ctx, k.TenantID, k.SubjectID)
	if err != nil {
		return fmt.Errorf("cache: read versions for write: %w", err)
	}

	payload, err := json.Marshal(entry{
		Allowed:       decision.Allowed,
		Reason:        decision.Reason,
		MatchedPolicy: decision.MatchedPolicy,
	})
	if err != nil {
		return fmt.Errorf("cache: marshal decision: %w", err)
	}

	redisKey := c.key(k, tenantVer, userVer)
	if setErr := c.rdb.Set(ctx, redisKey, payload, c.ttl).Err(); setErr != nil {
		return fmt.Errorf("cache: set decision: %w", setErr)
	}
	return nil
}

// key builds the composite decision key via the single sanctioned builder. There
// is no other call site of AuthzDecisionKey in the cache, so the tenant-first key
// shape is enforced in exactly one place.
func (c *Cache) key(k Key, tenantVer, userVer int64) string {
	return platformredis.AuthzDecisionKey(
		k.TenantID, tenantVer, userVer,
		k.SubjectID, k.ResourceType, k.ResourceID, k.Action,
	)
}

// versions reads the current tenant and user version counters. A missing counter
// (redis.Nil) is version 0 — the default before any PAP mutation has bumped it
// (A7). It NEVER INCRs: incrementing is the PAP's job exclusively (D-16). A
// genuine transport error is returned so the caller degrades to a miss (read) or
// logs and proceeds (write).
func (c *Cache) versions(ctx context.Context, tenantID, userID string) (tenantVer, userVer int64, err error) {
	tenantVer, err = c.readCounter(ctx, platformredis.TenantVersionKey(tenantID))
	if err != nil {
		return 0, 0, err
	}
	userVer, err = c.readCounter(ctx, platformredis.UserVersionKey(tenantID, userID))
	if err != nil {
		return 0, 0, err
	}
	return tenantVer, userVer, nil
}

// readCounter GETs an integer version counter. A missing key is version 0 (no
// INCR). A non-integer or transport error is surfaced; the callers treat it as a
// reason to re-evaluate rather than to trust a value.
func (c *Cache) readCounter(ctx context.Context, key string) (int64, error) {
	v, err := c.rdb.Get(ctx, key).Int64()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return 0, nil
		}
		return 0, fmt.Errorf("cache: read counter %q: %w", key, err)
	}
	return v, nil
}
