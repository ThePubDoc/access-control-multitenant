package redis

import (
	"context"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

// The jti blocklist is the FAST-reject layer of refresh-token revocation
// (D-09). Postgres (refresh_tokens.revoked_at / consumed_at) is the durable
// source of truth that survives a Redis flush; this blocklist lets the refresh
// path reject a known-bad jti without touching the database first.
//
// A blocklist entry is set with a TTL equal to the token's REMAINING life: once
// the underlying refresh token would have expired anyway, the blocklist entry is
// pointless and Redis reclaims the key automatically. The durable PG record
// remains for audit/forensics.

// RevokedJTIKey is the ONLY sanctioned constructor of a blocklist key
// (PITFALLS 7 habit). A refresh jti is globally unique (UUIDv7), so unlike the
// brute-force keys this key is not tenant-prefixed — the jti itself is the
// non-colliding identifier. Centralising construction here keeps the key shape
// (`revoked:jti:{jti}`) in one place and prevents ad-hoc inline keys.
func RevokedJTIKey(jti string) string {
	return fmt.Sprintf("revoked:jti:%s", jti)
}

// Blocklister is the minimal blocklist surface the refresh/revoke services
// depend on (ISP). A small interface keeps the services testable and decoupled
// from the concrete *Blocklist. *Blocklist satisfies it.
type Blocklister interface {
	BlocklistAdd(ctx context.Context, jti string, ttl time.Duration) error
	IsBlocklisted(ctx context.Context, jti string) (bool, error)
}

// Blocklist wraps a go-redis client to add/check revoked jti. It holds the
// shared client and constructs keys ONLY via RevokedJTIKey.
type Blocklist struct {
	rdb *goredis.Client
}

// NewBlocklist returns a Blocklist bound to the shared Redis client.
func NewBlocklist(rdb *goredis.Client) *Blocklist {
	return &Blocklist{rdb: rdb}
}

// BlocklistAdd records the jti as revoked for ttl (the token's remaining life).
// A non-positive ttl is clamped to a small positive floor so a near-expired
// token is still rejected for a moment rather than written with no expiry (a
// zero TTL in SET means "no expiry", which we must never do for a blocklist
// entry). The value is a constant marker — only the key's presence matters.
func (b *Blocklist) BlocklistAdd(ctx context.Context, jti string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = minBlocklistTTL
	}
	if err := b.rdb.Set(ctx, RevokedJTIKey(jti), "1", ttl).Err(); err != nil {
		return fmt.Errorf("redis: blocklist add %q: %w", jti, err)
	}
	return nil
}

// IsBlocklisted reports whether the jti is currently in the blocklist (a fast
// EXISTS). A true result means the refresh path rejects the token before any DB
// lookup.
func (b *Blocklist) IsBlocklisted(ctx context.Context, jti string) (bool, error) {
	n, err := b.rdb.Exists(ctx, RevokedJTIKey(jti)).Result()
	if err != nil {
		return false, fmt.Errorf("redis: blocklist check %q: %w", jti, err)
	}
	return n > 0, nil
}

// minBlocklistTTL is the floor applied when a token's remaining life is
// non-positive, so a blocklist entry never gets written with "no expiry".
const minBlocklistTTL = time.Second
