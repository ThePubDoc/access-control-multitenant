// Package redis owns the auth service's Redis client and the ENFORCED key
// builders for every key the service touches. Phase 1 uses Redis for the
// per-(tenant,email) brute-force counter and lockout state (D-06). Phase 2 adds
// the authz decision cache and the jti blocklist; all of them go through the
// key builders in keys.go so a tenant-id-less key can never be constructed by
// accident (PITFALLS 7).
package redis

import (
	"context"
	"fmt"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

// Connection defaults (D-30): go-redis sane defaults, all overridable by the
// parsed URL options. The connect+ping retry loop pairs with the docker-compose
// healthchecks so the service tolerates Redis not being ready at boot.
const (
	defaultConnectAttempts = 10
	baseRetryBackoff       = 500 * time.Millisecond
	maxRetryBackoff        = 5 * time.Second
)

// Connect parses the URL, builds a go-redis client, and verifies it with a ping,
// retrying with capped exponential backoff. It returns an error rather than
// panicking so callers and tests can decide how to react.
func Connect(ctx context.Context, url string) (*goredis.Client, error) {
	opt, err := goredis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("redis: parse url: %w", err)
	}
	client := goredis.NewClient(opt)

	var lastErr error
	for attempt := 1; attempt <= defaultConnectAttempts; attempt++ {
		if pingErr := client.Ping(ctx).Err(); pingErr == nil {
			return client, nil
		} else {
			lastErr = pingErr
		}
		if attempt == defaultConnectAttempts {
			break
		}
		select {
		case <-ctx.Done():
			_ = client.Close()
			return nil, fmt.Errorf("redis: connect cancelled: %w", ctx.Err())
		case <-time.After(backoff(attempt)):
		}
	}
	_ = client.Close()
	return nil, fmt.Errorf("redis: connect after %d attempts: %w", defaultConnectAttempts, lastErr)
}

// MustConnect is the boot-path helper: it panics if the client cannot be
// established, matching the fail-fast contract (D-18).
func MustConnect(ctx context.Context, url string) *goredis.Client {
	client, err := Connect(ctx, url)
	if err != nil {
		panic(err)
	}
	return client
}

// backoff returns capped exponential backoff for the given 1-based attempt.
func backoff(attempt int) time.Duration {
	d := baseRetryBackoff << (attempt - 1)
	if d > maxRetryBackoff || d <= 0 {
		return maxRetryBackoff
	}
	return d
}
