package db

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// PoolConfig tunes the runtime pgxpool. Zero values fall back to defaults
// (D-30). MaxConns/MinConns are env-tunable via the config loader.
type PoolConfig struct {
	MaxConns        int32
	MinConns        int32
	ConnectAttempts int
}

// Pool size and retry defaults (D-30): small pool for the PoC, with a bounded
// connect+ping retry loop that pairs with the docker-compose healthchecks.
const (
	defaultMaxConns        = int32(10)
	defaultMinConns        = int32(2)
	defaultConnectAttempts = 10
	healthCheckPeriod      = 30 * time.Second
	maxConnLifetime        = time.Hour
	baseRetryBackoff       = 500 * time.Millisecond
	maxRetryBackoff        = 5 * time.Second
)

// Connect opens a pgxpool against the app_user DSN and verifies it with a ping,
// retrying with capped exponential backoff so the service tolerates Postgres
// not being ready yet at boot (D-30). It returns an error rather than panicking
// so callers (and tests) can decide how to react.
func Connect(ctx context.Context, dsn string, cfg PoolConfig) (*pgxpool.Pool, error) {
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("db: parse app dsn: %w", err)
	}

	poolCfg.MaxConns = orDefaultInt32(cfg.MaxConns, defaultMaxConns)
	poolCfg.MinConns = orDefaultInt32(cfg.MinConns, defaultMinConns)
	poolCfg.HealthCheckPeriod = healthCheckPeriod
	poolCfg.MaxConnLifetime = maxConnLifetime

	attempts := cfg.ConnectAttempts
	if attempts <= 0 {
		attempts = defaultConnectAttempts
	}

	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
		if err == nil {
			if pingErr := pool.Ping(ctx); pingErr == nil {
				return pool, nil
			} else {
				lastErr = pingErr
				pool.Close()
			}
		} else {
			lastErr = err
		}

		if attempt == attempts {
			break
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("db: connect cancelled: %w", ctx.Err())
		case <-time.After(backoff(attempt)):
		}
	}
	return nil, fmt.Errorf("db: connect after %d attempts: %w", attempts, lastErr)
}

// MustConnect is the boot-path helper: it panics if the pool cannot be
// established, matching the fail-fast contract (D-18).
func MustConnect(ctx context.Context, dsn string, cfg PoolConfig) *pgxpool.Pool {
	pool, err := Connect(ctx, dsn, cfg)
	if err != nil {
		panic(err)
	}
	return pool
}

// backoff returns capped exponential backoff for the given 1-based attempt.
func backoff(attempt int) time.Duration {
	d := baseRetryBackoff << (attempt - 1)
	if d > maxRetryBackoff || d <= 0 {
		return maxRetryBackoff
	}
	return d
}

func orDefaultInt32(v, def int32) int32 {
	if v <= 0 {
		return def
	}
	return v
}
