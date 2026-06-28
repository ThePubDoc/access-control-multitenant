// Command auth is the Phase 1 auth-service entrypoint. Boot order (D-14/D-18):
//
//	config.MustLoad (fail-fast)
//	  -> logging + no-op tracing
//	  -> RunMigrations as migrations_user (OWNER)   [before the runtime pool]
//	  -> Connect pgxpool as app_user (NON-OWNER)     [retry/backoff]
//	  -> Redis connect + ping                        [retry/backoff]
//	  -> chi router (request-id + logging middleware, health + auth skeleton)
//
// Migrations run as the owner BEFORE the app_user pool is opened so the schema
// exists and the two-role split (D-13) holds from the first request.
package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

const (
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 15 * time.Second
	readyzTimeout     = 3 * time.Second
	redisConnAttempts = 10
)

func main() {
	if err := run(); err != nil {
		// Use a bare logger here: run() may have failed before logging setup.
		println("auth: fatal:", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg := config.MustLoad()
	log := logging.New(cfg.LogLevel)
	logging.InitTracing()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 1. Migrations as the owner (separate database/sql handle; never pgxpool).
	log.Info().Msg("applying migrations as migrations_user")
	if err := db.RunMigrations(ctx, cfg.MigrationsDSN); err != nil {
		return err
	}

	// 2. Runtime pool as app_user (non-owner), with connect+ping retry/backoff.
	log.Info().Msg("connecting runtime pool as app_user")
	pool, err := db.Connect(ctx, cfg.AppDSN, db.PoolConfig{
		MaxConns:        cfg.PoolMaxConns,
		MinConns:        cfg.PoolMinConns,
		ConnectAttempts: cfg.ConnectAttempts,
	})
	if err != nil {
		return err
	}
	defer pool.Close()

	// 3. Redis connect + ping with retry/backoff.
	rdb, err := connectRedis(ctx, cfg.RedisURL)
	if err != nil {
		return err
	}
	defer func() { _ = rdb.Close() }()

	// 4. EdDSA signer + JWKS (loads dev/prod key material, fail-fast).
	signer, err := jwt.LoadSigner(cfg)
	if err != nil {
		return err
	}

	// 5. HTTP router.
	router := newRouter(log, pool, rdb, signer)
	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           router,
		ReadHeaderTimeout: readHeaderTimeout,
	}

	serverErr := make(chan error, 1)
	go func() {
		log.Info().Str("addr", cfg.HTTPAddr).Msg("auth service listening")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	select {
	case err := <-serverErr:
		return err
	case <-ctx.Done():
		log.Info().Msg("shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// connectRedis parses the URL, builds a client, and pings with retry/backoff.
func connectRedis(ctx context.Context, redisURL string) (*redis.Client, error) {
	opt, err := redis.ParseURL(redisURL)
	if err != nil {
		return nil, err
	}
	client := redis.NewClient(opt)

	var lastErr error
	for attempt := 1; attempt <= redisConnAttempts; attempt++ {
		if pingErr := client.Ping(ctx).Err(); pingErr == nil {
			return client, nil
		} else {
			lastErr = pingErr
		}
		if attempt == redisConnAttempts {
			break
		}
		select {
		case <-ctx.Done():
			_ = client.Close()
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
		}
	}
	_ = client.Close()
	return nil, lastErr
}
