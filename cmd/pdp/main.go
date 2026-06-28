// Command pdp is the Policy Decision Point — a standalone, read-only HTTP service
// that answers POST /v1/authz/check with a closed-world, default-deny decision
// (D-01). Boot order mirrors cmd/auth (D-14/D-18):
//
//	config.MustLoadPDP (fail-fast; no signing key — the PDP issues no tokens)
//	  -> logging + no-op tracing
//	  -> RunMigrations as migrations_user (OWNER)   [before the runtime pool]
//	  -> Connect pgxpool as app_user (NON-OWNER)     [retry/backoff]
//	  -> Redis connect + ping                        [retry/backoff]
//	  -> audit.Writer (per-decision rows, D-19)
//	  -> chi HTTP server (request-id + logging + recovery middleware), /healthz
//
// Migrations run as the owner BEFORE the app_user pool is opened so the schema
// exists and the two-role split (D-13) holds from the first request.
//
// The PEP -> PDP hop is UNAUTHENTICATED on the trusted internal network (D-03):
// there is no service-auth middleware on this router, by design — the internal
// network is the trust boundary. Only the X-Request-Id correlation
// header is consumed (for the audit row).
package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	platformlog "github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

const (
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 15 * time.Second
	redisConnAttempts = 10
)

func main() {
	if err := run(); err != nil {
		// Bare logger: run() may have failed before logging setup.
		println("pdp: fatal:", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg := config.MustLoadPDP()
	log := platformlog.New(cfg.LogLevel)
	platformlog.InitTracing()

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

	// 3. Redis connect + ping with retry/backoff. The versioned decision cache +
	//    the version counters the PAP INCRs live here (Plan 02-04, D-13/D-16);
	//    the PDP reads them on every check.
	rdb, err := connectRedis(ctx, cfg.RedisURL)
	if err != nil {
		return err
	}
	defer func() { _ = rdb.Close() }()

	// 4. Per-decision audit writer (D-19), bound to the app_user pool.
	auditWriter := audit.NewWriter(pool)

	// 5. chi HTTP server. The decision service wraps the Decider with the Redis
	//    decision cache; the router adds correlation, logging, and panic recovery.
	srv := newPDPServer(pool, rdb, auditWriter, log)
	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           newRouter(log, srv),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	serverErr := make(chan error, 1)
	go func() {
		log.Info().Str("addr", cfg.HTTPAddr).Msg("pdp HTTP service listening")
		if serveErr := httpSrv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			serverErr <- serveErr
		}
	}()

	select {
	case err := <-serverErr:
		return err
	case <-ctx.Done():
		log.Info().Msg("shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		return httpSrv.Shutdown(shutdownCtx)
	}
}

// newRouter wires the PDP's chi router. Middleware order is deliberate and
// mirrors cmd/auth's house idiom:
//
//	logging.RequestID -> reuses an inbound X-Request-Id or mints one, echoes it,
//	                     and binds it on the context for the audit row + logger.
//	logging.Inject    -> binds a request-scoped logger carrying that request id.
//	recoverer         -> innermost: a panic in the handler is logged WITH its
//	                     value and collapsed to a generic 500; the stack NEVER
//	                     reaches the caller (threat T-02-STACKLEAK).
//
// request-id runs first so both the logger and the recovery path see the id;
// recovery runs last so it wraps the actual handler. There is NO auth middleware:
// the internal PEP -> PDP hop is unauthenticated by design (D-03).
func newRouter(log zerolog.Logger, srv *pdpServer) http.Handler {
	r := chi.NewRouter()
	r.Use(platformlog.RequestID)
	r.Use(platformlog.Inject(log))
	r.Use(recoverer(log))

	// Liveness: always 200 once the process is up. No DB/Redis check here — the
	// compose healthcheck only needs to know the process is serving.
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	r.Post("/v1/authz/check", srv.handleCheck)

	return r
}

// recoverer is a small panic-recovery middleware. A panic in any downstream
// handler is logged server-side WITH its value (for operability) and the caller
// receives only a generic 500 — never the stack trace or panic detail
// (T-02-STACKLEAK). It is a deliberate in-house replacement for chi's
// middleware.Recoverer so the response body and the server-side log stay under
// this service's control (chi's default writes the stack to the response in some
// configurations, which we must never do).
func recoverer(log zerolog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					log.Error().
						Interface("panic", rec).
						Str("request_id", platformlog.RequestIDFromContext(r.Context())).
						Msg("pdp: recovered from panic in HTTP handler")
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"internal_error","message":"internal error"}`))
				}
			}()
			next.ServeHTTP(w, r)
		})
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
