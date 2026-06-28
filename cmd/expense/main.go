// Command expense is the Phase 4 Expense Management service (D-01/D-02),
// serving JSON over HTTP (chi). It is a thin domain
// service that consumes the chain built in Phases 1-3 and adds NO new
// authz/cache/JWT/RLS mechanism — it mounts existing middleware and calls existing
// functions. Boot order mirrors cmd/user / cmd/auth (D-14/D-18):
//
//	config.MustLoadExpenseService (fail-fast; no signing key — this service
//	  VERIFIES, it never mints service tokens)
//	  -> logging + no-op tracing
//	  -> RunMigrations as migrations_user (OWNER)        [before the runtime pool]
//	  -> Connect pgxpool as app_user (NON-OWNER)          [retry/backoff]
//	  -> Redis connect + ping                             [retry/backoff; PEP/PDP plumbing parity]
//	  -> audit.Writer (per-action rows, AUDIT-01)
//	  -> authz.NewClient(cfg.PDPURL)                      [the fail-closed PEP]
//	  -> jwt.NewJWKSCache + gateway.NewServiceVerifier(aud==self) [inbound svc-JWT validation]
//	  -> chi http.Server (request-id + logging + recovery; /healthz exempt, /v1 gated)
//
// The /v1 routes are wrapped with gateway.ServiceAuthMiddleware pinned to this
// service's own audience (cfg.ServiceAudience, "expense-svc"), so NO /v1 request
// reaches a handler without a valid aud=expense-svc service token (401 otherwise —
// the T-04-NOAUTH-EXP property). /healthz is mounted OUTSIDE
// that group so a liveness probe can reach it unauthenticated. The handler then
// sources identity ONLY from the validated claims and runs every operation through
// a fail-closed PEP check before touching tenant data under RLS — and
// ApproveExpense sources its ABAC resource attributes from the persisted row, not
// the request (D-04).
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

	"github.com/thepubdoc/access-control-multitenant/internal/authz"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

const (
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 15 * time.Second
	redisConnAttempts = 10
)

func main() {
	if err := run(); err != nil {
		// Bare logger: run() may have failed before logging setup.
		println("expense: fatal:", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg := config.MustLoadExpenseService()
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

	// 3. Redis connect + ping with retry/backoff. The expense service does not own a
	//    cache, but the shared boot contract pings Redis so the compose topology can
	//    gate startup identically to the PDP/auth/user services (parity, D-18).
	rdb, err := connectRedis(ctx, cfg.RedisURL)
	if err != nil {
		return err
	}
	defer func() { _ = rdb.Close() }()

	// 4. Per-action audit writer (AUDIT-01), bound to the app_user pool.
	auditWriter := audit.NewWriter(pool)

	// 5. The fail-closed PEP: a lazy HTTP client to the PDP. NewClient does not open
	//    a connection here; a dead PDP surfaces at CheckPermission as a
	//    bounded-deadline DENY, never as a boot failure or an accidental ALLOW
	//    (T-04-FAILOPEN-EXP). cfg.PDPURL is the PDP's HTTP base URL (e.g. http://pdp:9090).
	pep, err := authz.NewClient(cfg.PDPURL)
	if err != nil {
		return err
	}
	defer func() { _ = pep.Close() }()

	// 6. Inbound service-JWT verifier: a JWKS cache over the gateway's JWKS URL plus
	//    the receiving verifier pinned to iss=gateway + aud==this service's own
	//    audience (cfg.ServiceAudience, "expense-svc"). The aud pin lives inside the
	//    verifier so no request can present a token minted for another service.
	jwksCache, err := jwt.NewJWKSCache(ctx, cfg.ServiceJWKSURL)
	if err != nil {
		return err
	}
	verifier, err := gateway.NewServiceVerifier(jwksCache, jwt.ServiceIssuer, cfg.ServiceAudience)
	if err != nil {
		return err
	}

	// 7. HTTP router: shared middleware + unauthenticated /healthz + a service-auth
	//    gated /v1 group hosting the ExpenseService routes.
	router := newRouter(log, verifier, newExpenseServer(pool, pep, auditWriter, log))
	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           router,
		ReadHeaderTimeout: readHeaderTimeout,
	}

	serverErr := make(chan error, 1)
	go func() {
		log.Info().Str("addr", cfg.HTTPAddr).Str("audience", cfg.ServiceAudience).Msg("expense HTTP service listening")
		if serveErr := srv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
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
		return srv.Shutdown(shutdownCtx)
	}
}

// newRouter builds the expense chi router. Middleware order matters: request-id
// runs first (outermost) so the request-scoped logger and the audit correlation
// see the id; the logging injector binds that logger; recovery wraps every handler
// against panics (returning a generic 500 with no stack leak). /healthz is
// registered directly on the root router — OUTSIDE the service-auth group — so a
// liveness probe reaches it unauthenticated. Every /v1 route lives in a group
// wrapped with gateway.ServiceAuthMiddleware(verifier), so it is rejected with a
// 401 unless it carries a valid aud=expense-svc service token; there is no
// unauthenticated /v1 request (the T-04-NOAUTH-EXP property).
func newRouter(log zerolog.Logger, verifier gateway.ServiceVerifier, srv *expenseServer) http.Handler {
	r := chi.NewRouter()
	r.Use(logging.RequestID)
	r.Use(logging.Inject(log))
	r.Use(recoverer(log))

	// Liveness: always 200 once the process is up. NO service-auth — health is the
	// one exemption: the router mounts /healthz outside the service-auth group.
	r.Get("/healthz", healthz)

	// Protected surface: every /v1 route requires a valid aud==self service token.
	r.Group(func(pr chi.Router) {
		pr.Use(gateway.ServiceAuthMiddleware(verifier))
		srv.Mount(pr)
	})

	return r
}

// healthz is the unauthenticated liveness handler: 200 {"status":"ok"} once the
// process is up.
func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// recoverer is panic-recovery middleware: it logs the recovered value server-side
// (with the stack via zerolog) and returns a generic 500 to the caller — never the
// stack or panic value (T-04-SC stack-leak class). It converts a recovered panic
// into a generic internal-error response.
func recoverer(log zerolog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if p := recover(); p != nil {
					reqLog := logging.FromContext(r.Context())
					reqLog.Error().
						Interface("panic", p).
						Msg("expense: recovered from panic in HTTP handler")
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
