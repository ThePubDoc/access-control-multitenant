package main

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/handler"
	"github.com/thepubdoc/access-control-multitenant/internal/auth/pap"
	authsvc "github.com/thepubdoc/access-control-multitenant/internal/auth/service"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
	platformredis "github.com/thepubdoc/access-control-multitenant/internal/platform/redis"
)

// apiError is the auth REST error envelope (D-19). 401 = unauthenticated;
// 403 = authorized-but-denied. Login responses use a generic message to avoid
// user/tenant enumeration.
type apiError struct {
	Error     string `json:"error"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

// writeError encodes an apiError with the request id pulled from context.
func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apiError{
		Error:     code,
		Message:   msg,
		RequestID: logging.RequestIDFromContext(r.Context()),
	})
}

// newRouter wires middleware, health endpoints, the live JWKS endpoint, and the
// real auth handlers (login, refresh, revoke). All services are constructed here
// from the runtime dependencies (pool + redis + audit writer + signer + jti
// blocklist) and injected into their handlers. No auth route is a 501 placeholder
// any longer.
func newRouter(log zerolog.Logger, pool *pgxpool.Pool, rdb *redis.Client, signer *jwt.Signer) http.Handler {
	r := chi.NewRouter()
	r.Use(logging.RequestID)
	r.Use(logging.Inject(log))

	// Liveness: always 200 once the process is up.
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	// Readiness: 200 only when both DB and Redis answer a ping.
	r.Get("/readyz", readyz(pool, rdb))

	// JWKS: publishes the EdDSA public key set validators verify against (D-29).
	r.Get("/.well-known/jwks.json", handler.JWKS(signer))

	// Shared dependencies: the synchronous audit writer and the jti blocklist
	// (fast-reject layer over the durable refresh_tokens.revoked_at record, D-09).
	auditWriter := audit.NewWriter(pool)
	blocklist := platformredis.NewBlocklist(rdb)

	// Login service: composes the RLS-scoped pool, the brute-force counter, the
	// synchronous audit writer, and the EdDSA signer.
	loginSvc := authsvc.NewLoginService(pool, rdb, auditWriter, signer)
	loginHandler := handler.NewLoginHandler(loginSvc)

	// Refresh service: rotate-on-use + reuse detection -> family revoke (D-08).
	refreshSvc := authsvc.NewRefreshService(pool, signer, blocklist, auditWriter)
	refreshHandler := handler.NewRefreshHandler(refreshSvc)

	// Revoke service: durable revoked_at (PG) + fast-reject blocklist (Redis), D-09.
	revokeSvc := authsvc.NewRevokeService(pool, blocklist, auditWriter)
	revokeHandler := handler.NewRevokeHandler(revokeSvc)

	r.Route("/api/v1/auth", func(ar chi.Router) {
		ar.Post("/login", loginHandler.ServeHTTP)
		ar.Post("/refresh", refreshHandler.ServeHTTP)
		ar.Post("/revoke", revokeHandler.ServeHTTP)
	})

	// PAP — runtime administration (D-17, RBAC-01). Every endpoint is
	// tenant_admin-gated (token verified against the same signer login mints) and
	// runs its mutation under RunInTenantTx, then INCRs the right Redis version
	// counter so the PDP's cache invalidates within one cache cycle (D-16). The
	// PDP stays a pure read-only decision service; this is the only writer of the
	// version counters.
	papHandlers := pap.NewHandlers(pool, rdb, auditWriter, pap.NewJWTVerifier(signer), log)
	r.Route("/api/v1/admin", papHandlers.Mount)

	return r
}

// readyz checks DB + Redis connectivity within a short timeout.
func readyz(pool *pgxpool.Pool, rdb *redis.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), readyzTimeout)
		defer cancel()

		if err := pool.Ping(ctx); err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "db_unavailable", "database not ready")
			return
		}
		if err := rdb.Ping(ctx).Err(); err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "redis_unavailable", "cache not ready")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	}
}
