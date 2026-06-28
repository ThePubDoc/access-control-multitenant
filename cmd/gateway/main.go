// Command gateway is the API gateway entrypoint: the stateless REST edge
// (DOM-01/D-14). Boot order:
//
//	config.MustLoadGateway (fail-fast)
//	  -> logging + no-op tracing
//	  -> ServiceSigner load (fail-fast on the dedicated service key, D-07)
//	  -> user key material -> user JWK set (published in the merged JWKS, D-07)
//	  -> auth JWKS cache + user verifier (D-13)
//	  -> HTTP clients to the domain backends (NewBackendClients, D-01)
//	  -> auth reverse proxy + merged-JWKS handler (D-02/D-07, plan 03-04)
//	  -> chi router (request-id + logging, health, public passthrough, guards)
//	  -> http.Server with graceful shutdown
//
// The gateway holds NO datastore (D-14): there is NO migration step, NO pgxpool,
// and NO Redis — it never imports internal/platform/db or go-redis. Every
// authorization decision at the edge is made from the validated JWT claims alone
// (coarse RBAC + tenant guard); no PDP client is wired here. The downstream calls
// are plain HTTP (JSON over HTTP/1.1), each bounded per-call by the outbound
// deadline; building the clients does not block boot on a live backend.
package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway/middleware"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

const (
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 15 * time.Second
)

func main() {
	if err := run(); err != nil {
		// Bare logger: run() may have failed before logging setup.
		println("gateway: fatal:", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg := config.MustLoadGateway()
	log := logging.New(cfg.LogLevel)
	logging.InitTracing()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Fail fast on the dedicated service-signing key (D-07): the gateway is the
	// sole minter of service tokens, so a missing/invalid key must stop boot
	// rather than fail later at the first downstream hop (token exchange).
	serviceSigner, err := jwt.LoadServiceSigner(cfg)
	if err != nil {
		return err
	}

	// User key material — loaded from the SAME config fields the auth service uses
	// (APP_SIGNING_KEY_PATH/_PEM + APP_SIGNING_KID). The gateway needs the user
	// PUBLIC key to publish it alongside the service key in the merged two-key JWKS
	// (D-07). This is key material only: the gateway never mints user tokens. It is
	// the public half that is published; loading the private half is unavoidable
	// with the dev key format but it is never used to sign.
	userKM, err := jwt.LoadKeyMaterial(cfg)
	if err != nil {
		return err
	}
	userKeySet, err := userKM.JWKSet()
	if err != nil {
		return err
	}

	// Auth JWKS cache: the background-refreshing key set the user verifier
	// resolves verification keys from (D-13). ctx governs the refresh goroutine.
	authJWKS, err := jwt.NewJWKSCache(ctx, cfg.AuthJWKSURL)
	if err != nil {
		return err
	}
	userVerifier := middleware.NewUserVerifier(authJWKS, cfg.AuthIssuer)

	// Public passthrough (D-02): the auth REST endpoints are reverse-proxied to the
	// auth service; the merged two-key JWKS is served by the gateway itself (D-07).
	// Both are mounted outside the protected group so logging in / fetching keys
	// need no token.
	authProxy, err := gateway.NewAuthReverseProxy(cfg.AuthSvcURL)
	if err != nil {
		return err
	}
	jwksHandler := gateway.JWKSHandler(userKeySet, serviceSigner)

	// Protected REST→HTTP translator + token exchange (D-01/D-04/D-14). Wired only
	// when BOTH domain backend base URLs are configured (APP_USER_SVC_URL +
	// APP_EXPENSE_SVC_URL); otherwise the router keeps the notWiredYet placeholder
	// so the edge chain stays exercisable before the Phase-4 domain services exist.
	// The HTTP clients are built once and shared; each downstream call is bounded
	// per-request by the outbound deadline, so wiring them does not block boot on a
	// live backend. Each backend gets its own per-backend audience (A5).
	var protectedHandler http.Handler
	var clients *gateway.BackendClients
	if cfg.UserSvcURL != "" && cfg.ExpenseSvcURL != "" {
		clients, err = gateway.NewBackendClients(cfg.UserSvcURL, cfg.ExpenseSvcURL)
		if err != nil {
			return err
		}
		defer func() { _ = clients.Close() }()

		protectedHandler = gateway.NewProtectedHandler(gateway.ProtectedHandlerDeps{
			Clients:            clients,
			Signer:             serviceSigner,
			Claims:             middleware.ClaimsFromContext,
			UserSvcAudience:    cfg.UserSvcAudience,
			ExpenseSvcAudience: cfg.ExpenseSvcAudience,
		})
	}

	router := NewRouter(RouterDeps{
		Log:          log,
		UserVerifier: userVerifier,
		// Rules / TenantPrefixes default to the static tables (D-10/D-11).
		PublicProxy:      authProxy,
		PublicJWKS:       jwksHandler,
		ProtectedHandler: protectedHandler,
	})

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           router,
		ReadHeaderTimeout: readHeaderTimeout,
	}

	serverErr := make(chan error, 1)
	go func() {
		log.Info().Str("addr", cfg.HTTPAddr).Msg("gateway listening")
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
