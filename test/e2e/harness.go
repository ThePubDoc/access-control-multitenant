// Package e2e owns the in-process full-stack acceptance harness (D-07/D-08) and the
// three mandated guarantee tests (D-09) plus the ABAC/user-authz/audit functional
// tests. It boots the WHOLE slice — gateway (httptest) + auth (login + PAP) + PDP
// (httptest) + user + expense (httptest) — in one process over REAL Postgres + Redis
// (testcontainers), driving real HTTP through the gateway and real
// HTTP -> PEP -> PDP -> RLS underneath. Nothing under test is mocked: the whole
// stack is JSON-over-HTTP, so the only things
// "in-process" are the network endpoints (httptest HTTP servers), exactly as the
// production chain runs them.
//
// JWKS alignment is the crux that makes the real chain validate: ONE ephemeral
// user keypair backs BOTH the auth Signer (which mints user tokens at login) and
// the user-key entry the gateway's UserVerifier resolves; ONE ephemeral service
// keypair backs BOTH the gateway's OBO ServiceSigner and the service-key entry the
// user/expense ServiceAuthMiddleware verifiers resolve. A single merged JWKS (served
// once over httptest by gatewaytest.NewGatewayJWKS) publishes both public keys under
// distinct kids, and a single jwt.NewJWKSCache over it feeds every verifier — so a
// token minted anywhere in the stack verifies everywhere it is presented.
package e2e

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwk"
	goredis "github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/handler"
	"github.com/thepubdoc/access-control-multitenant/internal/auth/pap"
	authsvc "github.com/thepubdoc/access-control-multitenant/internal/auth/service"
	"github.com/thepubdoc/access-control-multitenant/internal/authz"
	"github.com/thepubdoc/access-control-multitenant/internal/expense"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway/middleware"
	"github.com/thepubdoc/access-control-multitenant/internal/gatewaytest"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
	"github.com/thepubdoc/access-control-multitenant/internal/user"
)

const (
	// userKID / serviceKID are the DISTINCT kids the two ephemeral keypairs stamp,
	// so the merged JWKS keeps the user-token and service-token trust domains
	// separable (D-07) and each verifier resolves the right key.
	userKID    = "e2e-user-kid"
	serviceKID = "e2e-service-kid"

	// authIssuer is the iss the auth Signer stamps on user tokens and the gateway's
	// UserVerifier pins. Service tokens use jwt.ServiceIssuer (gateway), pinned by
	// the receiving ServiceAuthMiddleware verifiers.
	authIssuer = "auth-service"

	// userSvcAudience / expenseSvcAudience are the per-backend audiences the gateway
	// mints OBO tokens for and each domain service pins as aud==self (A5/D-09).
	userSvcAudience    = gateway.DefaultUserSvcAudience
	expenseSvcAudience = gateway.DefaultExpenseSvcAudience
)

// Tenant captures one seeded demo tenant the guarantee tests drive: its id + slug,
// its admin (tenant_admin) credentials, and the demo approver user id (the seeded
// non-admin with department=sales / approval_limit=1000 that owns the demo
// expenses).
type Tenant struct {
	ID         string
	Slug       string
	AdminEmail string
	AdminPass  string
	AdminID    string
	// ApproverID is the demo approver user id (created_by of the demo expenses).
	ApproverID string
	// ApproverEmail is the demo approver login (seeded with a known dev password).
	ApproverEmail string
	// ApproverPass is the demo approver's seed password (so a test can log in AS the
	// approver to drive an approve through the gateway).
	ApproverPass string
}

// Stack is the booted in-process full-stack. It exposes the gateway URL (the real
// edge the tests drive HTTP through), the user + expense service base URLs (for the
// DIRECT mis-tenant'd HTTP IDOR backstop case), a shared HTTP client, the OBO
// service signer (so a test can mint a mis-tenant'd service token by hand), the PEP
// (for the cache-isolation warm/observe), the auth handler (for direct PAP calls),
// the owner pool (for reading audit rows under RLS), the Redis client, and the two
// seeded tenants.
type Stack struct {
	GatewayURL string

	// UserSvcURL / ExpenseSvcURL are the base URLs of the in-process user/expense
	// HTTP servers running behind the production ServiceAuthMiddleware — the SAME
	// servers the gateway calls. The IDOR test issues a DIRECT request to them with a
	// hand-minted mis-tenant'd service token to prove RLS is the backstop independent
	// of the gateway guard.
	UserSvcURL    string
	ExpenseSvcURL string

	// ServiceSigner is the gateway's OBO minter. The IDOR direct-HTTP case mints a
	// service token for tenant B over it (aud=user-svc/expense-svc) to attempt a
	// cross-tenant read.
	ServiceSigner *jwt.ServiceSigner

	// PEP is the fail-closed PDP client (HTTP -> the in-process PDP). The
	// cache-isolation test calls it directly to warm + re-observe decisions.
	PEP *authz.Client

	// AuthHandler is the in-process auth REST surface (login + PAP). The
	// cache-isolation test drives the PAP role/attribute change directly against it
	// so the version INCR is genuine (the PAP is an auth-service admin surface; the
	// gateway does not front it).
	AuthHandler http.Handler

	// OwnerPool reads audit rows as the table owner under a tenant RLS context (the
	// app_user pool cannot read audit_events written under a tenant it is not
	// currently scoped to without RunInTenantTx; the owner conn + set_config is the
	// test oracle, mirroring the expense ABAC integration test).
	env   *testsupport.PostgresEnv
	Redis *goredis.Client

	// TenantA / TenantB are the seeded demo tenants (A=first, B=second). They are the
	// cross-tenant IDOR fixtures.
	TenantA Tenant
	TenantB Tenant

	// userKM is the ephemeral user key material; tests that mint a user token by hand
	// (the alg=none / HS256 crafting) sign against its private half so a VALID
	// positive-control token is accepted while the forged ones are rejected.
	userKM jwt.KeyMaterial

	httpClient *http.Client
}

// StartStack boots the full slice in-process over real PG+Redis and seeds two demo
// tenants with their fixtures + demo expenses. All cleanup is registered on t.
func StartStack(t *testing.T) *Stack {
	t.Helper()
	ctx := context.Background()

	// 1. Real datastores (testcontainers): app_user pool (runtime) + Redis.
	pgEnv := testsupport.StartPostgres(t)
	pool := pgEnv.AppPool()
	rdb := newRedisClient(t)

	// 2. Ephemeral key material (no disk). One user keypair backs the auth Signer
	//    (mints login tokens) AND the user-key JWKS entry; one service keypair backs
	//    the gateway ServiceSigner (mints OBO tokens) AND the service-key JWKS entry.
	userKM := gatewaytest.NewUserKeyMaterial(t, userKID)
	signer := jwt.NewSigner(userKM, authIssuer)

	svcPub, svcPriv := genKey(t)
	svcKM := jwt.KeyMaterial{Private: svcPriv, Public: svcPub, KID: serviceKID}
	serviceSigner := jwt.NewServiceSigner(svcKM, jwt.ServiceIssuer)

	// 3. One merged JWKS over httptest carries BOTH public keys (distinct kids); one
	//    cache over it feeds every verifier so a token minted anywhere validates
	//    where it is presented (the alignment crux).
	jwks := gatewaytest.NewGatewayJWKS(t, userKM, serviceSigner)
	jwksCache, err := jwt.NewJWKSCache(ctx, jwks.URL)
	require.NoError(t, err)

	// 4. PDP HTTP server (httptest) over the real pool + Redis + audit writer (the
	//    genuine closed-world pipeline + versioned decision cache). The PEP is the
	//    fail-closed HTTP client to it.
	pdpURL := startPDPServer(t, pool, rdb)
	pep, err := authz.NewClient(pdpURL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = pep.Close() })

	// 5. user + expense HTTP servers (httptest) behind the PRODUCTION
	//    ServiceAuthMiddleware pinned to each service's own audience (the real
	//    fail-closed S2S gate). Their PEP is the same HTTP PDP client.
	userVerifier, err := gateway.NewServiceVerifier(jwksCache, jwt.ServiceIssuer, userSvcAudience)
	require.NoError(t, err)
	expenseVerifier, err := gateway.NewServiceVerifier(jwksCache, jwt.ServiceIssuer, expenseSvcAudience)
	require.NoError(t, err)

	auditWriter := audit.NewWriter(pool)
	userSrv := user.NewServer(pool, pep, auditWriter, zerolog.Nop())
	expenseSrv := expense.NewServer(pool, pep, auditWriter, zerolog.Nop())
	userSvcURL := startUserServer(t, userSrv, userVerifier)
	expenseSvcURL := startExpenseServer(t, expenseSrv, expenseVerifier)

	// 6. Auth REST surface (login + PAP) over the real pool + Redis + signer, served
	//    as its own httptest server so the gateway can reverse-proxy /api/v1/auth/* to
	//    it (login through the edge) AND a test can call PAP against it directly.
	authHandler := newAuthHandler(pool, rdb, signer)
	authServer := httptest.NewServer(authHandler)
	t.Cleanup(authServer.Close)

	// 7. The gateway as a REAL httptest HTTP server: the exact NewRouter chain
	//    (request-id -> logger -> auth -> coarse-RBAC -> tenant-guard -> protected),
	//    public login reverse-proxied to the auth server, merged JWKS served locally,
	//    protected handler wired to the IN-PROCESS user/expense HTTP backends + the
	//    OBO signer (token exchange). Mirrors cmd/gateway/router.go exactly.
	userKeySet, err := userKM.JWKSet()
	require.NoError(t, err)
	gatewayURL := startGateway(t, gatewayDeps{
		userVerifier:  middleware.NewUserVerifier(jwksCache, authIssuer),
		serviceSigner: serviceSigner,
		userKeySet:    userKeySet,
		authSvcURL:    authServer.URL,
		userSvcURL:    userSvcURL,
		expenseSvcURL: expenseSvcURL,
	})

	stack := &Stack{
		GatewayURL:    gatewayURL,
		UserSvcURL:    userSvcURL,
		ExpenseSvcURL: expenseSvcURL,
		ServiceSigner: serviceSigner,
		PEP:           pep,
		AuthHandler:   authHandler,
		env:           pgEnv,
		Redis:         rdb,
		userKM:        userKM,
		httpClient:    &http.Client{},
	}

	// 8. Seed the two demo tenants + fixtures + demo expenses via the same
	//    TenantService cmd/seed uses (idempotent), then resolve the per-tenant ids
	//    the tests need.
	stack.TenantA = stack.seedTenant(t, "acme", "admin@acme.test", "acme-admin-password")
	stack.TenantB = stack.seedTenant(t, "globex", "admin@globex.test", "globex-admin-password")

	return stack
}

// gatewayDeps bundles the inputs startGateway needs to assemble the edge.
type gatewayDeps struct {
	userVerifier  middleware.UserVerifier
	serviceSigner *jwt.ServiceSigner
	userKeySet    jwk.Set
	authSvcURL    string
	userSvcURL    string
	expenseSvcURL string
}

// startGateway builds the gateway router identically to cmd/gateway/router.go
// NewRouter and serves it from an httptest server (real HTTP). The router is
// rebuilt here (not imported) because NewRouter lives in package main; the chain —
// middleware, order, public routes, protected mount — is a faithful mirror so the
// tests exercise the real edge, not a shortcut. The backend hop is an HTTP call:
// the protected handler is wired with
// gateway.NewBackendClientsForURLs pointing at the in-process user/expense httptest
// servers.
func startGateway(t *testing.T, d gatewayDeps) string {
	t.Helper()

	protected := gateway.NewProtectedHandler(gateway.ProtectedHandlerDeps{
		Clients:            gateway.NewBackendClientsForURLs(d.userSvcURL, d.expenseSvcURL),
		Signer:             d.serviceSigner,
		Claims:             middleware.ClaimsFromContext,
		UserSvcAudience:    userSvcAudience,
		ExpenseSvcAudience: expenseSvcAudience,
	})

	authProxy, err := gateway.NewAuthReverseProxy(d.authSvcURL)
	require.NoError(t, err)

	// The gateway publishes its OWN merged two-key JWKS (user + service public keys).
	jwksHandler := gateway.JWKSHandler(d.userKeySet, d.serviceSigner)

	r := chi.NewRouter()
	r.Use(logging.RequestID)
	r.Use(logging.Inject(zerolog.Nop()))
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	// Public passthrough (no token): login reverse-proxied to the auth server; the
	// merged JWKS served by the gateway itself (D-07).
	r.Method(http.MethodGet, "/.well-known/jwks.json", jwksHandler)
	r.Handle("/api/v1/auth/login", authProxy)
	r.Handle("/api/v1/auth/refresh", authProxy)
	r.Handle("/api/v1/auth/revoke", authProxy)
	// Protected subtree: the exact D-13 guard chain.
	r.Group(func(pr chi.Router) {
		pr.Use(middleware.Auth(d.userVerifier))
		pr.Use(middleware.CoarseRBAC(gateway.DefaultRouteRules()))
		pr.Use(middleware.TenantGuard(gateway.DefaultTenantRoutePrefixes()))
		pr.Mount("/api/v1", protected)
	})

	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv.URL
}

// newAuthHandler assembles the auth REST surface (login + PAP) over the runtime
// dependencies, mirroring cmd/auth/router.go's newRouter (which is unexported). It
// mounts only the routes the harness needs: POST /api/v1/auth/login and the
// tenant_admin-gated PAP under /api/v1/admin. Health/refresh/revoke are omitted —
// the e2e tests do not exercise them and the gateway proxies them to this same
// base URL if ever needed.
func newAuthHandler(pool *pgxpool.Pool, rdb *goredis.Client, signer *jwt.Signer) http.Handler {
	r := chi.NewRouter()
	r.Use(logging.RequestID)
	r.Use(logging.Inject(zerolog.Nop()))

	auditWriter := audit.NewWriter(pool)
	loginSvc := authsvc.NewLoginService(pool, rdb, auditWriter, signer)
	loginHandler := handler.NewLoginHandler(loginSvc)
	r.Post("/api/v1/auth/login", loginHandler.ServeHTTP)

	papHandlers := pap.NewHandlers(pool, rdb, auditWriter, pap.NewJWTVerifier(signer), zerolog.Nop())
	r.Route("/api/v1/admin", papHandlers.Mount)

	return r
}

// --- in-process HTTP server starters (httptest, production chain) ----------------

// startUserServer mounts the user service behind the PRODUCTION HTTP chain
// (request-id -> logger -> recovery -> service-auth-gated /v1 group + unauthenticated
// /healthz) on an httptest server, returning its base URL. The chain mirrors
// cmd/user/main.go newRouter exactly: the security-relevant ServiceAuthMiddleware is
// real (the fail-closed aud==self S2S gate), so by the time a handler runs the
// validated service claims are on the ctx.
func startUserServer(t *testing.T, srv *user.Server, verifier gateway.ServiceVerifier) string {
	t.Helper()
	httpSrv := httptest.NewServer(domainRouter(verifier, srv.Mount))
	t.Cleanup(httpSrv.Close)
	return httpSrv.URL
}

// startExpenseServer is the expense analogue of startUserServer.
func startExpenseServer(t *testing.T, srv *expense.Server, verifier gateway.ServiceVerifier) string {
	t.Helper()
	httpSrv := httptest.NewServer(domainRouter(verifier, srv.Mount))
	t.Cleanup(httpSrv.Close)
	return httpSrv.URL
}

// domainRouter builds the shared chi chain both domain services run (cmd/user /
// cmd/expense newRouter): request-id + logging injector outermost, an
// unauthenticated /healthz, and a /v1 group wrapped by the production
// ServiceAuthMiddleware pinned to the service's own audience. mount registers the
// service's own /v1 routes inside that gated group. Recovery is omitted only to
// keep test-log noise down — the security-relevant service-auth gate is real, so the
// T-04-NOAUTH property (no unauthenticated /v1 request) is exercised.
func domainRouter(verifier gateway.ServiceVerifier, mount func(chi.Router)) http.Handler {
	r := chi.NewRouter()
	r.Use(logging.RequestID)
	r.Use(logging.Inject(zerolog.Nop()))
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	r.Group(func(pr chi.Router) {
		pr.Use(gateway.ServiceAuthMiddleware(verifier))
		mount(pr)
	})
	return r
}

// startPDPServer serves the PDP over an httptest server: a chi router reproducing
// cmd/pdp/main.go newRouter (request-id + logging injector + recovery; POST
// /v1/authz/check; GET /healthz) over the real pool + Redis + audit writer. The
// cache Read -> miss -> Decide -> audit -> cache Write pipeline is the genuine
// closed-world decider + versioned Redis cache; the cmd/pdp adapter itself lives in
// package main and cannot be imported, so it is reconstructed faithfully in
// harness_support.go (pdpHTTPHandler). It returns the server base URL the PEP POSTs
// to (authz.NewClient(baseURL) + "/v1/authz/check").
func startPDPServer(t *testing.T, pool *pgxpool.Pool, rdb *goredis.Client) string {
	t.Helper()
	httpSrv := httptest.NewServer(newPDPRouter(pool, rdb))
	t.Cleanup(httpSrv.Close)
	return httpSrv.URL
}

// genKey generates a fresh in-process Ed25519 keypair (no disk).
func genKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	return pub, priv
}
