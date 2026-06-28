package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway/middleware"
	"github.com/thepubdoc/access-control-multitenant/internal/gatewaytest"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// TestLoadGatewayIsStateless asserts the gateway's CONFIG contract is stateless
// (D-14): LoadGateway must succeed with NO database DSN and NO Redis URL in the
// environment, and the loaded Config must leave those datastore fields zero. This
// is the config-layer half of the statelessness guarantee — the gateway can never
// be handed a DB/Redis handle because its loader does not even read one.
func TestLoadGatewayIsStateless(t *testing.T) {
	// A minimal VALID gateway env: only the keys LoadGateway requires, and
	// deliberately NO APP_DATABASE_URL / APP_MIGRATIONS_DATABASE_URL / APP_REDIS_URL.
	t.Setenv("APP_SIGNING_KEY_PEM", userDevKeyPEM)
	t.Setenv("APP_SIGNING_KID", mergedUserKID)
	t.Setenv("APP_SERVICE_SIGNING_KEY_PEM", serviceDevKeyPEM)
	t.Setenv("APP_SERVICE_SIGNING_KID", mergedServiceKID)
	t.Setenv("APP_AUTH_JWKS_URL", "http://auth:8080/.well-known/jwks.json")
	t.Setenv("APP_AUTH_SVC_URL", "http://auth:8080")
	t.Setenv("APP_HTTP_ADDR", ":8081")

	cfg, err := config.LoadGateway()
	require.NoError(t, err, "the gateway must load with no DB/Redis env present")

	// Statelessness: the datastore fields are never read by LoadGateway, so they
	// stay zero even though no DB/Redis env was set (and none is required).
	require.Empty(t, cfg.AppDSN, "gateway config must carry no runtime DSN (D-14)")
	require.Empty(t, cfg.MigrationsDSN, "gateway config must carry no migrations DSN (D-14)")
	require.Empty(t, cfg.RedisURL, "gateway config must carry no Redis URL (D-14)")

	// The required edge fields ARE populated.
	require.Equal(t, ":8081", cfg.HTTPAddr)
	require.Equal(t, "http://auth:8080", cfg.AuthSvcURL)
	require.Equal(t, mergedServiceKID, cfg.ServiceSigningKID)
}

// TestBootGraphBuildsWithoutDatastore proves the gateway's full boot HANDLER graph
// stands up with no DB/Redis dependency: it assembles the exact graph run() builds
// (service signer → user JWK set → user verifier → auth proxy → merged-JWKS handler
// → router) over in-process keys and an in-process auth JWKS endpoint, then asserts
// the router serves /healthz 200 and the merged JWKS 200. No pgxpool, no Redis
// client, and no live backend are involved (the backend clients are left unwired here
// exactly as run() leaves them when no backend addr is configured).
func TestBootGraphBuildsWithoutDatastore(t *testing.T) {
	// Ephemeral user + service keys (distinct kids), no disk.
	userKM := gatewaytest.NewUserKeyMaterial(t, mergedUserKID)
	serviceKM := gatewaytest.NewUserKeyMaterial(t, mergedServiceKID)
	serviceSigner := jwt.NewServiceSigner(serviceKM, jwt.ServiceIssuer)

	// In-process auth JWKS the user verifier's cache resolves from — stands in for
	// the live auth service, so no network and no container.
	jwks := gatewaytest.NewGatewayJWKS(t, userKM, serviceSigner)
	authJWKS, err := jwt.NewJWKSCache(context.Background(), jwks.URL)
	require.NoError(t, err)
	userVerifier := middleware.NewUserVerifier(authJWKS, userTestIssuerBoot)

	userKeySet, err := userKM.JWKSet()
	require.NoError(t, err)

	authProxy, err := gateway.NewAuthReverseProxy("http://auth:8080")
	require.NoError(t, err)

	router := NewRouter(RouterDeps{
		Log:          zerolog.Nop(),
		UserVerifier: userVerifier,
		PublicProxy:  authProxy,
		PublicJWKS:   gateway.JWKSHandler(userKeySet, serviceSigner),
		// ProtectedHandler intentionally nil: run() leaves it on the notWiredYet
		// placeholder when no backend addr is configured. Statelessness does not
		// depend on a backend being present.
	})

	// /healthz is gateway-local liveness: up the moment the handler graph exists,
	// with no datastore reachable.
	healthReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	healthRec := httptest.NewRecorder()
	router.ServeHTTP(healthRec, healthReq)
	require.Equal(t, http.StatusOK, healthRec.Code)

	// The merged JWKS serves from the boot graph with no datastore.
	jwksReq := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	jwksRec := httptest.NewRecorder()
	router.ServeHTTP(jwksRec, jwksReq)
	require.Equal(t, http.StatusOK, jwksRec.Code)
}

// userTestIssuerBoot is the issuer the boot-graph test's user verifier pins; it
// only needs to be internally consistent (the test does not mint a user token).
const userTestIssuerBoot = "auth-service"

// userDevKeyPEM / serviceDevKeyPEM are throwaway PKCS#8 Ed25519 PRIVATE keys used
// ONLY to satisfy LoadGateway's key-material requirement in TestLoadGatewayIsStateless
// (which asserts the config contract, not signing). They are generated fresh for the
// test repo and never used to sign a real token.
const userDevKeyPEM = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIB3Z2yY8xq8m0lqJ7m4o9wzv3kqg0mEH3Wn0gqJ5cQ2W
-----END PRIVATE KEY-----`

const serviceDevKeyPEM = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIK9pYw0m3nQ7r2sV6t8xY1zA4bC5dE6fG7hI8jK9lM0n
-----END PRIVATE KEY-----`
