// Package gatewaytest holds TEST-ONLY support for the S2S guarantee tests (D-16):
// an in-process JWKS server (jwks_helper.go) and an httptest-based backend service
// stub (backend_stub.go) that records the validated claims it received over the
// gateway→backend HTTP hop. Together they let the gateway→service round-trip run
// with no live auth service, no live domain service, and no containers — the
// crypto and routing under test are real, only the network endpoints are
// in-process (the VALIDATION strategy).
//
// It lives outside internal/gateway so the gateway tests import it without an
// import cycle, and it is never linked into a production binary.
package gatewaytest

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// JWKSEndpoint is an in-process httptest server serving a JWK set over HTTP. It is
// the seam that lets jwt.NewJWKSCache resolve real Ed25519 keys by kid in tests
// without standing up the auth service or the gateway: the cache fetches URL just
// as it would a live /.well-known/jwks.json. Close must be called (via t.Cleanup).
type JWKSEndpoint struct {
	// URL is the http://… address jwt.NewJWKSCache registers and refreshes from.
	URL string

	server *httptest.Server
}

// Close shuts the underlying httptest server down. It is registered with
// t.Cleanup by the constructors, so callers rarely invoke it directly.
func (e *JWKSEndpoint) Close() {
	e.server.Close()
}

// NewGatewayJWKS starts an in-process JWKS server publishing the gateway's
// two-key set — the USER-token public key and the SERVICE-token public key under
// their DISTINCT kids (D-07), built via jwt.GatewayJWKS. A single URL therefore
// feeds BOTH a user-token KIDResolver (auth JWKS) and a service-token KIDResolver
// (service JWKS) in tests, exactly as the gateway's own published set would
// (RESEARCH Open Question 1).
//
// userKM is the user-token key material whose public key clients' user tokens are
// verified against; serviceSigner mints the service tokens whose public key the
// receiving interceptor verifies against. The endpoint is registered for cleanup
// on t.
func NewGatewayJWKS(t *testing.T, userKM jwt.KeyMaterial, serviceSigner *jwt.ServiceSigner) *JWKSEndpoint {
	t.Helper()

	userSet, err := userKM.JWKSet()
	require.NoError(t, err)

	merged, err := jwt.GatewayJWKS(userSet, serviceSigner)
	require.NoError(t, err)

	return serveJWKS(t, merged)
}

// NewServiceJWKS starts an in-process JWKS server publishing ONLY the service
// signer's public key (single-key set, distinct service kid). It is the minimal
// endpoint for the receiving service-auth interceptor in tests that exercise the
// inbound side alone (TestServiceAuthInterceptorAudience), where no user-token
// verification happens.
func NewServiceJWKS(t *testing.T, serviceSigner *jwt.ServiceSigner) *JWKSEndpoint {
	t.Helper()

	set, err := serviceSigner.JWKSet()
	require.NoError(t, err)

	return serveJWKS(t, set)
}

// serveJWKS marshals a jwk.Set once and serves it from an httptest server as
// {"keys":[…]} with application/json. jwk.Set marshals to the JWKS wire form, so
// the jwx cache parses it on the other side without any custom encoding. The
// server is registered for cleanup on t.
func serveJWKS(t *testing.T, set jwk.Set) *JWKSEndpoint {
	t.Helper()

	body, err := json.Marshal(set)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)

	return &JWKSEndpoint{URL: server.URL, server: server}
}

// NewUserKeyMaterial generates a fresh in-process Ed25519 user-token keypair with
// the given kid (no disk key files). It is the user-side analogue of the
// service_signer_test newServiceSigner helper: tests mint user tokens with
// MintUserToken over this material and serve its public key via NewGatewayJWKS so
// the gateway's user verifier resolves it by kid.
func NewUserKeyMaterial(t *testing.T, kid string) jwt.KeyMaterial {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	return jwt.KeyMaterial{Private: priv, Public: pub, KID: kid}
}

// MintUserToken signs a valid EdDSA USER access token over km (issuer iss,
// aud=jwt.Audience) carrying the given subject, tenant, and roles, with the kid
// stamped on the header so the gateway's JWKS-backed UserVerifier resolves the
// key. It mirrors the user-token claim shape and signing the verify_test helpers
// use by hand — kept here (test support) so the production jwt.Signer, whose only
// constructor loads a key from config, is not widened with a test seam.
//
// This is the inbound user token the gateway validates at the edge and then
// DISCARDS (token exchange, D-04): it never travels to the stub.
func MintUserToken(t *testing.T, km jwt.KeyMaterial, issuer, sub, tenantID string, roles []string) string {
	t.Helper()
	now := time.Now()

	claims := jwt.Claims{
		RegisteredClaims: gojwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   sub,
			Audience:  gojwt.ClaimStrings{jwt.Audience},
			ID:        uuid.NewString(),
			IssuedAt:  gojwt.NewNumericDate(now),
			ExpiresAt: gojwt.NewNumericDate(now.Add(15 * time.Minute)),
		},
		TenantID: tenantID,
		Roles:    roles,
	}

	tok := gojwt.NewWithClaims(jwt.SigningMethod, claims)
	tok.Header["kid"] = km.KID

	signed, err := tok.SignedString(km.Private)
	require.NoError(t, err)
	return signed
}
