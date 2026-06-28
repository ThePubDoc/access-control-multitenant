package middleware_test

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway/middleware"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

const (
	testUserKID  = "dev-ed25519-user-1"
	testIssuer   = "auth-service"
	testTenantA  = "11111111-1111-1111-1111-111111111111"
	testSubject  = "user-1"
	testRoleName = "tenant_admin"
)

// ephemeralVerifier is the test seam: a UserVerifier over a fresh in-process
// Ed25519 keypair. It pins the same EdDSA allowlist + issuer + audience the
// production verifier uses (via jwt.Verify), so the alg=none / expired /
// wrong-iss cases exercise the real verification path — not a hand-stubbed
// reject. No network, no JWKS endpoint.
type ephemeralVerifier struct {
	pub    ed25519.PublicKey
	issuer string
}

func (v ephemeralVerifier) Verify(raw string) (*jwt.Claims, error) {
	return jwt.Verify(raw, v.pub, v.issuer, jwt.Audience)
}

// newSignerAndVerifier returns key material plus a verifier pinned to it.
func newSignerAndVerifier(t *testing.T) (jwt.KeyMaterial, ephemeralVerifier) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	km := jwt.KeyMaterial{Private: priv, Public: pub, KID: testUserKID}
	return km, ephemeralVerifier{pub: pub, issuer: testIssuer}
}

// mintUser signs a user access token with the given issuer, audience, expiry,
// and kid using EdDSA directly so we control every field the verifier checks.
func mintUser(t *testing.T, km jwt.KeyMaterial, issuer, audience string, exp time.Time) string {
	t.Helper()
	claims := jwt.Claims{
		RegisteredClaims: gojwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   testSubject,
			Audience:  gojwt.ClaimStrings{audience},
			ExpiresAt: gojwt.NewNumericDate(exp),
			IssuedAt:  gojwt.NewNumericDate(time.Now().Add(-time.Minute)),
		},
		TenantID: testTenantA,
		Roles:    []string{testRoleName},
	}
	tok := gojwt.NewWithClaims(jwt.SigningMethod, claims)
	tok.Header["kid"] = km.KID
	signed, err := tok.SignedString(km.Private)
	require.NoError(t, err)
	return signed
}

// mintAlgNoneUser hand-crafts an alg=none token (no signature) carrying valid
// claims. golang-jwt refuses to sign "none", so we assemble it directly to prove
// the verifier rejects it rather than relying on the library refusing to mint it.
func mintAlgNoneUser(t *testing.T) string {
	t.Helper()
	claims := jwt.Claims{
		RegisteredClaims: gojwt.RegisteredClaims{
			Issuer:    testIssuer,
			Subject:   testSubject,
			Audience:  gojwt.ClaimStrings{jwt.Audience},
			ExpiresAt: gojwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt:  gojwt.NewNumericDate(time.Now()),
		},
		TenantID: testTenantA,
		Roles:    []string{testRoleName},
	}
	tok := gojwt.NewWithClaims(gojwt.SigningMethodNone, claims)
	tok.Header["kid"] = testUserKID
	signed, err := tok.SignedString(gojwt.UnsafeAllowNoneSignatureType)
	require.NoError(t, err)
	return signed
}

// protectedHandler asserts the claims reached the context and echoes the
// tenant/sub/roles so the positive test can confirm propagation.
func protectedHandler(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		claims, ok := middleware.ClaimsFromContext(r.Context())
		require.True(t, ok, "claims must be on ctx after a successful verify")
		require.NotNil(t, claims)
		assert.Equal(t, testTenantA, claims.TenantID)
		assert.Equal(t, testSubject, claims.Subject)
		assert.Contains(t, claims.Roles, testRoleName)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
}

// serve builds the request-id → auth → handler chain and runs one request.
func serve(t *testing.T, v middleware.UserVerifier, authHeader string, next http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	handler := logging.RequestID(middleware.Auth(v)(next))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/"+testTenantA+"/users", nil)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// assertEnvelope401 asserts a 401 with the D-19 envelope shape (error + message
// + request_id) and a JSON content type — never a 500, never a bare body.
func assertEnvelope401(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusUnauthorized, rec.Code, "must be 401, not %d", rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))

	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.NotEmpty(t, body["error"], "envelope must carry an error code")
	assert.NotEmpty(t, body["message"], "envelope must carry a message")
	_, hasRID := body["request_id"]
	assert.True(t, hasRID, "envelope must carry request_id for correlation")
}

// TestAuthValidClaims proves a valid token reaches the handler with claims on
// ctx (the positive case — the middleware is not a reject-everything stub).
func TestAuthValidClaims(t *testing.T) {
	km, v := newSignerAndVerifier(t)
	raw := mintUser(t, km, testIssuer, jwt.Audience, time.Now().Add(time.Hour))

	rec := serve(t, v, "Bearer "+raw, protectedHandler(t))

	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"ok":true}`, rec.Body.String())
}

// TestUserJWTInvalid401 is the D-13 guarantee: every malformed/missing/forged
// user token on a protected route yields a D-19 401 envelope, never a 500 and
// never a pass-through to the handler.
func TestUserJWTInvalid401(t *testing.T) {
	km, v := newSignerAndVerifier(t)

	// A sentinel handler that MUST NOT run on any failure case.
	denyNext := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("next handler must not run when the token is invalid")
		w.WriteHeader(http.StatusOK)
	})

	tests := []struct {
		name   string
		header string
	}{
		{
			name:   "missing Authorization header",
			header: "",
		},
		{
			name:   "non-bearer scheme",
			header: "Basic dXNlcjpwYXNz",
		},
		{
			name:   "expired token",
			header: "Bearer " + mintUser(t, km, testIssuer, jwt.Audience, time.Now().Add(-time.Minute)),
		},
		{
			name:   "wrong issuer",
			header: "Bearer " + mintUser(t, km, "evil-issuer", jwt.Audience, time.Now().Add(time.Hour)),
		},
		{
			name:   "wrong audience",
			header: "Bearer " + mintUser(t, km, testIssuer, "other-audience", time.Now().Add(time.Hour)),
		},
		{
			name:   "alg=none forgery",
			header: "Bearer " + mintAlgNoneUser(t),
		},
		{
			name:   "garbage token",
			header: "Bearer not.a.jwt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := serve(t, v, tt.header, denyNext)
			assertEnvelope401(t, rec)
		})
	}
}
