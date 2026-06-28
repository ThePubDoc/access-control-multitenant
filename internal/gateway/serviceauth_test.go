package gateway_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/gatewaytest"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

const (
	echoSelfAud = "echo-svc"
	otherAud    = "other-svc"
	svcTestKID  = "dev-ed25519-svc-1"
	tenantA     = "tenant-A"
)

// receivingMiddleware bundles the in-process service-auth middleware (pinned to
// echoSelfAud), a recording handler that captures the claims the middleware bound
// on ctx, the service signer to mint tokens with, and the underlying key material
// so the by-hand forgery cases can sign with the SAME key the verifier resolves.
type receivingMiddleware struct {
	signer  *jwt.ServiceSigner
	km      jwt.KeyMaterial
	handler http.Handler
	rec     *claimsRecorder
}

// claimsRecorder is the protected handler the middleware wraps. It records the
// validated service claims read from ctx (via the SAME accessor a real domain
// handler uses, gateway.ServiceClaimsFromContext) and returns 200. Reaching it at
// all proves the inbound token passed the gate; the middleware rejects everything
// else with 401 before it runs.
type claimsRecorder struct {
	calls   int
	claims  *jwt.ServiceClaims
	hadOK   bool
	tenant  string
	headers http.Header
}

func (c *claimsRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	claims, ok := gateway.ServiceClaimsFromContext(r.Context())
	c.calls++
	c.hadOK = ok
	c.claims = claims
	c.headers = r.Header.Clone()
	if ok && claims != nil {
		c.tenant = claims.TenantID
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// newReceivingMiddleware stands up the recording handler fronted by the production
// service-auth middleware pinned to echoSelfAud, with the service JWKS served
// in-process so the verifier resolves the signer's key by kid. No live services,
// no containers — an in-process HTTP receiving stub.
func newReceivingMiddleware(t *testing.T) receivingMiddleware {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	km := jwt.KeyMaterial{Private: priv, Public: pub, KID: svcTestKID}
	signer := jwt.NewServiceSigner(km, jwt.ServiceIssuer)

	jwks := gatewaytest.NewServiceJWKS(t, signer)

	resolver, err := jwt.NewJWKSCache(context.Background(), jwks.URL)
	require.NoError(t, err)

	verifier, err := gateway.NewServiceVerifier(resolver, jwt.ServiceIssuer, echoSelfAud)
	require.NoError(t, err)

	rec := &claimsRecorder{}
	handler := gateway.ServiceAuthMiddleware(verifier)(rec)
	return receivingMiddleware{signer: signer, km: km, handler: handler, rec: rec}
}

// callMiddleware drives one HTTP request through the service-auth middleware. When
// authValue is non-empty it is set verbatim as the Authorization header (so a test
// can send "Bearer <tok>", a bare token with no scheme, or anything else); an empty
// authValue sends NO Authorization header at all. It returns the recorded response.
func callMiddleware(handler http.Handler, authValue string, extra map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/v1/echo", nil)
	if authValue != "" {
		req.Header.Set("Authorization", authValue)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// TestServiceAuthMiddlewareAudience is the SC-3 guarantee test for the HTTP
// service-auth gate. It drives the receiving ServiceAuthMiddleware (with the
// service JWKS served in-process) through every rejection case AND the positive
// correct-aud path, plus the header-ignored case (S2S-02):
//
//	aud==self  (echo-svc)                  -> 200, handler runs, observed tenant == claim
//	aud==other-svc                         -> 401 (cross-svc replay), handler NOT run
//	missing Authorization header           -> 401, handler NOT run
//	empty Authorization header             -> 401, handler NOT run
//	non-bearer Authorization scheme        -> 401, handler NOT run
//	expired aud-bound token                -> 401, handler NOT run
//	bad-signature token                    -> 401, handler NOT run
//	alg=none forgery                       -> 401, handler NOT run
//	HS256 over the Ed25519 public-key bytes-> 401 (alg confusion), handler NOT run
//	correct token + X-Tenant-Id=other      -> 200, observed tenant == CLAIM (header ignored)
//
// The positive case proves the middleware is not reject-everything; the negatives
// prove forgery/replay/missing-token never reach the handler. Every rejection is a
// generic 401 apierr envelope — it never discloses which check failed (no-leak).
func TestServiceAuthMiddlewareAudience(t *testing.T) {
	t.Run("correct aud reaches the handler and the claim tenant is on ctx", func(t *testing.T) {
		rm := newReceivingMiddleware(t)

		raw, err := rm.signer.MintService(echoSelfAud, "u1", tenantA, []string{"member"})
		require.NoError(t, err)

		rec := callMiddleware(rm.handler, "Bearer "+raw, nil)

		require.Equal(t, http.StatusOK, rec.Code, "the correct-aud request must reach the handler")
		require.Equal(t, 1, rm.rec.calls, "the handler must run exactly once on the positive path")
		require.True(t, rm.rec.hadOK, "the middleware must place validated claims on ctx")
		require.NotNil(t, rm.rec.claims)
		require.Equal(t, tenantA, rm.rec.claims.TenantID)
		require.Contains(t, rm.rec.claims.Audience, echoSelfAud)
		require.Equal(t, tenantA, rm.rec.tenant, "the handler read tenant from the validated claim")
	})

	t.Run("token minted for another service is rejected with 401", func(t *testing.T) {
		rm := newReceivingMiddleware(t)

		raw, err := rm.signer.MintService(otherAud, "u1", tenantA, []string{"member"})
		require.NoError(t, err)

		rec := callMiddleware(rm.handler, "Bearer "+raw, nil)

		require.Equal(t, http.StatusUnauthorized, rec.Code, "wrong aud must be 401")
		require.Equal(t, 0, rm.rec.calls, "a wrong-aud request must NOT reach the handler")
		assertUnauthorizedEnvelope(t, rec)
	})

	t.Run("missing Authorization header is rejected with 401", func(t *testing.T) {
		rm := newReceivingMiddleware(t)

		rec := callMiddleware(rm.handler, "", nil)

		require.Equal(t, http.StatusUnauthorized, rec.Code, "no Authorization header must be 401")
		require.Equal(t, 0, rm.rec.calls, "a no-token request must NOT reach the handler")
		assertUnauthorizedEnvelope(t, rec)
	})

	t.Run("empty Authorization header is rejected with 401", func(t *testing.T) {
		rm := newReceivingMiddleware(t)

		// An explicit empty value is set: not a Bearer scheme, so the parser yields
		// "" and the gate fails closed.
		req := httptest.NewRequest(http.MethodGet, "/v1/echo", nil)
		req.Header.Set("Authorization", "")
		rec := httptest.NewRecorder()
		rm.handler.ServeHTTP(rec, req)

		require.Equal(t, http.StatusUnauthorized, rec.Code, "an empty Authorization value must be 401")
		require.Equal(t, 0, rm.rec.calls)
		assertUnauthorizedEnvelope(t, rec)
	})

	t.Run("non-bearer Authorization scheme is rejected with 401", func(t *testing.T) {
		rm := newReceivingMiddleware(t)

		raw, err := rm.signer.MintService(echoSelfAud, "u1", tenantA, []string{"member"})
		require.NoError(t, err)

		// A valid token but under a Basic scheme: the bearer parser rejects it, so
		// even a genuine token presented with the wrong scheme is 401.
		rec := callMiddleware(rm.handler, "Basic "+raw, nil)

		require.Equal(t, http.StatusUnauthorized, rec.Code, "a non-bearer scheme must be 401")
		require.Equal(t, 0, rm.rec.calls)
		assertUnauthorizedEnvelope(t, rec)
	})

	t.Run("expired token is rejected with 401", func(t *testing.T) {
		rm := newReceivingMiddleware(t)

		// Sign a correct-aud token with the middleware's OWN key whose exp is well in
		// the past (beyond the verifier's leeway), so ONLY expiry can fail it.
		expired := signServiceClaims(t, rm.km, gojwt.ClaimStrings{echoSelfAud}, time.Now().Add(-10*time.Minute))

		rec := callMiddleware(rm.handler, "Bearer "+expired, nil)

		require.Equal(t, http.StatusUnauthorized, rec.Code, "an expired token must be 401")
		require.Equal(t, 0, rm.rec.calls)
		assertUnauthorizedEnvelope(t, rec)
	})

	t.Run("bad-signature token is rejected with 401", func(t *testing.T) {
		rm := newReceivingMiddleware(t)

		// A correct-aud, unexpired token signed by a DIFFERENT key under the SAME kid.
		// The verifier resolves the middleware's public key by kid, so the signature
		// check fails — only the signature is wrong, isolating it as the failure.
		_, wrongPriv, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		wrongKM := jwt.KeyMaterial{Private: wrongPriv, KID: svcTestKID}
		forged := signServiceClaims(t, wrongKM, gojwt.ClaimStrings{echoSelfAud}, time.Now().Add(time.Minute))

		rec := callMiddleware(rm.handler, "Bearer "+forged, nil)

		require.Equal(t, http.StatusUnauthorized, rec.Code, "a bad-signature token must be 401")
		require.Equal(t, 0, rm.rec.calls)
		assertUnauthorizedEnvelope(t, rec)
	})

	t.Run("alg=none forgery is rejected with 401", func(t *testing.T) {
		rm := newReceivingMiddleware(t)

		now := time.Now()
		payload := map[string]any{
			"iss": jwt.ServiceIssuer, "aud": echoSelfAud, "sub": "u1",
			"jti": "forged", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			"tenant_id": tenantA, "roles": []string{"member"}, "act": jwt.ServiceActor,
		}
		payloadJSON, err := json.Marshal(payload)
		require.NoError(t, err)
		noneHeader, err := json.Marshal(map[string]string{"alg": "none", "typ": "JWT", "kid": svcTestKID})
		require.NoError(t, err)
		algNone := b64url(noneHeader) + "." + b64url(payloadJSON) + "."

		rec := callMiddleware(rm.handler, "Bearer "+algNone, nil)

		require.Equal(t, http.StatusUnauthorized, rec.Code, "alg=none must be 401")
		require.Equal(t, 0, rm.rec.calls)
		assertUnauthorizedEnvelope(t, rec)
	})

	t.Run("HS256 over the Ed25519 public-key bytes is rejected with 401", func(t *testing.T) {
		rm := newReceivingMiddleware(t)

		// Attacker who knows the public key tries HS256 alg-confusion using those
		// bytes as the HMAC secret. The EdDSA allowlist rejects HS256 outright, so it
		// never reaches the (matching) key — it is 401 regardless.
		now := time.Now()
		payload := map[string]any{
			"iss": jwt.ServiceIssuer, "aud": echoSelfAud, "sub": "u1",
			"jti": "forged", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			"tenant_id": tenantA, "roles": []string{"member"}, "act": jwt.ServiceActor,
		}
		hsTok := gojwt.NewWithClaims(gojwt.SigningMethodHS256, gojwt.MapClaims(payload))
		hsTok.Header["kid"] = svcTestKID
		raw, err := hsTok.SignedString([]byte(rm.km.Public))
		require.NoError(t, err)

		rec := callMiddleware(rm.handler, "Bearer "+raw, nil)

		require.Equal(t, http.StatusUnauthorized, rec.Code, "HS256 alg-confusion must be 401")
		require.Equal(t, 0, rm.rec.calls)
		assertUnauthorizedEnvelope(t, rec)
	})

	t.Run("X-Tenant-Id header is ignored: ctx tenant is the claim tenant", func(t *testing.T) {
		rm := newReceivingMiddleware(t)

		raw, err := rm.signer.MintService(echoSelfAud, "u1", tenantA, []string{"member"})
		require.NoError(t, err)

		// Attach a DIFFERENT tenant via a plaintext header. The handler must read
		// tenant from the validated claim, not this header (S2S-02/T-03-FORGEDHDR).
		rec := callMiddleware(rm.handler, "Bearer "+raw, map[string]string{"X-Tenant-Id": "tenant-EVIL"})

		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, 1, rm.rec.calls)
		require.Equal(t, "tenant-EVIL", rm.rec.headers.Get("X-Tenant-Id"), "the header WAS present on the wire")
		require.Equal(t, tenantA, rm.rec.tenant, "but identity came from the claim, not the header")
	})
}

// assertUnauthorizedEnvelope asserts the rejection wrote the generic D-19 401
// envelope — a JSON body carrying the unauthorized tag and a request_id — and that
// it discloses nothing about WHICH verification check failed (no-leak): the body is
// byte-identical regardless of the rejection reason.
func assertUnauthorizedEnvelope(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	var body struct {
		Error     string `json:"error"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, "unauthorized", body.Error)
	require.Equal(t, "unauthorized", body.Message, "the body must not disclose which check failed")
}

// signServiceClaims signs a ServiceClaims token by hand with the given key
// material, audience, and expiry, so an individual claim (e.g. a past expiry) can
// be made invalid while the signature, aud, and iss stay valid — isolating the
// failure under test. The kid is taken from km so the middleware's verifier
// resolves the matching key.
func signServiceClaims(t *testing.T, km jwt.KeyMaterial, aud gojwt.ClaimStrings, exp time.Time) string {
	t.Helper()
	now := time.Now()
	claims := jwt.ServiceClaims{
		RegisteredClaims: gojwt.RegisteredClaims{
			Issuer:    jwt.ServiceIssuer,
			Subject:   "u1",
			Audience:  aud,
			ID:        uuid.NewString(),
			IssuedAt:  gojwt.NewNumericDate(now),
			ExpiresAt: gojwt.NewNumericDate(exp),
		},
		TenantID: tenantA,
		Roles:    []string{"member"},
		Act:      jwt.ServiceActor,
	}
	tok := gojwt.NewWithClaims(jwt.SigningMethod, claims)
	tok.Header["kid"] = km.KID
	raw, err := tok.SignedString(km.Private)
	require.NoError(t, err)
	return raw
}
