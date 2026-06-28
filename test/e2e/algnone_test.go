package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gatewaytest"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// TestAlgNoneRejected is the OPS-02(b) guarantee test (D-09, Pitfall 6). It proves a
// forged token is rejected at the gateway EDGE with 401 and NEVER reaches a
// downstream service, driven through the REAL gateway httptest server (not a
// verifier unit). Two forgeries are tested — an unsigned alg=none token and an
// HS256 token signed with the Ed25519 PUBLIC-key bytes (alg-confusion) — both
// carrying otherwise-valid claims. The non-trivial positive control: a real EdDSA
// token over the same key reaches the service and returns 2xx (the route works).
func TestAlgNoneRejected(t *testing.T) {
	stack := StartStack(t)
	a := stack.TenantA
	// A protected read route (authenticated-only at the edge): if a forged token
	// were accepted it would reach the expense service and produce an audit row.
	path := "/api/v1/tenants/" + a.ID + "/expenses"

	t.Run("positive control: a valid EdDSA token reaches the service (2xx)", func(t *testing.T) {
		// Mint a real user token over the stack's user key (the gateway's UserVerifier
		// resolves it by kid from the same JWKS) for A's admin.
		tok := gatewaytest.MintUserToken(t, stack.userKM, authIssuer, a.AdminID, a.ID, []string{"tenant_admin"})
		resp := stack.do(t, http.MethodGet, path, tok, nil)
		require.Equal(t, http.StatusOK, resp.Status,
			"a valid EdDSA token must reach the service and return 200 (the route works); body=%s", string(resp.Body))
	})

	t.Run("alg=none forged token -> 401 at the edge, zero downstream hops", func(t *testing.T) {
		reqID := "algnone-" + uuid.NewString()
		token := craftAlgNone(t, a.AdminID, a.ID)

		resp := stack.doRawWithRequestID(t, http.MethodGet, path, "Bearer "+token, reqID)
		require.Equal(t, http.StatusUnauthorized, resp.Status,
			"an alg=none token must be rejected 401 at the edge; body=%s", string(resp.Body))

		// Zero downstream hops: a 401 at the edge means no token was minted and no
		// service was called, so NO audit row anywhere carries this request id. (The
		// gateway is stateless and writes none; every downstream RPC would.)
		require.False(t, stack.anyAuditWithRequestID(t, a.ID, reqID),
			"a rejected forged token must not reach any downstream service (no audit row for its request id)")
		require.False(t, stack.anyAuditWithRequestID(t, stack.TenantB.ID, reqID))
	})

	t.Run("HS256-with-pubkey alg-confusion token -> 401 at the edge", func(t *testing.T) {
		reqID := "hs256-" + uuid.NewString()
		token := craftHS256WithPubKey(t, stack.userKM.Public, a.AdminID, a.ID)

		resp := stack.doRawWithRequestID(t, http.MethodGet, path, "Bearer "+token, reqID)
		require.Equal(t, http.StatusUnauthorized, resp.Status,
			"an HS256-with-Ed25519-pubkey token must be rejected 401 at the edge (alg confusion); body=%s", string(resp.Body))
		require.False(t, stack.anyAuditWithRequestID(t, a.ID, reqID),
			"the alg-confusion token must not reach any downstream service")
	})
}

// craftAlgNone hand-assembles an unsigned alg=none JWT carrying otherwise-valid user
// claims (right tenant + subject + audience). It is built by hand so the test does
// not depend on the library refusing to CREATE it — the edge verifier must REJECT it.
func craftAlgNone(t *testing.T, sub, tenantID string) string {
	t.Helper()
	now := time.Now()
	header := map[string]string{"alg": "none", "typ": "JWT", "kid": userKID}
	payload := map[string]any{
		"iss":       authIssuer,
		"aud":       jwt.Audience,
		"sub":       sub,
		"jti":       uuid.NewString(),
		"iat":       now.Unix(),
		"exp":       now.Add(15 * time.Minute).Unix(),
		"tenant_id": tenantID,
		"roles":     []string{"tenant_admin"},
	}
	return b64(t, header) + "." + b64(t, payload) + "." // empty signature
}

// craftHS256WithPubKey signs an HS256 token using the Ed25519 PUBLIC-key bytes as
// the HMAC secret — the classic alg-confusion attack. The edge verifier pins the
// EdDSA allowlist, so it must reject this regardless of the claims.
func craftHS256WithPubKey(t *testing.T, pub []byte, sub, tenantID string) string {
	t.Helper()
	now := time.Now()
	claims := gojwt.MapClaims{
		"iss":       authIssuer,
		"aud":       jwt.Audience,
		"sub":       sub,
		"jti":       uuid.NewString(),
		"iat":       now.Unix(),
		"exp":       now.Add(15 * time.Minute).Unix(),
		"tenant_id": tenantID,
		"roles":     []string{"tenant_admin"},
	}
	tok := gojwt.NewWithClaims(gojwt.SigningMethodHS256, claims)
	tok.Header["kid"] = userKID
	signed, err := tok.SignedString(pub)
	require.NoError(t, err)
	return signed
}

// b64 base64url-encodes the JSON form of v (no padding), for hand-assembling a JWT.
func b64(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(raw)
}
