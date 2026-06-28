package jwt_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
	pjwt "github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

const (
	testKID      = "dev-ed25519-1"
	testIssuer   = "auth-service"
	testAudience = "platform-api"
)

// testConfig builds a config pointed at the committed dev key so Signer/Verify
// exercise the real key material (matching keys_test.go's path resolution).
func testConfig(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		SigningKeyPath: filepath.Join("..", "..", "..", "keys", "ed25519_dev.pem"),
		SigningKID:     testKID,
		AuthIssuer:     testIssuer,
	}
}

// loadSigner builds a Signer from the dev key and returns it together with the
// Ed25519 public key Verify needs.
func loadSigner(t *testing.T) (*pjwt.Signer, ed25519.PublicKey) {
	t.Helper()
	cfg := testConfig(t)
	signer, err := pjwt.LoadSigner(cfg)
	require.NoError(t, err)

	km, err := pjwt.LoadKeyFromPath(cfg.SigningKeyPath, cfg.SigningKID)
	require.NoError(t, err)
	return signer, km.Public
}

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// audienceValue normalizes the aud claim to a single string. golang-jwt
// serializes the audience (ClaimStrings) as a JSON array, so the decoded value
// is []any{"platform-api"}; a bare string form is also accepted.
func audienceValue(t *testing.T, v any) string {
	t.Helper()
	switch a := v.(type) {
	case string:
		return a
	case []any:
		require.Len(t, a, 1, "single fixed audience")
		s, ok := a[0].(string)
		require.True(t, ok, "audience entry is a string")
		return s
	default:
		t.Fatalf("unexpected aud type %T", v)
		return ""
	}
}

// TestAlgNoneRejected is guarantee test #1 (AUTH-04). It drives three tokens
// through the SAME jwt.Verify seam:
//   - a hand-crafted alg=none token (no signature)            -> rejected, 401
//   - an HS256 token using the Ed25519 PUBLIC key as the HMAC -> rejected, 401
//   - a legitimately EdDSA-signed token from SignAccess       -> accepted, 200
//
// The negatives prove forgery is rejected; the positive proves the verifier is
// not a reject-everything stub. The malicious tokens are assembled by hand so
// the test does not depend on the library refusing to *create* them.
func TestAlgNoneRejected(t *testing.T) {
	signer, pub := loadSigner(t)

	// Shared payload reused for the forged tokens.
	now := time.Now()
	payload := map[string]any{
		"iss":       testIssuer,
		"aud":       testAudience,
		"sub":       "u1",
		"jti":       "forged-jti",
		"iat":       now.Unix(),
		"exp":       now.Add(15 * time.Minute).Unix(),
		"tenant_id": "t1",
		"roles":     []string{"member"},
	}
	payloadJSON, err := json.Marshal(payload)
	require.NoError(t, err)

	// --- alg=none: header{"alg":"none"} . payload . (empty signature) ---
	noneHeader, err := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
	require.NoError(t, err)
	algNoneToken := b64url(noneHeader) + "." + b64url(payloadJSON) + "."

	// --- alg confusion: HS256 signed with the Ed25519 public key bytes ---
	hsTok := gojwt.NewWithClaims(gojwt.SigningMethodHS256, gojwt.MapClaims(payload))
	algConfusionToken, err := hsTok.SignedString([]byte(pub))
	require.NoError(t, err)

	// --- legitimate EdDSA token (the non-trivial positive control) ---
	validToken, _, err := signer.SignAccess("u1", "t1", []string{"member"})
	require.NoError(t, err)

	tests := []struct {
		name       string
		token      string
		wantStatus int
		wantErr    bool
	}{
		{name: "alg=none forgery rejected", token: algNoneToken, wantStatus: http.StatusUnauthorized, wantErr: true},
		{name: "HS256 alg-confusion rejected", token: algConfusionToken, wantStatus: http.StatusUnauthorized, wantErr: true},
		{name: "legitimate EdDSA accepted", token: validToken, wantStatus: http.StatusOK, wantErr: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := pjwt.Verify(tt.token, pub, testIssuer, testAudience)
			status := pjwt.MapAuthError(err)

			require.Equal(t, tt.wantStatus, status, "status must be 401 for forged tokens, 200 for valid")

			if tt.wantErr {
				require.Error(t, err)
				require.Nil(t, claims)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, claims)
			require.Equal(t, "u1", claims.Subject)
			require.Equal(t, "t1", claims.TenantID)
			require.Equal(t, []string{"member"}, claims.Roles)
		})
	}
}

// TestClaimShape freezes the AUTH-05 access-token claim shape: roles[] +
// tenant_id present, NO permissions key, aud=platform-api, exp-iat == 900s.
// It decodes the raw claim map directly so the absence of "permissions" is
// asserted against the serialized token, not just the Go struct.
func TestClaimShape(t *testing.T) {
	signer, _ := loadSigner(t)

	token, jti, err := signer.SignAccess("user-123", "tenant-abc", []string{"tenant_admin", "member"})
	require.NoError(t, err)
	require.NotEmpty(t, jti)

	parts := strings.Split(token, ".")
	require.Len(t, parts, 3, "compact JWT has three segments")

	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)

	var claimMap map[string]any
	require.NoError(t, json.Unmarshal(rawPayload, &claimMap))

	// Required claims present.
	require.Contains(t, claimMap, "tenant_id")
	require.Equal(t, "tenant-abc", claimMap["tenant_id"])
	require.Contains(t, claimMap, "roles")
	require.ElementsMatch(t, []any{"tenant_admin", "member"}, claimMap["roles"].([]any))

	// AUTH-05 staleness invariant: NO permissions claim, ever.
	require.NotContains(t, claimMap, "permissions")

	// Fixed audience (D-20). golang-jwt marshals ClaimStrings as a JSON array,
	// so the audience claim is ["platform-api"]; accept either form.
	require.Equal(t, testAudience, audienceValue(t, claimMap["aud"]))

	// 15-minute access TTL (D-07): exp - iat == 900 seconds.
	iat, ok := claimMap["iat"].(float64)
	require.True(t, ok, "iat must be a numeric date")
	exp, ok := claimMap["exp"].(float64)
	require.True(t, ok, "exp must be a numeric date")
	require.Equal(t, float64(900), exp-iat)
}

// TestJWKSShape verifies the JWK Set is a rotation-ready array exposing the
// Ed25519 public key with the stable kid, use=sig, alg=EdDSA (D-12, D-27).
func TestJWKSShape(t *testing.T) {
	signer, _ := loadSigner(t)

	set, err := signer.JWKS()
	require.NoError(t, err)
	require.Equal(t, 1, set.Len(), "JWKS is a single-key set (array)")

	key, ok := set.LookupKeyID(testKID)
	require.True(t, ok, "key selectable by stable kid")

	encoded, err := json.Marshal(set)
	require.NoError(t, err)

	var doc map[string]any
	require.NoError(t, json.Unmarshal(encoded, &doc))

	keys, ok := doc["keys"].([]any)
	require.True(t, ok, "JWKS serializes as a keys array")
	require.Len(t, keys, 1)

	entry := keys[0].(map[string]any)
	require.Equal(t, "OKP", entry["kty"])
	require.Equal(t, "Ed25519", entry["crv"])
	require.Equal(t, testKID, entry["kid"])
	require.Equal(t, "sig", entry["use"])
	require.Equal(t, "EdDSA", entry["alg"])

	_ = key
}
