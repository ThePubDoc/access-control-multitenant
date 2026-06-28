package jwt_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
	pjwt "github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

const (
	testServiceKID = "dev-ed25519-svc-1"
	svcA           = "user-svc"
	svcB           = "expense-svc"
)

// newServiceSigner builds a ServiceSigner over a fresh in-process Ed25519 keypair
// (no disk key files) and returns it together with the public key VerifyService
// needs and the private key the forgery cases sign with.
func newServiceSigner(t *testing.T) (*pjwt.ServiceSigner, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	km := pjwt.KeyMaterial{Private: priv, Public: pub, KID: testServiceKID}
	return pjwt.NewServiceSigner(km, pjwt.ServiceIssuer), pub
}

func b64urlSvc(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// TestServiceTokenMintVerify is the S2S-01 guarantee test. It drives a minted
// service token plus four forged/replayed tokens through the MintService /
// VerifyService seam:
//   - mint for aud=user-svc, verify as user-svc        -> claims round-trip
//   - same token verified as expense-svc               -> rejected (aud replay)
//   - token with no aud                                 -> rejected
//   - hand-crafted alg=none token (no signature)        -> rejected
//   - HS256 token using the Ed25519 public-key bytes    -> rejected (alg confusion)
//   - token whose exp is in the past                    -> rejected
//
// The positive case proves the verifier is not a reject-everything stub; the
// negatives prove forgery and cross-service replay are rejected. The malicious
// tokens are assembled by hand (or signed directly) so the test does not depend
// on the library refusing to *create* them.
func TestServiceTokenMintVerify(t *testing.T) {
	t.Run("round-trip claims for correct aud", func(t *testing.T) {
		signer, pub := newServiceSigner(t)

		raw, err := signer.MintService(svcA, "u1", "tA", []string{"tenant_admin"})
		require.NoError(t, err)

		claims, err := pjwt.VerifyService(raw, pub, pjwt.ServiceIssuer, svcA)
		require.NoError(t, err)
		require.NotNil(t, claims)
		require.Equal(t, "u1", claims.Subject)
		require.Equal(t, "tA", claims.TenantID)
		require.Equal(t, []string{"tenant_admin"}, claims.Roles)
		require.Equal(t, pjwt.ServiceActor, claims.Act)
		require.Equal(t, pjwt.ServiceIssuer, claims.Issuer)
		require.Contains(t, claims.Audience, svcA)
	})

	t.Run("freshly minted token exp is within the ~60s window", func(t *testing.T) {
		signer, pub := newServiceSigner(t)

		raw, err := signer.MintService(svcA, "u1", "tA", []string{"member"})
		require.NoError(t, err)

		claims, err := pjwt.VerifyService(raw, pub, pjwt.ServiceIssuer, svcA)
		require.NoError(t, err)

		ttl := time.Until(claims.ExpiresAt.Time)
		require.Greater(t, ttl, 50*time.Second, "TTL should be ~60s, not far below")
		require.LessOrEqual(t, ttl, 60*time.Second, "TTL must not exceed ~60s (D-08)")
	})

	t.Run("token minted for svc-A is rejected when verified as svc-B", func(t *testing.T) {
		signer, pub := newServiceSigner(t)

		raw, err := signer.MintService(svcA, "u1", "tA", []string{"member"})
		require.NoError(t, err)

		claims, err := pjwt.VerifyService(raw, pub, pjwt.ServiceIssuer, svcB)
		require.Error(t, err, "cross-service replay must be rejected")
		require.Nil(t, claims)
	})

	t.Run("token with no aud is rejected", func(t *testing.T) {
		// Mint directly with an empty audience over a fresh keypair, signed
		// correctly, so ONLY the missing aud can fail verification.
		pub, priv, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)

		now := time.Now()
		claims := pjwt.ServiceClaims{
			RegisteredClaims: gojwt.RegisteredClaims{
				Issuer:    pjwt.ServiceIssuer,
				Subject:   "u1",
				ID:        uuid.NewString(),
				IssuedAt:  gojwt.NewNumericDate(now),
				ExpiresAt: gojwt.NewNumericDate(now.Add(time.Minute)),
			},
			TenantID: "tA",
			Act:      pjwt.ServiceActor,
		}
		tok := gojwt.NewWithClaims(pjwt.SigningMethod, claims)
		tok.Header["kid"] = testServiceKID
		raw, err := tok.SignedString(priv)
		require.NoError(t, err)

		got, err := pjwt.VerifyService(raw, pub, pjwt.ServiceIssuer, svcA)
		require.Error(t, err, "a token with no aud must be rejected")
		require.Nil(t, got)
	})

	t.Run("alg=none forgery is rejected", func(t *testing.T) {
		_, pub := newServiceSigner(t)

		now := time.Now()
		payload := map[string]any{
			"iss":       pjwt.ServiceIssuer,
			"aud":       svcA,
			"sub":       "u1",
			"jti":       "forged-jti",
			"iat":       now.Unix(),
			"exp":       now.Add(time.Minute).Unix(),
			"tenant_id": "tA",
			"roles":     []string{"member"},
			"act":       pjwt.ServiceActor,
		}
		payloadJSON, err := json.Marshal(payload)
		require.NoError(t, err)
		noneHeader, err := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
		require.NoError(t, err)
		// header.payload. (empty signature)
		algNoneToken := b64urlSvc(noneHeader) + "." + b64urlSvc(payloadJSON) + "."

		claims, err := pjwt.VerifyService(algNoneToken, pub, pjwt.ServiceIssuer, svcA)
		require.Error(t, err, "alg=none must be rejected, not accepted or panic")
		require.Nil(t, claims)
	})

	t.Run("HS256 token using the Ed25519 public-key bytes is rejected", func(t *testing.T) {
		_, pub := newServiceSigner(t)

		now := time.Now()
		payload := map[string]any{
			"iss":       pjwt.ServiceIssuer,
			"aud":       svcA,
			"sub":       "u1",
			"jti":       "forged-jti",
			"iat":       now.Unix(),
			"exp":       now.Add(time.Minute).Unix(),
			"tenant_id": "tA",
			"roles":     []string{"member"},
			"act":       pjwt.ServiceActor,
		}
		hsTok := gojwt.NewWithClaims(gojwt.SigningMethodHS256, gojwt.MapClaims(payload))
		algConfusionToken, err := hsTok.SignedString([]byte(pub))
		require.NoError(t, err)

		claims, err := pjwt.VerifyService(algConfusionToken, pub, pjwt.ServiceIssuer, svcA)
		require.Error(t, err, "HS256 alg-confusion must be rejected")
		require.Nil(t, claims)
	})

	t.Run("on-disk dev service key loads, mints and verifies", func(t *testing.T) {
		// Proves the committed dev service key parses via the real
		// LoadServiceSigner path (PKCS#8 Ed25519) with its distinct kid.
		cfg := config.Config{
			ServiceSigningKeyPath: filepath.Join("..", "..", "..", "keys", "ed25519_service_dev.pem"),
			ServiceSigningKID:     testServiceKID,
			GatewayIssuer:         pjwt.ServiceIssuer,
		}
		signer, err := pjwt.LoadServiceSigner(cfg)
		require.NoError(t, err)
		require.Equal(t, testServiceKID, signer.KID())
		require.Equal(t, pjwt.ServiceIssuer, signer.Issuer())

		raw, err := signer.MintService(svcA, "u1", "tA", []string{"tenant_admin"})
		require.NoError(t, err)

		claims, err := pjwt.VerifyService(raw, signer.PublicKey(), signer.Issuer(), svcA)
		require.NoError(t, err)
		require.Equal(t, "u1", claims.Subject)
		require.Equal(t, "tA", claims.TenantID)
		require.Equal(t, pjwt.ServiceActor, claims.Act)
	})

	t.Run("expired token is rejected", func(t *testing.T) {
		pubExpired, priv, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)

		past := time.Now().Add(-10 * time.Minute)
		claims := pjwt.ServiceClaims{
			RegisteredClaims: gojwt.RegisteredClaims{
				Issuer:    pjwt.ServiceIssuer,
				Subject:   "u1",
				Audience:  gojwt.ClaimStrings{svcA},
				ID:        uuid.NewString(),
				IssuedAt:  gojwt.NewNumericDate(past),
				ExpiresAt: gojwt.NewNumericDate(past.Add(time.Minute)),
			},
			TenantID: "tA",
			Roles:    []string{"member"},
			Act:      pjwt.ServiceActor,
		}
		tok := gojwt.NewWithClaims(pjwt.SigningMethod, claims)
		tok.Header["kid"] = testServiceKID
		raw, err := tok.SignedString(priv)
		require.NoError(t, err)

		got, err := pjwt.VerifyService(raw, pubExpired, pjwt.ServiceIssuer, svcA)
		require.Error(t, err, "an expired token must be rejected")
		require.Nil(t, got)
	})
}
