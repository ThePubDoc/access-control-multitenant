package jwt_test

import (
	"path/filepath"
	"testing"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/stretchr/testify/require"

	pjwt "github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// devKeyPath resolves the committed dev key relative to the repo root.
func devKeyPath(t *testing.T) string {
	t.Helper()
	// keys/ lives at the repo root; this test package is three dirs deep.
	return filepath.Join("..", "..", "..", "keys", "ed25519_dev.pem")
}

func TestLoadKeyFromPathAndJWKSet(t *testing.T) {
	const kid = "dev-ed25519-1"

	km, err := pjwt.LoadKeyFromPath(devKeyPath(t), kid)
	require.NoError(t, err)
	require.Equal(t, kid, km.KID)
	require.NotNil(t, km.Private)
	require.NotNil(t, km.Public)

	set, err := km.JWKSet()
	require.NoError(t, err)
	require.Equal(t, 1, set.Len(), "JWKS must be a single-key set (array)")

	key, ok := set.LookupKeyID(kid)
	require.True(t, ok, "JWK set must expose the key by kid")
	require.Equal(t, jwa.OKP, key.KeyType(), "Ed25519 -> OKP key type")
}

func TestSignAndVerifyRoundTripUsesEdDSA(t *testing.T) {
	km, err := pjwt.LoadKeyFromPath(devKeyPath(t), "dev-ed25519-1")
	require.NoError(t, err)

	// A legitimately signed EdDSA token round-trips — the non-trivial control
	// for the plan-02 alg=none rejection test (a verifier that rejects
	// everything must not pass this).
	tok := gojwt.NewWithClaims(pjwt.SigningMethod, gojwt.MapClaims{"sub": "u1"})
	signed, err := tok.SignedString(km.Private)
	require.NoError(t, err)

	parsed, err := gojwt.Parse(signed, func(*gojwt.Token) (any, error) {
		return km.Public, nil
	}, gojwt.WithValidMethods([]string{"EdDSA"}))
	require.NoError(t, err)
	require.True(t, parsed.Valid)
}

func TestLoadKeyRejectsNonPEM(t *testing.T) {
	_, err := pjwt.LoadKeyFromPEM([]byte("not pem"), "kid")
	require.Error(t, err)
}
