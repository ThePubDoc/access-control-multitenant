package jwt_test

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	pjwt "github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// TestGatewayJWKS verifies the gateway publishes a TWO-key JWK set: the user
// public key and the service public key as separate entries with DISTINCT kids
// (D-07). Both must be resolvable by their kid, and the kids must differ so the
// user-token and service-token trust domains stay separable.
func TestGatewayJWKS(t *testing.T) {
	const (
		userKID = "dev-ed25519-1"
		svcKID  = "dev-ed25519-svc-1"
	)
	require.NotEqual(t, userKID, svcKID, "user and service kids must be distinct (D-07)")

	// User key set (mirrors what Signer.JWKS / KeyMaterial.JWKSet produces).
	userPub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	userSet, err := pjwt.KeyMaterial{Public: userPub, KID: userKID}.JWKSet()
	require.NoError(t, err)

	// Service signer over a distinct ephemeral key + distinct kid.
	svcPub, svcPriv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	signer := pjwt.NewServiceSigner(
		pjwt.KeyMaterial{Private: svcPriv, Public: svcPub, KID: svcKID},
		pjwt.ServiceIssuer,
	)

	set, err := pjwt.GatewayJWKS(userSet, signer)
	require.NoError(t, err)
	require.Equal(t, 2, set.Len(), "gateway JWKS carries exactly two keys")

	userKey, ok := set.LookupKeyID(userKID)
	require.True(t, ok, "user key resolvable by user kid")
	require.Equal(t, userKID, userKey.KeyID())

	svcKey, ok := set.LookupKeyID(svcKID)
	require.True(t, ok, "service key resolvable by service kid")
	require.Equal(t, svcKID, svcKey.KeyID())

	// Serialized shape: {"keys":[ {...}, {...} ]} with two distinct kids.
	encoded, err := json.Marshal(set)
	require.NoError(t, err)
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
		} `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(encoded, &doc))
	require.Len(t, doc.Keys, 2)

	kids := map[string]bool{}
	for _, k := range doc.Keys {
		require.Equal(t, "OKP", k.Kty)
		require.Equal(t, "Ed25519", k.Crv)
		require.Equal(t, "sig", k.Use)
		require.Equal(t, "EdDSA", k.Alg)
		kids[k.Kid] = true
	}
	require.True(t, kids[userKID], "serialized set contains the user kid")
	require.True(t, kids[svcKID], "serialized set contains the service kid")
}

// TestServiceSignerJWKSet verifies the service signer's own single-key JWK set
// exposes the service public key with the service kid, alg=EdDSA, use=sig.
func TestServiceSignerJWKSet(t *testing.T) {
	const svcKID = "dev-ed25519-svc-1"
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	signer := pjwt.NewServiceSigner(
		pjwt.KeyMaterial{Private: priv, Public: pub, KID: svcKID},
		pjwt.ServiceIssuer,
	)

	set, err := signer.JWKSet()
	require.NoError(t, err)
	require.Equal(t, 1, set.Len())

	key, ok := set.LookupKeyID(svcKID)
	require.True(t, ok, "service key selectable by service kid")
	require.Equal(t, svcKID, key.KeyID())
}
