package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/gatewaytest"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

const (
	mergedUserKID    = "dev-ed25519-1"
	mergedServiceKID = "dev-ed25519-svc-1"
)

// jwkKey is the minimal JWK shape the two-key assertion needs: the kid selects the
// verification key, so it is the field the merged-set claim is made on. The rest of
// the OKP fields (kty/crv/x/alg/use) are present on the wire but not asserted here —
// the JWK construction is covered in internal/platform/jwt.
type jwkKey struct {
	KID string `json:"kid"`
}

type jwksDocument struct {
	Keys []jwkKey `json:"keys"`
}

// TestMergedJWKSTwoKeys is the D-07 two-key assertion at the router seam. It mounts
// the gateway's OWN /.well-known/jwks.json handler (the merged set publishing the
// user AND service public keys), fetches it with NO token, decodes the JSON, and
// asserts the set carries EXACTLY two keys with DISTINCT kids — one the user kid,
// one the service kid. This is the mechanically verifiable claim that the receiving
// interceptor can resolve the service key while a client can still resolve the user
// key, from a single published set.
func TestMergedJWKSTwoKeys(t *testing.T) {
	router := newJWKSTestRouter(t)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	// No token was sent: the JWKS route is public (D-02), so it must serve 200.
	require.Equal(t, http.StatusOK, rec.Code, "merged JWKS must be reachable without a token")
	require.Equal(t, "application/json", rec.Header().Get("Content-Type"))

	var doc jwksDocument
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc), "JWKS body must be a JSON {\"keys\":[…]} document")

	// The load-bearing assertion: exactly two keys, distinct kids (user + service).
	require.Len(t, doc.Keys, 2, "merged set must publish exactly two keys (user + service, D-07)")

	kids := map[string]bool{}
	for _, k := range doc.Keys {
		require.NotEmpty(t, k.KID, "every published key must carry a kid")
		kids[k.KID] = true
	}
	require.Len(t, kids, 2, "the two published kids must be distinct")
	require.True(t, kids[mergedUserKID], "the user kid must be published")
	require.True(t, kids[mergedServiceKID], "the service kid must be published")
}

// newJWKSTestRouter builds the gateway router with a REAL merged-JWKS handler over
// an ephemeral in-process user keypair + service signer (distinct kids), with no
// disk keys and no live services. The auth proxy and protected handler stay as the
// notWiredYet placeholders — this test exercises only the JWKS seam — but the JWKS
// handler is the production gateway.JWKSHandler, wired exactly as cmd/gateway/main.
func newJWKSTestRouter(t *testing.T) http.Handler {
	t.Helper()

	userKM := gatewaytest.NewUserKeyMaterial(t, mergedUserKID)
	userKeySet, err := userKM.JWKSet()
	require.NoError(t, err)

	serviceKM := gatewaytest.NewUserKeyMaterial(t, mergedServiceKID)
	serviceSigner := jwt.NewServiceSigner(serviceKM, jwt.ServiceIssuer)

	return NewRouter(RouterDeps{
		Log:          zerolog.Nop(),
		UserVerifier: stubVerifier{},
		PublicJWKS:   gateway.JWKSHandler(userKeySet, serviceSigner),
	})
}
