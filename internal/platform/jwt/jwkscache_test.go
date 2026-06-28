package jwt_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"

	pjwt "github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// twoKeyJWKS builds a JWK set holding two OKP public keys with the given kids,
// reusing KeyMaterial.JWKSet() to construct each entry the same way production
// does, then merging them into one set.
func twoKeyJWKS(t *testing.T, kidA, kidB string) (set jwk.Set, pubA, pubB ed25519.PublicKey) {
	t.Helper()

	pubA, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	pubB, _, err = ed25519.GenerateKey(nil)
	require.NoError(t, err)

	setA, err := pjwt.KeyMaterial{Public: pubA, KID: kidA}.JWKSet()
	require.NoError(t, err)
	setB, err := pjwt.KeyMaterial{Public: pubB, KID: kidB}.JWKSet()
	require.NoError(t, err)

	merged := jwk.NewSet()
	keyA, ok := setA.Key(0)
	require.True(t, ok)
	require.NoError(t, merged.AddKey(keyA))
	keyB, ok := setB.Key(0)
	require.True(t, ok)
	require.NoError(t, merged.AddKey(keyB))

	return merged, pubA, pubB
}

// TestJWKSCache exercises the jwx v2 auto-refresh cache helper end to end against
// an in-process httptest JWKS:
//   - PublicKeyForKID resolves a present kid to the matching ed25519.PublicKey
//   - PublicKeyForKID errors on an absent kid
//   - repeated lookups after warm-up do NOT trigger a second HTTP fetch
//
// No live network endpoint is touched.
func TestJWKSCache(t *testing.T) {
	const (
		userKID = "user-kid"
		svcKID  = "svc-kid"
	)

	set, _, pubB := twoKeyJWKS(t, userKID, svcKID)
	body, err := json.Marshal(set)
	require.NoError(t, err)

	var fetches atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		// Long max-age so the cache has no excuse to re-fetch within the test.
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cache, err := pjwt.NewJWKSCache(ctx, srv.URL)
	require.NoError(t, err)

	// Warm up: first lookup forces the initial fetch.
	gotB, err := cache.PublicKeyForKID(svcKID)
	require.NoError(t, err)
	require.Equal(t, pubB, gotB, "resolved key must match the served svc key")

	// Let any background refresh settle, then snapshot the fetch count.
	time.Sleep(200 * time.Millisecond)
	afterWarmup := fetches.Load()
	require.GreaterOrEqual(t, afterWarmup, int64(1), "at least one fetch on warm-up")

	// Repeated lookups must read from the cache: no new fetch.
	for i := 0; i < 5; i++ {
		_, err := cache.PublicKeyForKID(svcKID)
		require.NoError(t, err)
	}
	require.Equal(t, afterWarmup, fetches.Load(), "repeated lookups must not re-fetch the JWKS")

	// Absent kid errors.
	_, err = cache.PublicKeyForKID("absent-kid")
	require.Error(t, err)
	require.Contains(t, err.Error(), "absent-kid")
}
