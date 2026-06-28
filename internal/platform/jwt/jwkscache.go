package jwt

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
)

// jwksMinRefresh is the floor on how often the cache re-fetches a JWKS URL
// (D-13/D-09). The jwx cache honors the endpoint's Cache-Control max-age but
// never re-fetches more frequently than this — so verification never triggers a
// per-request HTTP round-trip (T-03-KEYRELOAD). Key rotation propagates within
// this window.
const jwksMinRefresh = 15 * time.Minute

// KIDResolver resolves an Ed25519 verification public key by its key id (kid). It
// is the single-method seam the receiving service-token verifier depends on: the
// kid is read from the token header (key selection only — never the algorithm)
// and resolved to the public key fed to VerifyService. Keeping the interface to
// one method lets tests substitute an in-process keypair without standing up a
// JWKS endpoint.
type KIDResolver interface {
	PublicKeyForKID(kid string) (ed25519.PublicKey, error)
}

// JWKSCache wraps a jwx v2 auto-refreshing JWK set. A long-lived jwk.Cache is
// registered against a JWKS URL at boot and refreshes in the background; lookups
// read from the cached set with no per-request fetch (Pattern 1, D-13/D-09).
type JWKSCache struct {
	keyset jwk.Set
}

// NewJWKSCache builds an auto-refreshing JWKS cache for a JWKS URL. The supplied
// ctx governs the background refresh goroutine and MUST live for the process
// lifetime (pass the boot ctx). It registers the URL on a jwk.Cache with a
// minimum refresh interval, then wraps it in a refreshing jwk.Set.
//
// It does NOT hand-roll http.Get + json.Unmarshal on a ticker: the jwx cache
// handles Cache-Control, the minimum refresh floor, concurrency, and OKP parsing.
func NewJWKSCache(ctx context.Context, jwksURL string) (*JWKSCache, error) {
	cache := jwk.NewCache(ctx)
	if err := cache.Register(jwksURL, jwk.WithMinRefreshInterval(jwksMinRefresh)); err != nil {
		return nil, fmt.Errorf("jwt: register JWKS url %q: %w", jwksURL, err)
	}
	return &JWKSCache{keyset: jwk.NewCachedSet(cache, jwksURL)}, nil
}

// PublicKeyForKID looks the kid up in the cached JWK set and returns the matching
// Ed25519 public key. A kid not present in the set is an error naming the kid;
// the algorithm is never derived from the token header (only the kid selects the
// key). Repeated lookups read from the cache and do not re-fetch.
func (c *JWKSCache) PublicKeyForKID(kid string) (ed25519.PublicKey, error) {
	key, ok := c.keyset.LookupKeyID(kid)
	if !ok {
		return nil, fmt.Errorf("jwt: kid %q not in JWKS", kid)
	}
	var pub ed25519.PublicKey
	if err := key.Raw(&pub); err != nil {
		return nil, fmt.Errorf("jwt: extract public key for kid %q: %w", kid, err)
	}
	return pub, nil
}
