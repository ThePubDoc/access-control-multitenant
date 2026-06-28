package jwt

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
)

// serviceLeeway is the clock-skew allowance applied when verifying a service
// token (RESEARCH A2 / Pitfall 6). A ~60s token verified with zero leeway fails
// on minor clock drift between the gateway and a receiver; a few seconds absorbs
// that drift without meaningfully widening the replay window the short TTL bounds.
const serviceLeeway = 5 * time.Second

// VerifyService parses and validates a compact service (S2S) token against the
// EdDSA-only allowlist (reusing the same allowedMethods + WithValidMethods as the
// user-token Verify), pinning iss=gateway and aud==selfAud, and returns the typed
// ServiceClaims on success (D-09). It is the receiver-side enforcement point: any
// failure is returned as an error the caller maps to codes.Unauthenticated.
//
// The keyFunc returns the supplied service public key and NOTHING else: it never
// reads token.Header["alg"] (or token.Method) to choose a key or algorithm. Key
// selection by kid happens upstream (the JWKS cache resolves the kid → public
// key); the algorithm stays pinned to the EdDSA allowlist here. Combined with
// WithValidMethods this makes alg=none and alg confusion (HS256 using the
// public-key bytes as an HMAC secret) structurally impossible (T-03-ALGNONE).
//
// WithExpirationRequired rejects a token lacking exp; WithAudience(selfAud) pins
// the token to THIS service (a token minted for another service is rejected —
// T-03-AUDREPLAY); WithIssuer pins it to the gateway; WithLeeway absorbs ~60s
// clock skew.
func VerifyService(raw string, pub ed25519.PublicKey, issuer, selfAud string) (*ServiceClaims, error) {
	claims := &ServiceClaims{}

	keyFunc := func(_ *gojwt.Token) (any, error) {
		// Intentionally ignores the token header: trust the supplied public key
		// only. Reading token.Header["alg"] here would reopen the alg-confusion
		// hole that WithValidMethods closes.
		return pub, nil
	}

	parsed, err := gojwt.ParseWithClaims(raw, claims, keyFunc,
		gojwt.WithValidMethods(allowedMethods),
		gojwt.WithExpirationRequired(),
		gojwt.WithAudience(selfAud),
		gojwt.WithIssuer(issuer),
		gojwt.WithLeeway(serviceLeeway),
	)
	if err != nil {
		return nil, fmt.Errorf("jwt: verify service token: %w", err)
	}
	if !parsed.Valid {
		return nil, errors.New("jwt: service token invalid")
	}
	return claims, nil
}
