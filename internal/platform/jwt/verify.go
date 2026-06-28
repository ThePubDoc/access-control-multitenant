package jwt

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"

	gojwt "github.com/golang-jwt/jwt/v5"
)

// allowedMethods is the algorithm allowlist (AUTH-04). It contains ONLY "EdDSA".
// golang-jwt applies this list BEFORE the keyFunc is trusted, so a token whose
// header declares alg=none or alg=HS256 is rejected up front — the alg-confusion
// and alg=none forgery classes are structurally impossible (PITFALLS 3).
var allowedMethods = []string{"EdDSA"}

// Verify parses and validates a compact JWT against the EdDSA-only allowlist and
// the expected issuer/audience, returning the typed Claims on success.
//
// The keyFunc returns the supplied Ed25519 public key and NOTHING else: it never
// reads token.Header["alg"] to choose a key or algorithm. Combined with
// WithValidMethods, this defeats both alg=none (no signature) and alg confusion
// (HS256 using the public-key bytes as an HMAC secret). WithExpirationRequired
// rejects tokens lacking an exp; WithAudience/WithIssuer pin the token to this
// platform and this issuer.
func Verify(raw string, pub ed25519.PublicKey, issuer, audience string) (*Claims, error) {
	claims := &Claims{}

	keyFunc := func(_ *gojwt.Token) (any, error) {
		// Intentionally ignores the token header: trust the configured public
		// key only. Reading token.Header["alg"] here would reopen the
		// alg-confusion hole that WithValidMethods closes.
		return pub, nil
	}

	parsed, err := gojwt.ParseWithClaims(raw, claims, keyFunc,
		gojwt.WithValidMethods(allowedMethods),
		gojwt.WithExpirationRequired(),
		gojwt.WithAudience(audience),
		gojwt.WithIssuer(issuer),
	)
	if err != nil {
		return nil, fmt.Errorf("jwt: verify: %w", err)
	}
	if !parsed.Valid {
		return nil, errors.New("jwt: token invalid")
	}
	return claims, nil
}

// MapAuthError maps a verification error to an HTTP status. Any failure to
// verify a token — bad signature, disallowed alg, expiry, wrong audience/issuer,
// or malformed input — is an authentication failure (D-19: 401 = unauthenticated),
// never a 500. A nil error maps to 200.
func MapAuthError(err error) int {
	if err == nil {
		return http.StatusOK
	}
	return http.StatusUnauthorized
}
