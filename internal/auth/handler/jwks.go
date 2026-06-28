// Package handler holds the auth service HTTP handlers. JWKS is the first real
// handler: it publishes the EdDSA public key set that every downstream validator
// (Phase 3 gateway, every domain service) fetches and caches to verify tokens.
package handler

import (
	"encoding/json"
	"net/http"

	"github.com/lestrrat-go/jwx/v2/jwk"
)

// jwksMaxAge is the JWKS Cache-Control max-age in seconds (D-27): 15 minutes.
// It bounds rotation-propagation latency without forcing a per-request fetch and
// pairs with the jwx auto-refreshing cache on validators.
const jwksMaxAge = "public, max-age=900"

// jwksProvider supplies the current JWK Set. *jwt.Signer satisfies it; keeping
// the handler behind this small interface avoids a hard dependency on the signer
// concrete type and keeps the handler trivially testable.
type jwksProvider interface {
	JWKS() (jwk.Set, error)
}

// JWKS returns an http.HandlerFunc serving GET /.well-known/jwks.json. It emits
// the JWK Set as application/json with a Cache-Control max-age header (D-27).
func JWKS(p jwksProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		set, err := p.JWKS()
		if err != nil {
			http.Error(w, `{"error":"jwks_unavailable"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", jwksMaxAge)
		if err := json.NewEncoder(w).Encode(set); err != nil {
			// Headers are already sent; nothing actionable remains beyond
			// dropping the connection. Do not write a second status.
			return
		}
	}
}
