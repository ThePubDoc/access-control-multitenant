package gateway

import (
	"encoding/json"
	"net/http"

	"github.com/lestrrat-go/jwx/v2/jwk"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// jwksMaxAge is the JWKS Cache-Control max-age (D-27): 15 minutes, matching the
// auth service's /.well-known/jwks.json. It bounds rotation-propagation latency
// without forcing a per-request fetch and pairs with the jwx auto-refreshing cache
// the receiving service-auth interceptor reads through.
const jwksMaxAge = "public, max-age=900"

// JWKSHandler serves the gateway's OWN /.well-known/jwks.json: the MERGED two-key
// set carrying BOTH the user-token public key and the service-token public key
// under their distinct kids (D-07), built via jwt.GatewayJWKS. This is the set the
// receiving service's interceptor fetches (through its jwx cache) to resolve the
// service kid and verify an inbound service token; a client can still verify a user
// token by the user kid from the same set.
//
// The gateway publishes this set itself — rather than reverse-proxying the auth
// service's user-only JWKS — because the gateway is the sole minter of service
// tokens (D-07/D-08) and therefore the publisher of the service-token public key.
// This is the deliberate resolution of the JWKS path collision: the merged set is
// served HERE; only the auth REST endpoints are reverse-proxied (see proxy.go).
//
// userKeySet is the user-token JWK set (KeyMaterial.JWKSet loaded from config key
// material at boot); serviceSigner supplies the service-token public key + its
// distinct kid. The handler emits application/json {"keys":[…]} with a
// Cache-Control max-age, mirroring internal/auth/handler.JWKS so every validator
// parses one wire shape across the platform.
func JWKSHandler(userKeySet jwk.Set, serviceSigner *jwt.ServiceSigner) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		merged, err := jwt.GatewayJWKS(userKeySet, serviceSigner)
		if err != nil {
			http.Error(w, `{"error":"jwks_unavailable"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", jwksMaxAge)
		if err := json.NewEncoder(w).Encode(merged); err != nil {
			// Headers + status are already sent; nothing actionable remains beyond
			// dropping the connection. Do not write a second status.
			return
		}
	}
}
