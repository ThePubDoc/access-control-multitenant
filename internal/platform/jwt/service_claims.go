package jwt

import (
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
)

// ServiceIssuer is the fixed `iss` claim the gateway stamps on every service
// (S2S) token and that every receiving service pins on verification (D-05/D-08).
// The gateway is the sole minter of service tokens in Phase 3.
const ServiceIssuer = "gateway"

// ServiceActor is the `act` (on-behalf-of actor) marker placed on every service
// token (D-05). It records that the gateway minted the token on behalf of the
// subject; a receiver can distinguish an OBO service token from a direct call.
const ServiceActor = "gateway"

// serviceTTL is the service-token lifetime (D-08): ~60 seconds. The short TTL —
// combined with audience binding — is the replay mitigation, so NO jti blocklist
// is maintained for service tokens. Lengthening this widens the replay window.
const serviceTTL = 60 * time.Second

// ServiceClaims is the on-behalf-of (OBO) service-token claim shape (D-05). It is
// the contract every receiving service reads for the acting subject, tenant, and
// roles — the receiver derives tenant_id from THESE validated claims only, never
// from a plaintext metadata header (S2S-02/D-06).
//
// Like the user-token Claims (AUTH-05), it deliberately carries role *names*
// only and has NO permissions field: fine-grained permissions are resolved live
// at the PDP, so embedding them in a short-lived token would only reintroduce the
// staleness class that shape exists to prevent.
//
// The embedded RegisteredClaims supplies iss=gateway, aud=<target service>,
// sub=user_id, jti, iat, and exp (~60s) with the validation hooks golang-jwt
// enforces (expiry, audience, issuer). The three extra claims — tenant_id,
// roles, and act — carry the OBO user context across the hop.
type ServiceClaims struct {
	gojwt.RegisteredClaims

	TenantID string   `json:"tenant_id"`
	Roles    []string `json:"roles"`
	Act      string   `json:"act"`
}
