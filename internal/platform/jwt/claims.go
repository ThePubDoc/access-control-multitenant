package jwt

import gojwt "github.com/golang-jwt/jwt/v5"

// Audience is the fixed audience every access token is minted for and every
// validator checks against (D-20). Downstream services in Phase 3 bind to it.
const Audience = "platform-api"

// Claims is the access-token claim shape (AUTH-05). It deliberately carries
// role *names* only and has NO permissions field: permissions are resolved live
// at the PDP (Phase 2) so a role's permission set can change without leaving
// stale grants embedded in long-lived tokens. Adding a permissions field here
// would reintroduce the staleness class this shape exists to prevent.
//
// The embedded RegisteredClaims supplies iss/aud/sub/jti/iat/exp with the
// validation hooks golang-jwt enforces (expiry, audience, issuer). The two
// extra claims — tenant_id and roles — are the contract the gateway reads.
type Claims struct {
	gojwt.RegisteredClaims

	TenantID string   `json:"tenant_id"`
	Roles    []string `json:"roles"`
}
