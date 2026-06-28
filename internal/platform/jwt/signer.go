package jwt

import (
	"crypto/ed25519"
	"fmt"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
)

// accessTTL is the access-token lifetime (D-07): 15 minutes. Short by design so
// the worst-case staleness window for a revoked/changed grant is bounded.
const accessTTL = 15 * time.Minute

// Signer mints EdDSA-signed tokens and publishes the verification key set. It
// holds the private key for signing and the public key + kid for the JWKS. One
// Signer is built at boot via LoadSigner and shared (read-only) across requests.
type Signer struct {
	km     KeyMaterial
	issuer string
}

// LoadSigner builds a Signer from config: it resolves the Ed25519 keypair
// (inline PEM or path, D-11) and the stable kid (D-12), and captures the issuer
// (D-20). It fails fast at boot if the key material cannot be loaded.
func LoadSigner(cfg config.Config) (*Signer, error) {
	km, err := LoadKeyMaterial(cfg)
	if err != nil {
		return nil, fmt.Errorf("jwt: load signer: %w", err)
	}
	return &Signer{km: km, issuer: cfg.AuthIssuer}, nil
}

// NewSigner builds a Signer from already-loaded key material and an issuer. It is
// the seam tests use to construct a user-token signer over an ephemeral in-process
// keypair without touching disk — the symmetric counterpart to NewServiceSigner.
// Production code uses LoadSigner. An empty issuer falls back to the default auth
// issuer so a verifier pinning that issuer still matches.
func NewSigner(km KeyMaterial, issuer string) *Signer {
	if issuer == "" {
		issuer = "auth-service"
	}
	return &Signer{km: km, issuer: issuer}
}

// SignAccess mints a 15-minute EdDSA access token for the given subject, tenant,
// and role names. The claim shape carries roles[] only — never permissions
// (AUTH-05). The kid is set manually on the header (golang-jwt does not derive
// it) so validators can select the right key from the JWKS (D-12). Returns the
// signed compact JWT and its jti (for audit/blocklist correlation).
func (s *Signer) SignAccess(sub, tenantID string, roles []string) (token string, jti string, err error) {
	now := time.Now()
	jti = uuid.NewString()

	claims := Claims{
		RegisteredClaims: gojwt.RegisteredClaims{
			Issuer:    s.issuer,
			Subject:   sub,
			Audience:  gojwt.ClaimStrings{Audience},
			ID:        jti,
			IssuedAt:  gojwt.NewNumericDate(now),
			ExpiresAt: gojwt.NewNumericDate(now.Add(accessTTL)),
		},
		TenantID: tenantID,
		Roles:    roles,
	}

	tok := gojwt.NewWithClaims(SigningMethod, claims)
	tok.Header["kid"] = s.km.KID

	signed, err := tok.SignedString(s.km.Private)
	if err != nil {
		return "", "", fmt.Errorf("jwt: sign access token: %w", err)
	}
	return signed, jti, nil
}

// PublicKey returns the Ed25519 public key the Signer mints against. The auth
// service uses it to build a local token verifier for its own protected
// endpoints (the PAP tenant_admin gate) without re-loading key material.
func (s *Signer) PublicKey() ed25519.PublicKey {
	return s.km.Public
}

// Issuer returns the `iss` claim value the Signer stamps (and that a verifier
// must pin). Exposed so the PAP verifier checks tokens against the same issuer
// the auth service mints with.
func (s *Signer) Issuer() string {
	return s.issuer
}

// SignRefresh is a placeholder for refresh-token minting. The refresh-token wire
// shape is NOT finalized here: plan 05 selects an opaque, high-entropy random
// secret stored hashed in Postgres (D-08/D-09, RESEARCH A3) rather than a JWT,
// so this stub deliberately returns an unimplemented error to keep the contract
// honest. The signature shape (token, jti, err) mirrors SignAccess so the
// call sites plan 05 adds need not change.
func (s *Signer) SignRefresh(_, _ string) (token string, jti string, err error) {
	return "", "", fmt.Errorf("jwt: SignRefresh not implemented — refresh-token shape (opaque secret) is finalized in plan 05")
}
