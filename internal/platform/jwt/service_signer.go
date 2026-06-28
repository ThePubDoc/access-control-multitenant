package jwt

import (
	"crypto/ed25519"
	"fmt"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
)

// ServiceSigner mints EdDSA-signed on-behalf-of service tokens (S2S-01). It holds
// the DEDICATED service-signing key — a distinct Ed25519 keypair with a distinct
// kid from the user-token key (D-07) — so the user-token and service-token trust
// domains stay separate: a leaked service key cannot mint user tokens, and the
// JWKS publishes the two public keys under different kids. One ServiceSigner is
// built at boot via LoadServiceSigner and shared (read-only) across requests.
type ServiceSigner struct {
	km     KeyMaterial
	issuer string
}

// LoadServiceSigner builds a ServiceSigner from the gateway config. It resolves
// the dedicated service key from the SERVICE key fields — inline PEM
// (APP_SERVICE_SIGNING_KEY_PEM) takes precedence over a path
// (APP_SERVICE_SIGNING_KEY_PATH) — with the distinct service kid
// (APP_SERVICE_SIGNING_KID) and the gateway issuer (APP_GATEWAY_ISSUER).
//
// It deliberately does NOT call LoadKeyMaterial, which reads the USER key fields:
// reusing those would collapse the two trust domains D-07 keeps apart. It fails
// fast at boot if the service key material cannot be loaded.
func LoadServiceSigner(cfg config.Config) (*ServiceSigner, error) {
	km, err := loadServiceKeyMaterial(cfg)
	if err != nil {
		return nil, fmt.Errorf("jwt: load service signer: %w", err)
	}
	issuer := cfg.GatewayIssuer
	if issuer == "" {
		issuer = ServiceIssuer
	}
	return &ServiceSigner{km: km, issuer: issuer}, nil
}

// NewServiceSigner builds a ServiceSigner from already-loaded key material and an
// issuer. It is the seam tests use to construct a signer over an ephemeral
// in-process keypair without touching disk; production code uses
// LoadServiceSigner.
func NewServiceSigner(km KeyMaterial, issuer string) *ServiceSigner {
	if issuer == "" {
		issuer = ServiceIssuer
	}
	return &ServiceSigner{km: km, issuer: issuer}
}

// loadServiceKeyMaterial resolves the dedicated service keypair from config,
// reusing the keys.go PEM/path loaders. Inline PEM takes precedence over a file
// path, mirroring the user-key precedence (D-11) and the production
// secret-injection path. The stable service kid comes from APP_SERVICE_SIGNING_KID
// and is distinct from the user kid (D-07).
func loadServiceKeyMaterial(cfg config.Config) (KeyMaterial, error) {
	if cfg.ServiceSigningKeyPEM != "" {
		return LoadKeyFromPEM([]byte(cfg.ServiceSigningKeyPEM), cfg.ServiceSigningKID)
	}
	if cfg.ServiceSigningKeyPath != "" {
		return LoadKeyFromPath(cfg.ServiceSigningKeyPath, cfg.ServiceSigningKID)
	}
	return KeyMaterial{}, fmt.Errorf("jwt: no service signing key configured (set APP_SERVICE_SIGNING_KEY_PEM or APP_SERVICE_SIGNING_KEY_PATH)")
}

// MintService mints a ~60s EdDSA service token bound to a single target service
// (D-04/D-05/D-08). The aud is the target service identifier; the receiver pins
// aud==self, so a token minted for one service cannot be replayed at another. The
// claims carry the OBO user context (sub, tenant_id, roles) and act=gateway.
//
// The kid is set manually on the header — the SERVICE kid, distinct from the user
// kid (D-07) — so a receiver selects the right verification key from the JWKS.
// The signing algorithm is the package-wide EdDSA SigningMethod; no alternative
// algorithm is ever offered.
func (s *ServiceSigner) MintService(aud, sub, tenantID string, roles []string) (string, error) {
	now := time.Now()

	claims := ServiceClaims{
		RegisteredClaims: gojwt.RegisteredClaims{
			Issuer:    s.issuer,
			Subject:   sub,
			Audience:  gojwt.ClaimStrings{aud},
			ID:        uuid.NewString(),
			IssuedAt:  gojwt.NewNumericDate(now),
			ExpiresAt: gojwt.NewNumericDate(now.Add(serviceTTL)),
		},
		TenantID: tenantID,
		Roles:    roles,
		Act:      ServiceActor,
	}

	tok := gojwt.NewWithClaims(SigningMethod, claims)
	tok.Header["kid"] = s.km.KID

	signed, err := tok.SignedString(s.km.Private)
	if err != nil {
		return "", fmt.Errorf("jwt: sign service token: %w", err)
	}
	return signed, nil
}

// PublicKey returns the Ed25519 public key the ServiceSigner mints against. A
// receiver verifying a service token uses it (resolved by the service kid via the
// JWKS cache) as the verification key.
func (s *ServiceSigner) PublicKey() ed25519.PublicKey {
	return s.km.Public
}

// Issuer returns the `iss` claim value the ServiceSigner stamps (gateway). A
// receiver pins tokens against this issuer.
func (s *ServiceSigner) Issuer() string {
	return s.issuer
}

// KID returns the stable service key id placed in token headers and the gateway
// JWKS — distinct from the user kid (D-07).
func (s *ServiceSigner) KID() string {
	return s.km.KID
}
