// Package jwt holds the EdDSA signing-key material and JWKS construction shared
// by the auth service. Phase 1 establishes the key loading + JWK set building;
// token issuance and the alg-allowlist verifier land in plan 02.
//
// The signing algorithm is EdDSA/Ed25519 (golang-jwt v5 SigningMethodEdDSA);
// the public key is published as a JWK *set* (array) with a stable kid so key
// rotation never breaks in-flight validation (D-11/D-12). JWKS construction
// uses lestrrat-go/jwx v2 (NOT v4, which needs GOEXPERIMENT=jsonv2).
package jwt

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v2/jwk"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
)

// SigningMethod is the single permitted JWT signing algorithm (AUTH-04).
var SigningMethod = gojwt.SigningMethodEdDSA

// KeyMaterial holds a loaded Ed25519 keypair and its stable key id.
type KeyMaterial struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
	KID     string
}

// LoadKeyFromPEM parses a PKCS#8 Ed25519 private key from PEM bytes and derives
// the public key. The kid is the stable identifier placed in token headers and
// the JWKS.
func LoadKeyFromPEM(pemBytes []byte, kid string) (KeyMaterial, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return KeyMaterial{}, fmt.Errorf("jwt: no PEM block in key material")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return KeyMaterial{}, fmt.Errorf("jwt: parse PKCS8 key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return KeyMaterial{}, fmt.Errorf("jwt: key is not Ed25519 (got %T)", parsed)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return KeyMaterial{}, fmt.Errorf("jwt: cannot derive Ed25519 public key")
	}
	return KeyMaterial{Private: priv, Public: pub, KID: kid}, nil
}

// LoadKeyFromPath reads a PEM file from disk and loads the keypair.
func LoadKeyFromPath(path, kid string) (KeyMaterial, error) {
	pemBytes, err := os.ReadFile(path) //nolint:gosec // path is the operator-configured signing-key location (APP_SIGNING_KEY_PATH), not user input
	if err != nil {
		return KeyMaterial{}, fmt.Errorf("jwt: read key file: %w", err)
	}
	return LoadKeyFromPEM(pemBytes, kid)
}

// LoadKeyMaterial resolves the Ed25519 keypair from config: inline PEM
// (APP_SIGNING_KEY_PEM) takes precedence over a file path (APP_SIGNING_KEY_PATH),
// matching the config precedence and the production secret-injection path (D-11).
// The stable kid comes from APP_SIGNING_KID (D-12).
func LoadKeyMaterial(cfg config.Config) (KeyMaterial, error) {
	if cfg.SigningKeyPEM != "" {
		return LoadKeyFromPEM([]byte(cfg.SigningKeyPEM), cfg.SigningKID)
	}
	if cfg.SigningKeyPath != "" {
		return LoadKeyFromPath(cfg.SigningKeyPath, cfg.SigningKID)
	}
	return KeyMaterial{}, fmt.Errorf("jwt: no signing key configured (set APP_SIGNING_KEY_PEM or APP_SIGNING_KEY_PATH)")
}

// JWKSet builds a single-key JWK set (array) exposing the Ed25519 public key
// for the /.well-known/jwks.json endpoint. The set form keeps rotation possible
// without breaking validators mid-flight (D-12). It delegates to the shared
// singleKeyJWKS constructor so the OKP/kid/alg/use attributes match everywhere.
func (k KeyMaterial) JWKSet() (jwk.Set, error) {
	return singleKeyJWKS(k.Public, k.KID)
}
