package jwt

import (
	"crypto/ed25519"
	"fmt"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// JWKS builds the JWK Set published at /.well-known/jwks.json. It returns the
// Ed25519 public key as a single-entry key *set* (array) so key rotation can add
// a second key without breaking validators mid-flight (D-12).
//
// jwx v2 field mapping (lestrrat-go/jwx/v2/jwk, /v2/jwa — NEVER v4):
//   - jwk.FromRaw(ed25519.PublicKey)  -> OKP key (kty=OKP, crv=Ed25519, x=...)
//   - jwk.KeyIDKey    = stable kid    -> "kid" (key selection)
//   - jwk.AlgorithmKey = jwa.EdDSA    -> "alg": "EdDSA"
//   - jwk.KeyUsageKey  = "sig"        -> "use": "sig"
//   - jwk.NewSet() + AddKey           -> serialized as {"keys":[ ... ]}
func (s *Signer) JWKS() (jwk.Set, error) {
	return singleKeyJWKS(s.km.Public, s.km.KID)
}

// JWKSet builds a single-key JWK set exposing the SERVICE public key with the
// distinct service kid (D-07), mirroring KeyMaterial.JWKSet / Signer.JWKS. A
// receiver fetches this (merged into the gateway's two-key set via GatewayJWKS)
// to verify service tokens.
func (s *ServiceSigner) JWKSet() (jwk.Set, error) {
	return singleKeyJWKS(s.km.Public, s.km.KID)
}

// GatewayJWKS builds the gateway's JWK set carrying BOTH the user-token public
// key and the service-token public key as two entries with their DISTINCT kids
// (D-07). It is the set the gateway publishes at /.well-known/jwks.json so a
// receiver can verify a service token (by the service kid) while a client can
// still verify a user token (by the user kid). The two keys live in separate
// trust domains; publishing them under distinct kids keeps them separable.
//
// userSet is the user JWK set (from Signer.JWKS or KeyMaterial.JWKSet); every
// key it carries is copied into the merged set, then the service key is added.
func GatewayJWKS(userSet jwk.Set, serviceSigner *ServiceSigner) (jwk.Set, error) {
	if userSet == nil {
		return nil, fmt.Errorf("jwt: gateway JWKS: nil user key set")
	}
	if serviceSigner == nil {
		return nil, fmt.Errorf("jwt: gateway JWKS: nil service signer")
	}

	merged := jwk.NewSet()
	for i := 0; i < userSet.Len(); i++ {
		key, ok := userSet.Key(i)
		if !ok {
			return nil, fmt.Errorf("jwt: gateway JWKS: read user key %d", i)
		}
		if err := merged.AddKey(key); err != nil {
			return nil, fmt.Errorf("jwt: gateway JWKS: add user key: %w", err)
		}
	}

	serviceKey, err := jwk.FromRaw(serviceSigner.km.Public)
	if err != nil {
		return nil, fmt.Errorf("jwt: gateway JWKS: build service JWK: %w", err)
	}
	if err := applyEdDSAJWKAttrs(serviceKey, serviceSigner.km.KID); err != nil {
		return nil, err
	}
	if err := merged.AddKey(serviceKey); err != nil {
		return nil, fmt.Errorf("jwt: gateway JWKS: add service key: %w", err)
	}
	return merged, nil
}

// singleKeyJWKS builds a one-entry JWK set for an Ed25519 public key + kid. It is
// the shared constructor behind Signer.JWKS, ServiceSigner.JWKSet, and
// KeyMaterial.JWKSet so the OKP/kid/alg/use attributes stay identical everywhere.
func singleKeyJWKS(pub ed25519.PublicKey, kid string) (jwk.Set, error) {
	key, err := jwk.FromRaw(pub)
	if err != nil {
		return nil, fmt.Errorf("jwt: build JWK from public key: %w", err)
	}
	if err := applyEdDSAJWKAttrs(key, kid); err != nil {
		return nil, err
	}
	set := jwk.NewSet()
	if err := set.AddKey(key); err != nil {
		return nil, fmt.Errorf("jwt: add key to set: %w", err)
	}
	return set, nil
}

// applyEdDSAJWKAttrs stamps the standard kid/alg/use attributes on a JWK: the
// stable kid for key selection, alg=EdDSA, and use=sig.
func applyEdDSAJWKAttrs(key jwk.Key, kid string) error {
	if err := key.Set(jwk.KeyIDKey, kid); err != nil {
		return fmt.Errorf("jwt: set kid: %w", err)
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.EdDSA); err != nil {
		return fmt.Errorf("jwt: set alg: %w", err)
	}
	if err := key.Set(jwk.KeyUsageKey, "sig"); err != nil {
		return fmt.Errorf("jwt: set use: %w", err)
	}
	return nil
}
