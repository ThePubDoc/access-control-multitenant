// Package gateway holds, alongside the declarative routing policy (routemap.go),
// the S2S round-trip seam: the RECEIVING service-auth verifier (this file +
// serviceauth_http.go + serviceclaims_ctx.go) every downstream service registers
// as HTTP middleware, and the gateway's OUTBOUND token-exchange path (exchange.go
// + httpclients.go). Both hops are HTTP/JSON — the service token travels in the
// standard `Authorization: Bearer` header, validated by ServiceAuthMiddleware
// against the verifier built here (D-09/D-15/D-16).
//
// This file owns the transport-agnostic verification core: the ServiceVerifier
// interface (kid-by-JWKS resolution + iss/aud==self/exp pinning via
// jwt.VerifyService) and the shared bearer-header parser. The HTTP middleware that
// applies it on each inbound request lives in serviceauth_http.go.
package gateway

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"

	gojwt "github.com/golang-jwt/jwt/v5"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// bearerPrefix is the Authorization scheme prefix stripped to recover the raw
// compact token.
const bearerPrefix = "Bearer "

// ServiceVerifier validates a raw compact service (S2S) token and returns its
// typed claims, or an error on ANY failure. It is the receiver-side seam
// (mirroring middleware.UserVerifier / pap.Verifier): the production
// implementation resolves the verification key by kid from the service JWKS cache
// and pins iss=gateway + aud==self via jwt.VerifyService; tests substitute an
// in-process keypair so no JWKS endpoint is required (DIP, ISP — one method).
//
// The selfAud pin lives INSIDE the implementation, not in this signature: a
// verifier is constructed for one receiving service and always pins that service's
// own audience, so a caller can never relax or supply the audience (T-03-AUDREPLAY).
type ServiceVerifier interface {
	Verify(raw string) (*jwt.ServiceClaims, error)
}

// NewServiceVerifier builds the production ServiceVerifier for a receiving service
// (D-09). It resolves the service verification key by the token's kid header from
// the service JWKS cache (key selection only — the algorithm is never read from
// the header) and validates the token with jwt.VerifyService, which applies the
// EdDSA allowlist and pins iss=issuer + aud==selfAud + exp. selfAud is the
// receiving service's own audience identifier; issuer is jwt.ServiceIssuer.
//
// selfAud must be non-empty: an empty self audience would make jwt.VerifyService's
// audience pin vacuous, so construction fails fast rather than accepting tokens
// minted for any service.
func NewServiceVerifier(resolver jwt.KIDResolver, issuer, selfAud string) (ServiceVerifier, error) {
	if resolver == nil {
		return nil, fmt.Errorf("gateway: nil service kid resolver")
	}
	if selfAud == "" {
		return nil, fmt.Errorf("gateway: empty self audience")
	}
	if issuer == "" {
		issuer = jwt.ServiceIssuer
	}
	return &jwksServiceVerifier{resolver: resolver, issuer: issuer, selfAud: selfAud}, nil
}

// jwksServiceVerifier is the production ServiceVerifier: a kid resolver over the
// service JWKS cache plus the pinned issuer and this service's own audience.
type jwksServiceVerifier struct {
	resolver jwt.KIDResolver
	issuer   string
	selfAud  string
}

// Verify reads ONLY the kid header to select the public key (never the alg),
// resolves it through the JWKS cache, then delegates to jwt.VerifyService which
// applies the EdDSA allowlist and the iss + aud==self + exp checks. Any failure —
// missing kid, unknown kid, bad signature, wrong/missing aud, wrong iss, expired —
// is returned as an error the HTTP middleware maps to a generic 401.
func (v *jwksServiceVerifier) Verify(raw string) (*jwt.ServiceClaims, error) {
	pub, err := publicKeyForServiceToken(raw, v.resolver)
	if err != nil {
		return nil, err
	}
	return jwt.VerifyService(raw, pub, v.issuer, v.selfAud)
}

// publicKeyForServiceToken parses the token header WITHOUT verifying the signature
// to read the kid, then resolves the corresponding Ed25519 public key from the
// JWKS cache. Parsing unverified is safe here because the result is used ONLY to
// select a key; jwt.VerifyService subsequently performs the full signature + claim
// validation under the EdDSA allowlist. The algorithm is never taken from the
// header (Pitfall 3 / alg confusion).
func publicKeyForServiceToken(raw string, resolver jwt.KIDResolver) (ed25519.PublicKey, error) {
	parser := gojwt.NewParser()
	token, _, err := parser.ParseUnverified(raw, &jwt.ServiceClaims{})
	if err != nil {
		return nil, fmt.Errorf("gateway: parse service token header: %w", err)
	}
	kid, ok := token.Header["kid"].(string)
	if !ok || kid == "" {
		return nil, errors.New("gateway: service token missing kid header")
	}
	return resolver.PublicKeyForKID(kid)
}

// bearerFromHeaderValue strips the case-insensitive `Bearer ` scheme from a raw
// Authorization header value and returns the trimmed compact token, or "" when
// the value is absent, not a Bearer scheme, or empty after the scheme. It is the
// single parser the receiving HTTP middleware (ServiceAuthMiddleware) and the edge
// bearerToken parser align on, so every surface accepts tokens IDENTICALLY (same
// prefix, same case-insensitivity, same trimming).
func bearerFromHeaderValue(h string) string {
	if len(h) <= len(bearerPrefix) || !strings.EqualFold(h[:len(bearerPrefix)], bearerPrefix) {
		return ""
	}
	return strings.TrimSpace(h[len(bearerPrefix):])
}
