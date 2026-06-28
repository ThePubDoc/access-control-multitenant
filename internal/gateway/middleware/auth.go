package middleware

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"strings"

	gojwt "github.com/golang-jwt/jwt/v5"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/handler"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// verdictUnauthenticated is the structured-log verdict for a rejected edge
// request (D-14). It is logged with route + request_id, never the raw token.
const verdictUnauthenticated = "unauthenticated"

// UserVerifier validates a raw bearer (user) token and returns its typed claims.
// It is the auth-middleware seam (mirrors pap.Verifier): the production
// implementation wraps jwt.Verify with a kid-resolved public key from the auth
// JWKS cache; tests substitute an in-process keypair so no network/JWKS is
// needed (DIP, ISP — one method).
type UserVerifier interface {
	Verify(raw string) (*jwt.Claims, error)
}

// Auth returns chi/net-http middleware that validates the inbound user JWT
// (D-13). It extracts the bearer token, verifies it through the injected
// UserVerifier (EdDSA allowlist, iss, aud=platform-api), and on success binds
// the validated *jwt.Claims to the request context for the downstream guards.
//
// On a missing/malformed header or any verify failure it writes the D-19 401
// envelope (reusing the auth service's WriteUnauthorized so the edge emits the
// identical shape) and logs a structured denial — never a 500, never the raw
// token, and never a pass-through to the handler. This is the authenticated-by-
// default posture (D-12): the middleware is mounted on the protected subtree, so
// any route it fronts requires a valid token.
func Auth(v UserVerifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, ok := bearerToken(r)
			if !ok {
				denyUnauthenticated(w, r, "missing or malformed bearer token")
				return
			}

			claims, err := v.Verify(raw)
			if err != nil {
				// MapAuthError maps every verify failure to 401 (never 500).
				denyUnauthenticated(w, r, "invalid or expired token")
				return
			}

			ctx := WithClaims(r.Context(), claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// denyUnauthenticated writes the D-19 401 envelope and logs a structured edge
// denial (D-14): verdict, route, and request_id only — the raw token is never
// logged. The message is non-secret (no enumeration concern at the edge).
func denyUnauthenticated(w http.ResponseWriter, r *http.Request, message string) {
	log := logging.FromContext(r.Context())
	log.Info().
		Str("verdict", verdictUnauthenticated).
		Str("route", r.URL.Path).
		Str(logging.FieldRequestID, logging.RequestIDFromContext(r.Context())).
		Msg("gateway: edge denial")
	handler.WriteUnauthorized(w, r, message)
}

// bearerToken extracts the raw token from an `Authorization: Bearer <token>`
// header. It returns ok=false when the header is absent, not a Bearer scheme, or
// empty after the scheme. It mirrors the auth service's parser so the edge and
// the auth REST surface accept tokens identically (case-insensitive scheme).
func bearerToken(r *http.Request) (string, bool) {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	tok := strings.TrimSpace(h[len(prefix):])
	if tok == "" {
		return "", false
	}
	return tok, true
}

// NewUserVerifier builds the production UserVerifier (D-13). It resolves the
// user verification key by the token's `kid` header from the auth JWKS cache
// (key selection only — the algorithm is never read from the header) and then
// validates the token with jwt.Verify against the configured issuer and the
// fixed platform audience. The EdDSA allowlist + audience/issuer pin live inside
// jwt.Verify, so this adapter adds the kid→key resolution and nothing more.
func NewUserVerifier(resolver jwt.KIDResolver, issuer string) UserVerifier {
	return &jwksVerifier{resolver: resolver, issuer: issuer}
}

// jwksVerifier is the production UserVerifier: a kid resolver over the auth JWKS
// cache plus the issuer to pin.
type jwksVerifier struct {
	resolver jwt.KIDResolver
	issuer   string
}

// Verify reads ONLY the kid header to select the public key (never the alg),
// resolves it through the JWKS cache, then delegates to jwt.Verify which applies
// the EdDSA allowlist and the issuer/audience checks.
func (v *jwksVerifier) Verify(raw string) (*jwt.Claims, error) {
	pub, err := v.publicKeyForToken(raw)
	if err != nil {
		return nil, err
	}
	return jwt.Verify(raw, pub, v.issuer, jwt.Audience)
}

// publicKeyForToken parses the token header WITHOUT verifying the signature to
// read the kid, then resolves the corresponding Ed25519 public key from the
// JWKS cache. Parsing unverified is safe here because the result is used only to
// select a key; jwt.Verify subsequently performs the full signature + claim
// validation under the EdDSA allowlist.
func (v *jwksVerifier) publicKeyForToken(raw string) (ed25519.PublicKey, error) {
	parser := gojwt.NewParser()
	token, _, err := parser.ParseUnverified(raw, &jwt.Claims{})
	if err != nil {
		return nil, fmt.Errorf("gateway: parse token header: %w", err)
	}
	kid, ok := token.Header["kid"].(string)
	if !ok || kid == "" {
		return nil, errors.New("gateway: token missing kid header")
	}
	return v.resolver.PublicKeyForKID(kid)
}
