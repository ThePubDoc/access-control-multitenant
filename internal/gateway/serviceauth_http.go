package gateway

import (
	"net/http"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/apierr"
)

// authorizationHeader is the canonical HTTP header the bearer service token
// travels under on the REST surface. HTTP header lookups via
// http.Header.Get are canonicalized, so the receiver reads the standard
// "Authorization" form.
const authorizationHeader = "Authorization"

// ServiceAuthMiddleware returns the receiving-side service-auth gate every domain
// service wraps its /v1 routes
// with (D-09/D-15). It enforces that an inbound HTTP request carries a valid
// service token bound to THIS service:
//
//	missing/empty/non-bearer Authorization -> 401 unauthorized (next NOT called)
//	verify failure (any reason)            -> 401 unauthorized (next NOT called)
//	success                                -> claims placed on ctx, next runs
//
// Every failure maps to a generic 401 and NEVER to a 200 path: there is no
// unauthenticated internal request (T-03-NOAUTH).
// The 401 body is the generic apierr.Unauthorized() envelope — it never
// discloses WHICH check failed, nor a kid/key, so a probing caller learns
// nothing about the verification internals (no-leak). On success the validated
// *jwt.ServiceClaims are bound on the request context via the existing
// withServiceClaims helper, so a downstream handler reads the acting
// tenant/subject/roles via ServiceClaimsFromContext ONLY — never from a request
// header or body (S2S-02/D-06).
//
// selfAud is fixed inside the supplied ServiceVerifier (it pins aud==self), so
// this middleware cannot be made to accept a token minted for another service
// (T-03-AUDREPLAY).
//
// This middleware contains NO path logic and is therefore pure with respect to
// the request URL: the health-endpoint exemption is handled at the ROUTER level
// (the service simply does not wrap /healthz with this middleware), so the
// exemption is a routing decision — not a branch inside the middleware body.
func ServiceAuthMiddleware(verify ServiceVerifier) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := bearerFromHeaderValue(r.Header.Get(authorizationHeader))
			if raw == "" {
				// No credential presented: fail closed before any handler runs.
				apierr.Write(w, r, apierr.Unauthorized())
				return
			}

			claims, err := verify.Verify(raw)
			if err != nil {
				// The error carries verification detail for the server-side log,
				// but the caller sees only a generic 401 — never which check
				// failed, never a key/kid (no-leak).
				apierr.Write(w, r, apierr.Unauthorized())
				return
			}

			ctx := withServiceClaims(r.Context(), claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
