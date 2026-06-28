package middleware

import (
	"net/http"
	"strings"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/handler"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// verdictForbidden is the structured-log verdict for a coarse-RBAC denial (D-14).
const verdictForbidden = "forbidden"

// CoarseRBAC returns middleware that enforces the static route→required-role
// table (D-10/SC-4). For the first rule whose method matches (empty = any) and
// whose PathPrefix prefixes the request path, it checks the caller's JWT roles[]
// for simple membership of RequiredRole; a missing role yields the D-19 403
// envelope. A request matching no rule passes with only a valid token
// (authenticated-by-default, D-12).
//
// The decision is made from the validated claims on ctx ALONE — this package
// imports no PDP/authz client, so coarse RBAC adds zero PDP latency (SC-4). If
// the claims are absent (a bug where this ran outside the auth-protected
// subtree) it fails closed with a 401.
func CoarseRBAC(rules []gateway.RouteRule) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				// Defense-in-depth: RBAC must never run without authenticated
				// claims. Treat a missing identity as unauthenticated.
				denyUnauthenticated(w, r, "missing authenticated identity")
				return
			}

			rule, matched := matchRule(rules, r.Method, r.URL.Path)
			if matched && !hasRole(claims.Roles, rule.RequiredRole) {
				denyForbidden(w, r, "missing required role")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// matchRule returns the first rule whose method matches (empty Method = any) and
// whose path predicate holds, and matched=true; otherwise matched=false. The path
// predicate requires the path to begin with PathPrefix (when set) AND contain
// PathContains (when set) — the tenant-route-aware match that lets a rule target a
// sub-resource verb (e.g. POST .../users) across a variable {tid} segment without
// over-matching a sibling (e.g. .../expenses).
func matchRule(rules []gateway.RouteRule, method, path string) (gateway.RouteRule, bool) {
	for _, rule := range rules {
		if rule.Method != "" && rule.Method != method {
			continue
		}
		if rule.PathPrefix != "" && !strings.HasPrefix(path, rule.PathPrefix) {
			continue
		}
		if rule.PathContains != "" && !strings.Contains(path, rule.PathContains) {
			continue
		}
		return rule, true
	}
	return gateway.RouteRule{}, false
}

// denyForbidden writes the D-19 403 envelope and logs a structured edge denial
// (D-14): verdict, route, tenant, and request_id — never the token.
func denyForbidden(w http.ResponseWriter, r *http.Request, message string) {
	log := logging.FromContext(r.Context())
	event := log.Info().
		Str("verdict", verdictForbidden).
		Str("route", r.URL.Path).
		Str(logging.FieldRequestID, logging.RequestIDFromContext(r.Context()))
	if claims, ok := ClaimsFromContext(r.Context()); ok {
		event = event.Str(logging.FieldTenantID, claims.TenantID).Str(logging.FieldActorID, claims.Subject)
	}
	event.Msg("gateway: edge denial")
	handler.WriteForbidden(w, r, message)
}

// hasRole reports whether roles contains want (simple membership — no hierarchy
// resolution, D-10).
func hasRole(roles []string, want string) bool {
	for _, role := range roles {
		if role == want {
			return true
		}
	}
	return false
}
