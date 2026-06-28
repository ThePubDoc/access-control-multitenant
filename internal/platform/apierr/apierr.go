// Package apierr defines the transport-neutral, typed error the domain services
// (user, expense, pdp decision/data paths) return to signal an authorization or
// data outcome that maps cleanly onto an HTTP status. It exists so services share
// one typed-status vocabulary without scattering raw
// http.StatusXxx + body shaping through every handler: a service returns an
// *Error carrying a status, a non-secret machine tag, and a GENERIC caller-safe
// message, and the HTTP layer translates that into the one D-19 envelope via
// Write.
//
// Security rationale (T-04-STATUSLEAK): the Msg on an *Error is the ONLY thing
// that reaches the response body, so it must never contain DB rows, SQL text,
// internal identifiers, or stack detail. The real, detailed error is logged
// server-side by the request-scoped logger; the client only learns the coarse
// outcome (the status + tag) and a generic sentence. Any error that is NOT an
// *apierr.Error is treated as an unexpected internal fault and collapses to a
// generic 500 — we fail closed and disclose nothing, rather than echoing an
// arbitrary error string a caller could mine for internal structure.
package apierr

import (
	"errors"
	"net/http"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/handler"
)

// Error is a typed domain error that carries the HTTP status it maps to, a
// stable non-secret tag (the machine-readable "error" code in the D-19
// envelope), and a generic, caller-safe human message. It implements error so
// it flows through the normal (value, error) return convention; the domain
// layer constructs it via the typed constructors below and never populates Msg
// with sensitive detail.
type Error struct {
	// Status is the HTTP status code the HTTP layer writes (e.g. 403, 404).
	Status int
	// Tag is the stable machine-readable code placed in the envelope's "error"
	// field (e.g. "permission_denied"). It is non-secret and safe to expose.
	Tag string
	// Msg is the generic, caller-safe human message placed in the envelope's
	// "message" field. It MUST NOT contain internal/DB/stack detail.
	Msg string
}

// Error returns the generic message so *Error satisfies the error interface.
// It deliberately returns ONLY Msg (the caller-safe text), never an enriched
// string, so that even an accidental fmt of the error cannot leak internals.
func (e *Error) Error() string { return e.Msg }

// Denied is the 403 permission_denied returned when an authenticated caller is not
// permitted to perform the action. The message
// is fixed and generic so a denial never reveals why (which policy, which
// attribute) the caller was refused.
func Denied() *Error {
	return &Error{Status: http.StatusForbidden, Tag: "permission_denied", Msg: "permission denied"}
}

// Unauthorized is the 401 returned when the caller presents no valid credential.
// The message is fixed and generic
// so the response never discloses which authentication check failed.
func Unauthorized() *Error {
	return &Error{Status: http.StatusUnauthorized, Tag: "unauthorized", Msg: "unauthorized"}
}

// NotFound is the 404 returned when the requested resource does not exist OR is
// not visible to the caller's tenant. msg is supplied by the caller but MUST be
// a generic, caller-safe sentence (e.g. "user not found"); the same text is
// used for a genuinely absent row and a cross-tenant IDOR attempt so existence
// in another tenant is never confirmed (tenant isolation, no enumeration).
func NotFound(msg string) *Error {
	return &Error{Status: http.StatusNotFound, Tag: "not_found", Msg: msg}
}

// Invalid is the 400 invalid_request returned when the request is malformed or
// carries an invalid argument. msg is supplied
// by the caller but MUST be generic and caller-safe (e.g. "invalid user id") —
// it must not echo the offending value or any parser internals.
func Invalid(msg string) *Error {
	return &Error{Status: http.StatusBadRequest, Tag: "invalid_request", Msg: msg}
}

// Conflict is the 409 returned when the request collides with the persisted
// state, such as approving an expense that is no longer pending. msg is supplied
// by the caller but MUST
// be generic and caller-safe (e.g. "expense is not pending").
func Conflict(msg string) *Error {
	return &Error{Status: http.StatusConflict, Tag: "conflict", Msg: msg}
}

// Internal is the 500 returned for any unexpected server-side fault. The message
// is fixed and generic; the real cause is logged server-side and never reaches
// the body (T-04-STATUSLEAK).
func Internal() *Error {
	return &Error{Status: http.StatusInternalServerError, Tag: "internal_error", Msg: "internal error"}
}

// Write translates a domain error into the one D-19 HTTP envelope and writes it
// to w. When err is an *Error, its Status/Tag/Msg are written verbatim — these
// are already vetted as non-secret by the constructors above. Any OTHER error
// (a bare error, a wrapped infra failure, anything not produced by this package)
// is treated as an unexpected internal fault and collapses to a generic 500
// internal_error: we NEVER echo a raw error string into the body, because an
// arbitrary error message may carry DB/SQL/stack detail (T-04-STATUSLEAK).
//
// The envelope is emitted through handler.WriteError so the body shape
// ({error, message, request_id}) and the request-id sourcing stay identical to
// every other surface; there is one error contract, not two. (apierr depends on
// handler, never the reverse, so no import cycle forms.)
func Write(w http.ResponseWriter, r *http.Request, err error) {
	var e *Error
	if errors.As(err, &e) {
		handler.WriteError(w, r, e.Status, e.Tag, e.Msg)
		return
	}
	handler.WriteInternal(w, r)
}
