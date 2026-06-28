package handler

import (
	"encoding/json"
	"net/http"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// APIError is the auth REST error envelope (D-19): a machine-readable code, a
// human message, and the request id for correlation. The same shape is returned
// for every error so clients have one structure to parse.
//
//	{ "error": "<code>", "message": "<message>", "request_id": "<id>" }
//
// 401 = unauthenticated (no/!valid credentials); 403 = authenticated but not
// permitted. Login failures ALWAYS use the generic invalidCredentialsMessage so
// no tenant/email enumeration is possible.
type APIError struct {
	Error     string `json:"error"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

// Error codes and the generic login-failure message.
const (
	codeInvalidCredentials = "invalid_credentials" //nolint:gosec // error code string, not a credential
	codeInvalidRequest     = "invalid_request"
	codeInternal           = "internal_error"
	// codeUnauthorized is the 401 code for a missing/invalid bearer token on a
	// token-protected endpoint (distinct from the generic login-failure code,
	// which deliberately hides which factor failed).
	codeUnauthorized = "unauthorized"
	// codeForbidden is the 403 code for an authenticated caller that lacks the
	// required role/permission (e.g. a non-tenant_admin hitting a PAP endpoint).
	// 403 = authenticated-but-denied, the documented complement of 401 (D-19).
	codeForbidden = "forbidden"

	// invalidCredentialsMessage is the SINGLE message returned for every login
	// failure — unknown tenant, unknown email, wrong password, suspended, or
	// locked out. Identical text in every case defeats enumeration (D-19).
	invalidCredentialsMessage = "invalid credentials" //nolint:gosec // human message, not a credential
)

// writeError encodes an APIError with the given status, code, and message. The
// request id is pulled from the request context (set by the logging middleware).
func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(APIError{
		Error:     code,
		Message:   message,
		RequestID: logging.RequestIDFromContext(r.Context()),
	})
}

// writeUnauthorized writes a 401 with the GENERIC invalid-credentials envelope.
// All authentication failures funnel through here so the response is byte-for-
// byte identical regardless of which factor failed (D-19, no enumeration).
func writeUnauthorized(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusUnauthorized, codeInvalidCredentials, invalidCredentialsMessage)
}

// writeBadRequest writes a 400 for a malformed/invalid request body.
func writeBadRequest(w http.ResponseWriter, r *http.Request, message string) {
	writeError(w, r, http.StatusBadRequest, codeInvalidRequest, message)
}

// writeInternal writes a generic 500 without leaking internal detail.
func writeInternal(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusInternalServerError, codeInternal, "internal error")
}

// The exported writers below let sibling packages (e.g. internal/auth/pap) emit
// the SAME D-19 envelope without re-declaring the shape. The PAP, unlike login,
// has no enumeration concern: an unauthenticated PAP call is plainly 401 and a
// non-admin call is plainly 403, so these carry descriptive (non-secret)
// messages rather than the generic login-failure text.

// WriteError encodes the D-19 APIError envelope with the given status, code, and
// message. It is the exported entry point sibling packages compose on.
func WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeError(w, r, status, code, message)
}

// WriteUnauthorized writes a 401 for a missing or invalid bearer token on a
// token-protected (non-login) endpoint.
func WriteUnauthorized(w http.ResponseWriter, r *http.Request, message string) {
	writeError(w, r, http.StatusUnauthorized, codeUnauthorized, message)
}

// WriteForbidden writes a 403 for an authenticated caller lacking the required
// role/permission (the PAP tenant_admin gate). 403 = authenticated-but-denied.
func WriteForbidden(w http.ResponseWriter, r *http.Request, message string) {
	writeError(w, r, http.StatusForbidden, codeForbidden, message)
}

// WriteBadRequest writes a 400 for a malformed/invalid request body (exported
// for sibling packages such as the PAP handlers).
func WriteBadRequest(w http.ResponseWriter, r *http.Request, message string) {
	writeBadRequest(w, r, message)
}

// WriteInternal writes a generic 500 without leaking internal detail (exported
// for sibling packages).
func WriteInternal(w http.ResponseWriter, r *http.Request) {
	writeInternal(w, r)
}
