package gateway

import (
	"net/http"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/handler"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// statusMapping pairs a client-facing HTTP status with the generic, non-secret
// error tag/message the gateway returns for one downstream backend status (D-16).
// The tag is a stable machine-readable code in the D-19 envelope — it is NEVER the
// downstream backend's own body, which may carry internal detail (T-04-STATUSLEAK).
type statusMapping struct {
	httpStatus int
	errorTag   string
	// message is the generic, caller-safe human message. It never echoes the
	// downstream backend's body.
	message string
}

// backendToHTTP is the single D-16 mapping table from a downstream BACKEND HTTP
// status to the client-facing HTTP status + a generic envelope tag/message. The
// backend already returns generic apierr envelopes, but the gateway does NOT trust
// or forward them — it RE-MAPS the status into its own envelope so a backend that
// (now or in future) leaks detail in its body cannot reach the client through the
// gateway. Extend it by adding entries, not by branching at call sites (OCP). A
// backend status absent from the table falls through to the 500 default in
// WriteBackendError, so a new/unknown downstream status can never leak as a
// permissive client status.
var backendToHTTP = map[int]statusMapping{
	http.StatusForbidden:    {http.StatusForbidden, "permission_denied", "permission denied"},
	http.StatusUnauthorized: {http.StatusUnauthorized, "unauthorized", "unauthorized"},
	http.StatusNotFound:     {http.StatusNotFound, "not_found", "resource not found"},
	http.StatusBadRequest:   {http.StatusBadRequest, "invalid_request", "invalid request"},
	http.StatusConflict:     {http.StatusConflict, "conflict", "conflict"},
}

// WriteBackendError maps a downstream backend HTTP exchange to a client response in
// the D-19 {error,message,request_id} envelope (D-16). It is the gateway's single
// backend→client error boundary: every protected REST→HTTP handler funnels its
// downstream outcome through here so the mapping is consistent and the SC-3
// over-limit→403 outcome is produced in exactly one place.
//
// It takes the backend's HTTP status (backendStatus) and, separately, any TRANSPORT
// error (transportErr — a dial failure, timeout, ctx cancellation, or a body that
// could not be decoded). A transport error, a 5xx, or any status not in
// backendToHTTP (including the 0 sentinel used when there was no response) all map
// to a generic 500: the gateway fails closed and never leaks downstream detail.
//
// CRITICAL (no-backend-body-forwarding / T-04-STATUSLEAK): the backend's response
// body is NEVER read or placed in the response envelope here — the caller already
// discarded it. The client sees only the generic tag/message for the mapped status.
// The real backend status / transport error is logged server-side (the ONLY place
// that detail is observed), correlated by the request id the logger carries.
func WriteBackendError(w http.ResponseWriter, r *http.Request, backendStatus int, transportErr error) {
	m, ok := backendToHTTP[backendStatus]
	if !ok {
		// Transport error / 5xx / unmapped / no-response (0): a generic 500. No
		// downstream detail is leaked.
		m = statusMapping{http.StatusInternalServerError, "internal_error", "internal error"}
	}

	// Server-side only: record the actual backend status (and transport error, if
	// any) for operators. This line is the ONLY place that detail is observed; it
	// never reaches the client.
	log := logging.FromContext(r.Context())
	event := log.Warn().
		Int("backend_status", backendStatus).
		Int("http_status", m.httpStatus)
	if transportErr != nil {
		event = event.Err(transportErr)
	}
	event.Msg("gateway: downstream backend error mapped to HTTP")

	handler.WriteError(w, r, m.httpStatus, m.errorTag, m.message)
}
