package gatewaytest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
)

// tenantHeaderName is the plaintext tenant header a leaking caller WOULD use; the
// backend stub records whether it was present purely to PROVE the handler ignores
// it for identity (S2S-02). It is never read to derive the acting tenant.
const tenantHeaderName = "X-Tenant-Id"

// BackendRecording captures everything the backend stub observed on one inbound
// HTTP request — the receiving side of the gateway→backend hop. It is the SC-1
// propagation oracle and the T-03 no-leak oracle: a round-trip test asserts the
// validated service-JWT claims carry the expected tenant AND that the inbound user
// token never crossed the hop (only the minted service token did).
type BackendRecording struct {
	// Method is the HTTP method of the inbound request (e.g. "GET", "POST").
	Method string

	// Path is the request path the gateway called (e.g. "/v1/expenses").
	Path string

	// AuthorizationHeader is the raw inbound Authorization header value, exactly as
	// the gateway sent it ("Bearer <jwt>"). A test decodes the token out of this to
	// prove it is the SERVICE token, not the user token (T-03-USERTOKENLEAK).
	AuthorizationHeader string

	// ServiceClaims is the validated service-JWT claims the service-auth middleware
	// placed on ctx, as read by the stub handler. nil only if the handler ran
	// without claims, which cannot happen behind ServiceAuthMiddleware.
	ServiceClaims *jwt.ServiceClaims

	// ObservedTenantID is the tenant the handler read from ServiceClaims.TenantID —
	// the value that crossed the hop.
	ObservedTenantID string

	// RequestID is the inbound X-Request-Id header value (for the propagation
	// assertion); "" if absent.
	RequestID string

	// SawTenantHeader is true if a plaintext X-Tenant-Id header was present. The
	// handler does NOT use it for identity; recording it lets a test assert it was
	// ignored even when set to a different tenant.
	SawTenantHeader bool

	// TenantHeaderValue is the X-Tenant-Id header value if present; "" otherwise.
	TenantHeaderValue string
}

// BackendStub is an in-process httptest-based backend service stub for the
// Echo/Expense backends. It fronts a recording handler
// with the PRODUCTION gateway.ServiceAuthMiddleware pinned to selfAud, so a
// no-token / wrong-aud / expired / bad-signature request is rejected with 401
// BEFORE the handler runs (no unauthenticated internal request). On a valid
// request the handler records the validated claims and returns the supplied canned
// JSON so a round-trip test can drive the gateway's protected handler against it.
type BackendStub struct {
	server *httptest.Server

	mu         sync.Mutex
	calls      int
	recordings []BackendRecording
}

// NewBackendStub starts an httptest backend stub fronted by the service-auth
// middleware pinned to selfAud (e.g. gateway.DefaultExpenseSvcAudience). status and
// body are the canned response the recording handler returns on a VALID request —
// body is marshalled to JSON, so a caller passes a map or struct matching the
// gateway's controlled decode shape (e.g. {"expenses":[…]}). The server is
// registered for shutdown on t.Cleanup; its base URL is read via URL().
//
// verifier is the receiving ServiceVerifier the test owns (built over the service
// JWKS so it pins aud==self + iss=gateway). The stub does not build it: the test
// owns the key material / JWKS seam.
func NewBackendStub(t *testing.T, verifier gateway.ServiceVerifier, status int, body any) *BackendStub {
	t.Helper()

	canned, err := json.Marshal(body)
	require.NoError(t, err)

	stub := &BackendStub{}

	// The recording handler runs ONLY behind the service-auth middleware, so by the
	// time it executes the inbound service token is validated and aud-bound. It
	// reads identity from the ctx claims (never a header) and returns the canned
	// JSON.
	recording := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stub.record(t, r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(canned)
	})

	handler := gateway.ServiceAuthMiddleware(verifier)(recording)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	stub.server = server
	return stub
}

// record reads the validated service claims from ctx (failing the test closed if
// absent — the middleware guarantees them) and appends a BackendRecording with the
// inbound request facts. It is the shared body the recording handler runs.
func (s *BackendStub) record(t *testing.T, r *http.Request) {
	t.Helper()

	claims, ok := gateway.ServiceClaimsFromContext(r.Context())
	require.True(t, ok, "service-auth middleware must place validated claims on ctx before the handler runs")
	require.NotNil(t, claims)

	rec := BackendRecording{
		Method:              r.Method,
		Path:                r.URL.Path,
		AuthorizationHeader: r.Header.Get("Authorization"),
		ServiceClaims:       claims,
		ObservedTenantID:    claims.TenantID,
		RequestID:           r.Header.Get(requestIDHeaderName),
	}
	if v := r.Header.Get(tenantHeaderName); v != "" {
		rec.SawTenantHeader = true
		rec.TenantHeaderValue = v
	}

	s.mu.Lock()
	s.calls++
	s.recordings = append(s.recordings, rec)
	s.mu.Unlock()
}

// requestIDHeaderName is the HTTP header the request id travels under, matching the
// gateway's Backend.Do (X-Request-Id) and the logging.RequestID middleware. It is
// read so a round-trip test can assert the correlation id propagated across the hop.
const requestIDHeaderName = "X-Request-Id"

// URL returns the stub's base URL (http://127.0.0.1:<port>), which a test points
// the gateway's BackendClients at via gateway.NewBackendClientsForURLs.
func (s *BackendStub) URL() string {
	return s.server.URL
}

// Calls returns how many times the recording handler executed (reached past the
// service-auth middleware). A rejected request never reaches the handler, so a test
// asserts Calls()==0 to prove a request was stopped before the backend hop.
func (s *BackendStub) Calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// LastRecording returns the most recent BackendRecording and ok=true, or
// (BackendRecording{}, false) if no handler ran. It is the SC-1 / T-03 oracle the
// round-trip test asserts against.
func (s *BackendStub) LastRecording() (BackendRecording, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.recordings) == 0 {
		return BackendRecording{}, false
	}
	return s.recordings[len(s.recordings)-1], true
}
