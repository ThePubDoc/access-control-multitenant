package gateway

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// backendClientTimeout is the hard ceiling on a single backend HTTP exchange at
// the transport layer (connect + headers + body), a backstop independent of the
// per-call ctx deadline. The authoritative per-call bound is outboundDeadline
// (exchange.go), applied via ctx; this client-level timeout is a slightly looser
// safety net so a backend that wedges below the ctx layer still cannot pin a
// gateway goroutine indefinitely.
const backendClientTimeout = 2 * time.Second

// BackendClients holds the gateway's per-backend HTTP clients (D-01), built once
// at boot and shared (read-only) across requests. The gateway→backend hop is JSON
// over HTTP/1.1, matching the edge stack (chi v5); the trust model is that
// the freshly minted, audience-bound service token is the authentication, not the
// transport (D-03). The per-call deadline is bounded by the outbound
// exchange path (exchange.go, outboundDeadline), so the deadline policy lives in
// exactly one place; this struct only knows where each backend lives and how to
// shape one request.
//
// Phase 4 wires the two real domain backends — User Management (aud=user-svc) and
// Expense (aud=expense-svc) — each as its own *Backend.
type BackendClients struct {
	// User is the HTTP client for the User Management service (D-03).
	User *Backend
	// Expense is the HTTP client for the Expense service (D-02).
	Expense *Backend
}

// Backend is one downstream HTTP backend: its base URL plus the *http.Client used
// to reach it. A request path (e.g. "/v1/users") is joined onto baseURL by Do; the
// caller supplies the freshly minted service token and the request id, never the
// inbound user token (T-03-USERTOKENLEAK — see exchange.go).
type Backend struct {
	baseURL string
	hc      *http.Client
}

// Do builds and executes ONE request against the backend: it joins path onto the
// backend base URL, sets the standard `Authorization: Bearer <token>` header
// (carrying the minted service token), sets `X-Request-Id` when reqID is non-empty
// (for downstream
// audit correlation, D-14), and sets `Content-Type: application/json` only when a
// body is present. The supplied ctx carries the outbound deadline
// (outboundDeadline, bounded by the caller in exchange.go), so a hung backend
// fails fast rather than stalling the edge request.
//
// CRITICAL: only the caller-supplied token travels on the Authorization header.
// The inbound user's Authorization header is NEVER read or forwarded here — the
// user token does not exist on the gateway→backend wire (T-03-USERTOKENLEAK / D-04).
// The caller is responsible for closing the returned response body.
func (b *Backend) Do(ctx context.Context, method, path, token, reqID string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, b.baseURL+path, body)
	if err != nil {
		return nil, fmt.Errorf("gateway: build backend request %s %q: %w", method, path, err)
	}

	// The minted service token — and ONLY it — authenticates this hop.
	req.Header.Set(authorizationHeaderKey, bearerPrefix+token)
	if reqID != "" {
		req.Header.Set(requestIDHeaderKey, reqID)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := b.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gateway: call backend %s %q: %w", method, path, err)
	}
	return resp, nil
}

// authorizationHeaderKey is the canonical HTTP header the bearer service token
// travels under (the standard `Authorization` header). The receiving
// service's HTTP service-auth middleware reads it case-insensitively.
const authorizationHeaderKey = "Authorization"

// requestIDHeaderKey is the HTTP header the request id travels under so the edge
// log and the downstream audit row share one correlation id (D-14). It matches the
// receiving service's logging.RequestID middleware, which reads this header.
const requestIDHeaderKey = "X-Request-Id"

// NewBackendClients builds the per-backend HTTP clients from the configured base
// URLs (D-01). An empty URL for either backend is a configuration error and fails
// fast at boot, so a
// missing target never surfaces silently as a per-request 500. Each backend gets
// its own *http.Client with the transport-layer timeout backstop.
//
// The supplied URLs are normalised (a bare host:port — the current compose value,
// e.g. "user:9091" — is given an http:// scheme) so the gateway works against
// today's scheme-less APP_USER_SVC_ADDR / APP_EXPENSE_SVC_URL values; once Wave 6
// renames the config to carry a full "http://user:9091" the normalisation is a
// no-op.
func NewBackendClients(userURL, expenseURL string) (*BackendClients, error) {
	user, err := newBackend(userURL)
	if err != nil {
		return nil, fmt.Errorf("gateway: empty or invalid user-svc URL (set APP_USER_SVC_URL): %w", err)
	}
	expense, err := newBackend(expenseURL)
	if err != nil {
		return nil, fmt.Errorf("gateway: empty or invalid expense-svc URL (set APP_EXPENSE_SVC_URL): %w", err)
	}
	return &BackendClients{User: user, Expense: expense}, nil
}

// NewBackendClientsForURLs builds BackendClients pointing at the given base URLs
// using the default per-backend client, WITHOUT the fail-fast validation. It is the
// in-process test seam: the
// round-trip and e2e tests point these at httptest server URLs. Production code
// uses NewBackendClients.
func NewBackendClientsForURLs(userURL, expenseURL string) *BackendClients {
	return &BackendClients{
		User:    &Backend{baseURL: normalizeBaseURL(userURL), hc: newBackendHTTPClient()},
		Expense: &Backend{baseURL: normalizeBaseURL(expenseURL), hc: newBackendHTTPClient()},
	}
}

// newBackend validates and normalises one backend base URL into a *Backend. An
// empty (or scheme/host-less after normalisation) URL is an error so the caller
// fails fast at boot.
func newBackend(raw string) (*Backend, error) {
	base := normalizeBaseURL(raw)
	if base == "" {
		return nil, fmt.Errorf("empty URL")
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", raw, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("URL %q must include scheme and host", raw)
	}
	return &Backend{baseURL: base, hc: newBackendHTTPClient()}, nil
}

// normalizeBaseURL trims whitespace and a trailing slash, and prepends http:// to a
// scheme-less value (e.g. the current "user:9091" compose form) so url.Parse and
// the baseURL+path join behave. A value that already carries a scheme is returned
// unchanged save for trailing-slash trimming (so baseURL+"/v1/users" never
// double-slashes).
func normalizeBaseURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return strings.TrimRight(s, "/")
}

// newBackendHTTPClient builds the per-backend *http.Client with the transport-layer
// timeout backstop. The authoritative per-call deadline is the ctx bound applied in
// exchange.go (outboundDeadline); this client timeout is a looser safety net.
func newBackendHTTPClient() *http.Client {
	return &http.Client{Timeout: backendClientTimeout}
}

// Close releases any resources held by the backend clients. The HTTP transport is
// owned by the default client and needs no explicit teardown, so this is a no-op;
// the method is kept so callers can defer it uniformly.
func (c *BackendClients) Close() error {
	return nil
}
