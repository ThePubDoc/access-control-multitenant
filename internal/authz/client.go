// Package authz is the shared Policy Enforcement Point (PEP) library every
// downstream service uses to consult the central PDP (D-02, ABAC-03). It is
// deliberately thin: an HTTP client wrapper plus a single fail-closed
// CheckPermission call. The decision cache, RBAC/ABAC evaluation, and audit all
// live PDP-side; the PEP just asks and enforces a safe default.
//
// The cardinal property is fail-closed (D-18, threat T-02-FAILOPEN): any PDP
// error, timeout, non-200 status, or unparseable body maps to a DENY decision,
// and CheckPermission returns a Decision value (never an error), so a failure can
// never be mistaken for an allow at the call site.
//
// Transport: JSON over HTTP/1.1 (POST /v1/authz/check), matching the rest of the
// stack. The PEP->PDP hop stays UNAUTHENTICATED on
// the trusted internal network (D-03). Only the X-Request-Id correlation header is
// forwarded.
package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// defaultDeadline bounds every CheckPermission call (D-18). 750ms sits in the
// research-recommended ~500ms-1s band: long enough for a healthy PDP round-trip
// (cache GET or a fast DB eval), short enough that a hung PDP fails closed
// quickly instead of stalling the caller.
const defaultDeadline = 750 * time.Millisecond

// checkPath is the PDP endpoint the PEP POSTs to. It is the only route the PEP
// knows about; the PDP exposes the same path on its chi router.
const checkPath = "/v1/authz/check"

// requestIDHeader is the HTTP header the edge request id travels under
// (D-15/AUDIT-01). It matches the gateway (which stamps it), the logging.RequestID
// middleware (which reads/echoes it), and the PDP (which reads it for its audit
// row). It is a NON-secret value used purely to stitch the edge request -> the
// service action -> the PDP decision into one correlation id; it is NEVER used
// for identity (that comes only from the service claims).
const requestIDHeader = "X-Request-Id"

// Client is a fail-closed PEP over an HTTP connection to the PDP. The zero value
// is not usable; construct it with NewClient.
type Client struct {
	httpClient *http.Client
	baseURL    string
	deadline   time.Duration
}

// Option configures a Client (functional options).
type Option func(*Client)

// WithDeadline overrides the per-call deadline. A non-positive value is ignored
// so the safe default stands. The deadline bounds each request via context AND
// informs the underlying http.Client timeout, so a stalled connection cannot
// outlive the intended fail-closed window.
func WithDeadline(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.deadline = d
		}
	}
}

// NewClient builds a fail-closed PEP that talks to the PDP at target — an
// HTTP base URL (e.g. "http://pdp:9090"). target is the PDP base URL the callers
// (cmd/user, cmd/expense) supply.
//
// An empty target is a construction error (fail-fast at boot). Construction does
// NOT open a connection — a dead PDP surfaces only when CheckPermission is called,
// where it correctly maps to a bounded, fail-closed DENY rather than failing
// startup.
func NewClient(target string, opts ...Option) (*Client, error) {
	if target == "" {
		return nil, fmt.Errorf("authz: empty PDP target")
	}

	c := &Client{
		baseURL:  target,
		deadline: defaultDeadline,
	}
	for _, opt := range opts {
		opt(c)
	}

	// The http.Client timeout is a backstop slightly above the per-call deadline:
	// the per-call context.WithTimeout is the primary bound (it also cancels the
	// in-flight request body read), and this Timeout guards against any path the
	// context does not cover. Either way the call fails closed within ~1s.
	c.httpClient = &http.Client{Timeout: c.deadline + 250*time.Millisecond}

	return c, nil
}

// Close releases client resources. The HTTP client holds no long-lived
// connection that must be torn down (idle keep-alives are reaped automatically),
// so this is a no-op kept for API compatibility — callers still defer it, and a
// future client with real resources can hook in here without touching call sites.
func (c *Client) Close() error {
	return nil
}

// CheckPermission asks the PDP whether the subject may perform the action, and
// fails CLOSED (D-18). It bounds the call with the client deadline; ANY failure
// (transport error, timeout, non-200 status, body-decode error — anything) yields
// a DENY with reason ReasonPDPUnavailable. It returns a Decision value, NEVER an
// error, so a caller cannot accidentally treat a failure as an allow (threat
// T-02-FAILOPEN). Only a 200 carrying a well-formed CheckResponse becomes a real
// verdict; everything else is the fail-closed default.
func (c *Client) CheckPermission(ctx context.Context, req Request) Decision {
	ctx, cancel := context.WithTimeout(ctx, c.deadline)
	defer cancel()

	// Marshal the shared wire shape (single source of truth in wire.go). A marshal
	// error is treated as a fail-closed DENY like any other fault.
	body, err := json.Marshal(CheckRequest{
		TenantID:     req.TenantID,
		SubjectID:    req.SubjectID,
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		Action:       req.Action,
		Context:      req.Context,
	})
	if err != nil {
		return Decision{Allowed: false, Reason: ReasonPDPUnavailable}
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+checkPath, bytes.NewReader(body))
	if err != nil {
		return Decision{Allowed: false, Reason: ReasonPDPUnavailable}
	}
	httpReq.Header.Set("Content-Type", "application/json")

	// Forward the edge correlation id across the PEP -> PDP hop (D-15/AUDIT-01).
	// The domain service
	// handler's ctx already carries the edge request id because the logging.RequestID
	// HTTP middleware put it there from the inbound X-Request-Id header. We copy it
	// onto the OUTBOUND request so the PDP stamps the SAME id on its decision-audit
	// row, stitching the edge request -> service action -> PDP decision. Only a
	// non-empty id is forwarded; otherwise the PDP generates its own (unchanged).
	if reqID := logging.RequestIDFromContext(ctx); reqID != "" {
		httpReq.Header.Set(requestIDHeader, reqID)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		// Transport error, timeout, or context cancellation -> fail CLOSED.
		return Decision{Allowed: false, Reason: ReasonPDPUnavailable}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		// Any non-200 (a PDP fault 5xx, a 4xx, anything) -> fail CLOSED. A DENY is a
		// 200 with allowed:false, so a real verdict NEVER arrives as a non-200.
		return Decision{Allowed: false, Reason: ReasonPDPUnavailable}
	}

	var wire CheckResponse
	if decodeErr := json.NewDecoder(resp.Body).Decode(&wire); decodeErr != nil {
		// A 200 we cannot parse is indistinguishable from no answer -> fail CLOSED.
		return Decision{Allowed: false, Reason: ReasonPDPUnavailable}
	}

	return Decision{
		Allowed:       wire.Allowed,
		Reason:        wire.Reason,
		MatchedPolicy: wire.MatchedPolicy,
	}
}
