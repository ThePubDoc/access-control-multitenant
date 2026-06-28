package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"

	"github.com/thepubdoc/access-control-multitenant/internal/authz"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/cache"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/engine"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/store"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/apierr"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// maxCheckBodyBytes caps the decoded /v1/authz/check body (1 MiB). The PEP only
// ever sends a tiny well-formed body, but the cap defends the PDP against a
// hostile or buggy internal caller sending an unbounded payload (the internal
// network is trusted for identity, D-03, not for resource exhaustion).
const maxCheckBodyBytes = 1 << 20

// pdpServer answers authorization checks over HTTP (D-01). It owns the app_user
// pool, the decision orchestrator (Decider, which composes the tenant-scoped
// Store + abac evaluator + engine combiner), the synchronous audit writer (D-19),
// and the versioned Redis decision cache (Plan 02-04, D-13/D-15). handleCheck
// consults the cache FIRST: a hit returns the cached decision without
// re-evaluating and without a second audit row (audit covers the evaluating path
// only — accepted discretion D-19/T-02-AUDITVOL to keep volume sane); a miss runs
// the full closed-world pipeline, audits the decision, then caches it. The HTTP
// layer stays a thin adapter — the transport never touches one step of this
// pipeline.
type pdpServer struct {
	pool    *pgxpool.Pool
	decider *pdp.Decider
	cache   *cache.Cache
	audit   *audit.Writer
	log     zerolog.Logger
}

// newPDPServer builds the authorization decision service, wiring the versioned
// decision cache over the shared Redis client. The HTTP surface (handleCheck)
// is the only transport-facing piece.
func newPDPServer(pool *pgxpool.Pool, rdb *goredis.Client, auditWriter *audit.Writer, log zerolog.Logger) *pdpServer {
	return &pdpServer{
		pool:    pool,
		decider: pdp.NewDecider(store.New(pool)),
		cache:   cache.New(rdb),
		audit:   auditWriter,
		log:     log.With().Str("component", "pdp").Logger(),
	}
}

// handleCheck resolves one closed-world authorization decision (D-05/D-06) over
// HTTP. It is the JSON-over-HTTP CheckPermission entry point; the decision
// pipeline below is independent of the transport.
//
// Status-code contract: a DENY is a 200 with
// allowed:false — NOT a 4xx. Only a genuine PDP fault (a malformed request body)
// is a 4xx; an unexpected panic collapses to a 500 via the recovery middleware.
// The PEP maps any non-200 / decode error / timeout to its own fail-closed DENY,
// so the PDP must respond 200 for every real verdict and reserve 4xx/5xx strictly
// for faults — otherwise a legitimate DENY would be misread as PDP-unavailable.
//
// Fail-closed (threat T-02-DBERR-ALLOW): if any tenant-scoped read fails, the
// Decider returns DENY with the non-secret reason ReasonStoreError — a DB error
// is never surfaced as ALLOW, and the reason carries no DB detail.
func (s *pdpServer) handleCheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	req, err := decodeCheckRequest(r)
	if err != nil {
		// A malformed body is the ONLY caller-fault path: 400 via the shared
		// envelope (no internal detail leaked). The PEP never sends a malformed
		// body; this guards against a buggy/hostile internal caller.
		apierr.Write(w, r, err)
		return
	}

	cacheKey := cacheKeyFor(req)

	// 1. Cache GET (versioned, tenant-scoped). A hit short-circuits: return the
	//    cached decision WITHOUT re-evaluating and WITHOUT a new audit row. A Redis
	//    error degrades to a miss inside Cache.Read (never a wrong verdict).
	if cached, ok := s.cache.Read(ctx, cacheKey); ok {
		writeDecision(w, cached)
		return
	}

	// 2. Miss: evaluate the full closed-world pipeline and audit the decision.
	decision := s.decide(ctx, req)
	s.auditDecision(ctx, req, decision)

	// 3. Cache SET (both ALLOW and DENY, ~30s TTL). A write error is logged and
	//    swallowed — the decision is already computed and must not be flipped or
	//    blocked by a cache hiccup (threat T-02-CACHEERR-ALLOW).
	if writeErr := s.cache.Write(ctx, cacheKey, decision); writeErr != nil {
		s.log.Error().
			Err(writeErr).
			Str("tenant_id", req.TenantID).
			Str("subject_id", req.SubjectID).
			Msg("pdp: decision cache write failed (decision still returned)")
	}

	writeDecision(w, decision)
}

// decodeCheckRequest reads and validates the JSON body into the shared wire shape
// (authz.CheckRequest). It caps the body at 1 MiB and rejects unknown fields so a
// smuggled field is a 400, not a silently-ignored payload (matching the edge's
// DisallowUnknownFields posture). Any decode failure maps to a non-secret 400 via
// apierr.Invalid — the parser detail is never echoed (T-04-STATUSLEAK).
func decodeCheckRequest(r *http.Request) (authz.CheckRequest, error) {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxCheckBodyBytes))
	dec.DisallowUnknownFields()

	var req authz.CheckRequest
	if err := dec.Decode(&req); err != nil {
		return authz.CheckRequest{}, apierr.Invalid("invalid request body")
	}
	// Reject a trailing second JSON value: the body must be exactly one object.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return authz.CheckRequest{}, apierr.Invalid("invalid request body")
	}
	return req, nil
}

// writeDecision encodes the verdict as a 200 with the shared CheckResponse shape
// for BOTH allow and deny. An encode error after the status line is written can
// only be logged; the header is already committed.
func writeDecision(w http.ResponseWriter, decision engine.Decision) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(authz.CheckResponse{
		Allowed:       decision.Allowed,
		Reason:        decision.Reason,
		MatchedPolicy: decision.MatchedPolicy,
	})
}

// cacheKeyFor maps the decoded request to the cache key parameters. tenant_id is
// carried into the first key segment by the builder inside the cache.
func cacheKeyFor(req authz.CheckRequest) cache.Key {
	return cache.Key{
		TenantID:     req.TenantID,
		SubjectID:    req.SubjectID,
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		Action:       req.Action,
	}
}

// decide adapts the decoded request into the orchestrator's Request and delegates
// to the Decider. It is split from the HTTP plumbing so the audit write always
// sees the final decision (including a fail-closed DENY), and it logs the
// fail-closed case server-side (the caller-visible reason carries no detail).
func (s *pdpServer) decide(ctx context.Context, req authz.CheckRequest) engine.Decision {
	decision := s.decider.Decide(ctx, pdp.Request{
		TenantID:     req.TenantID,
		SubjectID:    req.SubjectID,
		ResourceType: req.ResourceType,
		Action:       req.Action,
		ResourceID:   req.ResourceID,
		Context:      req.Context,
	})

	if decision.Reason == pdp.ReasonStoreError {
		// Fail CLOSED: a tenant-scoped read failed and the Decider denied. Surface
		// the event server-side for operability; the caller-visible reason already
		// carries no DB detail (T-02-DBERR-ALLOW).
		s.log.Error().
			Str("tenant_id", req.TenantID).
			Str("subject_id", req.SubjectID).
			Msg("pdp: tenant-scoped read failed; denying (fail-closed)")
	}

	return decision
}

// auditDecision writes one append-only audit row per decision (D-19, AUDIT-01).
// A failed audit write must not change the decision the caller receives, but it
// is logged: dropping an audit row silently is the anti-pattern. The reason
// carries only a non-secret tag — never an attribute value.
//
// The request_id now comes from the inbound X-Request-Id HTTP header, read off
// the context where the logging.RequestID middleware placed it (read off the HTTP
// header). This keeps the edge request -> service action -> PDP
// decision correlation intact across the transport (D-15/AUDIT-01).
func (s *pdpServer) auditDecision(ctx context.Context, req authz.CheckRequest, decision engine.Decision) {
	verdict := "DENY"
	if decision.Allowed {
		verdict = "ALLOW"
	}

	event := audit.AuditEvent{
		TenantID:     req.TenantID,
		ActorID:      optionalString(req.SubjectID),
		Action:       req.ResourceType + ":" + req.Action,
		ResourceType: optionalString(req.ResourceType),
		ResourceID:   optionalString(req.ResourceID),
		Verdict:      verdict,
		Reason:       optionalString(decision.Reason),
		RequestID:    logging.RequestIDFromContext(ctx),
	}

	if err := s.audit.Write(ctx, event); err != nil {
		s.log.Error().
			Err(err).
			Str("tenant_id", req.TenantID).
			Str("subject_id", req.SubjectID).
			Msg("pdp: audit write failed")
	}
}

// optionalString maps an empty string to nil (SQL NULL) and a value to a pointer.
func optionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
