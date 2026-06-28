// Package pdp is the PDP decision orchestrator: it composes the tenant-scoped
// Store (RBAC + ABAC reads), the abac evaluator, and the closed-world engine
// combiner into a single authorization decision. It owns no transport and
// no audit concern — cmd/pdp wraps a Decider with the HTTP surface and the
// per-decision audit row (D-19) — so the full decision pipeline is testable
// against a real Postgres without standing up an HTTP server.
//
// Decision flow (D-06, closed-world):
//
//  1. Resolve the subject's effective permissions (own + inherited roles via the
//     recursive CTE) and gate on resource_type:action (+ wildcard). A read error
//     fails CLOSED (DENY, non-secret reason); a non-grant DENYs immediately
//     (the RBAC gate is the first invariant — an unconfigured resource lands
//     here).
//  2. RBAC granted: load the applicable ABAC policies + their conditions, resolve
//     the subject attributes SERVER-SIDE (D-07), and strip subject.*/user.* from
//     the caller context (the trust-boundary filter). Evaluate each policy.
//  3. Combine with deny-overrides in engine.Decide: a matched deny wins; else a
//     matched allow permits; else the pure-RBAC ALLOW stands (A3).
//
// reason and matched_policy are non-secret tags/ids only — never an attribute
// value (D-19 no-leak).
package pdp

import (
	"context"

	"github.com/thepubdoc/access-control-multitenant/internal/pdp/abac"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/engine"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/rbac"
)

// ReasonStoreError is the non-secret DENY reason used when a tenant-scoped read
// (RBAC permissions, ABAC policies, or subject attributes) fails: the decision
// fails CLOSED. A DB error must never surface as ALLOW, and the reason carries no
// DB detail (threat T-02-DBERR-ALLOW).
const ReasonStoreError = "rbac_resolution_failed"

// Reader is the tenant-scoped read surface the Decider depends on (DIP): the
// concrete *store.Store satisfies it, and a test can substitute a fake to drive
// store-error / fail-closed paths without a database. Every method is expected to
// run its reads inside RunInTenantTx (RLS-scoped).
type Reader interface {
	// EffectivePermissions returns the subject's effective permission names
	// ("resource_type:action"), own + inherited roles. Empty (not error) when none.
	EffectivePermissions(ctx context.Context, tenantID, subjectID string) ([]string, error)
	// ApplicablePolicies returns the ABAC policies for (resourceType, action) with
	// their AND'd conditions, ordered priority DESC. Empty (not error) when none.
	ApplicablePolicies(ctx context.Context, tenantID, resourceType, action string) ([]abac.Policy, error)
	// UserAttributes returns the server-resolved subject attributes keyed
	// "subject.<key>" (D-07). Empty (not error) when none.
	UserAttributes(ctx context.Context, tenantID, subjectID string) (map[string]string, error)
}

// Request is the resolved input to one decision (carries the CheckPermission
// request fields, decoupled from the wire type). Context holds the
// caller-supplied attributes; subject.*/user.* keys in it are stripped before
// evaluation (D-07).
type Request struct {
	// TenantID and SubjectID scope the decision; both are UUID strings.
	TenantID  string
	SubjectID string
	// ResourceType and Action select the permission and applicable policies.
	ResourceType string
	Action       string
	// ResourceID is the object acted upon (carried into the audit row only).
	ResourceID string
	// Context is the caller-supplied resource.*/env.* attribute map. subject.* and
	// user.* keys here are IGNORED (the trust boundary).
	Context map[string]string
}

// Decider orchestrates one closed-world decision over the tenant-scoped Reader.
// It is safe to share across goroutines (it holds no per-request state).
type Decider struct {
	reader Reader
}

// NewDecider builds a Decider over the given Reader (the PDP's *store.Store).
func NewDecider(reader Reader) *Decider {
	return &Decider{reader: reader}
}

// Decide resolves one authorization decision. It never returns an error: a read
// failure is converted to a fail-closed DENY (ReasonStoreError) so the caller
// always receives a verdict and the audit row always records one. Callers that
// need to log the underlying read error should do so inside the Reader.
func (d *Decider) Decide(ctx context.Context, req Request) engine.Decision {
	// 1. RBAC gate. A read error fails CLOSED.
	perms, err := d.reader.EffectivePermissions(ctx, req.TenantID, req.SubjectID)
	if err != nil {
		return engine.Decision{Allowed: false, Reason: ReasonStoreError}
	}
	rbacGranted := rbac.HasPermission(perms, req.ResourceType, req.Action)
	if !rbacGranted {
		// Closed-world default-deny: no grant => DENY, no ABAC reads needed.
		return engine.Decide(engine.Input{RBACGranted: false})
	}

	// 2. ABAC: load applicable policies + server-resolved subject attributes.
	//    Either read failing fails CLOSED (a granted RBAC permission must not slip
	//    through to a bare ALLOW when the constraining policy could not be read).
	policies, err := d.reader.ApplicablePolicies(ctx, req.TenantID, req.ResourceType, req.Action)
	if err != nil {
		return engine.Decision{Allowed: false, Reason: ReasonStoreError}
	}
	subjectAttrs, err := d.reader.UserAttributes(ctx, req.TenantID, req.SubjectID)
	if err != nil {
		return engine.Decision{Allowed: false, Reason: ReasonStoreError}
	}

	// D-07 enforcement point: drop caller-supplied subject.*/user.* keys; only
	// resource.*/env.* survive. Subject facts come exclusively from subjectAttrs.
	resourceEnvAttrs := abac.SplitCallerContext(req.Context)

	// Evaluate EVERY applicable policy (matched or not). The combiner needs the
	// unmatched ones to gate on allow-policies: a constrained permission whose
	// allow-policies all failed (over-limit / wrong-department) is DENIED.
	matches := abac.MatchAll(policies, subjectAttrs, resourceEnvAttrs)

	// 3. Combine with deny-overrides. The engine is the only constructor of an
	//    ALLOW; it receives all applicable policies with their Matched flags.
	return engine.Decide(engine.Input{
		RBACGranted: true,
		Policies:    toEnginePolicies(matches),
	})
}

// toEnginePolicies adapts the abac match results into the engine.Policy slice the
// combiner consumes, one-to-one and order-preserving. Passing every applicable
// policy (not only matches) lets the combiner tell a pure-RBAC permission (empty
// slice => rbac_grant ALLOW) apart from a constrained one whose allow-policies
// all failed (DENY).
func toEnginePolicies(matches []abac.MatchResult) []engine.Policy {
	policies := make([]engine.Policy, 0, len(matches))
	for _, m := range matches {
		policies = append(policies, engine.Policy{
			ID:      m.ID,
			Effect:  engine.Effect(m.Effect),
			Matched: m.Matched,
		})
	}
	return policies
}
