package engine_test

import (
	"testing"

	"github.com/thepubdoc/access-control-multitenant/internal/pdp/engine"
)

// TestDefaultDeny is the first security invariant (ABAC-02 / SC-1, threat
// T-02-DEFAULTALLOW): the closed-world combiner returns DENY for any input that
// is not an explicit grant. This wave the RBAC gate is the only path, so a user
// with no role grant — including for a resource type that has never been
// configured — must DENY with reason "no_role_grants_permission".
//
// The table also includes a configured-grant path (rbacGranted=true, no
// constraining ABAC policy => ALLOW per D-06) so the test cannot be satisfied by
// a trivial "deny everything" stub: a stub that always denies would fail the
// ALLOW row, and a stub that always allows would fail every DENY row.
func TestDefaultDeny(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		rbacGranted bool
		policies    []engine.Policy
		wantAllowed bool
		wantReason  string
	}{
		{
			name:        "no role grant, unconfigured resource => DENY",
			rbacGranted: false,
			policies:    nil,
			wantAllowed: false,
			wantReason:  engine.ReasonNoRoleGrant,
		},
		{
			name:        "no role grant even with an allow policy present => DENY (RBAC gate first)",
			rbacGranted: false,
			policies:    []engine.Policy{{ID: "p1", Effect: engine.EffectAllow}},
			wantAllowed: false,
			wantReason:  engine.ReasonNoRoleGrant,
		},
		{
			name:        "rbac granted, no constraining policy => ALLOW",
			rbacGranted: true,
			policies:    nil,
			wantAllowed: true,
			wantReason:  engine.ReasonRBACGrant,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := engine.Decide(engine.Input{
				RBACGranted: tt.rbacGranted,
				Policies:    tt.policies,
			})

			if got.Allowed != tt.wantAllowed {
				t.Fatalf("Decide().Allowed = %v, want %v (reason=%q)", got.Allowed, tt.wantAllowed, got.Reason)
			}
			if got.Reason != tt.wantReason {
				t.Fatalf("Decide().Reason = %q, want %q", got.Reason, tt.wantReason)
			}
		})
	}
}

// TestRBACGrant locks the A3 decision (Plan 02-02): RBAC grants the permission
// AND no applicable ABAC policy constrains it (none exist this wave) => ALLOW
// with reason "rbac_grant". This is the explicit positive of the closed-world
// gate — the only path 02-02 adds that yields ALLOW — and pins the reason string
// that the PDP server and the audit row carry, and that Plan 02-03's
// deny-overrides loop layers on top of. MatchedPolicy is empty: no policy
// decided this grant.
func TestRBACGrant(t *testing.T) {
	t.Parallel()

	got := engine.Decide(engine.Input{
		RBACGranted: true,
		Policies:    nil,
	})

	if !got.Allowed {
		t.Fatalf("Decide(rbacGranted=true, no policies).Allowed = false, want true (reason=%q)", got.Reason)
	}
	if got.Reason != engine.ReasonRBACGrant {
		t.Fatalf("Decide().Reason = %q, want %q", got.Reason, engine.ReasonRBACGrant)
	}
	if got.MatchedPolicy != "" {
		t.Fatalf("Decide().MatchedPolicy = %q, want empty (no policy decided the grant)", got.MatchedPolicy)
	}
}

// TestDenyOverrides exercises the ABAC combiner loop Plan 02-03 feeds (matched
// policies from the evaluator) on top of the RBAC gate. It is the engine-level
// proof of the SC-4 shapes the integration test drives end-to-end: a matched
// deny refuses a role-allowed action (deny-overrides, the over-limit case), a
// matched allow permits, and policies that did not match fall through to the
// pure-RBAC ALLOW. matched_policy carries the deciding policy id; reason is the
// tag+id only — never an attribute value (D-19).
func TestDenyOverrides(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		rbacGranted       bool
		policies          []engine.Policy
		wantAllowed       bool
		wantReason        string
		wantMatchedPolicy string
	}{
		{
			name:        "matched allow policy => ALLOW policy_allow:<id>",
			rbacGranted: true,
			policies: []engine.Policy{
				{ID: "pol-allow", Effect: engine.EffectAllow, Matched: true},
			},
			wantAllowed:       true,
			wantReason:        engine.ReasonPolicyAllowPrefix + "pol-allow",
			wantMatchedPolicy: "pol-allow",
		},
		{
			name:        "matched deny wins over a matched allow (over-limit shape) => DENY",
			rbacGranted: true,
			policies: []engine.Policy{
				{ID: "pol-allow", Effect: engine.EffectAllow, Matched: true},
				{ID: "pol-deny", Effect: engine.EffectDeny, Matched: true},
			},
			wantAllowed:       false,
			wantReason:        engine.ReasonPolicyDenyPrefix + "pol-deny",
			wantMatchedPolicy: "pol-deny",
		},
		{
			name:        "applicable allow policy NOT matched (dept-mismatch/over-limit shape) => DENY",
			rbacGranted: true,
			policies: []engine.Policy{
				{ID: "pol-allow", Effect: engine.EffectAllow, Matched: false},
			},
			wantAllowed:       false,
			wantReason:        engine.ReasonNoMatchingAllowPolicy,
			wantMatchedPolicy: "",
		},
		{
			name:              "no applicable policy at all (pure-RBAC permission) => rbac_grant ALLOW",
			rbacGranted:       true,
			policies:          nil,
			wantAllowed:       true,
			wantReason:        engine.ReasonRBACGrant,
			wantMatchedPolicy: "",
		},
		{
			name:        "applicable deny policy NOT matched, no allow policy => rbac_grant ALLOW",
			rbacGranted: true,
			policies: []engine.Policy{
				{ID: "pol-deny", Effect: engine.EffectDeny, Matched: false},
			},
			wantAllowed:       true,
			wantReason:        engine.ReasonRBACGrant,
			wantMatchedPolicy: "",
		},
		{
			name:        "no rbac grant => DENY regardless of a matched allow policy",
			rbacGranted: false,
			policies: []engine.Policy{
				{ID: "pol-allow", Effect: engine.EffectAllow, Matched: true},
			},
			wantAllowed:       false,
			wantReason:        engine.ReasonNoRoleGrant,
			wantMatchedPolicy: "",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := engine.Decide(engine.Input{RBACGranted: tt.rbacGranted, Policies: tt.policies})

			if got.Allowed != tt.wantAllowed {
				t.Fatalf("Decide().Allowed = %v, want %v (reason=%q)", got.Allowed, tt.wantAllowed, got.Reason)
			}
			if got.Reason != tt.wantReason {
				t.Fatalf("Decide().Reason = %q, want %q", got.Reason, tt.wantReason)
			}
			if got.MatchedPolicy != tt.wantMatchedPolicy {
				t.Fatalf("Decide().MatchedPolicy = %q, want %q", got.MatchedPolicy, tt.wantMatchedPolicy)
			}
		})
	}
}
