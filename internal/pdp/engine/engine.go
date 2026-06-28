// Package engine is the closed-world authorization decision combiner (D-06) —
// the heart of the PDP. It is deliberately pure: no DB, no Redis, no transport,
// just the combining algorithm over already-resolved inputs, so the first security
// invariant (default-deny, ABAC-02 / SC-1) is unit-testable in isolation.
//
// Combining algorithm (D-06): RBAC-gate -> ABAC deny-overrides -> default-deny.
//  1. If no role (incl. inherited) grants the permission => DENY immediately.
//     This is the closed-world default: an unconfigured resource type, a user
//     with no roles, anything not explicitly granted, all DENY.
//  2. If RBAC granted, evaluate the applicable ABAC policies. Any matching
//     effect=deny policy wins (deny-overrides) => DENY.
//  3. A matching effect=allow policy => ALLOW.
//  4. An effect=allow policy is APPLICABLE but none matched => DENY. The
//     allow-policies gate the permission, so a wrong-department or over-limit
//     expense approval is denied rather than falling through to the RBAC grant.
//  5. RBAC granted and NO policy constrains the permission => ALLOW (pure-RBAC
//     permissions, A3; consistent with D-06 "if RBAC allows … else ALLOW").
//
// CRITICAL: there is no code path that returns Allowed=true without an explicit
// grant (RBACGranted true). The engine never constructs an ALLOW out of an empty
// or unrecognized input.
//
// Wave scope (Plan 02-01): RBAC evaluation (the recursive CTE) lands in Plan
// 02-02 and ABAC condition evaluation in Plan 02-03. Until then the PDP server
// calls Decide with RBACGranted=false and no policies, so every decision is the
// closed-world DENY. RBACGranted and Policies are kept as inputs precisely so
// those later waves plug their resolved results in here without changing the
// combiner.
package engine

// Effect is an ABAC policy's allow/deny disposition (D-10). It mirrors the
// effect CHECK constraint on the policies table.
type Effect string

const (
	// EffectAllow is a permitting policy.
	EffectAllow Effect = "allow"
	// EffectDeny is a denying policy; under deny-overrides it wins over any allow.
	EffectDeny Effect = "deny"
)

// Reason tags are short, non-secret explanations carried in the decision and the
// audit row (D-19). They never echo an attribute value.
const (
	// ReasonNoRoleGrant is the closed-world default: no role grants the permission.
	ReasonNoRoleGrant = "no_role_grants_permission"
	// ReasonRBACGrant means RBAC granted and NO ABAC policy constrains the action
	// at all (a pure-RBAC permission, A3) => ALLOW.
	ReasonRBACGrant = "rbac_grant"
	// ReasonNoMatchingAllowPolicy means RBAC granted and an allow-policy IS
	// applicable to this (resource_type, action) but none of the applicable
	// allow-policies matched the attributes => DENY. The allow-policies gate the
	// permission: failing all of them (e.g. an over-limit or wrong-department
	// expense approval) is a denial, not a fall-through to the RBAC grant. This is
	// the closed-world reading of D-06 for a constrained permission.
	ReasonNoMatchingAllowPolicy = "no_matching_allow_policy"
	// ReasonPolicyDenyPrefix is prepended to the deciding policy id on an ABAC deny.
	ReasonPolicyDenyPrefix = "policy_deny:"
	// ReasonPolicyAllowPrefix is prepended to the deciding policy id on an ABAC allow.
	ReasonPolicyAllowPrefix = "policy_allow:"
)

// Policy is one APPLICABLE ABAC policy as seen by the combiner: its id, effect,
// and whether its (already-evaluated) AND'd conditions matched. The slice passed
// to Decide contains every applicable policy for the (resource_type, action) —
// matched or not — so the combiner can distinguish a pure-RBAC permission (no
// allow-policy applicable) from a constrained one whose allow-policies all failed
// (DENY). The condition evaluation itself (operator/value_type coercion,
// subject-attr resolution) is the ABAC evaluator's job (Plan 02-03); Matched is
// supplied by it so the combiner stays free of evaluation concerns.
type Policy struct {
	// ID is the policy id, surfaced in the reason/matched_policy of the decision.
	ID string
	// Effect is allow or deny.
	Effect Effect
	// Matched is true iff every condition of this policy evaluated true (AND).
	Matched bool
}

// Input is the fully-resolved decision input. Later waves populate RBACGranted
// (from the recursive-CTE effective-permission check) and Policies (from the
// ABAC evaluator); this wave the PDP server passes the zero closed-world input.
type Input struct {
	// RBACGranted is true iff the subject's effective permissions (own + inherited
	// roles) include the resource_type:action permission or a matching wildcard.
	RBACGranted bool
	// Policies are ALL applicable ABAC policies for (resource_type, action), each
	// already marked Matched by the evaluator, ordered highest priority first.
	// Including unmatched policies lets the combiner gate on allow-policies: if an
	// allow-policy is applicable but none matched, the decision is DENY.
	Policies []Policy
}

// Decision is the structured verdict (D-05). Reason and MatchedPolicy are
// non-secret tags/ids.
type Decision struct {
	// Allowed is the verdict.
	Allowed bool
	// Reason is a short non-secret tag explaining the verdict.
	Reason string
	// MatchedPolicy is the deciding ABAC policy id, or "" when none applied.
	MatchedPolicy string
}

// Decide runs the closed-world combiner over the resolved input. It is the only
// constructor of an ALLOW decision, and it constructs one solely on an explicit
// grant: RBACGranted plus deny-overrides over the applicable policies.
func Decide(in Input) Decision {
	// 1. RBAC gate: closed-world default-deny. No grant => DENY, no matter what
	//    (an unconfigured resource type lands here because RBACGranted is false).
	if !in.RBACGranted {
		return deny(ReasonNoRoleGrant, "")
	}

	// 2. Deny-overrides: a matching deny policy wins immediately. While scanning,
	//    note whether any allow-policy is APPLICABLE (present for this
	//    resource_type/action, matched or not) and capture the first matched allow.
	//    in.Policies carries every applicable policy with its Matched flag — not
	//    only the matched ones — so the combiner can tell "no allow-policy exists"
	//    (pure-RBAC permission) apart from "an allow-policy exists but none
	//    matched" (a constrained permission whose conditions failed).
	var (
		sawAllow       bool
		allowPolicyID  string
		hasAllowPolicy bool
	)
	for _, pol := range in.Policies {
		if pol.Effect == EffectAllow {
			hasAllowPolicy = true
		}
		if !pol.Matched {
			continue
		}
		if pol.Effect == EffectDeny {
			return deny(ReasonPolicyDenyPrefix+pol.ID, pol.ID)
		}
		if !sawAllow {
			sawAllow = true
			allowPolicyID = pol.ID
		}
	}

	// 3. A matching allow policy permits.
	if sawAllow {
		return allow(ReasonPolicyAllowPrefix+allowPolicyID, allowPolicyID)
	}

	// 4. An allow-policy is applicable but none matched => DENY. The allow-policies
	//    gate the permission; failing all of them (over-limit / wrong-department)
	//    is a denial, not a fall-through to the RBAC grant.
	if hasAllowPolicy {
		return deny(ReasonNoMatchingAllowPolicy, "")
	}

	// 5. RBAC granted and NO policy constrains this permission => ALLOW (A3).
	return allow(ReasonRBACGrant, "")
}

// deny builds a denying decision.
func deny(reason, matchedPolicy string) Decision {
	return Decision{Allowed: false, Reason: reason, MatchedPolicy: matchedPolicy}
}

// allow builds a permitting decision.
func allow(reason, matchedPolicy string) Decision {
	return Decision{Allowed: true, Reason: reason, MatchedPolicy: matchedPolicy}
}
