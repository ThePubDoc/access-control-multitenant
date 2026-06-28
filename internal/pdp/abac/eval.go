// Package abac is the fine-grained half of the PDP decision (ABAC-01, D-10/D-12):
// it evaluates a policy's typed condition rows against a set of attributes and
// reports which policies matched, so the engine combiner can apply deny-overrides
// (D-06) on top of the RBAC gate.
//
// The evaluator is deliberately pure: it takes already-resolved attribute maps
// and returns match results. It owns no DB or Redis concern — the store
// resolves subject attributes server-side and the transport layer supplies the
// caller context, so the operator/value_type coercion matrix and the @-RHS resolver
// are unit-testable in isolation.
//
// # Trust boundary (D-07) — the most security-critical rule in the phase
//
// SUBJECT attributes (keys under "subject." or "user.") come ONLY from the
// server-resolved subjectAttrs map (user_attributes, read under RLS). RESOURCE
// and ENV attributes (keys under "resource." or "env.") come from the caller's
// context map. SplitCallerContext is the single enforcement point: it drops every
// subject.*/user.* key the caller supplied BEFORE evaluation, so a calling
// service can never spoof a subject fact such as approval_limit. resolveLHS and
// resolveValue then route by namespace, never reading subject facts from the
// caller map.
//
// # @-RHS convention (A2, LOCKED)
//
// A condition's Value is normally a literal compared per ValueType. When Value
// begins with '@', the remainder is a live attribute reference resolved at eval
// time from the same namespaced maps (e.g. Value "@resource.department" resolves
// the caller's resource.department; "@subject.approval_limit" resolves the
// server's subject.approval_limit). This lets a typed-row condition compare two
// attributes (the PDF expense rule) without leaving D-10's schema. A missing
// reference, like a missing LHS, makes the condition FALSE — never a pass.
//
// # Fail-closed coercion (D-12)
//
// ValueType drives parsing of BOTH sides. A coercion/parse error, an
// operator/value_type combination that is not defined, or a missing attribute all
// make the condition evaluate FALSE. For an effect=allow policy that means "no
// allow" (closed-world safe); a coercion error is NEVER treated as a match.
package abac

import (
	"strconv"
	"strings"
)

// Effect mirrors the engine's allow/deny disposition and the policies.effect
// CHECK constraint (D-10). It is duplicated here (rather than imported from the
// engine) so the abac package stays a leaf with no dependency on the combiner.
type Effect string

const (
	// EffectAllow is a permitting policy.
	EffectAllow Effect = "allow"
	// EffectDeny is a denying policy; under deny-overrides it wins over any allow.
	EffectDeny Effect = "deny"
)

// Operators (D-12 fixed enum). No CEL / expression language.
const (
	OpEq       = "eq"
	OpNeq      = "neq"
	OpLt       = "lt"
	OpLte      = "lte"
	OpGt       = "gt"
	OpGte      = "gte"
	OpIn       = "in"
	OpContains = "contains"
)

// Value types (D-12). value_type drives coercion of both the stored value and
// the live attribute.
const (
	TypeString = "string"
	TypeNumber = "number"
	TypeBool   = "bool"
)

// Attribute namespaces. The prefix of a key (LHS attribute_key or an @-RHS
// reference) decides which map it resolves from — and, for subject.*/user.*,
// that it resolves ONLY server-side (D-07).
const (
	nsSubject = "subject."
	nsUser    = "user."
	// inSetSeparator splits the RHS of an `in` membership test and the elements of
	// a `contains` set membership test.
	inSetSeparator = ","
	// dynamicRefPrefix marks an @-RHS live attribute reference (A2).
	dynamicRefPrefix = "@"
)

// Condition is one typed condition row (policy_conditions, D-10). AttributeKey is
// the namespaced LHS (e.g. "subject.department", "resource.amount"); Value is the
// literal RHS or an "@attr" reference (A2); ValueType drives coercion.
type Condition struct {
	// AttributeKey is the namespaced left-hand attribute to resolve.
	AttributeKey string
	// Operator is one of the D-12 enum values.
	Operator string
	// Value is the literal RHS, or an "@"-prefixed live attribute reference.
	Value string
	// ValueType is string|number|bool and drives parsing of both sides.
	ValueType string
}

// Policy is one applicable ABAC policy with its AND'd conditions. A policy
// matches iff EVERY condition evaluates true.
type Policy struct {
	// ID is the policy id, surfaced in the decision reason/matched_policy.
	ID string
	// Effect is allow or deny.
	Effect Effect
	// Conditions are AND'd; an empty slice matches vacuously (the head alone
	// constrains nothing). The seed expense policy carries two conditions.
	Conditions []Condition
}

// SplitCallerContext is the D-07 enforcement point. It returns a NEW map holding
// only the caller-owned resource.*/env.* attributes, DROPPING every subject.* and
// user.* key the caller supplied. Subject facts must come exclusively from the
// server-resolved attribute map; this filter guarantees a spoofed
// context["subject.approval_limit"] can never reach the evaluator.
//
// The input map is never mutated (the caller's request stays intact); callers
// pass the returned map as resourceEnvAttrs to Evaluate.
func SplitCallerContext(callerContext map[string]string) map[string]string {
	resourceEnv := make(map[string]string, len(callerContext))
	for key, val := range callerContext {
		if strings.HasPrefix(key, nsSubject) || strings.HasPrefix(key, nsUser) {
			// Trust boundary: a caller can never set subject facts. Drop silently.
			continue
		}
		resourceEnv[key] = val
	}
	return resourceEnv
}

// MatchResult is the per-policy outcome of MatchAll: the policy id, its effect,
// and whether its AND'd conditions matched the attributes. The engine combiner
// consumes this — including UNMATCHED policies — so it can gate on allow-policies
// (an applicable allow-policy that did not match means DENY, not a fall-through
// to the RBAC grant).
type MatchResult struct {
	// ID is the policy id, surfaced in the decision when this policy decides it.
	ID string
	// Effect is allow or deny.
	Effect Effect
	// Matched is true iff every condition of the policy evaluated true (AND).
	Matched bool
}

// MatchAll evaluates EVERY applicable policy against the two attribute maps and
// returns one MatchResult per policy, preserving the input order (the store
// returns policies priority DESC). It is the function the Decider feeds into the
// engine combiner: the combiner needs every applicable policy with its Matched
// flag to distinguish a pure-RBAC permission from a constrained one whose
// allow-policies all failed.
//
// subjectAttrs holds the server-resolved subject facts keyed "subject.<key>";
// resourceEnvAttrs holds the caller's resource.*/env.* attributes (already passed
// through SplitCallerContext).
func MatchAll(policies []Policy, subjectAttrs, resourceEnvAttrs map[string]string) []MatchResult {
	results := make([]MatchResult, 0, len(policies))
	for i := range policies {
		pol := &policies[i]
		results = append(results, MatchResult{
			ID:      pol.ID,
			Effect:  pol.Effect,
			Matched: policyMatches(pol, subjectAttrs, resourceEnvAttrs),
		})
	}
	return results
}

// Evaluate runs every policy against the two attribute maps and returns the first
// matched deny policy and the first matched allow policy (either may be nil).
// Policies are evaluated in the order given (priority DESC), so "first matched"
// honors priority. It is a convenience over MatchAll used by the evaluator unit
// tests; the Decider uses MatchAll so the combiner sees unmatched policies too.
//
// subjectAttrs holds the server-resolved subject facts keyed "subject.<key>";
// resourceEnvAttrs holds the caller's resource.*/env.* attributes (already passed
// through SplitCallerContext). The returned pointers alias elements of policies.
func Evaluate(policies []Policy, subjectAttrs, resourceEnvAttrs map[string]string) (matchedDeny, matchedAllow *Policy) {
	for i := range policies {
		pol := &policies[i]
		if !policyMatches(pol, subjectAttrs, resourceEnvAttrs) {
			continue
		}
		if pol.Effect == EffectDeny {
			// Deny-overrides: a single matched deny is decisive. Return immediately;
			// there is no need to keep scanning for an allow.
			return pol, nil
		}
		if matchedAllow == nil {
			matchedAllow = pol
		}
	}
	return nil, matchedAllow
}

// policyMatches reports whether ALL of a policy's conditions evaluate true (AND).
// A policy with no conditions matches vacuously.
func policyMatches(pol *Policy, subjectAttrs, resourceEnvAttrs map[string]string) bool {
	for _, cond := range pol.Conditions {
		if !conditionMatches(cond, subjectAttrs, resourceEnvAttrs) {
			return false
		}
	}
	return true
}

// conditionMatches resolves both sides of one condition and applies the operator
// under the value_type. A missing LHS, a missing @-RHS reference, or any
// coercion error yields FALSE (fail-closed, never a pass).
func conditionMatches(cond Condition, subjectAttrs, resourceEnvAttrs map[string]string) bool {
	lhs, ok := resolveLHS(cond.AttributeKey, subjectAttrs, resourceEnvAttrs)
	if !ok {
		return false
	}
	rhs, ok := resolveValue(cond.Value, subjectAttrs, resourceEnvAttrs)
	if !ok {
		return false
	}
	return compare(lhs, rhs, cond.Operator, cond.ValueType)
}

// resolveLHS reads the left-hand attribute named by attributeKey. subject.* and
// user.* resolve ONLY from the server map (D-07); resource.* and env.* resolve
// from the caller map. A key absent from its map yields ok=false (condition
// false). The namespace prefix is part of the stored key, matching the seed.
func resolveLHS(attributeKey string, subjectAttrs, resourceEnvAttrs map[string]string) (string, bool) {
	return resolveAttr(attributeKey, subjectAttrs, resourceEnvAttrs)
}

// resolveValue resolves a condition's RHS. A plain value is a literal returned
// verbatim. An "@"-prefixed value is a live attribute reference (A2): the
// remainder is resolved exactly like an LHS — subject.*/user.* from the server
// map, resource.*/env.* from the caller map. A missing reference yields ok=false.
func resolveValue(raw string, subjectAttrs, resourceEnvAttrs map[string]string) (string, bool) {
	if !strings.HasPrefix(raw, dynamicRefPrefix) {
		// Literal RHS.
		return raw, true
	}
	ref := strings.TrimPrefix(raw, dynamicRefPrefix)
	return resolveAttr(ref, subjectAttrs, resourceEnvAttrs)
}

// resolveAttr is the shared namespace router for both LHS keys and @-RHS
// references. subject.*/user.* read the server-resolved map; everything else
// (resource.*/env.*) reads the caller map. An unknown key in its map yields
// ok=false so the condition fails closed.
func resolveAttr(key string, subjectAttrs, resourceEnvAttrs map[string]string) (string, bool) {
	if strings.HasPrefix(key, nsSubject) || strings.HasPrefix(key, nsUser) {
		val, ok := subjectAttrs[key]
		return val, ok
	}
	val, ok := resourceEnvAttrs[key]
	return val, ok
}

// compare applies one operator to two already-resolved string operands under the
// given value_type (D-12). It returns false on ANY coercion/parse error or on an
// operator/value_type combination that is not defined — never erroring into a
// match. This is the fail-closed core (threat T-02-COERCE-PASS).
func compare(lhs, rhs, op, valueType string) bool {
	switch valueType {
	case TypeString:
		return compareString(lhs, rhs, op)
	case TypeNumber:
		return compareNumber(lhs, rhs, op)
	case TypeBool:
		return compareBool(lhs, rhs, op)
	default:
		// Unknown value_type (the CHECK constraint should prevent this) => false.
		return false
	}
}

// compareString implements the string matrix: eq/neq/in/contains are defined;
// the ordering operators lt/lte/gt/gte are invalid for strings and yield false.
func compareString(lhs, rhs, op string) bool {
	switch op {
	case OpEq:
		return lhs == rhs
	case OpNeq:
		return lhs != rhs
	case OpIn:
		// Membership: lhs equals one element of the comma-delimited rhs set.
		return inSet(lhs, rhs)
	case OpContains:
		// Substring containment: lhs contains rhs as a substring.
		return strings.Contains(lhs, rhs)
	default:
		// lt/lte/gt/gte are not defined for strings (DENY-safe).
		return false
	}
}

// compareNumber parses BOTH sides with strconv.ParseFloat and applies the
// operator. Any parse error yields false. eq/neq/lt/lte/gt/gte are defined; in is
// supported as numeric set membership; contains is not defined for numbers.
func compareNumber(lhs, rhs, op string) bool {
	if op == OpIn {
		return numberInSet(lhs, rhs)
	}

	left, err := strconv.ParseFloat(lhs, 64)
	if err != nil {
		return false
	}
	right, err := strconv.ParseFloat(rhs, 64)
	if err != nil {
		return false
	}

	switch op {
	case OpEq:
		return left == right
	case OpNeq:
		return left != right
	case OpLt:
		return left < right
	case OpLte:
		return left <= right
	case OpGt:
		return left > right
	case OpGte:
		return left >= right
	default:
		// contains is not defined for numbers (DENY-safe).
		return false
	}
}

// compareBool parses BOTH sides with strconv.ParseBool; only eq/neq are defined.
// Any parse error or any other operator yields false.
func compareBool(lhs, rhs, op string) bool {
	left, err := strconv.ParseBool(lhs)
	if err != nil {
		return false
	}
	right, err := strconv.ParseBool(rhs)
	if err != nil {
		return false
	}
	switch op {
	case OpEq:
		return left == right
	case OpNeq:
		return left != right
	default:
		// lt/lte/gt/gte/in/contains are not defined for bools (DENY-safe).
		return false
	}
}

// inSet reports whether candidate equals one element of a comma-delimited set,
// trimming surrounding whitespace on each element.
func inSet(candidate, set string) bool {
	for _, elem := range strings.Split(set, inSetSeparator) {
		if strings.TrimSpace(elem) == candidate {
			return true
		}
	}
	return false
}

// numberInSet reports whether the candidate number equals one element of a
// comma-delimited numeric set. A non-numeric candidate or a set with no parseable
// matching element yields false (a single unparseable element is skipped, not an
// error, so a partially malformed set can still match a valid element).
func numberInSet(candidate, set string) bool {
	want, err := strconv.ParseFloat(candidate, 64)
	if err != nil {
		return false
	}
	for _, elem := range strings.Split(set, inSetSeparator) {
		got, parseErr := strconv.ParseFloat(strings.TrimSpace(elem), 64)
		if parseErr != nil {
			continue
		}
		if got == want {
			return true
		}
	}
	return false
}
