package abac_test

import (
	"testing"

	"github.com/thepubdoc/access-control-multitenant/internal/pdp/abac"
)

// TestCompareMatrix exercises the D-12 operator x value_type coercion matrix
// through a single condition each: every defined operator on each type, the
// invalid combinations (which must be condition-false, DENY-safe), and the
// coercion-error cases (non-numeric where number expected, unparseable bool).
// A coercion error or an undefined operator/type combination must NEVER pass
// (threat T-02-COERCE-PASS).
//
// Each case is driven through the public Evaluate with a single resource.*
// attribute as LHS and a literal RHS, so it tests the same code path the engine
// uses. want=true means the (allow) policy matched; want=false means it did not.
func TestCompareMatrix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		lhsValue  string // value of resource.x (the LHS attribute)
		op        string
		rhs       string // literal RHS in the condition
		valueType string
		want      bool
	}{
		// ---- string ----
		{"string eq match", "sales", abac.OpEq, "sales", abac.TypeString, true},
		{"string eq mismatch", "eng", abac.OpEq, "sales", abac.TypeString, false},
		{"string neq match", "eng", abac.OpNeq, "sales", abac.TypeString, true},
		{"string neq same", "sales", abac.OpNeq, "sales", abac.TypeString, false},
		{"string in member", "sales", abac.OpIn, "eng,sales,ops", abac.TypeString, true},
		{"string in non-member", "legal", abac.OpIn, "eng,sales,ops", abac.TypeString, false},
		{"string contains substring", "sales-east", abac.OpContains, "sales", abac.TypeString, true},
		{"string contains absent", "eng-west", abac.OpContains, "sales", abac.TypeString, false},
		{"string lt is invalid => false", "a", abac.OpLt, "b", abac.TypeString, false},
		{"string lte is invalid => false", "a", abac.OpLte, "b", abac.TypeString, false},
		{"string gt is invalid => false", "b", abac.OpGt, "a", abac.TypeString, false},
		{"string gte is invalid => false", "b", abac.OpGte, "a", abac.TypeString, false},

		// ---- number ----
		{"number eq match", "1000", abac.OpEq, "1000", abac.TypeNumber, true},
		{"number eq mismatch", "999", abac.OpEq, "1000", abac.TypeNumber, false},
		{"number neq match", "999", abac.OpNeq, "1000", abac.TypeNumber, true},
		{"number lt true", "500", abac.OpLt, "1000", abac.TypeNumber, true},
		{"number lt false", "1500", abac.OpLt, "1000", abac.TypeNumber, false},
		{"number lte boundary", "1000", abac.OpLte, "1000", abac.TypeNumber, true},
		{"number lte over", "1001", abac.OpLte, "1000", abac.TypeNumber, false},
		{"number gt true", "1500", abac.OpGt, "1000", abac.TypeNumber, true},
		{"number gt false", "500", abac.OpGt, "1000", abac.TypeNumber, false},
		{"number gte boundary", "1000", abac.OpGte, "1000", abac.TypeNumber, true},
		{"number gte under", "999", abac.OpGte, "1000", abac.TypeNumber, false},
		{"number in member", "500", abac.OpIn, "100,500,900", abac.TypeNumber, true},
		{"number in non-member", "700", abac.OpIn, "100,500,900", abac.TypeNumber, false},
		{"number decimal compare", "10.5", abac.OpLte, "10.50", abac.TypeNumber, true},
		{"number contains is invalid => false", "1000", abac.OpContains, "100", abac.TypeNumber, false},
		// coercion errors: non-numeric LHS / RHS => condition false, never pass.
		{"number coercion error on lhs => false", "notanumber", abac.OpLt, "1000", abac.TypeNumber, false},
		{"number coercion error on rhs => false", "500", abac.OpLt, "notanumber", abac.TypeNumber, false},

		// ---- bool ----
		{"bool eq true match", "true", abac.OpEq, "true", abac.TypeBool, true},
		{"bool eq mismatch", "false", abac.OpEq, "true", abac.TypeBool, false},
		{"bool neq match", "false", abac.OpNeq, "true", abac.TypeBool, true},
		{"bool 1 parses true", "1", abac.OpEq, "true", abac.TypeBool, true},
		{"bool lt is invalid => false", "true", abac.OpLt, "false", abac.TypeBool, false},
		{"bool in is invalid => false", "true", abac.OpIn, "true,false", abac.TypeBool, false},
		{"bool coercion error => false", "notabool", abac.OpEq, "true", abac.TypeBool, false},

		// ---- unknown value_type => false ----
		{"unknown value_type => false", "x", abac.OpEq, "x", "weird", false},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			policies := []abac.Policy{{
				ID:     "p",
				Effect: abac.EffectAllow,
				Conditions: []abac.Condition{{
					AttributeKey: "resource.x",
					Operator:     tt.op,
					Value:        tt.rhs,
					ValueType:    tt.valueType,
				}},
			}}
			resourceEnv := map[string]string{"resource.x": tt.lhsValue}

			deny, allow := abac.Evaluate(policies, nil, resourceEnv)
			if deny != nil {
				t.Fatalf("unexpected matched deny for an allow policy: %+v", deny)
			}
			matched := allow != nil
			if matched != tt.want {
				t.Fatalf("Evaluate matched=%v, want %v (op=%s type=%s lhs=%q rhs=%q)",
					matched, tt.want, tt.op, tt.valueType, tt.lhsValue, tt.rhs)
			}
		})
	}
}

// TestDynamicRHS locks the A2 @-RHS convention: a condition Value of
// "@resource.department" / "@subject.approval_limit" is a LIVE attribute
// reference resolved at eval time, not a literal. This is the exact shape of the
// seed expense rule (subject.department eq @resource.department AND
// resource.amount lte @subject.approval_limit).
func TestDynamicRHS(t *testing.T) {
	t.Parallel()

	// The seed expense policy: both conditions AND'd.
	expensePolicy := func() []abac.Policy {
		return []abac.Policy{{
			ID:     "expense-approve",
			Effect: abac.EffectAllow,
			Conditions: []abac.Condition{
				{AttributeKey: "subject.department", Operator: abac.OpEq, Value: "@resource.department", ValueType: abac.TypeString},
				{AttributeKey: "resource.amount", Operator: abac.OpLte, Value: "@subject.approval_limit", ValueType: abac.TypeNumber},
			},
		}}
	}

	tests := []struct {
		name        string
		subjectAttr map[string]string
		resourceEnv map[string]string
		wantAllow   bool
	}{
		{
			name:        "dept match and within limit => allow",
			subjectAttr: map[string]string{"subject.department": "sales", "subject.approval_limit": "1000"},
			resourceEnv: map[string]string{"resource.department": "sales", "resource.amount": "500"},
			wantAllow:   true,
		},
		{
			name:        "dept match but over limit => no allow",
			subjectAttr: map[string]string{"subject.department": "sales", "subject.approval_limit": "1000"},
			resourceEnv: map[string]string{"resource.department": "sales", "resource.amount": "5000"},
			wantAllow:   false,
		},
		{
			name:        "dept mismatch => no allow",
			subjectAttr: map[string]string{"subject.department": "sales", "subject.approval_limit": "1000"},
			resourceEnv: map[string]string{"resource.department": "eng", "resource.amount": "500"},
			wantAllow:   false,
		},
		{
			name:        "missing @-RHS subject reference => no allow (fail closed)",
			subjectAttr: map[string]string{"subject.department": "sales"}, // no approval_limit
			resourceEnv: map[string]string{"resource.department": "sales", "resource.amount": "500"},
			wantAllow:   false,
		},
		{
			name:        "missing @-RHS resource reference => no allow (fail closed)",
			subjectAttr: map[string]string{"subject.department": "sales", "subject.approval_limit": "1000"},
			resourceEnv: map[string]string{"resource.amount": "500"}, // no resource.department
			wantAllow:   false,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			deny, allow := abac.Evaluate(expensePolicy(), tt.subjectAttr, tt.resourceEnv)
			if deny != nil {
				t.Fatalf("unexpected matched deny: %+v", deny)
			}
			if (allow != nil) != tt.wantAllow {
				t.Fatalf("Evaluate allow=%v, want %v", allow != nil, tt.wantAllow)
			}
		})
	}
}

// TestSplitCallerContextDropsSubject is the D-07 trust-boundary unit test: the
// filter strips every subject.* and user.* key the caller supplied and keeps only
// resource.*/env.*. A spoofed subject fact therefore can never reach the
// evaluator's subject namespace. The original caller map is not mutated.
func TestSplitCallerContextDropsSubject(t *testing.T) {
	t.Parallel()

	caller := map[string]string{
		"resource.department":    "sales",
		"resource.amount":        "500",
		"env.time":               "day",
		"subject.approval_limit": "999999", // spoof attempt
		"subject.department":     "eng",    // spoof attempt
		"user.role":              "admin",  // spoof attempt
	}

	got := abac.SplitCallerContext(caller)

	for key := range got {
		if key == "subject.approval_limit" || key == "subject.department" || key == "user.role" {
			t.Fatalf("SplitCallerContext kept a spoofed subject/user key: %q", key)
		}
	}
	for _, want := range []string{"resource.department", "resource.amount", "env.time"} {
		if _, ok := got[want]; !ok {
			t.Fatalf("SplitCallerContext dropped a legitimate resource/env key: %q", want)
		}
	}
	// Original map untouched (no mutation).
	if len(caller) != 6 {
		t.Fatalf("SplitCallerContext mutated the caller map: len=%d, want 6", len(caller))
	}
}

// TestSubjectAttrNotTrustedUnit proves the trust boundary end-to-end at the
// evaluator level (the integration counterpart with a real user_attributes row
// lives in internal/pdp). The server resolves approval_limit=1000; the caller
// supplies a spoofed subject.approval_limit=999999 plus amount=5000. After
// SplitCallerContext drops the spoof, the @subject.approval_limit reference
// resolves to the SERVER value 1000, so 5000 <= 1000 is false => no allow.
func TestSubjectAttrNotTrustedUnit(t *testing.T) {
	t.Parallel()

	policies := []abac.Policy{{
		ID:     "expense-approve",
		Effect: abac.EffectAllow,
		Conditions: []abac.Condition{
			{AttributeKey: "subject.department", Operator: abac.OpEq, Value: "@resource.department", ValueType: abac.TypeString},
			{AttributeKey: "resource.amount", Operator: abac.OpLte, Value: "@subject.approval_limit", ValueType: abac.TypeNumber},
		},
	}}

	// Server-resolved subject facts: the ONLY trusted source.
	subjectAttrs := map[string]string{
		"subject.department":     "sales",
		"subject.approval_limit": "1000",
	}

	// Caller context including a spoofed subject.approval_limit. SplitCallerContext
	// strips it before evaluation.
	caller := map[string]string{
		"resource.department":    "sales",
		"resource.amount":        "5000",
		"subject.approval_limit": "999999",
	}
	resourceEnv := abac.SplitCallerContext(caller)

	deny, allow := abac.Evaluate(policies, subjectAttrs, resourceEnv)
	if deny != nil {
		t.Fatalf("unexpected matched deny: %+v", deny)
	}
	if allow != nil {
		t.Fatal("spoofed subject.approval_limit must be ignored: 5000 <= server 1000 is false, expected no allow")
	}
}

// TestDenyOverridesOrdering verifies Evaluate surfaces a matched deny separately
// from a matched allow and that the deny is returned even when an allow also
// matches earlier or later — the deny-overrides input the engine relies on.
func TestDenyOverridesOrdering(t *testing.T) {
	t.Parallel()

	matchAll := []abac.Condition{{AttributeKey: "resource.x", Operator: abac.OpEq, Value: "1", ValueType: abac.TypeNumber}}
	resourceEnv := map[string]string{"resource.x": "1"}

	policies := []abac.Policy{
		{ID: "allow-1", Effect: abac.EffectAllow, Conditions: matchAll},
		{ID: "deny-1", Effect: abac.EffectDeny, Conditions: matchAll},
		{ID: "allow-2", Effect: abac.EffectAllow, Conditions: matchAll},
	}

	deny, allow := abac.Evaluate(policies, nil, resourceEnv)
	if deny == nil || deny.ID != "deny-1" {
		t.Fatalf("expected matched deny 'deny-1', got %+v", deny)
	}
	// Evaluate returns the deny immediately, so the allow is not reported once a
	// deny is found (the engine treats any matched deny as decisive anyway).
	if allow != nil {
		t.Fatalf("expected nil allow once a deny matched, got %+v", allow)
	}
}
