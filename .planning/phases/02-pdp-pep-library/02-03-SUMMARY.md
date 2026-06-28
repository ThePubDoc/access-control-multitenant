---
phase: 02-pdp-pep-library
plan: 03
subsystem: api
tags: [abac, policy-engine, attributes, deny-overrides, audit, trust-boundary]
requires:
  - phase: 02-pdp-pep-library/02
    provides: "engine.Decide deny-overrides loop, store (RunInTenantTx reads), RBACGranted path"
provides:
  - "internal/pdp/abac evaluator — typed conditions, @-RHS dynamic refs, operator/value_type coercion (fail-closed)"
  - "internal/pdp/decider.go — full evaluating path (RBAC + ABAC + audit), fail-closed"
  - "D-07 subject-attr trust boundary: caller subject.*/user.* context stripped; subject attrs server-resolved"
  - "allow-gating combiner: applicable allow-policy unmatched -> DENY; explicit deny overrides"
affects: [02-04]
tech-stack:
  added: []
  patterns: ["@-prefixed dynamic-RHS attribute reference", "fail-closed coercion", "deny-overrides + allow-gating", "per-decision audit"]
key-files:
  created: [internal/pdp/abac/{eval,eval_test}.go, internal/pdp/decider.go, internal/pdp/decider_integration_test.go]
  modified: [internal/pdp/engine/engine.go, internal/pdp/store/store.go, cmd/pdp/server.go]
key-decisions:
  - "A2 @-RHS LOCKED: condition value prefixed @ references another attribute (@resource.department, @subject.approval_limit); else literal"
  - "Coercion: number via ParseFloat, bool via ParseBool, string eq/neq/in/contains; any parse/op/type/missing-attr failure -> condition FALSE (never ALLOW)"
  - "D-07: SplitCallerContext drops all subject.*/user.* caller keys; @subject.* always resolves from server user_attributes"
  - "reason/matched_policy carry policy id/tag only (policy_allow:<id>/policy_deny:<id>/rbac_grant/no_matching_allow_policy) — never an attribute value (D-19)"
  - "allow-gating: an applicable-but-unmatched allow-policy -> DENY no_matching_allow_policy (makes over-limit/dept-mismatch DENY)"
requirements-completed: [ABAC-01]
coverage:
  - id: D1
    description: "dept match AND amount<=limit -> ALLOW; over-limit -> DENY (role allows but ABAC denies); dept mismatch -> DENY; matched_policy set, no attr value in reason"
    requirement: "ABAC-01"
    verification: [{kind: integration, ref: "internal/pdp/decider_integration_test.go#TestABACDepartmentAmount", status: pass}]
    human_judgment: false
  - id: D2
    description: "caller-supplied context[\"subject.approval_limit\"] spoof is ignored; server value used -> DENY"
    requirement: "ABAC-01 / D-07"
    verification: [{kind: integration, ref: "internal/pdp/decider_integration_test.go#TestSubjectAttrNotTrusted", status: pass}]
    human_judgment: false
---

## Accomplishments

ABAC engine complete. Typed-condition evaluator with the A2 `@`-RHS convention (attribute-to-attribute comparison), fixed-operator + value_type coercion that fails closed, and the D-07 trust boundary (caller `subject.*` stripped; subject attrs read server-side from `user_attributes`). The combiner does deny-overrides + allow-gating; the PDP audits every evaluated decision. `reason`/`matched_policy` leak no attribute values. `TestABACDepartmentAmount` (allow/over-limit-deny/dept-mismatch-deny) + `TestSubjectAttrNotTrusted` green; full suite + race clean.
