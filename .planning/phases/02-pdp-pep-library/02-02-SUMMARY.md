---
phase: 02-pdp-pep-library
plan: 02
subsystem: api
tags: [rbac, recursive-cte, role-hierarchy, pdp]
requires:
  - phase: 02-pdp-pep-library/01
    provides: "engine.Decide(Input{RBACGranted}), GetEffectivePermissions CTE, cmd/pdp server, store scaffold"
provides:
  - "internal/pdp/store.EffectivePermissions (recursive CTE under RunInTenantTx)"
  - "internal/pdp/rbac.HasPermission (resource_type:action + wildcard matching)"
  - "RBACGranted wired into the PDP decision path; A3 locked (RBAC-allow + no policy -> ALLOW reason=rbac_grant)"
affects: [02-03, 02-04]
tech-stack:
  added: []
  patterns: ["recursive-CTE role-hierarchy resolution + CYCLE guard", "wildcard permission matching"]
key-files:
  created: [internal/pdp/rbac/{cte,cte_test}.go, internal/pdp/store/store.go]
  modified: [cmd/pdp/server.go, internal/pdp/engine/engine_test.go]
key-decisions:
  - "Effective permissions resolved via the 02-01 recursive CTE (CYCLE guard) inside RunInTenantTx"
  - "Wildcard: exact resource:action OR resource:* OR *:* grants; empty set never synthesizes ALLOW (closed-world preserved)"
  - "A3: RBAC-allow + no applicable ABAC policy -> ALLOW reason=rbac_grant (engine.ReasonRBACGrant)"
  - "store error -> DENY reason=rbac_resolution_failed (fail-closed, never ALLOW)"
requirements-completed: [RBAC-02, RBAC-03]
coverage:
  - id: D1
    description: "child role inherits a parent role's permission via recursive CTE; cycle fixture (A<->B) terminates (CYCLE guard); wildcards resolve"
    requirement: "RBAC-03"
    verification: [{kind: integration, ref: "internal/pdp/rbac/cte_test.go#TestRoleHierarchyInheritance", status: pass}]
    human_judgment: false
  - id: D2
    description: "RBAC grant + no applicable policy -> ALLOW reason=rbac_grant, matched_policy empty"
    requirement: "RBAC-02"
    verification: [{kind: integration, ref: "internal/pdp/engine/engine_test.go#TestRBACGrant", status: pass}]
    human_judgment: false
---

## Accomplishments

RBAC evaluation wired. `store.EffectivePermissions` runs the recursive CTE (CYCLE guard) under `RunInTenantTx`; `rbac.HasPermission` does exact + wildcard (`resource:*`, `*:*`) matching; `cmd/pdp/server.go` computes RBACGranted and passes it to `engine.Decide`. A3 locked: RBAC grant with no applicable policy → ALLOW `rbac_grant`. `TestRoleHierarchyInheritance` (incl. cycle-terminates) + `TestRBACGrant` green; full suite no regressions.
