---
phase: 04-domain-services-integration-design-doc
plan: 02
subsystem: api
tags: [user-mgmt, http, pep, rbac, escalation-guard, audit]
requires: [{phase: "04-domain-services-integration-design-doc/01", provides: "user JSON DTOs, sqlc user queries, escalation CTE, LoadUserService"}]
provides:
  - "cmd/user HTTP service (mirrors cmd/pdp chain) + internal/user.NewServer"
  - "per-request PEP→PDP CheckPermission (fail-closed → 403 Forbidden)"
  - "AssignRole escalation guard (no self-mod + hold/outrank via effective-roles CTE)"
  - "identity ONLY from ServiceClaimsFromContext; RunInTenantTx; per-decision+mutation audit + request_id"
affects: [04-04, 04-05]
tech-stack: {added: [], patterns: ["domain HTTP service template (recovery→logging→serviceauth + PEP-per-request)", "PermissionChecker interface seam"]}
key-files: {created: [cmd/user/main.go, cmd/user/server.go, internal/user/server.go, internal/user/escalation.go, internal/user/escalation_test.go, internal/user/server_test.go], modified: []}
key-decisions:
  - "identity ONLY from ServiceClaimsFromContext — never a caller field (confused-deputy guard, S2S-02)"
  - "AssignRole: self-mod rejected first, then caller must directly hold or strictly outrank the granted role (hierarchy) — audited DENY"
  - "every endpoint PEP-gated fail-closed; pgx.ErrNoRows → 404 Not Found (IDOR backstop)"
requirements-completed: [DOM-02, AUDIT-01, AUDIT-02]
coverage:
  - {id: D1, description: "escalation guard: self-mod + unheld/higher role rejected; held/lower allowed (incl. inherited)", requirement: "DOM-02", verification: [{kind: integration, ref: "internal/user/escalation_test.go#TestEscalationGuard", status: pass}], human_judgment: false}
  - {id: D2, description: "every user endpoint fails closed without service claims / on PEP deny", requirement: "DOM-02", verification: [{kind: unit, ref: "internal/user/server_test.go#TestServerFailsClosedWithoutServiceClaims", status: pass}], human_judgment: false}
---

## Accomplishments
User Management HTTP service: per-request PEP→PDP (fail-closed → 403 Forbidden), the AssignRole escalation guard (self-mod + hold/outrank via the effective-roles CTE), identity only from ServiceClaims, all DB via RunInTenantTx, per-decision+mutation audit. TestEscalationGuard (incl. inherited roles) + full suite green.
