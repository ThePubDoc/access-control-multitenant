---
phase: 01-foundation-auth-iam
plan: 03
subsystem: audit
tags: [audit, append-only, rls, postgres]
requires:
  - phase: 01-foundation-auth-iam/01
    provides: "RunInTenantTx, testsupport.StartPostgres, FORCE-RLS migration pattern, sqlc pipeline"
provides:
  - "audit_events table — append-only for app_user (GRANT INSERT,SELECT / REVOKE UPDATE,DELETE), FORCE RLS"
  - "internal/platform/audit: AuditEvent (no token/password field), synchronous Writer"
affects: [04-login, 05-refresh, phase-4-domain]
tech-stack:
  added: []
  patterns: ["append-only ledger via REVOKE UPDATE,DELETE", "structurally token-less audit struct", "synchronous in-request audit write"]
key-files:
  created: [migrations/00002_audit.sql, internal/platform/audit/{event,writer,audit_test}.go, internal/auth/repo/audit_queries.sql]
  modified: [sqlc.yaml]
key-decisions:
  - "AuditEvent has only tenant_id/actor_id/action/resource_type/resource_id/verdict/reason/request_id/ip — a raw credential is structurally unstorable"
  - "Writer.Write is synchronous inside RunInTenantTx (D-16); async batching is the Phase 4 upgrade"
  - "Optional columns modeled as *string -> SQL NULL (actor_id nullable: a failed login has no known actor)"
  - "no-leak test derives the JWT-header prefix at runtime; the literal never appears in any SQL/Go action body"
patterns-established:
  - "Every auth event (plans 04/05) writes through audit.Writer.Write; jti only, never a token"
requirements-completed: [AUDIT-01, AUDIT-02]
coverage:
  - id: D1
    description: "app_user INSERT succeeds and the row carries the required fields (AUDIT-01)"
    requirement: "AUDIT-01"
    verification:
      - kind: integration
        ref: "internal/platform/audit/audit_test.go#TestAuditAppendOnly"
        status: pass
    human_judgment: false
  - id: D2
    description: "app_user UPDATE and DELETE both fail with SQLSTATE 42501; after writing login/login_failed/refresh/revoke rows no value matches the JWT-header prefix and the fixture password is absent"
    requirement: "AUDIT-02"
    verification:
      - kind: integration
        ref: "internal/platform/audit/audit_test.go#TestAuditAppendOnly"
        status: pass
    human_judgment: false
---

## Accomplishments

Append-only audit substrate complete. `TestAuditAppendOnly` green against real Postgres: INSERT succeeds (grant is not deny-all), UPDATE/DELETE both 42501, ≥4 action rows written and scanned with zero JWT-prefix / zero password leaks. The synchronous Writer is the single audit seam plans 04/05 call for every login/refresh/revoke event.
