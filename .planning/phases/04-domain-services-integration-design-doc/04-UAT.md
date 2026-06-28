---
status: passed
phase: 04-domain-services-integration-design-doc
source: [04-01-SUMMARY.md, 04-02-SUMMARY.md, 04-03-SUMMARY.md, 04-04-SUMMARY.md, 04-05-SUMMARY.md, 04-06-SUMMARY.md]
started: 2026-06-27T14:30:00.000Z
updated: 2026-06-27T14:30:00.000Z
result: 10/10 passed, 0 issues — milestone v1.0 vertical slice fully verified
mode: consolidated-evidence
note: |
  Evidence-backed confirmation, user-confirmed. Functional items proven by the in-process full-stack e2e suite
  (real PG+Redis) AND a LIVE docker compose up demo this session. Doc items checklist-verified. Unlike Phases
  1-3, the live full-stack item here WAS run — no manual-pending item remains. This UAT also cashes the
  Phase 1-3 live-stack manual-pending items (the compose demo exercises the whole chain).
---

## Current Test

number: done
name: Consolidated confirmation
expected: |
  All 10 items confirmed by the user (reply "y"). Milestone v1.0 fully verified.
awaiting: none — UAT complete (10/10 pass)

## Tests

### 1. User Management CRUD gated by per-request RBAC (DOM-02)
expected: user endpoints (create/list/get/deactivate/assign_role) call PEP→PDP per action, fail-closed → 403 Forbidden; gateway coarse RBAC pre-filters; member→403, admin allowed.
evidence: test/e2e TestUserCRUDAuthz + internal/user escalation/server tests; live demo admin CRUD via gateway.
result: pass

### 2. AssignRole escalation guard (DOM-02)
expected: caller cannot grant a role they don't hold/outrank, and cannot modify their own roles; denials audited.
evidence: TestEscalationGuard (self-mod + unheld/higher rejected, held/lower incl. inherited allowed); e2e over-rank via direct internal HTTP → 403 Forbidden.
result: pass

### 3. Expense create/list/approve lifecycle (DOM-03)
expected: create→pending, list, approve→approved through the gateway.
evidence: TestExpenseLifecycle; live demo create→list→approve.
result: pass

### 4. Expense ABAC approval (DOM-03, SC-3)
expected: within-limit + dept-match → 200/approved; over-limit → 403; dept-mismatch → 403; resource attrs from the PERSISTED ROW (not the request); both decisions audited with verdict + matched_policy.
evidence: TestExpenseApproveABAC + TestApproveResourceAttrFromRow; live demo approver approve 200 ALLOW + over-limit 403 DENY.
result: pass

### 5. Cross-tenant IDOR denied via any endpoint (OPS-02a — guarantee)
expected: tenant A's token cannot read/modify tenant B's user OR expense — via the gateway (403 path-guard / 404 RLS) AND via a direct mis-tenant'd internal HTTP call (404 Not Found backstop); A→A positive control passes.
evidence: test/e2e TestCrossTenantIDOR (both services, both paths).
result: pass

### 6. alg=none rejected end-to-end through the gateway (OPS-02b — guarantee)
expected: a forged alg=none (and HS256-with-pubkey) token through the gateway → 401 at the edge, zero downstream calls; a legit token reaches the service.
evidence: test/e2e TestAlgNoneRejected (zero-downstream via request-id absence).
result: pass

### 7. Cache isolation (OPS-02c — guarantee)
expected: a role/policy change in tenant A does not produce a stale ALLOW for a different user in tenant B; the change reflects for A within one cache cycle (no sleep).
evidence: test/e2e TestCacheIsolation (real PAP version bump; A denied within one cycle, B unaffected).
result: pass

### 8. Audit completeness + no-leak (AUDIT-01/02)
expected: every authz/action decision audited (verdict + matched_policy + request_id), correlated edge→service→PDP after the hardening fix; no raw token/secret in any audit row.
evidence: TestAuditCompleteness (edge request_id on service + PDP rows) + TestAuditNoLeak.
result: pass

### 9. docker-compose up — full slice, auto-seed, no manual steps (OPS-01)
expected: `docker compose up` starts gateway+auth+pdp+user+expense+postgres+redis + one-shot seed; gateway /healthz 200; demo flows run unmodified.
evidence: LIVE — seed exited 0, all services up, gateway /healthz 200, README demo flows ran end-to-end (login→create→list→approve 200→over-limit 403→audit). compose config validates with all 8 services.
result: pass

### 10. README + DESIGN.md + diagrams (OPS-03, DOC-01/02/03)
expected: README documents setup + demo flows + the 3 guarantees; docs/DESIGN.md covers all required sections + the 3 mandated tradeoffs (in-house vs OPA/Cedar; shared-DB+RLS vs schema-per-tenant; service JWTs vs mTLS/SPIFFE); 3 Mermaid diagrams (architecture + login + cross-service sequence), consistent with the code.
evidence: doc checklist — README 384 lines (quickstart + 4 demo flows + guarantees); DESIGN.md 1002 lines, all sections + 3 argued tradeoffs + 3 Mermaid blocks, spot-checked against shipped code.
result: pass
