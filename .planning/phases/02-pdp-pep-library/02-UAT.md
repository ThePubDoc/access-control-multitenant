---
status: passed
phase: 02-pdp-pep-library
source: [02-01-SUMMARY.md, 02-02-SUMMARY.md, 02-03-SUMMARY.md, 02-04-SUMMARY.md]
started: 2026-06-27T08:00:00.000Z
updated: 2026-06-27T08:00:00.000Z
result: 8/8 test-proven items confirmed; 1 item (live HTTP bring-up) documented manual-pending (not a failure)
mode: consolidated-evidence
note: |
  MVP user-story guard skipped (phase goal is prose); coverage auto-classifier verb unavailable in this
  gsd-tools build. Evidence-backed confirmation — items 1-8 exercised via the test suite (real PG+Redis)
  this session and confirmed by the user. Item 9 (live HTTP stack bring-up) is honestly manual-pending,
  not claimed green; the underlying engine logic is proven in-process by items 1-8.
---

## Current Test

number: done
name: Consolidated confirmation
expected: |
  Items 1-8 confirmed by the user (reply "y"); item 9 left documented manual-pending.
awaiting: none — UAT complete (8/8 confirmed, 1 manual-pending)

## Tests

### 1. Closed-world default-deny (SC-1, ABAC-02)
expected: CheckPermission for a no-role user / unconfigured resource type → DENY (allowed=false), never a fall-through ALLOW; a configured grant path still ALLOWs.
evidence: TestDefaultDeny PASS (incl. rbacGranted=true→ALLOW so a deny-everything stub can't pass).
result: pass

### 2. Role hierarchy inheritance (SC-3, RBAC-03)
expected: a child role inherits a parent role's permission via recursive CTE; a role cycle terminates (CYCLE guard), not infinite.
evidence: TestRoleHierarchyInheritance PASS (inheritance + cycle-terminates + wildcard subtests, real PG).
result: pass

### 3. RBAC permission + wildcard (RBAC-02)
expected: permissions match as resource_type:action, plus resource_type:* and *:* wildcards; RBAC grant + no applicable policy → ALLOW reason=rbac_grant.
evidence: TestRBACGrant + wildcard subtests PASS.
result: pass

### 4. ABAC attribute enforcement (SC-4, ABAC-01)
expected: expense:approve allowed iff subject.department==resource.department AND resource.amount<=subject.approval_limit; over-limit → DENY even though the role allows; department mismatch → DENY. matched_policy set; reason carries no attribute value.
evidence: TestABACDepartmentAmount PASS (allow / over-limit-deny / dept-mismatch-deny, real PG).
result: pass

### 5. Subject-attribute trust boundary (ABAC-03, D-07)
expected: a caller-supplied context["subject.approval_limit"]="999999" is ignored; the server-resolved user_attributes value (1000) is used → over-limit DENY.
evidence: TestSubjectAttrNotTrusted PASS (real PG).
result: pass

### 6. Cache isolation (SC-5, ABAC-04 — guarantee)
expected: the decision cache key is tenant_id-first via a single builder; tenant A's cached ALLOW never resolves under tenant B's key prefix.
evidence: TestCacheIsolation PASS; single-builder invariant grep-verified (no inline authz: keys).
result: pass

### 7. Runtime change reflected within one cache cycle (SC-2, RBAC-01, ABAC-04)
expected: CheckPermission → DENY (cached); a PAP role assignment INCRs the user version; an immediate re-check is a cache miss → fresh ALLOW, with no sleep.
evidence: TestRuntimeChangeReflected PASS (real PG+Redis).
result: pass

### 8. PEP fail-closed (ABAC-03, D-18)
expected: when the PDP errors/times out/is unreachable, the PEP returns DENY (never fail-open); bounded HTTP deadline; no panic.
evidence: TestPEPFailClosed PASS (closed port → allowed=false, reason=pdp_unavailable).
result: pass

### 9. docker-compose pdp service + live HTTP round-trip
expected: `docker compose up` starts the pdp service (GET /healthz 200); a live POST /v1/authz/check returns DENY → after a PAP grant → ALLOW.
evidence: compose config valid (`docker compose config -q` clean), pdp service wired (SERVICE=pdp, cmd/healthcheck GET /healthz healthcheck, depends_on pg+redis), engine logic proven by the in-process integration tests above. The full stack was NOT stood up live and no HTTP round-trip was driven this session.
result: manual-pending
