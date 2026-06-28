---
phase: 2
slug: pdp-pep-library
status: draft
nyquist_compliant: false
wave_0_complete: false
created: 2026-06-27
---

# Phase 2 — Validation Strategy

> Derived from `02-RESEARCH.md` → ## Validation Architecture. Integration tests run against real Postgres + Redis via testcontainers-go (reusing `testsupport.StartPostgres/StartRedis`). The cache-isolation + default-deny + role-change tests are first-class guarantee deliverables (parallel to Phase 1's three).

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Go `testing` + `testify` (require), table-driven |
| **Config file** | none — `testsupport` provides the container harness |
| **Quick run command** | `go test ./internal/pdp/... ./internal/authz/...` |
| **Full suite command** | `go test -race ./... -count=1` |
| **Estimated runtime** | ~30–90 s (containers reused per package) |

---

## Sampling Rate

- **After every task commit:** `go test ./internal/pdp/... ./internal/authz/... -count=1` (changed packages)
- **After every plan wave:** `go test -race ./... -count=1`
- **Before `/gsd-verify-work`:** full `-race` suite green AND all 7 named tests below pass
- **Max feedback latency:** ~90 seconds

---

## Per-Task Verification Map

> Task IDs assigned by the planner; rows keyed by requirement + test seam. `❌ W0` = Wave 0 test deliverable (greenfield for Phase 2 packages).

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| TBD | TBD | TBD | ABAC-02 (SC-1) | default-allow | unconfigured resource type → DENY (closed-world) | integration | `go test ./internal/pdp/... -run TestDefaultDeny` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | RBAC-01 (SC-2) | stale-allow | runtime role/policy create+assign reflected within one cache cycle | integration | `go test ./internal/pdp/... -run TestRuntimeChangeReflected` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | RBAC-03 (SC-3) | hierarchy-cycle DoS | child role inherits parent permission via recursive CTE | integration | `go test ./internal/pdp/... -run TestRoleHierarchyInheritance` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | ABAC-01 (SC-4) | — | dept match AND amount<=limit → ALLOW; over-limit → DENY even if role allows | integration | `go test ./internal/pdp/... -run TestABACDepartmentAmount` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | ABAC-04 (SC-5) | cross-tenant cache poisoning | tenant A's cached ALLOW never resolves under tenant B's key prefix | integration | `go test ./internal/pdp/cache/... -run TestCacheIsolation` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | ABAC-03 / D-07 | subject-attr spoofing | caller-supplied `subject.*` ctx ignored; server value used | integration | `go test ./internal/pdp/... -run TestSubjectAttrNotTrusted` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | ABAC-03 / D-18 | fail-open on outage | PDP unavailable → PEP returns DENY (fail-closed), bounded deadline | unit+integration | `go test ./internal/authz/... -run TestPEPFailClosed` | ❌ W0 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

### Non-trivial assertions (per required test)

1. **TestCacheIsolation (ABAC-04, guarantee):** seam = `AuthzDecisionKey` builder. Write tenant A's ALLOW under `authz:{A}:...`, then GET the key computed for tenant B (same subject/resource/action) → Redis MISS (key differs by tenant prefix); PDP returns B's own decision, not A's. Cross-tenant read is structurally impossible because the builder injects the caller's tenant.
2. **TestRuntimeChangeReflected (ABAC-04 / SC-2):** seam = version INCR. CheckPermission → DENY (cached); PAP assigns the granting role → `INCR` user version; immediate re-check → ALLOW (new `vu` segment → cache miss → fresh eval). Assert no sleep; assert the second call's computed key version increased (did not read the stale entry).
3. **TestDefaultDeny (ABAC-02 / SC-1):** seam = engine entry. Zero-role user + zero-policy resource → `allowed=false`, `reason="no_role_grants_permission"`. A configured user + an UNKNOWN resource type → DENY.
4. **TestRoleHierarchyInheritance (RBAC-03 / SC-3):** seam = effective-permissions CTE. `approver.parent_role_id → member`; grant `expense:read` to `member` only; assign `approver`; CheckPermission(expense, read) → ALLOW via inheritance. Cycle fixture (A↔B) → query terminates (CYCLE guard).
5. **TestABACDepartmentAmount (ABAC-01 / SC-4):** seam = ABAC evaluator. user.department=sales, approval_limit=1000. (a) dept=sales amount=500 → ALLOW. (b) amount=5000 → DENY (role allows, ABAC over-limit). (c) dept=eng → DENY (mismatch). `matched_policy` set; `reason` carries no attribute value.
6. **TestSubjectAttrNotTrusted (D-07):** seam = attribute resolution. Real `user_attributes.approval_limit=1000`; pass `context["subject.approval_limit"]="999999"` + amount 5000 → DENY (spoofed ctx ignored, server value used).
7. **TestPEPFailClosed (D-18):** seam = PEP client. Point PEP at a closed/unreachable port (or an httptest server returning 503/deadline-exceeded) → `Decision.Allowed==false`, `reason=pdp_unavailable`; no panic; bounded deadline fires.

---

## Wave 0 Requirements

- [ ] `internal/pdp/engine/engine_test.go` — default-deny, combiner, RBAC-only-allow (SC-1, ABAC-02)
- [ ] `internal/pdp/rbac/cte_test.go` — hierarchy inheritance + cycle termination (RBAC-03)
- [ ] `internal/pdp/abac/eval_test.go` — operator/value_type coercion + dept/amount + subject-attr trust boundary (ABAC-01, D-07)
- [ ] `internal/pdp/cache/cache_test.go` — cache isolation + versioned invalidation (ABAC-04)
- [ ] `internal/authz/pep_test.go` — fail-closed on PDP unavailable (D-18)
- [ ] PAP handler test on the auth service — `tenant_admin` gate + version bump (RBAC-01)
- [ ] **Prerequisite (not a test):** install the `sqlc` CLI for data-layer codegen; chi v5 + net/http already in go.mod (no IDL/contract toolchain needed). (testify + testcontainers already present.)

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| `docker-compose up` includes the new `pdp` service and it is reachable | (OPS-01, Phase 4) | Full compose topology is exercised end-to-end in Phase 4 | bring stack up; PDP healthcheck + a curl/PEP POST /v1/authz/check round-trip |

*All 5 Phase-2 success criteria have automated verification above.*

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 90s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
