---
phase: 4
slug: domain-services-integration-design-doc
status: approved
nyquist_compliant: true
wave_0_complete: false  # e2e harness + test files written TDD-first within each plan task (RED-first)
created: 2026-06-27
---

# Phase 4 — Validation Strategy

> Derived from `04-RESEARCH.md` → ## Validation Architecture. Functional requirements are AUTOMATED via the in-process full-stack `test/e2e` harness (real PG+Redis via testcontainers, real HTTP through the gateway). DOC-01/02/03 + OPS-03 are DOC-ONLY (checklist/manual review); OPS-01 is a scripted/manual `docker compose up` smoke. The 3 mandated guarantee tests are the acceptance gate.
>
> **nyquist_compliant: true** — every functional requirement maps to an automated `go test`; doc-only items are explicitly enumerated and verified by checklist. `wave_0_complete` stays false: the e2e harness + test files are written TDD-first within each plan task.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Go `testing` (table-driven) + testify + testcontainers-go |
| **Quick run** | `go test ./internal/user/... ./internal/expense/... -short -count=1` (guard logic, status mapping, attr sourcing) |
| **Full suite** | `make test` → `go test ./... -count=1` (incl. real PG+Redis e2e; serial `-p 1` if Docker contention) |
| **E2E harness** | in-process: auth+pdp+user+expense as real `127.0.0.1:0` HTTP servers + gateway httptest, over testcontainers PG+Redis, real service JWKS; reuses `testsupport` + `internal/gatewaytest` |

---

## Sampling Rate

- **Per task commit:** `go test ./internal/<pkg>/... -race -short -count=1` (touched package)
- **Per wave merge:** `make test` (full suite incl. e2e containers)
- **Phase gate:** full suite green + the 3 guarantee tests named-and-passing + a manual `docker compose up` smoke + the doc-only checklist complete, before `/gsd-verify-work`

---

## Per-Requirement Verification Map

| Task ID | Plan | Wave | Requirement | Behavior | Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|----------|------|-------------------|-------------|--------|
| TBD | TBD | TBD | DOM-02 | user CRUD gated by per-request PEP→PDP | integration | `go test ./test/e2e -run TestUserCRUDAuthz` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | DOM-02 | AssignRole escalation guard (self + over-rank) | unit+integration | `go test ./internal/user -run TestEscalationGuard` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | DOM-03 | expense create/list/approve lifecycle | integration | `go test ./test/e2e -run TestExpenseLifecycle` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | DOM-03 / SC-3 | approve within-limit+dept → 200; over-limit → 403; both audited (verdict+matched_policy) | integration | `go test ./test/e2e -run TestExpenseApproveABAC` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | DOM-03 / D-04 | approve sources amount/dept from the ROW (anti-spoof) | integration | `go test ./test/e2e -run TestApproveResourceAttrFromRow` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | AUDIT-01 | every authz/action decision audited (verdict+matched_policy+request_id) | integration | `go test ./test/e2e -run TestAuditCompleteness` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | AUDIT-02 | no raw token/secret in audit rows | integration | `go test ./test/e2e -run TestAuditNoLeak` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | OPS-02 (a) | **cross-tenant IDOR denied via any endpoint** (both services; gateway + direct internal HTTP) | integration | `go test ./test/e2e -run TestCrossTenantIDOR` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | OPS-02 (b) | **alg=none rejected e2e through the gateway** → 401, no downstream hop | integration | `go test ./test/e2e -run TestAlgNoneRejected` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | OPS-02 (c) | **cache isolation**: role change A → no stale ALLOW for B | integration | `go test ./test/e2e -run TestCacheIsolation` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | OPS-01 | `docker compose up` + auto-seed starts the full slice; demo flows run unmodified | smoke (manual/scripted) | `docker compose up` + README flows | ❌ W0 (manual) | ⬜ pending |
| TBD | TBD | TBD | OPS-03 | README documents setup + demo flows + 3 guarantees | doc-only checklist | manual review | ❌ doc | ⬜ pending |
| TBD | TBD | TBD | DOC-01 | DESIGN.md covers all required sections | doc-only checklist | manual review vs section list | ❌ doc | ⬜ pending |
| TBD | TBD | TBD | DOC-02 | architecture + login + cross-service sequence diagrams (Mermaid) | doc-only checklist | GitHub render / mermaid lint | ❌ doc | ⬜ pending |
| TBD | TBD | TBD | DOC-03 | API examples + the 3 tradeoffs argued | doc-only checklist | manual review | ❌ doc | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

### The 3 mandated guarantee tests — non-trivial assertions

1. **TestCrossTenantIDOR (OPS-02a):** seed tenant A + B with a user and an expense each. Tenant A's token, via the GATEWAY, attempting to read/modify B's user AND B's expense → denied (403 path-guard and/or 404 from RLS zero-rows); plus a DIRECT internal HTTP call to user/expense with a service token minted for tenant A but a B resource id → denied. Non-trivial: A accessing A's own resources succeeds (not deny-all).
2. **TestAlgNoneRejected (OPS-02b):** a hand-crafted `alg=none` (and HS256-with-pubkey) token sent through the gateway to a protected route → 401 at the edge, and the downstream stub/service records ZERO calls (rejected before any hop). Non-trivial: a legit token reaches the service.
3. **TestCacheIsolation (OPS-02c):** user X in tenant A gets a cached decision; a PAP role change in tenant A bumps the version; assert a DIFFERENT user in tenant B is unaffected and X's stale ALLOW does not resolve cross-tenant (tenant-prefixed versioned key). Non-trivial: the change IS reflected for X within one cycle (no sleep).

---

## Wave 0 Requirements

- [ ] `test/e2e/harness.go` — in-process full-stack harness (prerequisite for all e2e tests)
- [ ] `test/e2e/{user_authz,expense_lifecycle,expense_abac,approve_attr,audit,idor,algnone,cache_isolation}_test.go`
- [ ] `internal/user/escalation_test.go` — table-driven guard unit tests (self-mod, over-rank, allowed)
- [ ] `internal/expense/approve_test.go` — resource-attr-from-row + status-mapping unit tests
- [ ] new gateway seams under test: multi-backend `HTTPClients` (user+expense); service-HTTP-status→edge-HTTP mapper
- [ ] **No new dependency** — all libs already in go.mod (the 2 new DTO sets are hand-written; no codegen toolchain)

---

## Manual-Only / Doc Verifications

| Item | Requirement | Why Manual | Verification |
|------|-------------|------------|--------------|
| `docker compose up` full-stack smoke | OPS-01 | real container orchestration | bring stack up, run README demo flows, observe seed + an authorized cross-service call |
| README demo flows | OPS-03 | prose + runnable commands | review + run the documented curl flows unmodified |
| DESIGN.md sections + 3 tradeoffs | DOC-01/03 | prose/architecture judgment | checklist against the required section list + the 3 tradeoffs argued |
| Mermaid diagrams | DOC-02 | visual | render on GitHub; architecture + login + cross-service sequence present + consistent with code |

---

## Validation Sign-Off

- [ ] All functional tasks have `<automated>` verify or Wave 0 dependencies
- [ ] The 3 guarantee tests named, present, and green
- [ ] Doc-only items (OPS-03, DOC-01/02/03) checklist-verified
- [ ] OPS-01 compose smoke run manually
- [ ] No watch-mode flags
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
