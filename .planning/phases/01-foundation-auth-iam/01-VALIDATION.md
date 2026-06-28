---
phase: 1
slug: foundation-auth-iam
status: draft
nyquist_compliant: false
wave_0_complete: false
created: 2026-06-26
---

# Phase 1 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution. Derived from `01-RESEARCH.md` → ## Validation Architecture. Integration tests run against real Postgres + Redis via testcontainers-go (D-22). The three guarantee tests are first-class deliverables.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Go `testing` + `testify` (`require`) + `testcontainers-go` v0.43.0 (`modules/postgres`, `modules/redis`) |
| **Config file** | none — Go discovers `*_test.go`; `TestMain` starts/stops containers once per package |
| **Quick run command** | `go test ./internal/... -short` (unit only, no containers) |
| **Full suite command** | `make test` → `go test ./... -count=1` (spins containers) |
| **Estimated runtime** | ~30–90 s (container startup dominates; reused per package) |

---

## Sampling Rate

- **After every task commit:** Run `go test ./<touched-package>/... -count=1` (+ `-short` for fast unit subset)
- **After every plan wave:** Run `make test` (full suite incl. containers)
- **Before `/gsd-verify-work`:** Full suite green AND the three guarantee tests explicitly green
- **Max feedback latency:** ~90 seconds

---

## Per-Task Verification Map

> Task IDs are assigned by the planner; rows below are keyed by requirement + test seam. `File Exists ❌ W0` = test file is a Wave 0 deliverable (does not exist yet — greenfield).

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| TBD | TBD | TBD | AUTH-01 | — | login → EdDSA JWT(15m) + refresh; JWKS returns matching pub key | integration | `go test ./internal/auth/... -run TestLoginIssuesEdDSA` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | AUTH-02 | T-session | refresh issues new access without re-login | integration | `go test ./internal/auth/... -run TestRefreshRotation` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | AUTH-03 | T-refresh-theft | revoke → jti rejected on subsequent refresh (Redis blocklist) | integration | `go test ./internal/auth/... -run TestRevokeBlocksRefresh` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | AUTH-04 | T-alg-confusion | `alg=none` + `HS256`-with-pubkey token → 401, not 500/200 | unit+integration | `go test ./internal/platform/jwt/... -run TestAlgNoneRejected` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | AUTH-05 | — | access token carries `tenant_id`+`roles[]` only, no permissions | unit | `go test ./internal/platform/jwt/... -run TestClaimShape` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | TEN-01 | — | create tenant + seed first admin | integration | `go test ./internal/auth/... -run TestCreateTenantSeedsAdmin` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | TEN-02, TEN-03 | T-tenant-bleed | tenant-scoped reads; RLS active under `SET LOCAL` | integration | `go test ./internal/platform/db/... -run TestRLSScoped` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | TEN-04 | T-idor | cross-tenant IDOR denied by RLS (no `WHERE tenant_id`) | integration | `go test ./internal/platform/db/... -run TestCrossTenantDenied` | ❌ W0 | ⬜ pending |
| TBD | 01-04, 01-05 | 3, 4 | AUDIT-01 | T-repudiation | every auth event → audit row with required fields (login + login_failed in 01-04; refresh + revoke + reuse_detected DENY in 01-05) | integration | `go test ./internal/auth/... -run 'TestLoginIssuesEdDSA|TestRefreshRotation|TestRevokeBlocksRefresh|TestRefreshReuseRevokesFamily'` | ❌ W0 | ⬜ pending |
| TBD | TBD | TBD | AUDIT-02 | T-audit-tamper, T-token-leak | append-only (no UPDATE/DELETE for app_user); no token in rows | integration | `go test ./internal/platform/audit/... -run TestAuditAppendOnly` | ❌ W0 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

### The Three Guarantee Tests (must be meaningful, non-trivially-passing)

1. **`alg=none` rejection (AUTH-04)** — seam: shared `jwt.Verify`. Assert (a) hand-crafted `{"alg":"none"}` token → error mapped to **401**; (b) HS256-signed-with-Ed25519-pubkey token also rejected. Non-trivial: a legitimately signed EdDSA token MUST pass the same function (else reject-everything passes falsely). Malicious tokens built manually (base64url header.payload + empty/forged sig).
2. **RLS cross-tenant denial / IDOR (TEN-04)** — seam: `RunInTenantTx` + bare `SELECT` with **no `WHERE tenant_id`**, connected as **`app_user`**. Setup: seed `acme` + `globex`, a user in each. Assert tenant-A context returns only A's rows / zero B rows. Non-trivial: tenant-B context returns B's row (proves filtering-by-context, not always-empty); assert `FORCE ROW LEVEL SECURITY` present.
3. **Append-only audit (AUDIT-02)** — seam: `app_user` against `audit_events`. Assert (a) `INSERT` succeeds; (b) `UPDATE`/`DELETE` fail with permission-denied (`42501`); (c) after login/refresh/revoke/failed-login, no column matches `LIKE 'eyJ%'` and no submitted password appears. Non-trivial: INSERT must succeed (grant isn't deny-all) and ≥1 real audit row exists before the leak-grep.

---

## Wave 0 Requirements

- [ ] `internal/platform/jwt/verify_test.go` — AUTH-04, AUTH-05 (alg allowlist + claim shape)
- [ ] `internal/platform/db/rls_test.go` — TEN-02/03/04 (RLS scoping + cross-tenant denial)
- [ ] `internal/platform/audit/audit_test.go` — AUDIT-01/02 (append-only + no-leak)
- [ ] `internal/auth/auth_integration_test.go` — AUTH-01/02/03, TEN-01 (login/refresh/revoke round-trips)
- [ ] `internal/testsupport/containers.go` — shared `TestMain` helpers: `StartPostgres()` (applies migrations + creates `app_user`), `StartRedis()`, role-scoped connection accessors (`migrations_user` + `app_user`)
- [ ] Framework install: `go get` testcontainers-go + `modules/postgres` + `modules/redis` + testify (none present — greenfield)
- [ ] Early environment probe: `docker info` / `go version` task before any testcontainers-based test (greenfield env, Docker/Go not yet verified)

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| `docker-compose up` brings the stack up clean | (OPS-01, Phase 4) | Full compose orchestration is exercised end-to-end in Phase 4; Phase 1 only needs the auth service + PG + Redis reachable | `docker compose up`, then `curl localhost:<port>/healthz` and `/.well-known/jwks.json` |

*All Phase-1 success criteria (the 5 in ROADMAP) have automated verification above.*

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 90s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
