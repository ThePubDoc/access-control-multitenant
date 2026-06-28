---
phase: 3
slug: api-gateway-s2s-security
status: approved
nyquist_compliant: true
wave_0_complete: false  # test files are written TDD-first WITHIN each plan task (RED-first), not as a separate pre-wave
created: 2026-06-27
---

# Phase 3 — Validation Strategy

> Derived from `03-RESEARCH.md` → ## Validation Architecture. Phase 3 is crypto + routing; the guarantee tests run **in-process** (httptest JWKS + a stub HTTP server) — no testcontainers needed. The 4 S2S guarantee tests are first-class deliverables (parallel to earlier phases').
>
> **nyquist_compliant: true** — every requirement maps to an automated `<automated>` verify (checks 8a–8c satisfied); no 3 consecutive tasks lack automated verify. `wave_0_complete` stays false because the test files are produced TDD-first inside each plan task (RED before GREEN), not as a separate Wave-0 commit.
>
> **D-16 note:** CONTEXT.md D-16 says "testcontainers for JWKS/Redis where needed" — for Phase 3 (crypto + routing) nothing genuinely needs a container, so JWKS is served in-process via `httptest` and a stub HTTP server is used. This satisfies D-16's intent (real verification, no mocks of the crypto/routing under test) without standing up containers.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Go `testing` + `testify` (require/assert) |
| **Config file** | none |
| **Quick run command** | `go test ./internal/gateway/... ./internal/platform/jwt/... -race` |
| **Full suite command** | `go test ./... -race -count=1` |
| **Real infra** | none for guarantee tests — in-process httptest JWKS + in-process stub HTTP server; inject a `Verifier` interface (mirror `pap.Verifier`) to substitute an in-process keypair |

---

## Sampling Rate

- **After every task commit:** `go test ./internal/gateway/... ./internal/platform/jwt/... -race`
- **After every plan wave:** `go test ./... -race -count=1`
- **Before `/gsd-verify-work`:** full `-race` suite green + all 6 named tests pass
- **Max feedback latency:** ~20–40 s (no container startup)

---

## Per-Task Verification Map

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| 03-03-T3 | 03-03 | 3 | DOM-01 / S2S-02 (SC-1) | forged-header | valid JWT+tenant → routed to stub HTTP; stub got tenant_id from the VALIDATED service JWT, no user JWT forwarded | integration | `go test ./internal/gateway -run TestTenantPropagationRoundTrip -race` | ❌ W0 | ⬜ pending |
| 03-02-T2 | 03-02 | 2 | DOM-01 (SC-2) | cross-tenant IDOR | JWT tenant A → /api/v1/tenants/{B}/... → 403 before any internal HTTP call (stub records zero calls) | integration | `go test ./internal/gateway -run TestCrossTenantPath403 -race` | ❌ W0 | ⬜ pending |
| 03-03-T2 | 03-03 | 3 | S2S-01 (SC-3) | missing-aud replay | inbound HTTP wrong aud → 401 Unauthorized; correct aud → OK; no token → 401 | unit | `go test ./internal/gateway -run TestServiceAuthMiddlewareAudience -race` | ❌ W0 | ⬜ pending |
| 03-02-T2 | 03-02 | 2 | DOM-01 (SC-4) | — | coarse RBAC: required role passes; missing role → 403; NO PDP dependency wired into the gateway | unit | `go test ./internal/gateway -run TestCoarseRBACRouteRole -race` | ❌ W0 | ⬜ pending |
| 03-02-T1 | 03-02 | 2 | DOM-01 (D-13) | — | missing/expired/invalid user JWT on a protected route → D-19 401 (not 500) | unit | `go test ./internal/gateway -run TestUserJWTInvalid401 -race` | ❌ W0 | ⬜ pending |
| 03-01-T2 | 03-01 | 1 | S2S-01 | alg-confusion | MintService(aud)+VerifyService round-trip succeeds; alg=none/HS256 forgery rejected | unit | `go test ./internal/platform/jwt -run TestServiceTokenMintVerify -race` | ❌ W0 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

### Non-trivial assertions (per required test)

1. **TestTenantPropagationRoundTrip (SC-1):** seam = gateway→stub HTTP. The stub records the validated service-JWT claims it received; assert it got `tenant_id` (matching the user JWT's tenant) AND that NO user JWT was forwarded/parsed downstream (token exchange). Non-trivial: the stub must actually be reached (positive route) so this isn't a no-op.
2. **TestCrossTenantPath403 (SC-2):** seam = tenant-guard middleware. JWT tenant A → `/api/v1/tenants/{B}/...` → 403 and the stub records **zero** calls (rejected before proxy). Non-trivial: same path with matching tenant `{A}` reaches the stub (proves the guard isn't deny-all).
3. **TestServiceAuthMiddlewareAudience (SC-3):** seam = receiving middleware. A token with `aud=other-service` → `401 Unauthorized`; a correct `aud=self` token → handler runs; a no-token request → 401. Non-trivial: the correct-aud positive case must pass through.
4. **TestCoarseRBACRouteRole (SC-4):** seam = RBAC middleware. roles[] containing the required role → pass; missing → 403. Non-trivial: assert no PDP client is constructed/called by the gateway (compile-time: gateway imports no PDP client) — coarse decision from claims only.
5. **TestUserJWTInvalid401 (D-13):** missing / expired / wrong-iss / alg=none user token on a protected route → D-19 401 envelope (assert status 401 + envelope shape, not 500).
6. **TestServiceTokenMintVerify (S2S-01):** mint an aud-bound EdDSA service token, verify it (iss=gateway, aud=self) → claims round-trip; a forged alg=none / HS256-with-pubkey token → rejected (reuse the EdDSA-allowlist guarantee).

---

## Wave 0 Requirements

- [ ] `internal/gateway/middleware/auth_test.go` — user-JWT validation + 401 envelope (D-13)
- [ ] `internal/gateway/middleware/rbac_test.go` — coarse RBAC (SC-4)
- [ ] `internal/gateway/middleware/tenantguard_test.go` — cross-tenant 403 (SC-2)
- [ ] service-auth middleware test — aud validation (SC-3)
- [ ] `internal/gateway/roundtrip_test.go` — tenant propagation via stub (SC-1)
- [ ] `internal/platform/jwt/service_signer_test.go` — mint/verify + alg-confusion rejection (S2S-01)
- [ ] test stub HTTP server recording received claims/headers (D-16)
- [ ] in-process JWKS server helper (httptest serving user + service JWK sets) — no live services/containers
- [ ] **No new dependency / framework install** — all libs already in go.mod

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| `docker-compose up` includes the gateway service routing to real domain services end-to-end | (OPS-01, Phase 4) | Real domain services don't exist until Phase 4; the in-test stub stands in | Phase-4 brings up gateway+auth+pdp+user+expense and exercises a real authorized call |

*All 4 Phase-3 success criteria have automated verification above (via the stub).*

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 40s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
