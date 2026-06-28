---
phase: 01-foundation-auth-iam
plan: 04
subsystem: auth
tags: [login, argon2id, rbac, redis, lockout, enumeration]
requires:
  - phase: 01-foundation-auth-iam/01
    provides: "RunInTenantTx, pool, config, testsupport"
  - phase: 01-foundation-auth-iam/02
    provides: "jwt.Signer.SignAccess (roles[] token)"
  - phase: 01-foundation-auth-iam/03
    provides: "audit.Writer.Write"
provides:
  - "POST /api/v1/auth/login — tenant-scoped argon2id verify -> EdDSA JWT with real roles[]"
  - "Full RBAC schema (roles, permissions, role_permissions, user_roles, parent_role_id) — schema only, enforcement Phase 2"
  - "internal/platform/crypto (argon2id Hash/Verify), internal/platform/redis (client + key-builders)"
  - "TenantService.CreateTenantWithAdmin (used by the seed); D-19 error envelope + 401/403 helpers"
affects: [05-refresh, phase-2-pdp, phase-3-gateway, phase-4-domain]
tech-stack:
  added: [golang.org/x/crypto/argon2, go-playground/validator]
  patterns: ["argon2id PHC + constant-time verify", "Redis key-builder functions (no inline keys)", "generic invalid-credentials (no enumeration)", "status re-check at login (D-25)"]
key-files:
  created: [migrations/00003_rbac.sql, internal/platform/crypto/{argon2,argon2_test}.go, internal/platform/redis/{client,keys}.go, internal/auth/repo/auth_queries.sql, internal/auth/service/{tenant,login,login_helpers,uuid}.go, internal/auth/handler/{errors,login}.go, internal/auth/auth_integration_test.go]
  modified: [cmd/auth/router.go, sqlc.yaml]
key-decisions:
  - "argon2id m=19456,t=2,p=1,salt=16,key=32 (OWASP minimum), PHC-encoded, subtle.ConstantTimeCompare"
  - "Brute-force: per-(tenant,email) Redis counter, lockout threshold 5, window 15m"
  - "Unknown-tenant / unknown-email / wrong-password all return identical generic 401 (no enumeration)"
  - "tenant_slug_lookup policy on tenants resolves slug->id pre-context; hardened to USING(deleted_at IS NULL) so soft-deleted tenants are not enumerable (suspended still resolves for the D-25 denial)"
patterns-established:
  - "Login traverses validate -> Redis lockout -> RLS-scoped user load -> argon2 verify -> SignAccess -> audit"
requirements-completed: [TEN-01, AUTH-01]
coverage:
  - id: D1
    description: "create tenant + seed first admin with tenant_admin role; admin can then authenticate"
    requirement: "TEN-01"
    verification:
      - kind: integration
        ref: "internal/auth/auth_integration_test.go#TestCreateTenantSeedsAdmin"
        status: pass
    human_judgment: false
  - id: D2
    description: "valid login returns 200 + EdDSA access token whose roles[] come from real role rows, plus a refresh token"
    requirement: "AUTH-01"
    verification:
      - kind: integration
        ref: "internal/auth/auth_integration_test.go#TestLoginIssuesEdDSA"
        status: pass
    human_judgment: false
  - id: D3
    description: "failed/unknown logins return identical generic 401; brute-force lockout engages; suspended tenant/user denied; no password in any audit row"
    verification:
      - kind: integration
        ref: "internal/auth/auth_integration_test.go (TestLoginGenericForAllFailures, TestLoginLockout, TestLoginSuspendedTenantDenied)"
        status: pass
    human_judgment: false
---

## Accomplishments

Real end-to-end login complete. `TestCreateTenantSeedsAdmin` (TEN-01) + `TestLoginIssuesEdDSA` (AUTH-01) green, plus enumeration / lockout / suspended-denial / no-password-in-audit assertions. Confirmed live over HTTP against the running stack: seeded `admin@acme.test` logs in → 200 with an EdDSA token carrying `tenant_id` + `roles=[tenant_admin]` and no permissions; wrong password and unknown tenant both return identical `401 "invalid credentials"`.

The `tenant_slug_lookup` permissive policy (pre-auth routing read on the `tenants` directory only) was reviewed, documented as intentional + coherent with the refresh path, and hardened to live records.
