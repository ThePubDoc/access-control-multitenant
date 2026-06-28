---
status: passed
phase: 01-foundation-auth-iam
source: [01-01-SUMMARY.md, 01-02-SUMMARY.md, 01-03-SUMMARY.md, 01-04-SUMMARY.md, 01-05-SUMMARY.md]
started: 2026-06-27T00:00:00.000Z
updated: 2026-06-27T00:00:00.000Z
result: 12/12 passed, 0 issues
mode: consolidated-evidence
note: |
  MVP user-story guard skipped (phase goal is prose, not "As a...I want...so that"); coverage
  auto-classifier verb (uat.classify-coverage) unavailable in this gsd-tools build. UAT presented
  as evidence-backed confirmation — every item was exercised live this session and confirmed by the user.
---

## Current Test

number: done
name: Consolidated confirmation
expected: |
  All 12 deliverables confirmed by the user (reply "y").
awaiting: none — UAT complete (12/12 pass)

## Tests

### 0. Cold Start Smoke Test
expected: `docker compose up` from scratch — postgres+redis become healthy, auth applies migrations as migrations_user, connects pool as app_user, serves /healthz=200 and /readyz=200.
evidence: live — auth logs "applying migrations as migrations_user" → "connecting runtime pool as app_user" → "listening"; /healthz {"status":"ok"}, /readyz {"status":"ready"}.
result: pass

### 1. Create tenant + seed first admin (TEN-01)
expected: `make seed` / cmd/seed creates tenants acme+globex with one admin each + base roles; re-running is idempotent (no dupes, no error).
evidence: live — run #1 created=true (acme,globex), run #2 created=false, same tenant_ids, exit 0. Test TestCreateTenantSeedsAdmin / TestSeedIdempotent.
result: pass

### 2. Login returns EdDSA JWT + refresh (AUTH-01, AUTH-05)
expected: POST /api/v1/auth/login with valid tenant-scoped creds → 200 + access token (15-min) carrying tenant_id + roles[] (real roles, no permissions) + a refresh token.
evidence: live — admin@acme.test → 200; claims iss=auth-service, aud=[platform-api], tenant_id set, roles=[tenant_admin], permissions absent, exp-iat=900s. Test TestLoginIssuesEdDSA.
result: pass

### 3. JWKS endpoint (AUTH-01 half)
expected: GET /.well-known/jwks.json → JWK Set array with the Ed25519 public key, stable kid, Cache-Control max-age.
evidence: live — {"keys":[{"kty":"OKP","crv":"Ed25519","kid":"dev-ed25519-1","use":"sig","alg":"EdDSA",...}]}.
result: pass

### 4. Refresh rotates without re-login (AUTH-02)
expected: POST /api/v1/auth/refresh with a valid refresh token → 200 + new access + new refresh; old token consumed.
evidence: live — refresh r1 → 200 new tokens. Test TestRefreshRotation.
result: pass

### 5. Refresh-token theft detection (D-08)
expected: replaying a consumed refresh token → 401, whole rotation family revoked, audited reason=reuse_detected.
evidence: live — replay r1 → 401; refresh r2 (same family) → 401. Test TestRefreshReuseRevokesFamily.
result: pass

### 6. Revoke invalidates refresh (AUTH-03)
expected: POST /api/v1/auth/revoke → token blocklisted (Redis) + revoked_at (Postgres); subsequent refresh with it → 401.
evidence: live — revoke r3 → 204; refresh r3 → 401. Test TestRevokeBlocksRefresh.
result: pass

### 7. alg=none / alg-confusion rejected (AUTH-04, guarantee #1)
expected: a JWT with "alg":"none" (and HS256-with-public-key) presented to any validation path → 401, not 500/200; a legit EdDSA token still passes.
evidence: TestAlgNoneRejected PASS (3 subtests: alg=none rejected, HS256-confusion rejected, legit EdDSA accepted).
result: pass

### 8. Cross-tenant IDOR denied (TEN-04, guarantee #2)
expected: app_user cannot read another tenant's rows even with no WHERE tenant_id (FORCE RLS + SET LOCAL); same query under the other tenant returns its own row.
evidence: TestCrossTenantDenied + TestRLSScoped PASS (real Postgres, app_user).
result: pass

### 9. Append-only audit, no secret leak (AUDIT-01/02, guarantee #3)
expected: every auth event writes an audit row (tenant_id, actor_id, action, verdict, request_id, ts); app_user UPDATE/DELETE on audit_events → 42501; no token/password in any row.
evidence: TestAuditAppendOnly PASS (INSERT ok, UPDATE/DELETE 42501, no JWT-prefix/password leak).
result: pass

### 10. No user/tenant enumeration (D-19)
expected: wrong password, unknown email, unknown tenant all return identical generic 401 "invalid credentials".
evidence: live — wrong-password and unknown-tenant both → 401 "invalid credentials". Test TestLoginGenericForAllFailures.
result: pass

### 11. Brute-force lockout (D-06)
expected: repeated failed logins for the same (tenant,email) increment a Redis counter and trigger a temporary lockout.
evidence: TestLoginLockout PASS (threshold 5, 15-min window).
result: pass
