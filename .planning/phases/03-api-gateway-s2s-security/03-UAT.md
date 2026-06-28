---
status: passed
phase: 03-api-gateway-s2s-security
source: [03-01-SUMMARY.md, 03-02-SUMMARY.md, 03-03-SUMMARY.md, 03-04-SUMMARY.md]
started: 2026-06-27T10:00:00.000Z
updated: 2026-06-27T10:00:00.000Z
result: 7/7 test-proven items confirmed; 1 item (live full-stack bring-up) documented manual-pending (not a failure; real domain services land in Phase 4)
mode: consolidated-evidence
note: |
  Evidence-backed confirmation — items 1-7 exercised via the test suite (in-process: httptest JWKS +
  stub HTTP server, no containers) this session, re-run independently by the orchestrator, and confirmed
  by the user. Item 8 (live full-stack bring-up) is honestly manual-pending; the gateway/S2S logic is
  proven in-process by items 1-7.
---

## Current Test

number: done
name: Consolidated confirmation
expected: |
  Items 1-7 confirmed by the user (reply "y"); item 8 left documented manual-pending.
awaiting: none — UAT complete (7/7 confirmed, 1 manual-pending)

## Tests

### 1. Service token mint/verify, aud-bound (S2S-01)
expected: gateway mints an aud-bound ~60s EdDSA service JWT (distinct service kid) carrying OBO claims; VerifyService round-trips; wrong-aud rejected; alg=none/HS256 forgery rejected (EdDSA allowlist).
evidence: TestServiceTokenMintVerify PASS (round-trip + 5 rejections).
result: pass

### 2. Invalid user JWT → 401 (DOM-01)
expected: missing / expired / wrong-iss / alg=none user token on a protected gateway route → D-19 401 envelope (not 500).
evidence: TestUserJWTInvalid401 PASS.
result: pass

### 3. Coarse RBAC from claims, no PDP (SC-4)
expected: a role-gated route with the required role passes; missing role → 403; the gateway imports/calls NO PDP client (zero PDP latency).
evidence: TestCoarseRBACRouteRole PASS; TestGatewayImportsNoPDPClient (go list -deps) asserts no PDP dependency.
result: pass

### 4. Cross-tenant path → 403 before proxy (SC-2)
expected: a JWT for tenant A targeting /api/v1/tenants/{B}/... → 403 at the gateway BEFORE any internal HTTP call (downstream never invoked); a matching-tenant request reaches downstream (not deny-all).
evidence: TestCrossTenantPath403 PASS (sentinel next-handler uninvoked on mismatch; invoked on match).
result: pass

### 5. Wrong-aud HTTP → 401 Unauthorized (SC-3)
expected: the receiving service middleware validates sig(EdDSA)+iss=gateway+exp+aud==self; wrong/missing/expired aud + alg=none/HS256 → 401 Unauthorized; correct aud passes.
evidence: TestServiceAuthMiddlewareAudience PASS (7 cases).
result: pass

### 6. Tenant propagation via validated service JWT (SC-1, S2S-02)
expected: valid JWT+tenant → routed to the downstream HTTP stub; the stub receives tenant_id FROM the validated service JWT (not a plaintext header), and NO user JWT is forwarded internally (token exchange).
evidence: TestTenantPropagationRoundTrip PASS; greps confirm user-token-never-forwarded + tenant-from-claims-only.
result: pass

### 7. Single front door: merged two-key JWKS + stateless gateway (DOM-01, S2S-01)
expected: gateway serves its OWN /.well-known/jwks.json with exactly 2 keys (distinct user + service kids); reverse-proxies /api/v1/auth/* to auth; /healthz local; protected route no-token → 401; gateway opens no DB/Redis.
evidence: TestMergedJWKSTwoKeys (len(keys)==2, distinct kids) + TestRouter + statelessness boot tests PASS; grep confirms no pgxpool/redis/PDP in cmd/gateway + internal/gateway.
result: pass

### 8. docker-compose gateway service + live end-to-end authorized call
expected: `docker compose up` starts gateway (port 8081) alongside auth/pdp/pg/redis; a live request through the gateway → token exchange → downstream HTTP completes.
evidence: compose config valid (`docker compose config` clean), gateway service wired (SERVICE=gateway, port 8081, no DB/Redis env, depends_on auth+pdp healthy). The full stack was NOT stood up live and no end-to-end edge-REST→internal-HTTP call was driven this session (real domain services arrive in Phase 4).
result: manual-pending
