# Phase 3: API Gateway + S2S Security - Discussion Log

> Audit trail only. Decisions captured in 03-CONTEXT.md.

**Date:** 2026-06-27
**Phase:** 3-api-gateway-s2s-security
**Areas discussed (16 across 2 rounds):** gateway↔domain transport, single-entry scope, backend addressing, hop token strategy, OBO claims, downstream tenant binding, service-JWT signing key, service-JWT TTL/replay, validation middleware, coarse RBAC mechanism, cross-tenant guard, default posture, gateway JWT validation + public routes, edge audit vs logs, middleware stacks + rate limiting, testing approach.

---

## Round 1 — Gateway↔domain transport
- Transport: **REST edge + hand-written HTTP clients (internal JSON/HTTP)** ✓ — over a binary RPC framework / IDL transcoding (D-01)
- Entry scope: **front everything; auth routes public-passthrough** ✓ — over domain-edge-only (D-02)
- Addressing: **static env-configured targets** ✓ — over service discovery (D-03)

## Round 1 — On-behalf-of propagation
- Hop token: **gateway mints a fresh aud-bound service JWT (token exchange)** ✓ — over forward-original-user-JWT (D-04)
- OBO claims: **embed user context as claims** ✓ — over identity-only + separate context (D-05)
- Downstream bind: **tenant_id from validated claims only → RunInTenantTx** ✓ — over plaintext x-tenant-id header (D-06)

## Round 1 — Service JWT design (S2S-01)
- Signing key: **dedicated service-signing key, distinct kid** ✓ — over reuse-user-key / per-service keys (D-07)
- TTL/replay: **~60s aud-bound, no blocklist** ✓ — over longer TTL + jti blocklist (D-08)
- Validation: **middleware sig+iss+aud==self+exp; key via JWKS** ✓ — over static public key (D-09)

## Round 1 — Coarse RBAC + cross-tenant guard
- Coarse RBAC: **static declarative route→role map (no PDP)** ✓ — over config-file-driven (D-10)
- Tenant guard: **path-embedded tenant compared to JWT tenant_id → 403** ✓ — over rely-on-downstream-RLS (D-11)
- Posture: **authenticated-by-default; role only where specified** ✓ — over strict allowlist (D-12)

## Round 2
- JWT validation: **JWKS auto-refresh + jwt.Verify + public allowlist + D-19 401** ✓ — over static public key (D-13)
- Edge audit: **structured zerolog at edge; DB audit stays at PDP/auth** ✓ — over gateway writes audit rows (D-14)
- Middleware + rate limiting: **define both chains; defer rate limiting** ✓ — over build-edge-rate-limiting-now (D-15)
- Testing: **test-only stub HTTP service + the 4 guarantee tests** ✓ — over defer-to-Phase-4 (D-16)

## Claude's Discretion
- Route→role map entries, service-JWT claim field names, HTTP client pool/keepalive + proxy timeouts, JWKS cache interval, stub-service internals.

## Deferred Ideas
- Edge rate limiting, domain→domain S2S (Phase 4+), mTLS/SPIFFE (prod), gateway-side DB audit, real domain services + full demo (Phase 4).
