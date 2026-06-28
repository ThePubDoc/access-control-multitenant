# Phase 3: API Gateway + S2S Security - Context

**Gathered:** 2026-06-27
**Status:** Ready for planning

<domain>
## Phase Boundary

Phase 3 puts a single validated REST choke point in front of the system: the gateway terminates REST, validates the user JWT (JWKS), enforces coarse route-level RBAC from claims alone (no PDP call), guards against cross-tenant addressing, and then reaches domain services over internal HTTP carrying an **audience-bound signed service JWT** that propagates the user context on-behalf-of — so no service ever trusts a plaintext identity header.

**In scope:** `cmd/gateway` (chi REST edge + HTTP clients to domain services); user-JWT validation via JWKS; public-route passthrough (auth/JWKS/health); static route→role coarse RBAC; path-tenant vs JWT-tenant 403 guard; **token-exchange OBO** (gateway mints a fresh aud-bound service JWT per hop); a **dedicated service-signing key** + service JWKS; the receiving-service HTTP middleware (sig+iss+aud+exp → 401 Unauthorized); edge structured logging; a test-only stub HTTP service + the 4 guarantee tests (tenant propagation, cross-tenant 403, wrong-aud 401, coarse RBAC).

**Out of scope (later/deferred):** the real User Management + Expense domain services and the full end-to-end demo (Phase 4); edge rate limiting (deferred); domain→domain S2S calls (Phase 4+); mTLS/SPIFFE (prod). The gateway does NOT call the PDP — fine-grained authz stays in the domain services' embedded PEP (Phase 4).

Phase requirements (REQUIREMENTS.md / ROADMAP.md): DOM-01, S2S-01, S2S-02.

**Depends on:** Phase 1 (`jwt.Verify`/`Signer`/JWKS, config, logging, D-19 envelope, chi) + Phase 2 (`internal/authz` PEP, `internal/authz/dto` JSON DTOs + chi middleware patterns from `cmd/pdp`).
</domain>

<decisions>
## Implementation Decisions

### Gateway Transport & Topology
- **D-01:** Gateway = **chi REST edge holding hand-written HTTP clients** to domain services; translates edge REST ↔ internal HTTP per route. Domain services (Phase 4) are HTTP/JSON. The PDP is called by the services' embedded PEP, NOT by the gateway.
- **D-02:** **Single front door** — the gateway fronts ALL `/api/v1/*`. Public passthrough (no JWT): `/api/v1/auth/{login,refresh,revoke}`, `/.well-known/jwks.json`, `/healthz` (reverse-proxied to the REST auth service). Everything else requires a valid JWT.
- **D-03:** Backend addresses from `APP_` env (`APP_AUTH_SVC_URL`, `APP_USER_SVC_ADDR`, `APP_EXPENSE_SVC_ADDR`, …) → docker-compose service names. Service discovery / mesh documented as the prod path.

### On-Behalf-Of Propagation
- **D-04:** **Token exchange** — the gateway validates the user access token, then mints a NEW short-lived service JWT bound to the target service (`aud`=that service). The original user token never travels internally (strong per-hop audience binding; a leaked internal token can't replay elsewhere).
- **D-05:** The service JWT **embeds OBO user context**: `iss`=gateway, `aud`=target-service, `exp`(~60s), `sub`=user_id, `tenant_id`, `roles[]`, and an `act`/obo marker = gateway. One signed token = service identity + on-behalf-of user context.
- **D-06:** The downstream service obtains `tenant_id` **ONLY from the validated service-JWT claims** (middleware → ctx) → `RunInTenantTx`. A raw/plaintext tenant header (e.g. `X-Tenant-Id`) is NEVER trusted (S2S-02). Missing/invalid token → reject.

### Service JWT (S2S-01)
- **D-07:** **Dedicated service-signing Ed25519 key**, distinct `kid` from the user-token key — separates the user-token and service-token trust domains. The gateway is the sole minter in Phase 3; the public key is exposed via JWKS.
- **D-08:** ~**60s TTL**, audience-bound, `iss`=gateway; **no jti blocklist** (short TTL + audience binding is the replay mitigation).
- **D-09:** The receiving service's **inbound HTTP middleware** validates signature (EdDSA allowlist) + `iss`=gateway + `exp` + **`aud`==self**; wrong/missing/expired `aud` → `401 Unauthorized` (SC-3). Verification key fetched from the service JWKS via the jwx auto-refresh cache.

### Coarse RBAC + Tenant Guard (gateway)
- **D-10:** **Static declarative route→required-role map** (`{method, path-prefix, required-role}`); the gateway checks JWT `roles[]` membership (simple membership — no hierarchy resolution, no PDP call) → zero PDP latency (SC-4). e.g. `/api/v1/admin/*` → `tenant_admin`.
- **D-11:** **Cross-tenant guard** — tenant-addressable routes carry a tenant id in the path (e.g. `/api/v1/tenants/{tid}/...`); the gateway compares `{tid}` to the JWT's `tenant_id` → **403 on mismatch BEFORE proxying** (SC-2). Non-tenant-addressed routes are implicitly JWT-tenant-scoped; downstream RLS remains defense-in-depth.
- **D-12:** Posture = **authenticated-by-default** (any post-public route requires a valid JWT); a role is required only where the map specifies; fine-grained authz still happens in the service via PEP→PDP.

### Validation, Audit, Middleware, Testing
- **D-13:** Gateway validates the user JWT via **JWKS fetched from the auth service** (jwx auto-refresh, D-27) + the existing `jwt.Verify` (EdDSA allowlist, `iss`, `aud`=platform-api). Public-route allowlist per D-02. D-19 **401 envelope** on missing/expired/invalid. Middleware order: `request-id → auth → coarse-RBAC → tenant-guard → proxy`.
- **D-14:** The gateway is **stateless (no DB)** — structured zerolog for edge denials (tenant_id, user_id, route, verdict, request_id); the authoritative append-only AUDIT-01 rows stay at the **PDP** (every authz decision) + **auth** (login events). `request_id` correlates edge logs to downstream audit rows. (Deliberate tradeoff — keeps the edge stateless.)
- **D-15:** HTTP middleware chains — gateway **OUTBOUND**: inject the minted service JWT (`Authorization: Bearer`) + request-id (`X-Request-Id`) header + bounded deadline. Service **INBOUND**: recovery → logging → service-JWT validation (→ ctx claims). **Edge rate limiting DEFERRED** (not a DOM-01/S2S requirement; Phase-1 Redis lockout already covers auth brute-force; documented as prod hardening).
- **D-16:** Testing — a **test-only stub HTTP service** recording received headers/validated claims. Guarantee tests: **tenant_id propagation round-trip** (SC-1 — stub received tenant_id from the validated service JWT, no user-JWT re-parse), **cross-tenant → 403** (SC-2), **wrong-aud → 401** (SC-3, via the service middleware), **coarse-RBAC route role check** (SC-4). testcontainers for JWKS/Redis where needed.

### Claude's Discretion
- Exact route→role map entries; service-JWT claim field names; gateway HTTP client pool/keepalive + proxy timeout tuning; JWKS cache refresh interval; stub-service internals.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Project Scope
- `.planning/PROJECT.md` — constraints, core value
- `.planning/REQUIREMENTS.md` — Phase 3 reqs: DOM-01, S2S-01, S2S-02
- `.planning/ROADMAP.md` (Phase 3 section) — goal + 4 success criteria

### Research
- `.planning/research/SUMMARY.md`, `ARCHITECTURE.md` — gateway = edge PEP, tenant_id into HTTP headers, service-JWT pattern
- `.planning/research/PITFALLS.md` — forged X-Tenant-ID bypass, missing `aud` validation, unauthenticated internal HTTP calls

### Conventions
- `.claude/CLAUDE.md` — S2S = signed service JWTs (audience-bound), chi, net/http middleware

### Prior phases (dependency — reuse)
- `.planning/phases/01-foundation-auth-iam/01-CONTEXT.md` + SUMMARYs — `jwt.Verify`/`Signer`/JWKS, D-19 envelope, JWKS endpoint, config/logging
- `.planning/phases/02-pdp-pep-library/02-CONTEXT.md` + SUMMARYs — `internal/authz` PEP, `internal/authz/dto` JSON DTOs, `cmd/pdp` HTTP server + middleware wiring (the pattern the service inbound middleware follows)

</canonical_refs>

<code_context>
## Existing Code Insights (reuse)

### Reusable Assets
- `internal/platform/jwt` — `Signer` (mint), `Verify` (EdDSA allowlist), `JWKS()`; extend the Signer for the dedicated service-signing key (D-07) + add service-token mint/verify with aud binding.
- `cmd/pdp` HTTP server + chi middleware chain — the template for the gateway's outbound and the services' inbound middleware.
- `internal/authz/dto` JSON DTOs + chi routers — for any new contract (domain-service DTOs in Phase 4; the stub HTTP service for tests).
- `internal/platform/config` (viper APP_), `internal/platform/logging` (request-id mw, zerolog), `internal/authz` PEP (consumed by domain services in Phase 4, not the gateway).
- `go-redis` (only if rate limiting is later un-deferred).

### Established Patterns (extend)
- EdDSA + WithValidMethods allowlist for the service-token verifier; jwx auto-refresh JWKS cache for both user and service keys.
- D-19 error envelope at the edge; `RunInTenantTx` in the (Phase-4) services driven by the claims the gateway propagates.

### Integration Points
- The gateway is the front door Phase-4 domain services sit behind (edge REST → internal HTTP).
- The service-JWT validation middleware → ctx-claims → `RunInTenantTx` is the pattern every Phase-4 service implements.
- The OBO claim shape (D-05) is the contract domain services read for subject/tenant/roles.

</code_context>

<specifics>
## Specific Ideas

- SC-1↔S2S-02 reconciliation is the crux: `tenant_id` reaches the downstream "in an HTTP header" but ONLY inside the validated service JWT, never a raw plaintext header.
- The 4 guarantee tests parallel the earlier phases' guarantee tests as first-class deliverables.
- The stub HTTP service unblocks gateway/S2S testing before Phase-4 services exist.
</specifics>

<deferred>
## Deferred Ideas

- **Edge rate limiting** (per-tenant/IP token bucket) — prod hardening; not a Phase-3 requirement.
- **Domain→domain S2S** (services calling each other) — Phase 4+; Phase 3's minter is the gateway only.
- **mTLS / SPIFFE/SPIRE** — production S2S upgrade path (design-doc only).
- **Gateway-side DB audit** — considered; chose stateless edge + structured logs + downstream audit (D-14).
- **Real domain services + full docker-compose demo** — Phase 4.

</deferred>

---

*Phase: 03-api-gateway-s2s-security*
*Context gathered: 2026-06-27*
