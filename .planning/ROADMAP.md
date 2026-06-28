# Roadmap: Multi-Tenant Access Control System

## Overview

Four phases build the vertical-slice PoC from the ground up following the hard dependency chain: schema + Auth/IAM first (everything depends on token issuance and JWKS), then the central PDP + shared PEP library (authz evaluation must exist before anything enforces it), then the API Gateway (edge PEP depends on PEP library and JWKS), and finally domain services + the design document (the full cross-service authz flow proven end-to-end, documented while code is fresh). The three mandated security guarantees — `alg=none` rejection, cross-tenant IDOR denial, and cache key isolation — are tested in the phase that first introduces the relevant invariant, not retrofitted.

## Phases

- [x] **Phase 1: Foundation + Auth/IAM** - PostgreSQL schema, Redis setup, tenant/user CRUD, JWT issuance (EdDSA), JWKS, token revocation, audit schema — the substrate everything else builds on
- [x] **Phase 2: PDP + PEP Library** - Central RBAC+ABAC decision engine (default-deny), HTTP POST /v1/authz/check API, Redis decision cache with tenant-scoped keys, cache invalidation, shared PEP library consumed by all downstream services
- [x] **Phase 3: API Gateway + S2S Security** - Edge PEP (JWT validation middleware, coarse RBAC from claims, tenant context propagation), audience-bound service JWTs, on-behalf-of user context propagation across internal HTTP hops
- [x] **Phase 4: Domain Services + Integration + Design Doc** - User Management + Expense services (ABAC approval demo), full vertical-slice wiring, docker-compose, automated guarantee tests, README, and complete design document with diagrams

## Phase Details

### Phase 1: Foundation + Auth/IAM

**Goal**: A developer can create a tenant, register a user, authenticate, and receive a cryptographically signed JWT — and the three most critical security invariants (RLS role model, SET LOCAL, alg allowlist) are encoded from the first commit so they cannot be introduced as debt.
**Mode:** mvp
**Depends on**: Nothing (first phase)
**Requirements**: TEN-01, TEN-02, TEN-03, TEN-04, AUTH-01, AUTH-02, AUTH-03, AUTH-04, AUTH-05, AUDIT-01, AUDIT-02
**Success Criteria** (what must be TRUE):
  1. `POST /auth/login` with valid tenant-scoped credentials returns a signed EdDSA JWT (15 min TTL) and a refresh token; calling `GET /.well-known/jwks.json` returns the corresponding public key set
  2. Token refresh issues a new access token without re-login; `POST /auth/revoke` invalidates the refresh token and subsequent refresh attempts with that jti are rejected (Redis blocklist)
  3. A test presenting a JWT with `"alg":"none"` to any validation path is rejected with a 401 — not a 500, not a 200
  4. The Postgres `app_user` role cannot read rows from a tenant-scoped table that belong to a different tenant, even without an explicit `WHERE tenant_id` clause, because `FORCE ROW LEVEL SECURITY` + `SET LOCAL app.tenant_id` is active
  5. Every auth event (login, refresh, revoke, failed attempt) produces a structured audit record with `tenant_id`, `actor_id`, `action`, `verdict`, and `timestamp`; no raw token or secret appears in any audit row
**Plans**: 5 plans
  - [x] 01-01-PLAN.md — Walking Skeleton: scaffold + goose migrations + RLS role model + RunInTenantTx + cross-tenant denial test (Wave 1) [TEN-02/03/04]
  - [x] 01-02-PLAN.md — EdDSA signer/verifier (alg=none guarantee test) + JWKS endpoint + claim shape (Wave 2) [AUTH-04/05]
  - [x] 01-03-PLAN.md — Append-only audit schema + synchronous Writer + append-only/no-leak guarantee test (Wave 2) [AUDIT-01/02]
  - [x] 01-04-PLAN.md — Tenant+admin seed, login flow (argon2id + EdDSA + real roles), RBAC schema, brute-force, audit (Wave 3) [TEN-01, AUTH-01]
  - [x] 01-05-PLAN.md — Refresh rotation + reuse-detection, revocation (Redis blocklist + durable PG), idempotent seed CLI (Wave 4) [AUTH-02/03]

### Phase 2: PDP + PEP Library

**Goal**: Any service in the system can ask "can this user perform this action on this resource in this tenant?" and receive a fast, correct, default-deny answer — with authorization decisions cached under a tenant-scoped Redis key so cache poisoning across tenants is structurally impossible.
**Mode:** mvp
**Depends on**: Phase 1
**Requirements**: RBAC-01, RBAC-02, RBAC-03, ABAC-01, ABAC-02, ABAC-03, ABAC-04
**Success Criteria** (what must be TRUE):
  1. `POST /v1/authz/check {tenant_id, user_id, "expense", resource_id, "approve"}` returns DENY for a user with no matching role or policy, even if the resource type has never been configured — closed-world default-deny is the first invariant the engine encodes
  2. A tenant admin can create a role, assign permissions to it, and assign it to a user at runtime (no service restart); a subsequent `CheckPermission` for that user reflects the new grant within one cache TTL cycle
  3. Role hierarchy works: a role assigned a parent role inherits the parent's permissions; `CheckPermission` returns ALLOW for an inherited permission without it being explicitly listed on the child role
  4. An ABAC policy rule evaluates subject and resource attributes (e.g., `user.department == expense.department AND amount <= user.approval_limit`); a user who fails the attribute check receives DENY even if their role would otherwise allow the action
  5. A test proves cache isolation: user A's cached ALLOW decision for tenant X does not resolve when the cache key is queried with tenant Y's `tenant_id` prefix — the composite key `authz:{tenant_id}:{user_id}:{resource_type}:{resource_id}:{action}` enforces this structurally
**Mode:** mvp
**Plans**: 4 plans
  - [x] 02-01-PLAN.md — Toolchain (sqlc) + JSON DTOs + chi router + 00005 schema + closed-world DENY PDP HTTP + fail-closed PEP (Wave 1) [ABAC-02, ABAC-03]
  - [x] 02-02-PLAN.md — RBAC recursive-CTE effective-permissions + hierarchy + wildcard gate wired into the engine (Wave 2) [RBAC-02, RBAC-03]
  - [x] 02-03-PLAN.md — ABAC typed-condition engine (@-RHS A2 + coercion + D-07 trust boundary) + deny-overrides + per-decision audit (Wave 3) [ABAC-01]
  - [x] 02-04-PLAN.md — Versioned tenant-scoped decision cache + PAP runtime CRUD + version INCR + demo seed + pdp compose service (Wave 4) [ABAC-04, RBAC-01]

### Phase 3: API Gateway + S2S Security

**Goal**: All inbound REST traffic passes through a single validated choke point that enforces JWT correctness and tenant context before any request reaches a domain service — and service-to-service HTTP calls carry audience-bound credentials so no service trusts a plaintext identity header.
**Mode:** mvp
**Depends on**: Phase 2
**Requirements**: DOM-01, S2S-01, S2S-02
**Success Criteria** (what must be TRUE):
  1. A request with a valid JWT and the correct tenant scope is routed to the downstream HTTP service with `tenant_id` injected into HTTP headers (`X-Tenant-Id`); the downstream service can extract it without parsing the JWT again
  2. A request whose JWT belongs to tenant A but targets a resource path owned by tenant B is rejected at the gateway with a 403 before the request reaches any domain service
  3. An inbound HTTP call between services carrying a service JWT with the wrong `aud` claim (wrong target service) is rejected by the receiving service's middleware with a 401 Unauthorized
  4. The gateway enforces coarse RBAC (route-level role check) using JWT claims only — no PDP call — so the gateway adds zero PDP latency for role checks that can be answered from claims alone
**Plans**: 4 plans
  - [x] 03-01-PLAN.md — Dedicated service-signing key (distinct kid) + MintService/VerifyService (aud-bound ~60s EdDSA) + gateway config (Wave 1) [S2S-01]
  - [x] 03-02-PLAN.md — Gateway edge middleware: user-JWT validation (JWKS auto-refresh) + coarse RBAC route→role + cross-tenant 403 guard + D-19 401 (Wave 2) [DOM-01]
  - [x] 03-03-PLAN.md — Token-exchange outbound + receiving aud==self middleware (401 Unauthorized) + stub HTTP server + tenant-propagation round-trip (Wave 3) [S2S-01, S2S-02]
  - [x] 03-04-PLAN.md — Reverse-proxy + merged two-key JWKS + stateless cmd/gateway boot + gateway compose service (Wave 4) [DOM-01, S2S-01]

### Phase 4: Domain Services + Integration + Design Doc

**Goal**: A reviewer can run `docker-compose up`, execute the seed script, and observe a complete cross-service authorization flow — User Management enforcing RBAC-gated user CRUD and Expense enforcing ABAC-gated approval — with every authn/authz decision audited, and a design document that explains every architectural decision made during implementation.
**Mode:** mvp
**Depends on**: Phase 3
**Requirements**: DOM-02, DOM-03, AUDIT-01, AUDIT-02, OPS-01, OPS-02, OPS-03, DOC-01, DOC-02, DOC-03
**Success Criteria** (what must be TRUE):
  1. `docker-compose up` starts gateway, auth/IAM, PDP, user-mgmt, expense, Postgres, and Redis with no manual steps; a seed script populates two tenants with users and roles; the demo flows documented in README run without modification
  2. The three automated guarantee tests all pass: (a) cross-tenant IDOR denial — a user from tenant A cannot read or modify any resource belonging to tenant B via any API endpoint; (b) `alg=none` JWT rejection — tested end-to-end through the gateway, not just unit-tested; (c) cache key isolation — a role change in tenant A does not produce a stale ALLOW for a different user in tenant B
  3. Expense approval by a user who passes the ABAC rule (`user.department == expense.department AND amount <= user.approval_limit`) returns 200; the same user attempting approval with an amount above their limit returns 403 with a structured error — and both decisions appear in the audit log with verdict and matched policy
  4. The design document covers all required sections (HLD, authn/authz flows, isolation strategy, RBAC+ABAC model, S2S security, data models, scalability, security/compliance, operations) and explicitly documents the tradeoffs: in-house RBAC+ABAC vs OPA/Cedar, shared-DB+RLS vs schema-per-tenant, service JWTs vs mTLS/SPIFFE
  5. Architecture diagram, login sequence diagram, and cross-service authorized-call sequence diagram are present and consistent with the running implementation
**UI hint**: no
**Plans**: 6 plans
  - [x] 04-01-PLAN.md — Shared contracts: 2 domain JSON DTO sets + chi routers + expenses migration 00006 + sqlc queries + gateway multi-backend seams/routes/edge-REST→internal-HTTP map (Wave 1) [DOM-02, DOM-03]
  - [x] 04-02-PLAN.md — User-Mgmt slice: cmd/user + per-request PEP + escalation guard + audit (Wave 2) [DOM-02, AUDIT-01/02]
  - [x] 04-03-PLAN.md — Expense slice: cmd/expense + approve-from-row ABAC (200/403) + audit (Wave 2) [DOM-03, AUDIT-01/02]
  - [x] 04-04-PLAN.md — In-process full-stack e2e harness + the 3 guarantee tests + ABAC/authz/audit tests + seed extension (Wave 3) [OPS-02, DOM-02/03, AUDIT-01/02]
  - [x] 04-05-PLAN.md — docker-compose user/expense/one-shot-seed + README quickstart/demo flows/guarantees (Wave 4) [OPS-01, OPS-03]
  - [x] 04-06-PLAN.md — docs/DESIGN.md: all sections + the 3 argued tradeoffs + 3 Mermaid diagrams (Wave 5) [DOC-01/02/03]

## Progress

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. Foundation + Auth/IAM | 5/5 | Done — UAT 12/12 passed (no git) | 2026-06-27 |
| 2. PDP + PEP Library | 4/4 | Done — UAT 8/8 (live HTTP pending, no git) | 2026-06-27 |
| 3. API Gateway + S2S Security | 4/4 | Done — UAT 7/7 (live e2e pending, no git) | 2026-06-27 |
| 4. Domain Services + Integration + Design Doc | 6/6 | Done — UAT 10/10 + live compose demo (no git) | 2026-06-27 |
