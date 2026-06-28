# Project Research Summary

**Project:** Multi-Tenant Access Control / IAM System
**Domain:** Enterprise SaaS IAM — RBAC+ABAC hybrid, microservices, Go
**Researched:** 2026-06-26
**Confidence:** MEDIUM

## Executive Summary

This is a take-home assignment requiring a vertical-slice PoC plus a full design document for an enterprise multi-tenant access control system. The PoC covers an API Gateway, Auth/IAM service, and two domain services (User Management, Expense Management) that together prove the core access-control mechanics: tenant-aware JWT issuance, RBAC+ABAC hybrid authorization via a central Policy Decision Point (PDP), and three-layer tenant isolation (token, data, query). Experts build this class of system with a shared-DB + tenant_id + PostgreSQL RLS stack for the data layer, a central HTTP/JSON PDP for authorization evaluation, and a thin PEP library embedded in each service for local JWT validation. The grading rubric rewards technical depth, correct security thinking, and clean distributed-systems design over feature breadth.

The recommended stack is Go 1.24+ with chi v5 for both the REST gateway and internal service-to-service communication (JSON over HTTP), pgx v5 + sqlc for type-safe tenant-scoped SQL, goose v3 for migrations, golang-jwt v5 (EdDSA/Ed25519) for token signing, lestrrat-go/jwx v2 for JWKS, go-redis v9 for decision caching, and zerolog for structured logging. sqlc is the single most important library choice: it generates a Queries struct whose every method signature includes tenantID, making accidental cross-tenant queries a compile-time failure rather than a runtime bug. GORM is explicitly excluded for this reason.

The critical risks are all security correctness issues, not performance issues at PoC scale. The top five: (1) using SET instead of SET LOCAL for RLS tenant context in a connection pool causes silent cross-tenant data leaks under concurrency; (2) using the table-owner DB role for application queries silently bypasses all RLS policies; (3) missing WithValidMethods on JWT parsing enables alg-confusion attacks; (4) omitting tenant_id from the Redis cache key causes cross-tenant cache poisoning; and (5) a default-allow PDP means any unregistered resource type is world-accessible. These must be addressed in Phase 1 and Phase 2 and each verified with a dedicated test.

## Key Findings

### Recommended Stack

The stack is Go-native, docker-compose-deployable, and designed so that multi-tenant correctness is enforced by types and conventions rather than by developer discipline. pgx v5 + sqlc is the cornerstone: sqlc generates type-safe query functions from .sql files, and every generated function takes tenantID as a parameter, making it structurally impossible to forget the tenant filter. goose v3 runs schema migrations at service boot via an embedded embed.FS directory. Token operations split between golang-jwt v5 (sign/verify) and lestrrat-go/jwx v2 (JWKS endpoint and key-set parsing). For service-to-service auth in the PoC, signed short-lived service JWTs (EdDSA, 60s TTL, audience-bound) replace the mTLS/SPIFFE infrastructure that would be required in production.

**Core technologies:**
- **Go 1.24+**: Primary language — strong concurrency, excellent `net/http` primitives, matches author background
- **chi v5 + net/http**: Internal service-to-service transport (JSON over HTTP); hand-written DTOs, no codegen
- **chi v5**: REST API gateway router — 100% net/http compatible, composable middleware
- **pgx v5 + pgxpool + sqlc**: Postgres driver + connection pool + type-safe SQL codegen; sqlc enforces tenant_id at the type level
- **goose v3**: Schema migrations — embed.FS, NewProvider API for service-boot integration
- **golang-jwt v5**: JWT sign/verify (EdDSA/Ed25519) — WithValidMethods prevents alg-confusion
- **lestrrat-go/jwx v2**: JWKS endpoint + JWK key-set parsing — use v2 (stable), not v4 (requires GOEXPERIMENT=jsonv2)
- **go-redis v9**: Token deny-list + authz decision cache — RESP3, OpenTelemetry built-in
- **zerolog**: Structured JSON logging — zero allocations, zerolog.Ctx(ctx) propagates tenant_id/request_id
- **testcontainers-go v0.43.0**: Real Postgres + Redis in integration tests — no stubs for data/cache layer

### Expected Features

**Must have (table stakes):**
- Tenant CRUD + tenant-scoped user registration — foundation; nothing else works without this
- Short-lived JWT access token (15 min) + refresh token lifecycle (7-day, rotated) with jti deny-list revocation
- RBAC: system + custom per-tenant roles, permission definitions, role assignment, permission check
- ABAC policy engine: (user_attrs, resource_attrs, env_attrs) → allow/deny; explicitly required by assignment PDF
- Central PDP (HTTP): POST /v1/authz/check {subject, resource, action, context} — consumable by all services
- API Gateway PEP: JWT validation middleware, tenant context extraction, coarse RBAC from claims
- Service-to-service tokens: audience-bound, signed, short-lived with user context propagation
- Three-layer tenant isolation: JWT claims → query-level WHERE tenant_id → PostgreSQL RLS safety net
- Structured audit log: every login + authz decision → {tenant_id, actor_id, action, resource, verdict, request_id}
- Expense ABAC demo: approval gated by user.department == resource.department AND amount <= user.approval_limit

**Should have (differentiators):**
- Decision caching in Redis with event-driven invalidation on role/policy change
- Role hierarchy (DAG, parent_role_id) — enterprise roles nest; show in data model
- Structured PDP decision reasoning: {allowed, reason, matched_policy}
- Org hierarchy data model (tenant → department → user) — mentioned in assignment PDF
- Idempotent role assignment API

**Defer (v2+ / design doc only):**
- MFA (TOTP/FIDO2), SAML/OIDC federation per tenant
- ReBAC/Zanzibar tuple engine, external OPA/Cedar PDP — discuss as alternatives, do not build
- SCIM 2.0 provisioning, KMS/Vault key management, conditional access / device trust
- Admin UI — API-first assignment

### Architecture Approach

The system uses a layered defense-in-depth authorization model: the API Gateway acts as a PEP for coarse-grained route/role checks (using JWT claims only, no PDP call), while each domain service embeds a thin PEP library that re-validates the JWT independently and calls the central PDP HTTP service for resource-level decisions. The PDP caches decisions in Redis (30s TTL for resource-level, 60s for role-level) and subscribes to an invalidation channel for role/policy mutations. Audit events are emitted asynchronously via a buffered Go channel.

**Major components:**
1. **API Gateway** — edge PEP: JWT validation, tenant_id extraction, coarse RBAC from claims, reverse proxy
2. **Auth/IAM Service** — token issuance (access + refresh), JWKS endpoint, tenant/user CRUD, Policy Admin Point (PAP)
3. **PDP Service** — central RBAC + ABAC evaluation engine, Redis decision cache, PostgreSQL policy store
4. **Shared PEP Library** (internal/authz/) — JWT validation, HTTP client to PDP, cache wrapper; imported by every domain service
5. **User Management Service** — user CRUD, role assignment with privilege-escalation check
6. **Expense Service** — expense CRUD with ABAC approval demo; proves cross-service authz
7. **Audit Pipeline** — buffered channel → batch insert to audit_events (append-only, no UPDATE/DELETE for app_user)
8. **PostgreSQL** — shared-DB with tenant_id FK on every table + RLS policies as mandatory safety net
9. **Redis** — jti deny-list, authz decision cache, pub/sub invalidation channel

**Build order (critical dependency chain):**
Layer 0 (schema/proto/shared) → Layer 1 (Auth/IAM) → Layer 2 (PDP) → Layer 3 (PEP library) → Layer 4 (Gateway) → Layer 5 (Domain services + audit)

### Critical Pitfalls

1. **SET vs SET LOCAL with pgxpool** — Session-scoped SET for RLS tenant context bleeds across pooled connections; next request inherits previous tenant context with zero errors. Fix: SET LOCAL inside explicit transaction. Address in Phase 1.

2. **Table owner bypasses RLS silently** — Connecting as the table-owner DB role skips all RLS policies. Fix: separate migrations_user (owner) and app_user (non-owner) roles; ALTER TABLE t FORCE ROW LEVEL SECURITY. Address in Phase 1.

3. **JWT algorithm confusion** — Missing WithValidMethods enables alg=none and HS256-with-public-key attacks. Fix: jwt.ParseWithClaims with jwt.WithValidMethods([]string{"EdDSA"}). Address in Phase 1.

4. **Redis cache key missing tenant_id** — Keying on user_id + resource + action only causes cross-tenant cache collisions. Fix: composite key authz:{tenant_id}:{user_id}:{resource_type}:{resource_id}:{action} enforced by a single builder function. Address in Phase 2.

5. **Default-allow PDP** — No matching policy returning ALLOW means any unregistered resource type is world-accessible. Fix: closed-world assumption — no matching policy = DENY. First invariant to encode and test in PDP engine.

## Implications for Roadmap

Based on research, the architecture's build-order dependencies map to a 5-phase structure. Each phase has a clear unblocking role.

### Phase 1: Foundation + Auth/IAM
**Rationale:** All other components depend on a working PostgreSQL schema, shared Go packages, JSON DTO contracts, JWT issuance, and JWKS endpoint. The three most critical security pitfalls must be addressed and tested here — correcting them later is high-cost.
**Delivers:** docker-compose with Postgres + Redis; goose migrations at boot; tenant CRUD; user registration + login → JWT + refresh; JWKS endpoint; jti revocation; audit event schema (append-only); three foundational security tests (alg=none rejection, cross-tenant IDOR, append-only audit table)
**Addresses:** Tenant CRUD, token issuance lifecycle, token revocation, audit log schema, RBAC data model
**Avoids:** SET vs SET LOCAL pitfall, table-owner RLS bypass, JWT alg confusion, audit log token leakage

### Phase 2: PDP Service + PEP Library
**Rationale:** The central PDP must be stable before the gateway or any domain service can enforce fine-grained authorization. Cache key design and invalidation contract must be locked here — changing them later requires updates across all consumers.
**Delivers:** RBAC evaluation engine; ABAC policy engine (closed-world default-deny); POST /v1/authz/check HTTP endpoint; Redis decision cache with composite tenant-scoped key; cache invalidation API; shared internal/authz PEP library; cache isolation test; role invalidation test
**Addresses:** Central PDP requirement, ABAC fine-grained authorization, decision caching + invalidation
**Avoids:** Default-allow PDP, Redis cache tenant_id omission, stale authz decisions after role change

### Phase 3: API Gateway
**Rationale:** Gateway depends on Auth/IAM (JWKS) and PEP library (JWT validation). Must be built before domain services because it defines the inbound request contract (how tenant_id flows in the validated service-JWT claims) that domain services consume.
**Delivers:** JWT validation middleware (signature + exp + aud + iss + tenant_id); tenant context propagated in the minted service-JWT claims to downstream services; coarse RBAC from claims (no PDP call at gateway); rate limiting; service JWT issuance and validation (audience-bound, 60s TTL); HTTP middleware for inbound service authentication
**Addresses:** API Gateway PEP, service-to-service signed JWTs, tenant_id re-validation
**Avoids:** Forged X-Tenant-Id header bypass, missing aud validation, unauthenticated internal HTTP calls

### Phase 4: Domain Services + Audit Pipeline
**Rationale:** User Management and Expense services are the final layer; they depend on Layers 0-4 being stable. This is where the full cross-service authorization flow is exercised end-to-end. Audit pipeline can be wired incrementally.
**Delivers:** User Management service (user CRUD, role assignment with privilege-escalation check, tenant-admin-scoped); Expense service (submit + approve with ABAC department+amount rule); SET LOCAL in all repository methods; IDOR isolation test per service; confused-deputy test; privilege escalation test; async audit channel + batch writer
**Addresses:** User Management APIs, Expense ABAC demo, audit log emission, role hierarchy guard
**Avoids:** IDOR across tenants, confused deputy, privilege escalation via self-role-assignment, blocking audit writes

### Phase 5: Integration, Design Document + Final Hardening
**Rationale:** Wire the complete flow end-to-end; write the design document while the implementation is fresh. The "Looks Done But Isn't" checklist from PITFALLS.md is the final verification gate.
**Delivers:** Full vertical-slice demo (docker-compose up → single command); sequence diagrams (login flow, cross-service authorized call); HLD architecture diagram; design doc with explicit tradeoff sections (OPA vs in-house, Zanzibar vs RBAC+ABAC, schema-per-tenant vs shared-DB+RLS, mTLS vs service JWTs); make seed script; README with single-command setup, architecture diagram, 3 security guarantees, isolation test instructions
**Addresses:** Design document, diagrams, API examples, tradeoff documentation
**Avoids:** No runnable docker-compose, under-documented tradeoffs, no isolation tests, weak README

### Phase Ordering Rationale

- The build-order dependency graph from ARCHITECTURE.md (Layers 0→1→2→3→4→5) maps directly to Phases 1→2→3→4. Skipping any phase leaves subsequent phases without their required interfaces.
- Critical security pitfalls cluster in Phases 1 and 2. Addressing them at the point of first implementation is lower cost than retrofitting: RLS role model, SET LOCAL convention, JWT alg allowlist, cache key schema, and default-deny PDP invariant all need to be correct from the first line of the relevant code.
- The audit pipeline is not on the critical path and can be wired in during Phase 4 incrementally.
- Phase 5 is explicitly a composition + documentation phase. Writing the design document before implementation is complete leads to inaccurate tradeoff sections.

### Research Flags

Phases needing deeper research during planning:
- **Phase 2 (PDP Service):** ABAC policy rule schema — the specific DB schema for storing attribute-based rules is not fully specified in research; needs concrete schema design before implementation begins
- **Phase 2 (PDP Service):** Redis pub/sub invalidation implementation — when to upgrade from TTL-only to pub/sub and how to structure the invalidation event payload
- **Phase 4 (Domain Services):** Role hierarchy DAG query — recursive CTE vs materialized path vs adjacency list for permission inheritance

Phases with standard patterns (skip research-phase):
- **Phase 1 (Foundation + Auth/IAM):** JWT issuance, JWKS, goose migrations, pgx connection pool setup — well-documented patterns
- **Phase 3 (API Gateway):** chi middleware chain, HTTP service-auth middleware pattern — standard Go patterns with extensive examples
- **Phase 5 (Design Doc):** Documentation + diagram tooling — no research needed

## Confidence Assessment

| Area | Confidence | Notes |
|------|------------|-------|
| Stack | MEDIUM | Library versions verified from pkg.go.dev and GitHub releases; jwx v4 GOEXPERIMENT incompatibility confirmed directly |
| Features | MEDIUM | Cross-checked from AWS, Auth0, WorkOS, OWASP, Permify, Cerbos; assignment PDF requirements derived from PROJECT.md description |
| Architecture | MEDIUM | AWS prescriptive guidance, OWASP, microservices.io agree on PDP patterns; specific ABAC rule evaluation data model underspecified |
| Pitfalls | MEDIUM | RLS pitfalls verified from PostgreSQL docs and AWS; JWT pitfalls from PortSwigger; take-home-specific traps are inference |

**Overall confidence:** MEDIUM

### Gaps to Address

- **ABAC policy rule schema:** Research identifies the need but does not specify the exact DB schema for attribute-based rules. Design during Phase 2 planning — consider EAV model vs JSON rules vs a simple (resource_type, attribute_key, operator, attribute_value) row structure.
- **Cache invalidation granularity:** Research recommends DEL authz:{tenant_id}:{user_id}:* on role change but does not specify SCAN-based deletion vs tag-based versioned keys. Decide during Phase 2 planning.
- **Org hierarchy depth:** Assignment PDF mentions org hierarchy but research treats it as v1.x (data model only). Confirm whether running implementation is required or design-doc treatment is sufficient.
- **lestrrat-go/jwx v2 vs v4:** Hard constraint confirmed — v4 requires GOEXPERIMENT=jsonv2; use v2.1.6 only.

## Sources

### Primary (HIGH confidence)
- [pgx v5 pkg.go.dev](https://pkg.go.dev/github.com/jackc/pgx/v5) — v5.10.0, pgxpool, DBTX interface
- [golang-jwt v5 pkg.go.dev](https://pkg.go.dev/github.com/golang-jwt/jwt/v5) — v5.3.1, WithValidMethods, EdDSA support
- [lestrrat-go/jwx v2 pkg.go.dev](https://pkg.go.dev/github.com/lestrrat-go/jwx/v2) — v2.1.6; v4 incompatibility confirmed
- [go-redis v9 pkg.go.dev](https://pkg.go.dev/github.com/redis/go-redis/v9) — v9.21.0, RESP3
- [goose v3 pkg.go.dev](https://pkg.go.dev/github.com/pressly/goose/v3) — v3.27.1, embed.FS, NewProvider
- [testcontainers-go pkg.go.dev](https://pkg.go.dev/github.com/testcontainers/testcontainers-go) — v0.43.0

### Secondary (MEDIUM confidence)
- [AWS Prescriptive Guidance: Multi-tenant RBAC+ABAC](https://docs.aws.amazon.com/prescriptive-guidance/latest/saas-multitenant-api-access-authorization/avp-mt-abac-rbac-examples.html)
- [AWS: Multi-tenant data isolation with PostgreSQL RLS](https://aws.amazon.com/blogs/database/multi-tenant-data-isolation-with-postgresql-row-level-security/)
- [OWASP Microservices Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html)
- [microservices.io: Authentication and authorization in microservices](https://microservices.io/post/architecture/2025/07/22/microservices-authn-authz-part-3-jwt-authorization.html)
- [PortSwigger Web Security Academy: JWT Attacks](https://portswigger.net/web-security/jwt)
- [Auth0: Choosing Authorization Model for Multi-Tenant SaaS](https://auth0.com/blog/how-to-choose-the-right-authorization-model-for-your-multi-tenant-saas-application/)
- [WorkOS: How to Design RBAC for Multi-Tenant SaaS](https://workos.com/blog/how-to-design-multi-tenant-rbac-saas)
- [Curity: JWT Best Practices Checklist](https://curity.io/resources/learn/jwt-best-practices/)

### Tertiary (LOW confidence, supplemental)
- [Multi-tenancy Postgres Go patterns](https://www.glukhov.org/post/2025/11/multitenant-database-patterns/)
- [Multi-Tenant Caching Strategies](https://okanyurt.medium.com/multi-tenant-caching-strategies-why-redis-alone-isnt-enough-hybrid-pattern-f404877632e5)
- [Permit.io: Best Practices for Multi-Tenant Authorization](https://www.permit.io/blog/best-practices-for-multi-tenant-authorization)
- [Zanzibar vs OPA comparison](https://www.permit.io/blog/zanzibar-vs-opa)
- [RFC 8693 deep dive](https://dev.to/kanywst/rfc-8693-deep-dive-token-exchange-310i)

---
*Research completed: 2026-06-26*
*Ready for roadmap: yes*
