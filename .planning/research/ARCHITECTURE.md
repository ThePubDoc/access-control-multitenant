# Architecture Research

**Domain:** Enterprise multi-tenant access control system (microservices, Go)
**Researched:** 2026-06-26
**Confidence:** MEDIUM (cross-checked across AWS prescriptive guidance, microservices.io, OWASP, SPIFFE docs, and community research)

---

## Standard Architecture

### System Overview

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                              EDGE LAYER (REST)                               │
│                                                                              │
│   External Client ──► API Gateway (PEP)                                     │
│                           │  validates JWT, extracts tenant_id+user claims   │
│                           │  enforces coarse-grained policy (RBAC)           │
│                           │  calls PDP for complex decisions                 │
└───────────────────────────┼──────────────────────────────────────────────────┘
                            │ HTTP (internal)
┌───────────────────────────▼──────────────────────────────────────────────────┐
│                        INTERNAL SERVICE MESH                                 │
│                                                                              │
│  ┌────────────────┐   ┌──────────────────┐   ┌───────────────────────────┐  │
│  │ Auth/IAM Svc   │   │  User Mgmt Svc   │   │   Expense Svc             │  │
│  │                │   │  (PEP embedded)  │   │   (PEP embedded)          │  │
│  │ - issues JWTs  │   │  - validates JWT │   │   - validates JWT         │  │
│  │ - manages      │   │  - calls PDP for │   │   - calls PDP for         │  │
│  │   roles/perms  │   │    fine-grained  │   │     fine-grained          │  │
│  │ - tenant mgmt  │   │    authz         │   │     authz                 │  │
│  └───────┬────────┘   └────────┬─────────┘   └──────────────┬────────────┘  │
│          │                     │                             │               │
│          └─────────────────────┼─────────────────────────────┘               │
│                                │ HTTP                                        │
│                       ┌────────▼────────┐                                    │
│                       │   PDP Service   │ ◄── Policy Admin Point (PAP)       │
│                       │  (central authz)│     (role/policy mutations)        │
│                       │                 │                                    │
│                       │  - RBAC engine  │                                    │
│                       │  - ABAC engine  │                                    │
│                       │  - tenant-scoped│                                    │
│                       └────────┬────────┘                                    │
└────────────────────────────────┼────────────────────────────────────────────┘
                                 │
┌────────────────────────────────▼────────────────────────────────────────────┐
│                           DATA LAYER                                         │
│                                                                              │
│  ┌──────────────────┐  ┌────────────────────┐  ┌──────────────────────────┐ │
│  │  PostgreSQL       │  │   Redis             │  │  Audit Log Store         │ │
│  │                   │  │                     │  │  (async, append-only)    │ │
│  │  - tenants        │  │  - token cache      │  │                          │ │
│  │  - users          │  │  - authz decision   │  │  - structured events     │ │
│  │  - roles/perms    │  │    cache (TTL 30s)  │  │  - actor+resource+       │ │
│  │  - policies       │  │  - session store    │  │    verdict+tenant_id     │ │
│  │  - RLS enforced   │  │  - invalidation     │  │                          │ │
│  │    per tenant_id  │  │    pub/sub channel  │  │                          │ │
│  └──────────────────┘  └────────────────────┘  └──────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Component Responsibilities

| Component | Responsibility | Communicates With |
|-----------|----------------|-------------------|
| API Gateway | PEP at edge: JWT validation, tenant context extraction, coarse RBAC, rate limiting, routing | Auth/IAM (token verify), PDP (complex decisions), all downstream services |
| Auth/IAM Service | Issues JWTs (access + refresh), manages tenants, users, roles, permissions, JWKS endpoint | PostgreSQL (users/roles), Redis (token cache), PDP (role data source) |
| PDP Service | Evaluates RBAC + ABAC policies for a given (principal, action, resource, tenant) tuple; returns ALLOW/DENY | PostgreSQL (policy store), Redis (decision cache), receives calls from gateway + domain services |
| User Management Service | Domain service: CRUD for tenant users, role assignments; enforces authz via embedded PEP library | PDP (authz decisions), Auth/IAM (role mutations), PostgreSQL |
| Expense Service | Domain service: expense CRUD with tenant-scoped data access; enforces authz via embedded PEP library | PDP (authz decisions), PostgreSQL |
| Policy Admin Point (PAP) | Part of Auth/IAM service: API for mutating roles, permissions, policies at runtime per tenant; triggers cache invalidation | PostgreSQL, Redis (publish invalidation events) |
| Redis | Token/session cache, short-lived authz decision cache, pub/sub for invalidation signals | All services |
| PostgreSQL | Source of truth for all persistent data; RLS policies enforce tenant_id isolation at DB layer | All services |
| Audit Log Pipeline | Async receiver of structured audit events; append-only; must not block request path | All services publish events via channel/queue |

---

## Authn/Authz Topology: Where Does the PDP Live?

### Four Patterns (with tradeoffs)

**Pattern A: Gateway-Centric PDP (all decisions at gateway)**
- Gateway calls PDP before routing any request.
- Pros: single enforcement point, simple services.
- Cons: gateway becomes bottleneck; services cannot re-evaluate on their own data; fine-grained resource-level decisions require all resource context at the gateway layer (impractical).
- Verdict: Suitable only for coarse-grained route/role checks, not fine-grained attribute checks.

**Pattern B: Sidecar PDP (OPA/similar deployed next to each service)**
- Each service has a co-located decision engine that evaluates policies in-process over the network loopback.
- Pros: low latency (no remote call), independent failure domain per service, policies can be pushed via control plane.
- Cons: operational overhead (N sidecars to maintain), policy distribution complexity, harder to demonstrate in a PoC.
- Verdict: Production gold standard when running OPA or Permit.io agent; overkill for a vertical-slice PoC.

**Pattern C: Embedded Library PDP (authz logic compiled into service)**
- Authorization logic is a Go package imported into each service.
- Pros: zero network hop, simple to demonstrate and test.
- Cons: policy updates require service redeployment; no runtime policy push.
- Verdict: Appropriate for v1 PoC where policy changes are infrequent and clarity matters over runtime dynamism.

**Pattern D: Central Authz Service PDP (dedicated HTTP service)**
- All services call a single PDP service over HTTP/JSON for every authorization decision not handled by JWT claims.
- Pros: single source of truth, policies updated at runtime without redeployment, easy to audit, easy to observe.
- Cons: PDP becomes a latency dependency; requires caching at call sites; becomes availability-critical (circuit breaker needed in production).
- Verdict: Best balance of correctness and demonstrability for a vertical-slice that needs to show cross-service authz with dynamic policies.

### Recommendation

**For v1 (demonstrable slice):** Pattern D (central PDP service) + Pattern C (embedded PEP library in each service).

Each domain service imports a thin Go `authz` library (the PEP) that:
1. Validates the inbound JWT signature and tenant_id claim locally (no network call).
2. Calls the central PDP HTTP service for any resource-level decision that requires policy evaluation beyond claims.
3. Caches the PDP response in process-local memory (or Redis) with a short TTL (30 seconds).

The API Gateway implements its own PEP for coarse-grained checks (is this role allowed to call this endpoint?) without a PDP call — JWT claims alone are sufficient for that tier.

**Defense-in-depth stack:**
```
JWT claims check (gateway — zero latency)
    ↓  PASS
Resource-level RBAC check (PDP call with Redis cache hit — ~1ms)
    ↓  PASS
ABAC attribute check on specific resource (PDP call — ~5ms)
    ↓  PASS
DB-layer RLS (Postgres — safety net, always on)
```

**For production:** Evolve Pattern D toward Pattern B. Deploy OPA (or OpenFGA for ReBAC) as a sidecar next to each service, with a central OPAL-style policy distribution layer pushing policy bundles on change. Central PDP service transitions to a policy orchestrator.

---

## Token Strategy

### JWT Claims Design

```json
{
  "iss": "https://auth.example.com",
  "sub": "usr_01J...",
  "aud": ["api.example.com"],
  "exp": 1719446400,
  "iat": 1719360000,
  "jti": "tok_01J...",
  "tenant_id": "ten_01J...",
  "tenant_slug": "acme-corp",
  "roles": ["expense:approver", "user:viewer"],
  "permissions": [],
  "token_type": "access"
}
```

**Design decisions:**
- `tenant_id` is a non-guessable opaque ID (ULID/UUID), not the human-readable slug. Slug is supplemental for logging only.
- `roles` carries coarse-grained role names scoped to the tenant. Role names are `<service>:<role>` to avoid ambiguity across services.
- `permissions` is intentionally empty in the token at v1. Fine-grained permissions are resolved at call time by the PDP (avoids stale permission problem and token bloat). The token carries enough for gateway-level checks; the PDP carries truth for resource-level checks.
- Access token TTL: **15 minutes**. Refresh token TTL: **7 days** (rotated on use).
- Tokens are RS256 signed. JWKS endpoint on Auth/IAM allows each service to cache the public key and validate locally.

**Opaque tokens vs JWT for this design:** JWT is the right call here because:
1. Services need to validate tokens without a round-trip to Auth/IAM (introspection endpoint would add latency + coupling).
2. Gateway needs to extract `tenant_id` synchronously.
3. The 15-minute TTL limits the stale-claims window to an acceptable level.

**Trust boundaries:**
- Gateway trusts a JWT if the signature validates against the JWKS and the token is not expired. It does not call Auth/IAM for every request.
- Each domain service re-validates the JWT signature itself (never trusts the gateway's implicit assertion). This is defense-in-depth.
- Service-to-service calls use a separate service token (see S2S section) — a domain service does not forward the user JWT to another service unchanged.

---

## Tenant Isolation Strategies

### Three Patterns

| Strategy | Isolation Level | Operational Cost | Best For |
|----------|----------------|------------------|----------|
| Shared DB + tenant_id (row-level) | Logical only | Low | Most SaaS, v1 |
| Schema-per-tenant | Schema boundary | Medium | Regulated industry, small N tenants |
| DB-per-tenant | Full hardware | High | Enterprise contracts, strict compliance |

**Shared DB + tenant_id (row-level):**
- Every table has a `tenant_id` column. All queries include `WHERE tenant_id = ?`. Application enforces this.
- Risk: a bug in query construction leaks cross-tenant data. Mitigated by PostgreSQL RLS as a safety net.

**PostgreSQL RLS:**
- Define a RLS policy on every tenant-scoped table: `CREATE POLICY tenant_isolation ON expenses USING (tenant_id = current_setting('app.tenant_id')::uuid)`.
- Set `current_setting` at the start of every DB transaction: `SET LOCAL app.tenant_id = 'ten_01J...'`.
- Use an unprivileged application DB role (`app_user`) that cannot bypass RLS (only superuser bypasses RLS).
- Benefit: even if the application forgets the `WHERE tenant_id` clause, the DB rejects or filters the query. This is the safety net layer.
- Limitation: RLS adds marginal query planning overhead. For heavy ABAC rules inside the DB it becomes complex; keep ABAC in the PDP, not in RLS policies.

**v1 recommendation:** Shared DB + tenant_id column with PostgreSQL RLS as a mandatory safety net. This is the only approach that scales to thousands of tenants without operational explosion. The connection pool (pgx + pgxpool) remains manageable; RLS provides the security guarantee. Every table gets a `tenant_id` column, `NOT NULL`, with an index on `(tenant_id, <primary lookup key>)`.

**Enterprise upgrade path:**
- Schema-per-tenant: viable for ≤500 tenants with compliance requirements (financial, healthcare). Adds schema-scoped connection pools but allows per-tenant backup/restore and zero-cross-tenant query risk.
- DB-per-tenant: viable for large enterprise contracts where tenants pay for dedicated infrastructure. PgBouncer or similar proxy aggregates connections.

---

## Service-to-Service Security

### Options

**Option A: mTLS (mutual TLS)**
- Both services present certificates. The server verifies the client certificate is issued by a trusted CA. Provides workload identity without application-layer tokens.
- Production standard when running a service mesh (Istio, Linkerd) or SPIFFE/SPIRE.
- Cost for v1: requires a local CA and certificate rotation. Non-trivial to set up from scratch.

**Option B: Signed Service JWT**
- Auth/IAM issues a service-level JWT to each service at startup (or via a credentials endpoint). Service includes this JWT as `Authorization: Bearer <svc-token>` in the HTTP request header.
- The receiving service validates the JWT signature and checks `aud` (expected service name) and `svc_name` claims.
- Simpler to implement than mTLS in a PoC; demonstrates the pattern clearly.
- Tokens must have short TTL (5 minutes) and be refreshed by the caller.

**Option C: SPIFFE/SPIRE**
- SPIRE issues X.509-SVIDs (workload certificates) to each service, encoding a SPIFFE URI (`spiffe://example.com/svc/expense`). mTLS uses these as client certs.
- Best production choice: zero secrets stored in environment variables, automatic rotation, integrates with RFC 8693 for token exchange.
- For v1: too much infrastructure overhead.

**v1 recommendation:** Option B (signed service JWT). Auth/IAM issues a service credential per service. Each internal HTTP call carries:
```
metadata: {
  "authorization": "Bearer <service_jwt>",
  "x-forwarded-user-token": "<user_jwt>"  // original user context, read-only reference
}
```
The receiving service validates the service JWT (workload identity) and the user JWT (user context). This allows "on-behalf-of" semantics without implementing RFC 8693 in full.

**RFC 8693 (token exchange) awareness:** In production, when Service A calls Service B on behalf of a user, it should exchange the user token for a constrained token scoped to Service B's audience. The exchange endpoint on Auth/IAM accepts `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, validates the original token, and issues a new token with `aud=service_b` and reduced scope. v1 simulates this with the `x-forwarded-user-token` header pattern; full RFC 8693 is noted in the design doc as the production approach.

**Production path:** Replace signed service JWTs with SPIFFE/SPIRE SVIDs + mTLS. The `x-forwarded-user-token` pattern evolves to a proper RFC 8693 token exchange. Service mesh (Istio with SPIRE integration) handles cert rotation transparently.

---

## Cross-Service Authorization Flow

The canonical flow for an authorized cross-service call (e.g., GET /expenses/:id with tenant context):

```
1. Client → API Gateway
   Request: GET /api/v1/expenses/exp_01J  with Bearer <user_jwt>

2. Gateway (PEP)
   a. Validate JWT signature via cached JWKS
   b. Check exp, iss, aud claims
   c. Extract tenant_id, user_id, roles from claims
   d. Check coarse RBAC: does role "expense:viewer" exist? → JWT claim check, no PDP call
   e. Attach tenant_id to request context (from the validated service-JWT claims)
   f. Forward to Expense Service with: user_jwt + service_jwt (gateway's own credential)

3. Expense Service (PEP library)
   a. Re-validate user_jwt signature locally (never trust gateway assertion alone)
   b. Extract tenant_id, user_id from claims
   c. Set DB transaction context: SET LOCAL app.tenant_id = tenant_id
   d. Call PDP: Authorize(tenant_id, user_id, "expense", exp_01J, "read")
      - PDP checks Redis cache: key = hash(tenant_id+user_id+resource+action), TTL 30s
      - Cache miss → PDP evaluates RBAC: user's roles in this tenant
      - PDP evaluates ABAC: does expense belong to user's department?
      - PDP returns ALLOW/DENY + decision metadata
      - PDP writes result to Redis cache
   e. If DENY → 403 + structured error; emit audit event
   f. If ALLOW → proceed with DB query
      SELECT * FROM expenses WHERE id = exp_01J AND tenant_id = tenant_id
      (RLS also enforces tenant_id — double protection)
   g. Emit audit event (async): { tenant_id, user_id, action, resource_id, verdict, timestamp }
   h. Return response

4. Audit Pipeline
   - Async channel (Go buffered channel → Postgres or Kafka)
   - Never blocks request path
   - Written to append-only audit_events table with tenant_id, actor, action, resource, verdict, request_id
```

---

## Caching Authz Decisions

### Cache Key Design

```
authz:{tenant_id}:{user_id}:{resource_type}:{resource_id}:{action}
```

For role-level decisions (no specific resource):
```
authz:{tenant_id}:{user_id}:{resource_type}:*:{action}
```

### TTL Strategy

| Decision Type | TTL | Rationale |
|---------------|-----|-----------|
| Role-level RBAC (e.g., "can this role call this endpoint?") | 60s | Roles change infrequently |
| Resource-level ABAC (e.g., "can user read this expense?") | 30s | Resource attributes can change |
| Token validation result | 5 min (or token remaining TTL) | Signature is immutable until expiry |
| Negative decisions (DENY) | 10s | Permissions may be granted quickly |

**Never cache beyond the token's remaining lifetime.** A user whose token expires in 45 seconds should not have a cached ALLOW for 60 seconds.

### Invalidation on Policy Change

When a role or policy is mutated (via PAP endpoint):

```
1. PAP writes updated role/policy to PostgreSQL
2. PAP publishes invalidation event to Redis channel:
   PUBLISH authz-invalidation '{"type":"role_change","tenant_id":"ten_01J","user_id":"*","roles":["expense:approver"]}'
3. All service instances subscribed to authz-invalidation channel delete matching cache keys:
   DEL authz:{tenant_id}:*  (tenant-scoped purge)
   or targeted: DEL authz:{tenant_id}:{user_id}:*
4. Next PDP call after invalidation fetches fresh policy from PostgreSQL
```

**Redis Pub/Sub for invalidation is preferable to TTL-only for high-security systems.** Pure TTL leaves a 30s window where a revoked permission is still honored. Explicit invalidation closes this window at the cost of a pub/sub implementation.

For v1: implement TTL-based expiry (simpler, demonstrable). Document pub/sub invalidation as the production path. Add an invalidation API on the PDP (`POST /internal/authz/invalidate`) that the PAP calls synchronously after policy writes.

---

## Audit Pipeline Placement

### Where Audit Events Are Emitted

Audit events are emitted at the **service layer, not the gateway layer**, because:
- Services have the resource context (what was accessed, what was the outcome).
- Gateway only knows the endpoint and the JWT; it does not know if the DB query succeeded or failed.
- Some authz decisions happen inside services after the gateway has already routed.

The gateway emits its own audit entry for authentication events (login, token refresh, invalid token attempts).

### Audit Event Schema

```json
{
  "id": "aud_01J...",
  "tenant_id": "ten_01J...",
  "actor_id": "usr_01J...",
  "actor_type": "user",
  "service": "expense-svc",
  "action": "expense:read",
  "resource_type": "expense",
  "resource_id": "exp_01J...",
  "verdict": "ALLOW",
  "reason": "role=expense:viewer abac=dept_match",
  "request_id": "req_01J...",
  "ip": "1.2.3.4",
  "timestamp": "2026-06-26T10:00:00Z"
}
```

### Async Pipeline

```
Service handler (request goroutine)
    │
    │  non-blocking send
    ▼
Buffered Go channel (capacity 10000)
    │
    │  drain goroutine
    ▼
Batch insert to audit_events table (PostgreSQL)
    OR publish to Kafka topic (production)
```

The drain goroutine batches inserts every 100ms or 100 events (whichever comes first), reducing write amplification. If the channel is full (backpressure), the event is dropped with a counter metric incremented — **audit logging must never block or crash the service**. Production systems route to Kafka → ClickHouse for queryable audit at scale.

---

## Reference Systems (Architecture Awareness)

| System | Paradigm | What It Does Well | When to Consider |
|--------|----------|-------------------|-----------------|
| Google Zanzibar | ReBAC (tuple graph) | Relationship-based authz at Google scale, consistent snapshots (zookies/tokens) | When permissions model is relationship-heavy (docs/shares/ownership chains) |
| OpenFGA | ReBAC (Zanzibar-inspired) | Open-source, HTTP API, multi-model (RBAC+ReBAC) | Production replacement for in-house PDP when ReBAC is needed |
| SpiceDB | ReBAC | API-first, strong consistency via ZedTokens, self-hosted | Alternative to OpenFGA with stronger consistency guarantees |
| OPA (Open Policy Agent) | Policy-as-code (Rego) | Flexible policy language, sidecar-friendly, large ecosystem | When policies are complex and must be version-controlled/code-reviewed separately from service code |
| AWS Cedar | Policy language | Formal verification, human-readable, type-safe | AWS-native environments; interesting formally-verified alternative to Rego |
| Permit.io / Oso | Managed PDP | Hosted policy engine + sync layer | When you want to delegate the authz infrastructure entirely |

**v1 uses none of these.** The in-house RBAC+ABAC engine is intentionally simple and transparent, making the authorization logic explicit and reviewable. The design document notes these as production evolution paths with their tradeoffs.

---

## Recommended Project Structure (Go, REST/JSON over HTTP)

```
.
├── cmd/
│   ├── gateway/          # API Gateway entry point
│   ├── auth/             # Auth/IAM service entry point
│   ├── pdp/              # PDP service entry point
│   ├── user-mgmt/        # User Management service entry point
│   └── expense/          # Expense service entry point
├── internal/
│   ├── gateway/
│   │   ├── middleware/   # JWT validation, tenant extraction, rate limiting
│   │   └── router/       # Route definitions + PEP logic
│   ├── auth/
│   │   ├── handler/      # HTTP/JSON handlers (chi routers)
│   │   ├── service/      # Token issuance, refresh, JWKS
│   │   ├── tenant/       # Tenant CRUD
│   │   └── pap/          # Policy Admin Point: role/permission mutations
│   ├── pdp/
│   │   ├── engine/       # RBAC + ABAC evaluation logic
│   │   ├── cache/        # Redis-backed decision cache + invalidation
│   │   └── store/        # Policy store (PostgreSQL queries)
│   ├── authz/            # Shared PEP library (imported by each service)
│   │   ├── pep.go        # PEP interface: Authorize(ctx, principal, action, resource)
│   │   ├── jwt.go        # JWT validation + claims extraction
│   │   └── httpclient.go # HTTP client to PDP service
│   ├── user/
│   │   ├── handler/
│   │   └── service/
│   ├── expense/
│   │   ├── handler/
│   │   └── service/
│   └── audit/
│       ├── emitter.go    # Non-blocking audit event emission
│       └── writer.go     # Batch writer (Postgres / Kafka)
├── pkg/
│   ├── token/            # JWT construction + validation (shared)
│   ├── tenant/           # Tenant context propagation (shared)
│   └── errors/           # Structured error types
├── proto/
│   ├── auth/            # Auth service JSON DTOs
│   ├── pdp/             # PDP service JSON DTOs
│   ├── user/v1/
│   └── expense/v1/
├── migrations/           # PostgreSQL schema migrations (goose/migrate)
├── deploy/
│   ├── docker-compose.yml
│   └── local/            # Local TLS certs, env files
└── docs/
    └── design/           # HLD, sequence diagrams, ERDs
```

---

## Scaling Considerations

| Concern | At ~100 tenants / 10K users | At ~1K tenants / 100K users | At ~10K tenants / 1M users |
|---------|-----------------------------|-----------------------------|---------------------------|
| DB connections | Single Postgres, pgxpool per service (10-20 conns) | Read replicas, pgBouncer | Horizontal Postgres (Citus or partitioning by tenant_id) |
| PDP throughput | Central PDP, Redis cache absorbs most load | PDP horizontal scaling behind load balancer | Sidecar OPA/OpenFGA per service; central PDP becomes policy orchestrator |
| Token validation | JWKS cached in-process | Same | Key rotation via versioned kid claim; cache multiple keys |
| Tenant isolation | RLS shared DB | Schema-per-tenant for enterprise tier | DB-per-tenant for dedicated contracts; multi-region per tenant |
| Audit log | Postgres append | Kafka → Postgres | Kafka → ClickHouse (queryable at scale) |
| Cache invalidation | Redis Pub/Sub | Redis Cluster Pub/Sub | Event bus (Kafka) + local in-process cache + selective invalidation |

---

## Build Order (Phase Dependencies)

This is the dependency graph for implementation. Each layer depends on the layers below it being stable.

```
Layer 0: Foundation
  - PostgreSQL schema + migrations (all services depend on this)
  - Redis setup
  - JSON DTO definitions for all services (HTTP contracts)
  - Shared packages: token, tenant context, errors

Layer 1: Auth/IAM Service
  - Tenant CRUD, user CRUD
  - JWT issuance (access + refresh)
  - JWKS endpoint
  - Role + permission data model
  - Policy Admin Point (PAP) API
  DEPENDS ON: Layer 0

Layer 2: PDP Service
  - RBAC evaluation engine
  - ABAC evaluation engine
  - Policy store (reads from PostgreSQL written by Auth/IAM)
  - Redis decision cache + invalidation subscription
  DEPENDS ON: Layer 0, Layer 1 (data model)

Layer 3: PEP Library (shared authz package)
  - JWT validation logic
  - HTTP client to PDP
  - Cache wrapper
  - Context propagation helpers
  DEPENDS ON: Layer 0 (token package), Layer 2 (PDP HTTP API stable)

Layer 4: API Gateway
  - JWT validation middleware (uses Layer 3 PEP library)
  - Coarse-grained RBAC at route level (JWT claims only)
  - Tenant context propagated in the minted service-JWT claims to downstream services
  - Rate limiting, request logging
  - Reverse proxy to domain services
  DEPENDS ON: Layer 1 (JWKS), Layer 3 (PEP library)

Layer 5: Domain Services (User Management, Expense)
  - Business logic
  - PEP library integration per handler
  - DB queries with tenant_id scoping + RLS context setting
  - Audit event emission
  DEPENDS ON: Layer 3 (PEP), Layer 2 (PDP), Layer 0 (DB)

Layer 6: Audit Pipeline
  - Async writer, batch insert
  - Audit schema
  Can be added to Layer 5 services incrementally; does not block them
  DEPENDS ON: Layer 0 (schema), can be wired in during Layer 5
```

**Recommended phase sequence for the vertical slice:**

1. **Phase 1: Foundation + Auth/IAM** — Layers 0 + 1. Proves tenant/user creation, token issuance. Unblocks everything.
2. **Phase 2: PDP + PEP Library** — Layers 2 + 3. Proves authorization evaluation and caching. Gateway and services can be built against this.
3. **Phase 3: API Gateway** — Layer 4. Proves the edge PEP, JWT validation middleware, and routing.
4. **Phase 4: Domain Services + Audit** — Layers 5 + 6. Proves cross-service authz, RLS enforcement, and audit emission.
5. **Phase 5: Integration + Design Doc** — Wire the full flow, write sequence diagrams, finalize HLD.

---

## Anti-Patterns to Avoid

### Anti-Pattern 1: Trusting Gateway to Enforce All Authorization

**What people do:** Services skip JWT re-validation because "the gateway already checked it."
**Why it's wrong:** A compromised or misconfigured internal caller can bypass the gateway entirely. Services are exposed directly within the cluster.
**Do this instead:** Every service validates the JWT signature and tenant_id claim independently, using the shared PEP library. Zero trust within the mesh.

### Anti-Pattern 2: Embedding Tenant_id in Application Logic Without DB-Layer Backup

**What people do:** Rely solely on `WHERE tenant_id = ?` clauses in application queries. Skip RLS.
**Why it's wrong:** A single bug (missing WHERE clause, query builder issue, ORM quirk) leaks all tenants' data.
**Do this instead:** PostgreSQL RLS as a mandatory second layer. The application's WHERE clause is primary; RLS is the safety net that catches misses.

### Anti-Pattern 3: Storing All Permissions in JWT Claims

**What people do:** Embed the full permission set (`"permissions": ["expense:read", "expense:write", ...]`) in the JWT to avoid PDP calls.
**Why it's wrong:** Permissions change at runtime. The token is a point-in-time snapshot. A user whose expense:write permission is revoked retains it until token expiry (15 min, or worse if TTL is long). Token size also grows unbounded with complex ABAC.
**Do this instead:** Store coarse roles in the JWT. Fine-grained permissions are resolved by the PDP at call time, with a 30-second Redis cache for performance.

### Anti-Pattern 4: Blocking the Request Path with Audit Writes

**What people do:** Write audit events synchronously inside the request handler before returning the response.
**Why it's wrong:** Audit store failures (DB unavailable, slow) cascade into service failures. Latency added to every request.
**Do this instead:** Non-blocking channel send from the handler. A drain goroutine does the actual write. Dropped events under extreme load are counted as a metric; the service never fails due to audit backpressure.

### Anti-Pattern 5: Single Central PDP With No Caching

**What people do:** Every authorization check makes a synchronous HTTP call to the PDP service with no caching.
**Why it's wrong:** A single authorization-heavy endpoint (e.g., list expenses with per-row permission checks) can issue hundreds of PDP calls per request, making PDP a catastrophic bottleneck.
**Do this instead:** Cache PDP decisions in Redis with a 30-second TTL keyed by (tenant_id, user_id, resource_type, action). Role-level decisions (no specific resource) can be cached for 60 seconds. Combine with Redis Pub/Sub invalidation for policy changes.

---

## Sources

- [Centralized PDP with PEPs on APIs - AWS Prescriptive Guidance](https://docs.aws.amazon.com/prescriptive-guidance/latest/saas-multitenant-api-access-authorization/centralized-pdp.html) — MEDIUM confidence (cross-checked)
- [Microservices Security Cheat Sheet - OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html) — MEDIUM confidence
- [Authentication and authorization in microservices - microservices.io](https://microservices.io/post/architecture/2025/07/22/microservices-authn-authz-part-3-jwt-authorization.html) — MEDIUM confidence (cross-checked)
- [Multi-tenant RLS in PostgreSQL - Nile](https://www.thenile.dev/blog/multi-tenant-rls) — MEDIUM confidence (cross-checked)
- [Multi-tenant data isolation with PostgreSQL RLS - AWS](https://aws.amazon.com/blogs/database/multi-tenant-data-isolation-with-postgresql-row-level-security/) — MEDIUM confidence
- [SPIFFE & SPIRE workload identity](https://spiffe.io/docs/latest/spire-about/use-cases/) — MEDIUM confidence
- [RFC 8693 Token Exchange deep dive](https://dev.to/kanywst/rfc-8693-deep-dive-token-exchange-310i) — LOW confidence (community article, supplemental)
- [Google Zanzibar vs OPA comparison - Permit.io](https://www.permit.io/blog/zanzibar-vs-opa) — LOW confidence (vendor, supplemental)
- [Top Zanzibar implementations 2024 - WorkOS](https://workos.com/blog/top-5-google-zanzibar-open-source-implementations-in-2024) — LOW confidence (vendor, supplemental)
- [Redis cache invalidation patterns](https://oneuptime.com/blog/post/2026-01-25-redis-cache-invalidation/view) — LOW confidence (supplemental)
- [Authentication and authorization survey - arxiv](https://arxiv.org/pdf/2009.02114) — MEDIUM confidence (academic)

---
*Architecture research for: multi-tenant access control microservices system (Go)*
*Researched: 2026-06-26*
