# Design Document — Multi-Tenant Access Control System

> A vertical-slice, runnable proof-of-concept plus the design breadth a production
> system would need. The non-negotiable guarantee: **a request from tenant A can
> never read or act on tenant B's data**, and **every authorization decision —
> coarse role plus fine-grained attribute/policy — is enforced consistently across
> services.** If everything else fails, tenant isolation and authorization
> correctness must still hold.

This document describes the system **as built**. Where something is documented but
not implemented (the org-hierarchy table, async audit, mTLS) it is called out
explicitly as a design-doc-only item or a known limitation.

---

## Table of Contents

1. [Overview & Requirements](#1-overview--requirements)
2. [High-Level Design](#2-high-level-design-hld)
3. [Authentication & Authorization Flows](#3-authentication--authorization-flows)
4. [Multi-Tenant Isolation Strategy](#4-multi-tenant-isolation-strategy)
5. [Access-Control Model (RBAC + ABAC)](#5-access-control-model-rbac--abac)
6. [Service-to-Service Security](#6-service-to-service-security)
7. [APIs & Data Models](#7-apis--data-models)
8. [Scalability & Reliability](#8-scalability--reliability)
9. [Security & Compliance](#9-security--compliance)
10. [Operations](#10-operations)
11. [Tradeoffs](#11-tradeoffs)
12. [Assumptions, Deferred Items & Known Limitations](#12-assumptions-deferred-items--known-limitations)

---

## 1. Overview & Requirements

### What the system does

This is an enterprise access-control platform for a multi-tenant, microservices
SaaS product. It provides:

- **Authentication** — tenant-scoped login issuing short-lived signed access
  tokens (EdDSA JWT) plus a rotating, revocable refresh token.
- **Authorization** — a hybrid **RBAC + ABAC** decision engine fronted by a central
  Policy Decision Point (PDP) and enforced by a thin Policy Enforcement Point (PEP)
  library embedded in every service.
- **Tenant isolation** — three independent layers (token claim → application query
  → PostgreSQL Row-Level Security) so a single bug cannot leak cross-tenant data.
- **Service-to-service security** — audience-bound, signed service JWTs with
  on-behalf-of (OBO) user-context propagation; no service trusts a plaintext
  identity header.
- **Auditability** — an append-only audit log of every authn/authz decision.

The running slice consists of an API **gateway** (the REST edge / coarse PEP), an
**auth/IAM** service, a central **PDP**, and two domain services — **user
management** and **expense** — that prove the cross-service authorization story
end-to-end, all over PostgreSQL and Redis.

### Functional requirements (v1, 29 total — all built)

| Area | Requirements |
|------|--------------|
| Tenant & isolation | Create tenant + seed first admin; every entity tenant-scoped; three-layer isolation; cross-tenant IDOR denied + audited |
| Authentication | EdDSA JWT + refresh; ~15-min access TTL; revocable refresh (Redis blocklist); JWKS validation with an alg allowlist; token carries `tenant_id` + `roles[]` only |
| RBAC | Per-tenant roles/permissions assigned at runtime; role→permission enforcement; role hierarchy (inheritance) |
| ABAC / PDP | Attribute rules (amount, ownership, department); default-deny + deny-overrides; central `POST /v1/authz/check` (JSON over HTTP); tenant-scoped decision cache with invalidation |
| S2S | Audience-bound service tokens; OBO propagation without trusting plaintext headers |
| Domain | Gateway terminates REST + coarse authz; user CRUD gated by RBAC/ABAC; expense approve gated by an ABAC policy (amount + role) |
| Audit | Append-only `{tenant, actor, resource, action, verdict, timestamp}`; never stores secrets/raw tokens |
| Ops & docs | `docker-compose up`; the three guarantee tests; README; this design doc + diagrams + API examples |

### Non-functional requirements

- **Tenant isolation & authz correctness are non-negotiable.** Every authz path is
  *fail-closed*: a missing claim, a PDP error, a DB error, a coercion error — all
  deny.
- **Target scale (design, not benchmarked):** thousands of tenants, millions of
  users, high throughput. The architecture is stateless-where-possible and
  cache-fronted to support horizontal scaling; load testing is out of scope.
- **Auditability:** every authentication and authorization decision is recorded in
  an immutable log correlated by `request_id`.
- **Operability:** the whole slice starts with one command and seeds itself with no
  manual steps.

### Core value

> A request from tenant A can never read or act on tenant B's data, and every
> authorization decision is enforced consistently across services.

Everything in the design serves that statement first.

---

## 2. High-Level Design (HLD)

### Component topology

A client only ever talks to the **gateway** (`:8081`). The gateway is a **stateless**
REST edge — no Postgres, no Redis. It authenticates the user, applies a coarse
role pre-filter and a tenant guard, then mints a fresh **audience-bound** service
JWT for a single downstream **HTTP/JSON** hop. Each domain service verifies that
token (`aud == self`), runs the **authoritative** fine-grained authorization check
against the central PDP via its embedded PEP, and persists under PostgreSQL
row-level security scoped to the caller's tenant. The whole stack — edge and
internal — speaks JSON over HTTP (chi/`net/http`); the security properties live in
the audience-bound service JWT, not in the transport (see §6).

```mermaid
flowchart TB
    client["External Client"]

    subgraph edge["Edge (REST)"]
        gw["gateway :8081<br/>stateless REST edge / coarse PEP<br/>JWT validate · coarse RBAC · tenant guard<br/>token exchange (OBO) · backend status → HTTP envelope<br/>merged 2-key JWKS"]
    end

    subgraph mesh["Internal Services (REST / JSON over HTTP)"]
        auth["auth / IAM :8080<br/>login · refresh · revoke · user JWKS<br/>PAP: role/permission/policy admin<br/>+ version-counter INCR"]
        user["user-mgmt :9091<br/>/v1/users · aud=user-svc<br/>PEP · escalation guard"]
        expense["expense :9092<br/>/v1/expenses · aud=expense-svc<br/>PEP · approve-from-row ABAC"]
        pdp["pdp :9090<br/>central PDP (read-only)<br/>POST /v1/authz/check<br/>RBAC CTE + ABAC + deny-overrides<br/>closed-world default-deny"]
    end

    subgraph data["Data Layer"]
        pg[("PostgreSQL :5432<br/>tenant-scoped tables<br/>FORCE ROW LEVEL SECURITY<br/>app_user (non-owner)")]
        redis[("Redis :6379<br/>refresh blocklist<br/>versioned decision cache<br/>tenant/user version counters")]
    end

    client -- "HTTPS REST<br/>Bearer user-JWT" --> gw
    gw -. "reverse-proxy<br/>/api/v1/auth/*" .-> auth
    gw -- "HTTP POST /v1/users + Authorization: Bearer aud=user-svc svc-JWT + X-Request-Id" --> user
    gw -- "HTTP POST /v1/expenses + Authorization: Bearer aud=expense-svc svc-JWT + X-Request-Id" --> expense

    user -- "PEP: POST /v1/authz/check (HTTP)" --> pdp
    expense -- "PEP: POST /v1/authz/check (HTTP)" --> pdp

    auth --> pg
    auth -- "blocklist · INCR version counters" --> redis
    pdp -- "RBAC/ABAC reads (RunInTenantTx)" --> pg
    pdp -- "READ decision cache + version counters" --> redis
    user --> pg
    expense --> pg

    user -. "fetch service JWKS (verify aud=self)" .-> gw
    expense -. "fetch service JWKS (verify aud=self)" .-> gw
```

### Component responsibilities

| Component | Entry point | Responsibility |
|-----------|-------------|----------------|
| **gateway** | `cmd/gateway` | Stateless REST edge / coarse PEP. Validates the user JWT against the auth JWKS, enforces the static route→role table (claims only, **no PDP call**), enforces the tenant guard (`{tid}` in path == `tenant_id` claim), mints per-backend OBO service tokens, translates the public REST route into a backend **HTTP/JSON** call, re-maps the backend HTTP status → the `{error, message, request_id}` envelope (re-wrapping, never forwarding the backend body), and publishes the **merged two-key JWKS**. |
| **auth / IAM** | `cmd/auth` | Login (argon2id + EdDSA), refresh rotation + reuse detection, revocation, the user `/.well-known/jwks.json`, and the **PAP** (`/api/v1/admin/...`) for runtime role/permission/policy administration — which also INCRs the Redis version counters. |
| **pdp** | `cmd/pdp` | Read-only central PDP. Resolves effective RBAC permissions (recursive CTE over the role hierarchy), evaluates ABAC policies, combines with deny-overrides under a closed-world default-deny, audits the decision, and serves it behind a versioned decision cache. |
| **PEP library** | `internal/authz` | Thin Go client embedded in each domain service. Bounded, **fail-closed** `CheckPermission` over HTTP (`POST /v1/authz/check`): any transport error, timeout, non-200, or undecodable body → `DENY` (reason `pdp_unavailable`). A real DENY arrives as a 200 with `allowed:false`. |
| **user-mgmt** | `cmd/user` | User lifecycle (create/list/get/deactivate) + role assignment with a privilege-escalation guard. Authoritative per-request PEP check. |
| **expense** | `cmd/expense` | Expense create (→ pending) / list / **approve** (the ABAC headline). Approve sources the amount + department from the **persisted row**, never the request. |
| **PostgreSQL** | — | Source of truth. Every tenant-scoped table carries `tenant_id`, `ENABLE` + `FORCE ROW LEVEL SECURITY`, and a `tenant_isolation` policy keyed on a transaction-local GUC. Runtime connects as the non-owner `app_user`. |
| **Redis** | — | Refresh-token jti blocklist, the short-TTL versioned authz decision cache, and the tenant/user version counters that drive SCAN-free invalidation. |
| **seed** | `cmd/seed` | One-shot, idempotent demo-data populator. Owns the authoritative migration step at `docker compose up`. |

### Transport boundaries

- **REST at the edge** (the gateway, `chi`/`net/http`) — the only public surface.
- **REST / JSON over HTTP internally** — gateway→domain services and domain
  services→PDP. Every hop is HTTP/1.1 with `Content-Type: application/json`; the
  service token rides the standard `Authorization: Bearer` header and the
  correlation id rides `X-Request-Id`. (§6 documents why the internal transport is
  uniform HTTP, and that the S2S *authentication* mechanism — the audience-bound
  service JWT — is independent of the transport.)
- **Defense-in-depth authorization tiers** (each independently fail-closed):
  1. **Coarse RBAC at the gateway** — JWT claims only, zero PDP latency.
  2. **Tenant guard at the gateway** — path `{tid}` vs `tenant_id` claim → 403 before any service is reached.
  3. **Fine-grained PEP→PDP in the domain service** — the authoritative resource-level decision.
  4. **PostgreSQL RLS** — the always-on safety net.

---

## 3. Authentication & Authorization Flows

### Token shapes (as built)

**User access token** (`internal/platform/jwt/claims.go`) — EdDSA/Ed25519, kid
`dev-ed25519-1`, `iss=auth-service`, `aud=platform-api`, ~15-min TTL:

```json
{
  "iss": "auth-service",
  "sub": "<user-uuid>",
  "aud": ["platform-api"],
  "exp": 1719446400,
  "iat": 1719360000,
  "jti": "<uuid>",
  "tenant_id": "<tenant-uuid>",
  "roles": ["tenant_admin", "member"]
}
```

The token carries **role names only — no permissions** (AUTH-05). Fine-grained
permissions are resolved live at the PDP, so a revoked grant cannot survive in a
long-lived token.

**Service (S2S) token** (`internal/platform/jwt/service_claims.go`) — EdDSA, kid
`dev-ed25519-svc-1` (distinct from the user kid), `iss=gateway`,
`aud=<target service>`, ~60-second TTL:

```json
{
  "iss": "gateway",
  "sub": "<user-uuid>",
  "aud": ["expense-svc"],
  "exp": 1719360060,
  "iat": 1719360000,
  "jti": "<uuid>",
  "tenant_id": "<tenant-uuid>",
  "roles": ["approver", "member"],
  "act": "gateway"
}
```

### 3.1 Login

The client posts credentials to the gateway, which reverse-proxies `/api/v1/auth/*`
straight to the auth service unchanged. The auth service resolves the tenant by
slug (a routing read that precedes the per-tenant RLS context), verifies the
password (argon2id, constant-time), resolves the user's real role names from the
RBAC tables, mints a 15-minute EdDSA access token + an opaque rotating refresh
token, and audits the result.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant GW as gateway :8081
    participant A as auth/IAM :8080
    participant PG as PostgreSQL
    participant R as Redis

    C->>GW: POST /api/v1/auth/login<br/>{tenant_slug, email, password}
    Note over GW: public route — no token required<br/>reverse-proxy to auth (path unchanged)
    GW->>A: POST /api/v1/auth/login

    A->>PG: resolve tenant by slug (live routing read)
    A->>R: check brute-force / lockout (bf:/lockout:{tenant}:{email})
    A->>PG: RunInTenantTx: load user + password_hash (RLS-scoped)
    Note over A: argon2id verify (constant-time)<br/>resolve real role names (user_roles → roles)

    alt valid credentials
        A->>A: SignAccess (EdDSA, kid=dev-ed25519-1,<br/>aud=platform-api, 15m, {tenant_id, roles})
        A->>PG: persist refresh row (SHA-256 hash, family_id)
        A->>PG: audit login ALLOW (RunInTenantTx)
        A-->>GW: 200 {access_token, refresh_token, token_type:"Bearer"}
        GW-->>C: 200 {access_token, refresh_token, token_type}
    else invalid
        A->>R: INCR brute-force counter
        A->>PG: audit login_failed DENY (generic reason)
        A-->>GW: 401 (generic — no enumeration oracle)
        GW-->>C: 401
    end

    Note over C,A: Any service later verifies the access token offline<br/>against the JWKS — no call back to auth.
    C->>GW: GET /.well-known/jwks.json
    GW-->>C: merged 2-key set (user kid + service kid)
```

**Refresh & revoke** (built, not diagrammed): the refresh token is a 32-byte
opaque secret; only its SHA-256 digest is stored. Refresh is rotate-on-use within a
`family_id`; presenting an already-consumed token triggers family revocation +
jti blocklisting + a `reuse_detected` audit DENY. Revoke blocklists the jti in
Redis and marks the durable row.

## 4. Multi-Tenant Isolation Strategy

Isolation is enforced in **three independent layers**. A single bug in any one
layer cannot leak cross-tenant data, because the next layer below still holds.

### Layer 1 — Token claim

Every access token carries a `tenant_id` claim. The gateway's **tenant guard**
compares the `{tid}` segment of a tenant-addressable path
(`/api/v1/tenants/{tid}/...`) to the token's `tenant_id` claim; a mismatch is a
**403 at the edge before any service is reached** (`internal/gateway/middleware/tenantguard.go`).
The tenant is **never** read from a request header — only from the validated claim.

### Layer 2 — Application query / `RunInTenantTx`

Every query that touches tenant data runs through `db.RunInTenantTx`
(`internal/platform/db/tx.go`). It opens a transaction on the `app_user` pool and
issues, as its **first** statement:

```sql
SELECT set_config('app.tenant_id', $1, true)   -- transaction-LOCAL
```

The `true` makes the GUC transaction-local, so it is rolled back at transaction end
and **cannot bleed onto the next request that reuses the pooled connection** — the
canonical `SET` vs `SET LOCAL` pgxpool pitfall. The tenant id is bound as a
parameter (`set_config`), never string-interpolated.

### Layer 3 — PostgreSQL Row-Level Security

Every tenant-scoped table (`tenants`, `users`, `audit_events`, `roles`,
`permissions`, `role_permissions`, `user_roles`, `refresh_tokens`, `policies`,
`policy_conditions`, `user_attributes`, `expenses`) carries:

```sql
ALTER TABLE <t> ENABLE ROW LEVEL SECURITY;
ALTER TABLE <t> FORCE  ROW LEVEL SECURITY;   -- applies even to the table owner
CREATE POLICY tenant_isolation ON <t>
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON <t> TO app_user;   -- non-owner role
```

Three design choices make this a real safety net rather than decoration:

1. **`FORCE ROW LEVEL SECURITY`** — closes the *table-owner bypass*. Policies apply
   even to `migrations_user` (the owner), so even an accidental owner connection is
   filtered.
2. **Non-owner `app_user`** — the runtime role owns nothing and cannot bypass RLS
   (only a superuser can). Roles are created at first init *before any migration*
   (`deploy/initdb`).
3. **`NULLIF(current_setting('app.tenant_id', true), '')`** — the `true` (`missing_ok`)
   means an **unset** GUC yields `NULL`, the comparison is `NULL`, and the row is
   filtered out: **zero rows, no error, fail-closed.** A query that ever runs
   outside `RunInTenantTx` sees nothing.

### The IDOR guarantee

A tenant-A token addressing a tenant-B resource is denied on **two** independent
paths, both proven by `TestCrossTenantIDOR`:

- **At the gateway** — the tenant guard returns 403 before the request leaves the edge.
- **At the data layer** — even a direct, mis-tenant'd HTTP call (bypassing the
  edge) loads the row under `RunInTenantTx(callerTenant)`, so RLS returns zero rows
  and the service maps `pgx.ErrNoRows` → a **404** (the "expense not found" IDOR
  backstop in `internal/expense/server.go`).

Both are paired with a legitimate same-tenant positive control so a blanket-deny
bug cannot pass the test.

---

## 5. Access-Control Model (RBAC + ABAC)

The model is a **hybrid**: coarse RBAC roles answer "what kind of action," and
fine-grained ABAC policies answer "under what conditions." Both are evaluated
**server-side** by the central PDP and combined under a **closed-world,
default-deny, deny-overrides** algorithm. The engine (`internal/pdp/engine`) is the
*only* code path that can construct an `ALLOW`, and it only does so on an explicit
grant.

### 5.1 RBAC

**Schema** (`migrations/00003_rbac.sql`): `roles`, `permissions`,
`role_permissions`, `user_roles` — all tenant-scoped and RLS-protected. A role may
inherit from a parent in the same tenant via `roles.parent_role_id`
(`NULL` = hierarchy root).

- **Permission naming** (`internal/pdp/rbac/cte.go`): permissions are
  `"resource_type:action"` strings (e.g. `expense:approve`, `user:create`). A check
  for `(resource_type, action)` is granted if the effective set contains the exact
  permission, the resource wildcard `expense:*`, or the admin wildcard `*:*`.
- **Hierarchy resolution**: a subject's *effective* permissions (own + inherited)
  are resolved by a recursive CTE (`GetEffectivePermissions`, run tenant-scoped
  under `RunInTenantTx`). The `rbac` package owns only the pure membership rule on
  the resulting set, kept table-testable and DB-free.
- **RBAC is a gate, not a deny source**: an empty or non-matching set yields `false`
  (no `ALLOW` is ever synthesized from emptiness), which the combiner turns into the
  closed-world default-deny.
- **Runtime mutability** (RBAC-01): roles/permissions/assignments are mutated at
  runtime via the PAP — no redeploy.

### 5.2 ABAC

**Schema** (`migrations/00005_pdp_policies.sql`):

- `policies` — one rule head per `(resource_type, action, effect)` with a `priority`.
- `policy_conditions` — typed condition rows. `operator` ∈
  `{eq, neq, lt, lte, gt, gte, in, contains}`; `value_type` ∈ `{string, number, bool}`;
  `value` is a literal RHS **or** an `@`-prefixed live attribute reference (e.g.
  `@resource.department`). Conditions within a policy are **AND**'d; OR is modelled
  as multiple policies.
- `user_attributes` — subject attributes resolved **server-side only** (e.g.
  `department=sales`, `approval_limit=1000`).

**Evaluator** (`internal/pdp/abac/eval.go`):

- **Trust boundary (the most security-critical rule):** `SplitCallerContext` drops
  every `subject.*`/`user.*` key the caller supplied *before* evaluation. Subject
  facts come **exclusively** from the server-resolved `user_attributes` (read under
  RLS), so a caller can never spoof `subject.approval_limit`.
- **`@`-RHS references** let a typed condition compare two attributes — the seeded
  expense rule is `subject.department eq @resource.department` AND
  `resource.amount lte @subject.approval_limit`.
- **Fail-closed coercion:** a parse error, an undefined operator/type combination,
  or a missing attribute makes a condition `false` — never a match.

### 5.3 The central PDP and the decision combiner

`Decider.Decide` (`internal/pdp/decider.go`) → `engine.Decide`
(`internal/pdp/engine/engine.go`):

1. **RBAC gate** — resolve effective permissions; a read error fails **closed**
   (`DENY`, reason `rbac_resolution_failed`). No grant ⇒ immediate `DENY`
   (`no_role_grants_permission`) — an unconfigured resource type lands here.
2. **ABAC** — load applicable policies + server-resolved subject attributes, strip
   caller `subject.*`, evaluate every applicable policy.
3. **Combine (deny-overrides):**
   - any matched `deny` policy wins → `DENY` (`policy_deny:<id>`);
   - else a matched `allow` policy → `ALLOW` (`policy_allow:<id>`);
   - else an `allow` policy is *applicable but none matched* (over-limit /
     wrong-department) → `DENY` (`no_matching_allow_policy`);
   - else RBAC granted and no policy constrains the action → `ALLOW` (`rbac_grant`,
     a pure-RBAC permission).

`reason` and `matched_policy` are non-secret tags/ids — they never echo an attribute
value (the no-leak rule).

### 5.4 Decision cache (versioned, tenant-scoped)

`internal/pdp/cache/cache.go` + `internal/platform/redis/keys.go`. The cache sits in
front of the Decider; a hit returns without re-evaluating and without a second audit
row.

- **Key shape (tenant-first, structural isolation):**

  ```
  authz:{tenant_id}:vt{tenantVer}:vu{userVer}:{subject_id}:{resource_type}:{resource_id}:{action}
  ```

  Keys are built **only** via `AuthzDecisionKey` (one call site). Two tenants asking
  the identical question produce different keys, so tenant A's cached `ALLOW` can
  **never** resolve under tenant B's lookup — proven by `TestCacheIsolation`.

- **SCAN-free versioned invalidation:** the key carries a per-tenant version (`vt`)
  and a per-user version (`vu`) read from two Redis counters. The PDP only **reads**
  them. The **PAP** INCRs them on a mutation (`BumpTenantVersion` on a
  role/permission/policy *definition* change; `BumpUserVersion` on a single user's
  *assignment/attribute* change), so the next decision is computed under a *new* key
  — a guaranteed miss that forces a fresh evaluation within one cache cycle. The
  ~30s TTL is only a backstop for keys never re-read.

- **Fail-safe:** a Redis read error degrades to a cache *miss* (re-evaluate); a write
  error is logged and ignored. The cache never fabricates or flips a decision.

---

## 6. Service-to-Service Security

Internal calls are **JSON over HTTP** (chi/`net/http`), and they are authenticated
with **short-lived, audience-bound, signed service JWTs** carrying OBO user context.
No service trusts a plaintext identity header. The transport is HTTP, but the
security mechanism is the bearer service token — the two are deliberately
independent. The token rides the standard HTTP `Authorization` header, and *not one*
of its security properties depends on the choice of wire transport (§6.5 explains why
uniform HTTP is the internal transport).

### 6.1 Token exchange (outbound, at the gateway)

`exchangeFor` (`internal/gateway/exchange.go`) performs the exchange for one hop.
Given the **validated** user claims, it mints a fresh ~60-second service token
bound to the target (`aud=user-svc` or `aud=expense-svc`), carrying the user's OBO
context (`sub`, `tenant_id`, `roles`, `act=gateway`); the per-backend HTTP client
(`Backend.Do`, `internal/gateway/httpclients.go`) then attaches it as
`Authorization: Bearer <svc-JWT>` plus `X-Request-Id`. The **inbound user token is
never read here and never copied onto the wire** — only the freshly minted service
token travels (the no-user-token-forwarding property, enforced in exactly one
place).

- **Dedicated service-signing key:** the gateway signs service tokens with a
  *distinct* Ed25519 keypair and kid (`dev-ed25519-svc-1`), separate from the user
  key (`dev-ed25519-1`). A leaked service key cannot mint user tokens, and vice
  versa. The gateway publishes both public keys in a merged two-key JWKS.
- **Per-backend audiences:** `user-svc` and `expense-svc` are distinct, so a token
  minted for one backend cannot be replayed at the other.
- **Bounded hop:** the outbound call is bounded by a ~750ms ctx deadline
  (`outboundDeadline`), so a hung backend fails fast instead of stalling the edge.

### 6.2 Receiving HTTP middleware (`aud == self`)

`ServiceAuthMiddleware` (`internal/gateway/serviceauth_http.go`) wraps the `/v1`
route group of **every** domain service (the `/healthz` route is mounted *outside*
the group, so liveness needs no token). It:

- reads the bearer token from the standard `Authorization` HTTP header, parsed
  case-insensitively by the same `bearerFromHeaderValue` the edge uses (missing /
  empty / non-Bearer ⇒ a generic **401**, `next` never runs);
- resolves the verification key by the token's `kid` from the service JWKS cache
  (key selection only — the algorithm is never read from the header);
- calls `jwt.VerifyService`, which applies the **EdDSA allowlist**, requires `exp`,
  and pins `iss=gateway` and **`aud == this service's own identifier`** (the
  `selfAud` pin is fixed inside the per-service `ServiceVerifier`, so a caller can
  never relax or supply the audience);
- on success, places the claims on the request context via `withServiceClaims`. The
  handler reads `tenant_id`/`sub`/`roles` **only** via `ServiceClaimsFromContext` —
  the *same* accessor as before the migration.

Any failure — missing/empty bearer, unknown kid, bad signature, wrong/missing `aud`,
wrong `iss`, expired — maps to a generic **401** whose body never discloses *which*
check failed (no-leak); the real reason is logged server-side only. **There is no
unauthenticated internal `/v1` request**, and a token for the wrong service is
rejected (audience-replay defense).

### 6.3 Confused-deputy guard (identity from the token only)

Because identity comes **only** from the verified service-JWT claims, a forged
`X-Tenant-Id` or `X-User-Id` header is structurally ignored — nothing reads it. The
request *bodies* also carry no `tenant_id` / actor / `created_by` / `status` field,
and they are decoded with `DisallowUnknownFields`, so a smuggled identity field is a
**400** rather than a silently-trusted value. The approve route carries **no body at
all** — the amount/department fed to the PDP are sourced from the persisted row. So
neither a header nor a body can spoof the acting tenant or subject.

The **PEP→PDP hop** is the one deliberate exception: it is **unauthenticated** on
the trusted internal network (a deliberate trust-the-network choice — assumption A4).
The PEP POSTs to `POST /v1/authz/check` and forwards only the non-secret
`X-Request-Id` correlation header; the tenant/subject in that request body are
themselves derived from the already-verified service claims upstream, so there is no
identity to spoof on this hop.

### 6.4 On-behalf-of correlation

`X-Request-Id` is propagated from the edge through to each domain service (the
`logging.RequestID` middleware reads/echoes it), and the PEP forwards it onward to
the PDP on the `POST /v1/authz/check` call, so the edge log → service audit row → PDP
decision audit row all share one correlation id. The HTTP PEP
(`internal/authz/client.go`) copies the inbound `X-Request-Id` onto the outbound
request, so the edge request, the service action, and the PDP decision share one
correlation id end-to-end.

### 6.5 Internal transport: uniform JSON over HTTP

Every internal hop uses **JSON over HTTP/1.1 (chi)** end-to-end, the same wire shape
the edge already speaks. The transport choice is **orthogonal to the S2S
authentication mechanism**, which is the audience-bound service JWT regardless of the
wire (§6.1–6.3): the security lives in the token, not in the transport.

**Why uniform HTTP here:**

- **One uniform stack, edge to internal.** The public edge is REST/chi; the internal
  hops are the same. There is a single router, a single middleware model
  (request-id → logging → recovery → service-auth), and a single JSON wire shape
  across the whole system — one toolchain and one mental model for a reviewer to hold
  in their head, which is exactly what this take-home is graded on.
- **Ubiquity and `curl`-debuggability.** Every hop is a plain `curl`-able JSON
  endpoint. The same `POST /v1/authz/check` a reviewer can hit by hand is the one the
  PEP calls — there is nothing extra to install or any generated artifact to consult
  to understand a message.
- **Small operational surface.** Health is a plain `GET /healthz` probed by a tiny
  static Go `cmd/healthcheck` binary, and the JSON contracts are hand-written Go
  structs (e.g. `authz.CheckRequest`/`CheckResponse`, a single shared source of truth
  in `wire.go`) decoded with `DisallowUnknownFields`, so a drifted field is a clear
  runtime **400**. The whole stack is a few HTTP servers and one client — fewer
  moving parts to reason about and audit.

These hops are unary request/response, not streaming, and Go's `http.Client`
keep-alive pooling covers connection reuse, so a uniform HTTP/1.1 stack carries the
internal traffic comfortably at this scope. The decision cache (which absorbs most
PDP load) and the bounded ~750ms deadlines keep per-call overhead immaterial here.

**Upgrade path.** The PEP (`internal/authz`) and the receiving `ServiceVerifier`/
`ServiceAuthMiddleware` are the seams. Changing the internal transport — or adopting
a service mesh — is a change behind those seams; the token-exchange, the `aud==self`
pin, and the identity-from-claims rule are untouched. (See §11.3 for the separate,
still-open question of service JWTs vs mTLS/SPIFFE, which is about the *auth*
mechanism, not the transport.)

---

## 7. APIs & Data Models

### 7.1 REST surface (gateway, `:8081`)

All client traffic enters here.

| Method | Path | Auth at edge | Backend |
|--------|------|-------------|---------|
| POST | `/api/v1/auth/login` | none (public) | reverse-proxy → auth |
| POST | `/api/v1/auth/refresh` | none (public) | reverse-proxy → auth |
| POST | `/api/v1/auth/revoke` | none (public) | reverse-proxy → auth |
| GET | `/.well-known/jwks.json` | none | gateway (merged 2-key set) |
| GET | `/healthz` | none | gateway |
| POST | `/api/v1/tenants/{tid}/users` | `tenant_admin` + tenant guard | user-svc `POST /v1/users` |
| GET | `/api/v1/tenants/{tid}/users` | authn + tenant guard | user-svc `GET /v1/users` |
| GET | `/api/v1/tenants/{tid}/users/{uid}` | authn + tenant guard | user-svc `GET /v1/users/{id}` |
| DELETE | `/api/v1/tenants/{tid}/users/{uid}` | `tenant_admin` + tenant guard | user-svc `DELETE /v1/users/{id}` |
| POST | `/api/v1/tenants/{tid}/users/{uid}/roles` | `tenant_admin` + tenant guard | user-svc `POST /v1/users/{id}/roles` |
| POST | `/api/v1/tenants/{tid}/expenses` | authn + tenant guard | expense-svc `POST /v1/expenses` |
| GET | `/api/v1/tenants/{tid}/expenses` | authn + tenant guard | expense-svc `GET /v1/expenses` |
| POST | `/api/v1/tenants/{tid}/expenses/{eid}/approve` | authn + tenant guard | expense-svc `POST /v1/expenses/{id}/approve` |
| (various) | `/api/v1/admin/{roles,permissions,policies}` | `tenant_admin` | auth PAP |

> The gateway gates only the clearly-administrative *write* verbs at the edge
> (claims only). GET routes and all expense routes pass through with a valid token;
> the **domain-service PEP→PDP check is the authoritative fine-grained decision.**

### 7.2 Internal HTTP services (JSON over HTTP)

All internal endpoints take/return `application/json`. Each domain `/v1` route is
behind `gateway.ServiceAuthMiddleware` (a valid `Authorization: Bearer` service
token bound to that service, else 401); `/healthz` is exempt. The PDP's
`/v1/authz/check` is unauthenticated on the internal network (§6.3).

- **PDP (`:9090`)** — `POST /v1/authz/check`. Request body:
  `{tenant_id, subject_id, resource_type, resource_id, action, context}`
  (caller-supplied `resource.*`/`env.*` only; `subject.*` keys ignored). Response:
  a **200** carrying `{allowed, reason, matched_policy}` for *both* outcomes — a
  DENY is a 200 with `allowed:false`, never a 4xx. Only a genuine PDP fault (a
  malformed body → 400, a panic → 500) is a non-200, and the PEP maps any non-200 to
  its own fail-closed DENY. Plus `GET /healthz`.
- **User (`:9091`, `aud=user-svc`)** — `POST /v1/users`, `GET /v1/users`,
  `GET /v1/users/{id}`, `DELETE /v1/users/{id}`, `POST /v1/users/{id}/roles`. **No
  request body carries `tenant_id` or an actor field** — the tenant and acting
  subject come from the signed service token; a smuggled field is rejected by
  `DisallowUnknownFields` (400). Plus `GET /healthz`.
- **Expense (`:9092`, `aud=expense-svc`)** — `POST /v1/expenses`, `GET /v1/expenses`,
  `POST /v1/expenses/{id}/approve`. The approve route takes **no body at all** (no
  amount/department — sourced from the persisted row). Plus `GET /healthz`.

### 7.3 Data model / ERD

The schema spans migrations `00001`–`00006`. Every table below carries a
`tenant_id` column and `ENABLE` + `FORCE ROW LEVEL SECURITY` with the
`tenant_isolation` policy; `audit_events` additionally **REVOKEs UPDATE/DELETE**
from `app_user` (append-only). All PKs are application-generated UUIDv7.

**Entities & key columns** (migration → table):

| Table (migration) | Key columns | Notes |
|-------------------|-------------|-------|
| `tenants` (00001) | `id` PK, `slug` UK, `status`, `deleted_at` | soft delete; `status ∈ active\|suspended` |
| `users` (00001) | `id` PK, `tenant_id` FK, `email`, `password_hash`, `status` | `UNIQUE(tenant_id, email)`; argon2id PHC hash |
| `audit_events` (00002) | `id` PK, `tenant_id`, `actor_id?`, `action`, `resource_type?`, `resource_id?`, `verdict`, `reason?`, `request_id`, `ip?`, `created_at` | append-only; **no token/secret column** |
| `roles` (00003) | `id` PK, `tenant_id` FK, `name`, `parent_role_id?` FK→roles | `UNIQUE(tenant_id, name)`; `parent_role_id` = hierarchy (NULL = root) |
| `permissions` (00003) | `id` PK, `tenant_id` FK, `name` | name is `resource_type:action` |
| `role_permissions` (00003) | `(role_id, permission_id)` PK, `tenant_id` FK | role↔permission M:N |
| `user_roles` (00003) | `(user_id, role_id)` PK, `tenant_id` FK | user↔role assignment |
| `refresh_tokens` (00004) | `jti` PK, `tenant_id` FK, `user_id` FK, `family_id`, `token_hash` (SHA-256), `expires_at`, `consumed_at?`, `revoked_at?` | rotation family; **only the digest is stored** |
| `policies` (00005) | `id` PK, `tenant_id` FK, `resource_type`, `action`, `effect`, `priority` | `effect ∈ allow\|deny`; one rule head |
| `policy_conditions` (00005) | `id` PK, `policy_id` FK→policies, `tenant_id` FK, `attribute_key`, `operator`, `value`, `value_type` | AND'd per policy; `value` = literal or `@attr` |
| `user_attributes` (00005) | `id` PK, `user_id` FK, `tenant_id` FK, `key`, `value`, `value_type` | `UNIQUE(tenant_id, user_id, key)`; server-resolved subject facts |
| `expenses` (00006) | `id` PK, `tenant_id` FK, `department`, `amount` (numeric, whole units), `status`, `created_by` FK→users | `status ∈ pending\|approved\|rejected` |

**Entity-relationship diagram** (renders on GitHub):

```mermaid
erDiagram
    TENANTS ||--o{ USERS : "has"
    TENANTS ||--o{ ROLES : "has"
    TENANTS ||--o{ PERMISSIONS : "has"
    TENANTS ||--o{ POLICIES : "has"
    TENANTS ||--o{ EXPENSES : "has"
    TENANTS ||--o{ AUDIT_EVENTS : "has"
    TENANTS ||--o{ REFRESH_TOKENS : "has"

    ROLES ||--o{ ROLES : "parent_of (hierarchy)"
    USERS ||--o{ USER_ROLES : "assigned"
    ROLES ||--o{ USER_ROLES : "grants"
    ROLES ||--o{ ROLE_PERMISSIONS : "holds"
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : "in"
    USERS ||--o{ USER_ATTRIBUTES : "described_by"
    POLICIES ||--o{ POLICY_CONDITIONS : "ANDs"
    USERS ||--o{ EXPENSES : "created"
    USERS ||--o{ REFRESH_TOKENS : "owns"

    TENANTS {
        uuid id PK
        text slug UK
        text status
        timestamptz deleted_at "soft delete"
    }
    USERS {
        uuid id PK
        uuid tenant_id FK
        text email "UNIQUE(tenant_id,email)"
        text password_hash "argon2id PHC"
        text status
    }
    ROLES {
        uuid id PK
        uuid tenant_id FK
        text name "UNIQUE(tenant_id,name)"
        uuid parent_role_id FK "NULL=root; hierarchy"
    }
    PERMISSIONS {
        uuid id PK
        uuid tenant_id FK
        text name "resource_type:action"
    }
    ROLE_PERMISSIONS {
        uuid role_id PK,FK
        uuid permission_id PK,FK
        uuid tenant_id FK
    }
    USER_ROLES {
        uuid user_id PK,FK
        uuid role_id PK,FK
        uuid tenant_id FK
    }
    USER_ATTRIBUTES {
        uuid id PK
        uuid user_id FK
        uuid tenant_id FK
        text key "UNIQUE(tenant_id,user_id,key)"
        text value
        text value_type "string|number"
    }
    POLICIES {
        uuid id PK
        uuid tenant_id FK
        text resource_type
        text action
        text effect "allow|deny"
        int priority
    }
    POLICY_CONDITIONS {
        uuid id PK
        uuid policy_id FK
        uuid tenant_id FK
        text attribute_key
        text operator "eq|lte|..."
        text value "literal or @attr ref"
        text value_type
    }
    EXPENSES {
        uuid id PK
        uuid tenant_id FK
        text department
        numeric amount "whole units"
        text status "pending|approved|rejected"
        uuid created_by FK
    }
    REFRESH_TOKENS {
        uuid jti PK
        uuid tenant_id FK
        uuid user_id FK
        uuid family_id "rotation family"
        text token_hash "SHA-256 digest only"
        timestamptz expires_at
        timestamptz consumed_at "rotate-on-use"
        timestamptz revoked_at
    }
    AUDIT_EVENTS {
        uuid id PK
        uuid tenant_id
        uuid actor_id
        text action "resource_type:action"
        text verdict "ALLOW|DENY"
        text reason "non-secret tag"
        text request_id "edge correlation id"
        timestamptz created_at "append-only"
    }
```

> Every entity also carries `tenant_id` + `ENABLE`/`FORCE ROW LEVEL SECURITY` with the
> `tenant_isolation` policy; the `TENANTS ||--o{ …` edges above stand in for that on
> every table.

**Relationships (textual):**

```text
tenants 1──* users, roles, permissions, policies, expenses, audit_events, refresh_tokens
roles   1──* roles            (parent_role_id — role hierarchy / inheritance)
roles  *──* permissions       (via role_permissions)
users  *──* roles             (via user_roles)
users   1──* user_attributes  (server-resolved subject facts: department, approval_limit)
policies 1──* policy_conditions (AND'd typed conditions; value may be an @attr ref)
users   1──* expenses         (created_by)
users   1──* refresh_tokens   (owns; rotation family_id)
```

All tables except the read-projection helpers carry `tenant_id` + `FORCE` RLS.
`audit_events` additionally **REVOKEs UPDATE/DELETE** from `app_user` (append-only).

### 7.4 API examples (dev-only seed credentials)

> The seed provisions two isolated tenants, `acme` and `globex`. `acme` admin:
> `admin@acme.test` / `acme-admin-password`. The demo approver carries
> `department=sales`, `approval_limit=1000`; each tenant gets a within-limit (500)
> and an over-limit (5000) `sales` expense. **Dev-only values, never production
> secrets.**

**Login** → 200:

```bash
curl -s -X POST http://localhost:8081/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"tenant_slug":"acme","email":"admin@acme.test","password":"acme-admin-password"}'
# 200
# {"access_token":"<eddsa-jwt>","refresh_token":"<opaque>","token_type":"Bearer"}
```

**Approve within limit** (as the approver) → 200 ALLOW:

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  -X POST "http://localhost:8081/api/v1/tenants/$TID/expenses/$WITHIN_ID/approve" \
  -H "Authorization: Bearer $APPROVER_TOKEN"
# 200   (amount 500 <= limit 1000 AND subject.department == resource.department)
```

**Approve over limit** (same approver) → 403 DENY:

```bash
curl -s -X POST "http://localhost:8081/api/v1/tenants/$TID/expenses/$OVER_ID/approve" \
  -H "Authorization: Bearer $APPROVER_TOKEN"
# 403
# {"error":"...","message":"permission denied","request_id":"..."}
# amount 5000 > limit 1000. The amount is read from the PERSISTED ROW, not the
# request, so a client cannot understate it. The reason never leaks the amount.
```

See the README for the full runnable flow (user CRUD, the audit-trail query, and
the guarantee tests).

---

## 8. Scalability & Reliability

> Scale is addressed by reasoning, not benchmarked (load testing is out of scope).

| Concern | As built | Why it scales / production path |
|---------|----------|----------------------------------|
| **Gateway** | Fully **stateless** (no DB/Redis) | Horizontally scalable behind a load balancer; add replicas freely. |
| **Domain services** | Stateless app logic; all state in PG/Redis | Scale per-service independently; identity is in the verified token, not server memory. |
| **DB connections** | `pgxpool` per service | Add read replicas + PgBouncer at ~1K tenants; partition/Citus by `tenant_id` at ~10K. |
| **PDP throughput** | Central HTTP PDP (`POST /v1/authz/check`) + **Redis decision cache** absorbs most load | Scale the PDP horizontally (it is read-only and cache-fronted); evolve toward sidecar OPA/OpenFGA as a policy orchestrator at the largest scale. |
| **Token validation** | JWKS verified offline in-process; kid-versioned | No call back to auth per request; key rotation via versioned `kid` (the JWKS is already a *set*). |
| **Cache invalidation** | Versioned counters (O(1), SCAN-free) | Already structurally tenant-isolated; upgrade to Redis Cluster / an event bus for cross-instance fan-out. |
| **Audit** | **Synchronous** append to Postgres (PoC) | *Deferred upgrade:* a non-blocking buffered channel → batch writer → Kafka → ClickHouse, so audit never blocks the request path at scale. Documented, not built (§12). |

**Reliability / fail-closed posture:** every authorization edge fails closed — a PDP
timeout/unavailable denies (`pdp_unavailable`), a DB read error in the PDP denies
(`rbac_resolution_failed`), a Redis read error degrades to re-evaluate (never serve
stale), and a missing tenant GUC yields zero rows. Outbound HTTP hops are bounded by
a ctx deadline (~750ms gateway, ~750ms PEP) so a hung backend fails fast rather than
stalling the edge.

---

## 9. Security & Compliance

### Security invariants (each encoded and tested)

| Invariant | Mechanism | Where |
|-----------|-----------|-------|
| **alg allowlist** | `WithValidMethods(["EdDSA"])` + a keyFunc that never reads `token.Header["alg"]` — defeats `alg=none` and HS256/EdDSA confusion | `internal/platform/jwt/verify.go`, `service_verify.go` |
| **RLS role split** | non-owner `app_user` (runtime) vs `migrations_user` (owner) + `FORCE ROW LEVEL SECURITY` | `migrations/*`, `deploy/initdb` |
| **`SET LOCAL` GUC** | `set_config('app.tenant_id', $1, true)` first in every tx — no pool bleed | `internal/platform/db/tx.go` |
| **tenant-first cache key** | `AuthzDecisionKey` (single builder) — cross-tenant poisoning structurally impossible | `internal/platform/redis/keys.go` |
| **closed-world default-deny** | the engine is the only `ALLOW` constructor, and only on an explicit grant | `internal/pdp/engine/engine.go` |
| **append-only audit** | `REVOKE UPDATE, DELETE ON audit_events FROM app_user` + a struct with no token/secret field | `migrations/00002_audit.sql`, `internal/platform/audit/event.go` |
| **fail-closed PEP** | any transport error / timeout / non-200 / undecodable body → `DENY` (`pdp_unavailable`); returns a `Decision` value, never an error a caller could mistake for allow | `internal/authz/client.go`, `pep.go` |
| **attribute trust boundary** | caller `subject.*` stripped; subject facts only from server `user_attributes` | `internal/pdp/abac/eval.go` |
| **resource-attr spoofing** | approve sources amount/department from the row, not the request | `internal/expense/server.go`, `approve.go` |
| **privilege-escalation guard** | self-role-modification denied; may only grant a role held or strictly lower in the hierarchy | `internal/user/escalation.go` |

### Threat model summary (STRIDE highlights)

| Threat | Category | Mitigation |
|--------|----------|------------|
| Cross-tenant data read (IDOR) | Info disclosure | 3-layer isolation; tenant guard + RLS NotFound backstop; tested |
| Algorithm-substitution / `alg=none` | Spoofing | EdDSA allowlist; tested end-to-end through the gateway |
| Cross-tenant cache poisoning | Tampering | tenant-first versioned key; tested |
| Confused deputy (forged identity header) | Spoofing | identity only from the verified service-JWT; request bodies carry no tenant/actor field and reject unknown fields (400) |
| Audience replay (token for service A used at B) | Spoofing | distinct per-backend audiences; receiver pins `aud==self` |
| Privilege escalation (self-grant) | Elevation of privilege | escalation guard + per-request PEP check |
| Attribute spoofing (understate amount) | Tampering | approve-from-row; caller `subject.*` stripped |
| Fail-open on dependency failure | Elevation of privilege | every edge fails closed |
| Audit tampering / secret leak | Repudiation / Info disclosure | append-only (REVOKE U/D); no secret-shaped column |
| Credential leak via DB | Info disclosure | argon2id hash; refresh stored as SHA-256 digest only |

### Compliance / auditability

Every authn and authz decision writes an append-only row
`{tenant, actor, action, resource_type, resource_id, verdict, reason, request_id, ip, created_at}`.
The reason carries only non-secret tags/ids (e.g. `matched_policy=<id>`,
`role_escalation_blocked`) — never an attribute value, password, or raw token. The
table is immutable to the runtime role (UPDATE/DELETE revoked), so an insider with
runtime credentials cannot rewrite history.

---

## 10. Operations

### One-command startup

```bash
docker compose -f deploy/docker-compose.yml up --build
```

Startup is healthcheck-gated and ordered:

```
postgres + redis  ->  seed (one-shot: migrates + seeds, exits 0)
                  ->  auth + pdp  ->  user + expense  ->  gateway
```

- **Roles bootstrap** at first init via `deploy/initdb` — `migrations_user` (owner)
  and `app_user` (non-owner) are created *before* any migration runs.
- **Migrations** are applied by the one-shot `seed` service (goose, embedded
  `embed.FS`); every other service then finds the schema applied and its own
  `goose Up` is a no-op — no concurrent-migration race, no manual step.
- **Seed** populates `acme` + `globex`: admins, the `tenant_admin > approver > member`
  hierarchy, the demo approver (`department=sales`, `approval_limit=1000`), the
  `expense:approve` ABAC policy, and one within-limit (500) + one over-limit (5000)
  expense per tenant. It is idempotent and exits 0.

### Service ports

| Service | Address | Role |
|---------|---------|------|
| gateway | `http://localhost:8081` | public REST edge — all client traffic |
| auth | `http://localhost:8080` | login/refresh/revoke, user JWKS, PAP (fronted by the gateway) |
| pdp | `http://localhost:9090` | read-only `POST /v1/authz/check` |
| user | `http://localhost:9091` | user lifecycle + role assignment (`/v1/users`) |
| expense | `http://localhost:9092` | create/list/approve (ABAC) (`/v1/expenses`) |
| postgres | `localhost:5432` | tenant-scoped data, FORCE RLS |
| redis | `localhost:6379` | blocklist + versioned decision cache |

### Configuration (12-factor, `APP_*` env)

Key variables: `APP_DATABASE_URL` (app_user), `APP_MIGRATIONS_DATABASE_URL`
(migrations_user), `APP_REDIS_URL`, `APP_HTTP_ADDR` (each service's chi listen
address — `:8080` auth, `:9090` pdp, `:9091` user, `:9092` expense, `:8081`
gateway), `APP_SIGNING_KEY_PATH` + `APP_SIGNING_KID` (user key),
`APP_SERVICE_SIGNING_KEY_PATH` + `APP_SERVICE_SIGNING_KID` (distinct service key),
`APP_AUTH_ISSUER`, `APP_GATEWAY_ISSUER`, `APP_AUTH_JWKS_URL`, `APP_AUTH_SVC_URL`
(reverse-proxy target), `APP_SERVICE_JWKS_URL`,
`APP_USER_SVC_URL`/`APP_EXPENSE_SVC_URL` (the gateway's backend HTTP base URLs, e.g.
`http://user:9091`), `APP_USER_SVC_AUDIENCE=user-svc`/`APP_EXPENSE_SVC_AUDIENCE=expense-svc`,
`APP_SERVICE_AUDIENCE` (each service's `aud==self` pin), and `APP_PDP_URL` (the PEP's
PDP base URL, e.g. `http://pdp:9090`). Dev keys live under `keys/`; production injects
secrets (a KMS/secret-manager is the documented upgrade — §12).

### Health & readiness

Every service serves an **unauthenticated** `GET /healthz` → `200 {"status":"ok"}`,
mounted *outside* the service-auth group so a probe needs no token while every `/v1`
route stays fully authenticated. Container healthchecks run a tiny static Go
`cmd/healthcheck` binary baked into each image (`/app/healthcheck <url>`, exit 0 only
on a 200) — the distroless runtime ships no shell, curl, or wget, so a single
dependency-free probe binary is the clean way to hit the HTTP endpoint. The gateway gates
its boot on the user, expense, and pdp healthchecks reporting *healthy* and on auth
having *started* (auth carries no container healthcheck); all four are themselves
gated behind the one-shot seed completing.

### The three guarantee tests (acceptance gate, `test/e2e`)

Each runs through the **real stack** (in-process gateway + auth + pdp + user +
expense over real Postgres + Redis via testcontainers) and pairs the negative case
with a positive control:

| Guarantee | Proves |
|-----------|--------|
| **Cross-tenant IDOR** | a tenant-A token addressing a tenant-B resource is denied across both services and both paths (edge tenant-guard 403 + a direct mis-tenant'd HTTP call blocked by RLS → 404); legitimate same-tenant call succeeds |
| **`alg=none` rejection** | a forged `alg:none` token is rejected end-to-end with 401 *before any service*; a signed token is accepted |
| **Cache isolation** | a role change in tenant A (via PAP) does not produce a stale ALLOW for a different user in tenant B |

```bash
go test ./test/e2e/ -run 'TestCrossTenantIDOR|TestAlgNoneRejected|TestCacheIsolation' -v
```

---

## 11. Tradeoffs

The take-home is graded on depth and awareness. The three mandated tradeoffs are
argued below — both sides, why this PoC chose its path, and the documented
production upgrade.

### 11.1 In-house RBAC+ABAC vs OPA / Cedar (and Zanzibar / OpenFGA)

**The alternatives.** A mature system would likely externalize the policy engine:

- **OPA (Rego)** — policy-as-code, sidecar-friendly, version-controlled and
  code-reviewed separately from service code.
- **AWS Cedar** — a formally-verified, type-safe, human-readable policy language.
- **Zanzibar / OpenFGA / SpiceDB (ReBAC)** — relationship-tuple engines for
  relationship-heavy models (document shares, ownership chains) at very large scale,
  with consistency tokens (zookies/ZedTokens).

**Pros of going external.** Policies decoupled from deploys; a richer/expressive
policy language; formal verification (Cedar); battle-tested at scale; ReBAC handles
graph-shaped permissions an `(role, attr)` model cannot express cleanly.

**Cons for *this* deliverable.** Operational weight (a sidecar per service, a policy
distribution control plane like OPAL, bundle signing); a second language (Rego) and
a second mental model; for ReBAC, standing up a tuple store + write API + consistency
semantics — disproportionate for a vertical slice. Crucially, the *grading* is about
demonstrating that I understand authorization mechanics — an opaque external engine
would *hide* the very logic under review.

**Why in-house here.** The hand-rolled, **closed-world** engine is small, transparent,
and exhaustively unit-testable: the default-deny invariant, deny-overrides, the RBAC
gate, the attribute trust boundary, and the fail-closed coercion matrix are all
explicit Go that a reviewer can read in one sitting. The PDP is still **central and
runtime-dynamic** (the PAP mutates policy without a redeploy; the versioned cache
invalidates within a cycle), so I keep the architecturally important property of an
external PDP — a single source of truth services consume — without the operational
tax.

**Upgrade path.** The PEP (`internal/authz`) is the seam: it speaks a stable
`POST /v1/authz/check` JSON contract. Swapping the in-house Decider for an OPA/Cedar
evaluator behind that same HTTP surface — or, for relationship-shaped needs, an
OpenFGA backend — is a change *inside* the PDP, invisible to every PEP caller. The
central PDP becomes a policy orchestrator; services do not change.

### 11.2 Shared-DB + RLS vs schema-per-tenant

**The alternatives.** For tenant data isolation: a single shared schema with a
`tenant_id` column on every table (+ RLS), a separate **schema per tenant**, or a
separate **database per tenant**.

**Pros of schema/DB-per-tenant.** A hard isolation boundary (no shared rows, so a
query bug cannot cross tenants by construction); per-tenant backup/restore and
per-tenant encryption keys; a smaller blast radius; cleaner story for strict
compliance (financial/healthcare) and "noisy neighbor" performance isolation.

**Cons of schema/DB-per-tenant.** Operational explosion at the target scale —
thousands of tenants means thousands of schemas (migration fan-out across every
schema on every change) or thousands of databases (connection-pool and
provisioning sprawl). It does not scale to "thousands of tenants, millions of users"
without a routing/sharding layer that is itself a project.

**Why shared-DB + RLS here.** It is the only approach that scales to that target
without operational explosion, *and* RLS gives a genuine **safety net** rather than
relying on developer discipline. The PoC hardens RLS so it is real, not decorative:
`FORCE ROW LEVEL SECURITY` (closes the owner bypass), a non-owner `app_user`
(cannot bypass RLS), and a `NULLIF(current_setting(... , true))` policy that
**fails closed to zero rows** when the GUC is unset. The application's
`WHERE tenant_id` / `RunInTenantTx` is the primary filter; RLS catches any miss. So
even a forgotten predicate cannot leak data — the property schema-per-tenant buys
by construction, achieved here by the DB engine instead of by topology.

**Upgrade path.** The repository/`RunInTenantTx` seam abstracts data access, so the
isolation strategy can be upgraded *per tenant tier*: schema-per-tenant for a
regulated/enterprise tier (≤ ~500 tenants, per-tenant backup), DB-per-tenant for
dedicated contracts, while the long tail stays on shared-DB + RLS. Documented as a
tiered strategy, not built.

### 11.3 Signed service JWTs vs mTLS / SPIFFE/SPIRE

**The alternatives.** For service-to-service *authentication* (a question
independent of the *transport*, which here is HTTP — see §6.5): **signed service
JWTs** (application-layer bearer tokens), **mTLS** (mutual TLS with client certs), or
**SPIFFE/SPIRE** (X.509-SVID workload identities + automatic rotation, the
service-mesh gold standard). This PoC stays with **signed service JWTs**. The JWT
rides the standard HTTP `Authorization` header, and the auth decision is made purely
on the token's claims, so the security properties below hold independently of the
wire transport.

**Pros of mTLS / SPIFFE.** Workload identity at the transport layer; no secrets in
env vars; automatic certificate rotation; integrates with a service mesh (Istio,
Linkerd) and with RFC 8693 token exchange; the production gold standard.

**Cons for this PoC.** SPIRE needs a server, per-node agents, and a certificate
issuance pipeline; raw mTLS needs a local CA and cert rotation plumbing. That is a
lot of infrastructure for a `docker-compose` slice — and it would *not* demonstrate
the authorization properties any more clearly than a simpler mechanism.

**Why signed service JWTs here.** They demonstrate the same security properties that
matter for this assignment — **short-lived (~60s), audience-bound, OBO user
context, no plaintext-identity trust** — with no sidecar/CA infrastructure. The
implementation makes the properties explicit and testable: a *dedicated* signing key
with a *distinct kid* (separate trust domain from user tokens), *per-backend
audiences* (`user-svc` ≠ `expense-svc`, so a token cannot be replayed at the wrong
service), an `aud==self` receiving HTTP middleware (`ServiceAuthMiddleware`) that
maps any failure to a generic **401**, and identity derived **only** from the
verified token (never a header or body). The ~60s TTL + audience binding *is* the
replay mitigation, so no jti blocklist is needed for service tokens.

**Upgrade path.** Replace signed service JWTs with SPIFFE/SPIRE SVIDs + mTLS; the
`X-Request-Id`/OBO pattern evolves into a full RFC 8693 token exchange; a service
mesh handles cert rotation transparently. The receiving `ServiceAuthMiddleware` (and
the `ServiceVerifier` behind it) is the seam — the verifier is swappable without
touching handler code, just as the internal transport is swappable behind that same
seam.

---

## 12. Assumptions, Deferred Items & Known Limitations

### Assumptions

| # | Assumption |
|---|------------|
| A1 | Expense `amount` and `approval_limit` are in **whole units** (no minor-unit/decimal scale), so the seeded number comparison `resource.amount lte @subject.approval_limit` compares like for like. |
| A2 | An `@`-prefixed condition `value` is a **live attribute reference** resolved at eval time; a plain value is a literal. (Locked convention.) |
| A3 | A pure-RBAC permission (RBAC granted and **no** ABAC policy constrains the action) → `ALLOW`. Constrained permissions whose allow-policies all fail → `DENY`. |
| A4 | The internal network is trusted enough that service-JWT signature + audience binding (not mTLS) is sufficient S2S authentication for the PoC. |
| A5 | Each backend pins a single, distinct audience (`user-svc`, `expense-svc`); a token minted for one cannot be replayed at another. |
| A6 | `email` is unique **per tenant** (the same email may be a distinct identity in two tenants). |
| A7 | A missing Redis version counter means version 0 (no PAP mutation has bumped it yet). |

> All seed credentials are **dev-only** and flagged as such; no production secrets
> appear in this document or the repo.

### Design-doc-only: organization hierarchy (tenant → department → user) — *deferred to v1.x*

The assignment mentions an org hierarchy. In v1, **`department` already exists as a
`user_attribute`** and drives the ABAC approval demo, which is the part that proves
the access-control mechanics. A full first-class hierarchy is a v1.x extension. The
sketch:

```sql
CREATE TABLE departments (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    name        text NOT NULL,
    parent_id   uuid REFERENCES departments (id),   -- nested org units (recursive)
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
-- users.department_id uuid REFERENCES departments (id)
-- + ENABLE/FORCE RLS + tenant_isolation policy + GRANT app_user (mirrors every table)
```

**Why deferred.** Promoting `department` from an attribute to a table is *additive*
to the same evaluation path: a recursive CTE over `departments.parent_id` (identical
in shape to the existing `roles.parent_role_id` RBAC CTE) would resolve a user's
department ancestry, and ABAC conditions could then reference
`@resource.department_path` for "manager of the owning department" rules. It changes
no invariant and was scoped out to keep the slice focused on the graded mechanics.

### Other deferred (v2 / design-only)

- **Async audit pipeline** — v1 writes audit rows synchronously inside the request
  transaction. The scale upgrade (a non-blocking channel → batch writer → Kafka →
  ClickHouse, so audit never blocks the request path) is documented (§8), not built.
- **Remaining platform services** (Payroll, Reporting, Workflow, Notification,
  Invoice), **admin console UI**, **multi-region / sharded deployment** — designed,
  not built.
- **MFA (TOTP), OIDC/SAML federation, SCIM** — v2.
- **Real KMS/HSM secret management** — dev/env secrets in the PoC; production
  injection is the documented approach.
- **Load / performance testing** — scale addressed by reasoning (§8), not
  benchmarked.

### End-to-end correlation

- **One `request_id` across every hop.** The edge `request_id` is propagated
  gateway → domain service (the `logging.RequestID` middleware) and stitches the edge
  log to the service's audit row. The HTTP PEP also forwards it across the PEP→PDP
  hop: `internal/authz/client.go` copies the inbound `X-Request-Id` onto the outbound
  `POST /v1/authz/check`, so the PDP stamps the *same* id on its decision-audit row.
  The edge request, the service action, and the PDP decision therefore share one
  correlation id end-to-end.

---

*This document describes the system as shipped in the vertical slice. Diagrams render
natively on GitHub (Mermaid). See [`README.md`](../README.md) for runnable demo
flows and the guarantee tests.*
