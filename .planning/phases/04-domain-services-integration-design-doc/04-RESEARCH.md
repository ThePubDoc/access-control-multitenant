# Phase 4: Domain Services + Integration + Design Doc - Research

**Researched:** 2026-06-27
**Domain:** Go HTTP domain services (User Management + Expense) composing an existing PEP→PDP→RLS chain; full docker-compose vertical slice; in-process full-stack e2e harness; design doc + Mermaid diagrams
**Confidence:** HIGH (this phase is ~80% composition over Phase 1-3 code that is already built and tested; the stack is locked in CLAUDE.md; no new external packages are introduced)

## Summary

Phase 4 is the finale: it builds two thin domain HTTP services (`cmd/user`, `cmd/expense`) that consume the fully-built chain from Phases 1-3 — gateway → audience-bound service JWT → receiving `ServiceAuthMiddleware` → PEP `CheckPermission` → PDP closed-world decision → `RunInTenantTx` RLS. Nothing in the authorization engine, the cache, the token machinery, or the audit writer needs to change; the new services *register existing middleware* and *call existing functions*. The single new migration (`00006_expenses.sql`) and two new JSON DTO sets (`internal/user/dto`, `internal/expense/dto`) are the only genuinely new contracts. The grade-bearing deliverables are: the in-process full-stack e2e harness + the 3 guarantee tests, a runnable `docker-compose up`, and `docs/DESIGN.md` with three explicitly-argued tradeoffs.

The dominant risk is *not* technical novelty — it is **composition discipline**: a service that reads tenant_id/subject from anything other than `gateway.ServiceClaimsFromContext` (confused deputy), an Approve handler that reads `amount`/`department` from the request instead of the persisted row (resource-attr spoofing, D-04), an AssignRole that omits the hierarchy/self-mod guard (privilege escalation, D-06), or a gateway route that forgets the service-status→edge-HTTP map (D-16). Every one of these is caught by an existing pattern that this phase must *reuse verbatim*, plus a dedicated test.

**Primary recommendation:** Mirror `cmd/pdp` exactly for the two new HTTP servers (chi middleware chain recovery→logging→**serviceauth**, then per-request PEP check, then `RunInTenantTx`), source ABAC resource attrs from the loaded row, gate AssignRole through the recursive-CTE effective-roles + a self-mod reject, build the e2e harness on `testsupport` + `gatewaytest` with real `127.0.0.1:0` HTTP listeners (matching the existing `StubServer`), and write `docs/DESIGN.md` as the last task while the implementation is fresh.

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| User CRUD + role assignment | Domain service (`cmd/user` HTTP) | Gateway (coarse RBAC pre-filter) | DOM-02 — authoritative fine-grained check lives in the service (D-05); gateway does route→role only |
| Expense create/list/approve | Domain service (`cmd/expense` HTTP) | Gateway (coarse RBAC pre-filter) | DOM-03 — ABAC approve is the headline; resource attrs sourced server-side (D-04) |
| Authorization decision (RBAC+ABAC) | PDP (`cmd/pdp`, existing) | — | Both services call `PEP.CheckPermission`; PDP is unchanged |
| Tenant isolation enforcement | PostgreSQL RLS (`RunInTenantTx`) | Gateway tenant-guard, app query predicate | Three-layer defense already built; services just call `RunInTenantTx` with the service-claim tenant_id |
| Token exchange / S2S identity | Gateway (mint) + receiving middleware (verify) | — | Existing `MintAndAttach` + `ServiceAuthMiddleware`; services register the middleware |
| edge-REST↔internal-HTTP translation + status mapping | Gateway (`protectedHandler`) | — | D-14/D-16 — gateway owns the edge REST contract and the service-status→edge-HTTP envelope |
| Per-action audit | Each domain service (`audit.Writer`) | PDP (its own decision row, complementary, D-15) | AUDIT-01/02; `request_id` correlates the chain |
| Demo data | `cmd/seed` (one-shot compose service) | — | D-10; extend `SeedDemoFixtures` with expenses + the cross-tenant fixtures |

## Standard Stack

The stack is **fully locked** in `.claude/CLAUDE.md` and proven in Phases 1-3. **No new third-party packages are introduced in Phase 4.** Every library below is already a direct dependency in `go.mod` and exercised by existing tests. `[VERIFIED: codebase go.mod + existing imports]`

### Core (all already in use)
| Library | Version (go.mod) | Purpose in Phase 4 | Reuse Source |
|---------|------------------|--------------------|--------------|
| `github.com/go-chi/chi/v5` | v5.3.0 | user/expense HTTP servers + routers | `cmd/pdp/router.go` server template |
| `net/http` (stdlib) | Go 1.25 | HTTP servers + backend `*http.Client`s | `cmd/pdp` router, `gatewaytest.StubServer` |
| `github.com/jackc/pgx/v5` (+ pgxpool) | v5.10.0 | expenses table reads/writes | `RunInTenantTx`, `store.Store` |
| `github.com/sqlc-dev/sqlc` (tool) | v1.31.1 | generate expense queries into `internal/auth/db` | `sqlc.yaml` (add `expense_queries.sql` to the `queries:` list) |
| `github.com/pressly/goose/v3` | v3.27.1 | migration `00006_expenses.sql` at boot | `db.RunMigrations`, `migrations/migrations.go` embed |
| `github.com/redis/go-redis/v9` | v9.21.0 | (indirect) versioned decision cache — unchanged | PDP-side only |
| `github.com/rs/zerolog` | latest | structured logging in new services | `platformlog.New` |
| `github.com/google/uuid` | latest | UUIDv7 expense PKs | `uuid.NewV7()` pattern in seed/pap |
| `internal/{user,expense}/dto` (hand-written) | — | JSON request/response DTOs for the two services | `internal/authz/dto` pattern |

### Supporting (test, all already in use)
| Library | Version | Purpose | Reuse Source |
|---------|---------|---------|--------------|
| `github.com/testcontainers/testcontainers-go` (+ postgres/redis modules) | v0.43.0 | real PG+Redis for the e2e harness | `testsupport.StartPostgres/StartRedis` |
| `github.com/stretchr/testify` | v1.x | assertions in the 3 guarantee tests | existing test suite |
| `net/http/httptest` (stdlib) | — | boot the gateway + domain services as in-process HTTP servers | `gatewaytest.serveJWKS` uses `httptest` |

### Alternatives Considered
| Instead of | Could Use | Tradeoff / Decision |
|------------|-----------|---------------------|
| Real `127.0.0.1:0` HTTP listeners in the e2e harness | `httptest.Server` per service | The existing `gatewaytest.StubServer` already starts a real loopback HTTP server and it works with the production middleware chain, header propagation, and bounded deadlines. **Match the existing pattern** (real loopback listeners) for consistency; `httptest.Server` is an equivalent in-process option. `[CITED: net/http/httptest — both exercise the full HTTP stack]` |
| New `internal/expense/db` sqlc package | Reuse `internal/auth/db` (package `db`) | The whole project funnels sqlc output into one `internal/auth/db` package (see `sqlc.yaml` — multiple `.sql` files, one `out:`). **Add `internal/auth/repo/expense_queries.sql` to the same generation target** so `gen.Queries` gains the expense methods; this keeps `RunInTenantTx(ctx, pool, tenantID, func(q *gen.Queries) error)` usable unchanged. `[VERIFIED: sqlc.yaml structure]` |
| Separate user-mgmt sqlc queries | Reuse existing `users` queries + add a few | `users`, `user_roles`, `roles`, `GetEffectivePermissions` already exist in `queries.sql`/`pdp_queries.sql`. User-mgmt needs `ListUsers`, `GetUser`, `DeactivateUser`, plus role-grant reads it can reuse. |

**Installation:** No `go get` required. No IDL/codegen contract toolchain — the service contracts are hand-written JSON DTOs. Regenerate the data layer only:
```bash
make sqlc    # regenerate internal/auth/db after adding expense_queries.sql
```

## Package Legitimacy Audit

> Not applicable in the usual sense: **Phase 4 installs zero new external packages.** Every dependency is already present in `go.mod` and was vetted in the Phase 1-2 research (`.claude/CLAUDE.md` Sources). The only new code artifacts are first-party (two JSON DTO sets, one migration, two `cmd/` binaries, query files, the e2e package, docs).

| Package | Registry | Status | Disposition |
|---------|----------|--------|-------------|
| (none new) | — | — | All transitive deps unchanged from Phase 3 |

**Packages removed due to [SLOP] verdict:** none
**Packages flagged as suspicious [SUS]:** none

## Architecture Patterns

### System Architecture Diagram

```
                       ┌─────────────────────────────────────────────────────────┐
   REST (client)       │                      API GATEWAY (cmd/gateway, :8081)     │
   POST /auth/login ──▶│  request-id → logging                                     │
                       │  PUBLIC (no token): reverse-proxy /api/v1/auth/* → auth   │
                       │                     serve merged JWKS (user + svc keys)    │
   Bearer user-JWT     │  PROTECTED group:  Auth(JWKS verify) → CoarseRBAC(route→  │
   /api/v1/tenants/    │                    role) → TenantGuard({tid}==claim)       │
     {tid}/users   ───▶│  protectedHandler: edge-REST→HTTP + MintAndAttach (OBO svc)│
     {tid}/expenses    │                    + svc-status→HTTP map  (D-16, D-19 env.) │
                       └───────┬───────────────────────────────┬───────────────────┘
                               │ svc-JWT (aud=user-svc)         │ svc-JWT (aud=expense-svc)
                               │ X-Request-Id                   │ X-Request-Id
                               ▼                                ▼
              ┌────────────────────────────┐   ┌────────────────────────────────┐
              │ USER-MGMT (cmd/user, :9091) │   │ EXPENSE (cmd/expense, :9092)   │
              │ recovery→logging→serviceauth│   │ recovery→logging→serviceauth   │
              │ ServiceClaimsFromContext    │   │ ServiceClaimsFromContext       │
              │ per-req PEP.CheckPermission │   │ per-req PEP.CheckPermission    │
              │  ("user", action)           │   │ Approve: load row → attrs from │
              │ AssignRole: + escalation    │   │  ROW → CheckPermission("expense│
              │  guard (CTE + self-mod)     │   │  ",approve,{dept,amount})      │
              │ RunInTenantTx(claim.tenant) │   │ RunInTenantTx(claim.tenant)    │
              │ audit.Writer (user.*)       │   │ audit.Writer (expense.approve) │
              └──────┬──────────────┬───────┘   └──────┬──────────────┬──────────┘
                     │ PEP HTTP     │ SQL              │ PEP HTTP      │ SQL
                     ▼              ▼                  ▼               ▼
            ┌──────────────────┐  ┌──────────────────────────────────────────────┐
            │  PDP (cmd/pdp,    │  │  PostgreSQL (RLS, app_user)                   │
            │   :9090) UNCHANGED│  │  users, roles, user_roles, user_attributes,  │
            │  Redis decision   │  │  policies, expenses(00006), audit_events     │
            │  cache (versioned)│  │  every read/write under SET LOCAL app.tenant │
            └──────────────────┘  └──────────────────────────────────────────────┘
                     ▲
                     │ Redis version counters (PAP INCR on role/attr change)
            ┌──────────────────┐
            │ AUTH/IAM (:8080)  │  login/refresh/JWKS + PAP (role/policy/attr DEFS)
            └──────────────────┘

  one-shot SEED service: runs cmd/seed once (depends_on postgres healthy), exits 0
```
*Data flow trace (expense approve): client → gateway (validate user-JWT, route→role, tenant-guard) → mint aud=expense-svc svc-JWT → expense HTTP (serviceauth verifies, claims→ctx) → load expense row under RLS → PEP.CheckPermission(subject, "expense", id, "approve", {resource.department, resource.amount} FROM ROW) → PDP (RBAC gate + ABAC deny-overrides) → ALLOW: UPDATE status=approved + audit ALLOW; DENY: 403 Forbidden + audit DENY → gateway maps the 403 through in the D-19 envelope.*

### Recommended Project Structure (new artifacts only)
```
internal/user/dto/             # CreateUser/ListUsers/GetUser/DeactivateUser/AssignRole DTOs
└── user.go                      # hand-written JSON request/response types
internal/expense/dto/            # CreateExpense/ListExpenses/ApproveExpense DTOs
└── expense.go
migrations/
└── 00006_expenses.sql           # expenses table (UUIDv7, FORCE RLS, NULLIF GUC, GRANT app_user)
internal/auth/repo/
├── expense_queries.sql          # sqlc source → internal/auth/db (CreateExpense/Get/List/Approve)
└── user_queries.sql             # ListUsers/GetUser/DeactivateUser/effective-roles-for-guard (or extend queries.sql)
internal/user/                   # user-mgmt server impl (handlers, escalation guard)
│   └── server.go, escalation.go
internal/expense/                # expense server impl (handlers, approve flow)
│   └── server.go, approve.go
cmd/user/                        # main.go + server.go (mirror cmd/pdp)
cmd/expense/                     # main.go + server.go
test/e2e/                        # full-stack harness + the 3 guarantee tests (D-08)
│   └── harness.go, idor_test.go, algnone_test.go, cache_isolation_test.go, expense_abac_test.go
docs/
└── DESIGN.md                    # the graded design document (DOC-01/02/03)
README.md                        # quickstart + demo flows + 3 guarantees (OPS-03)
```

### Pattern 1: Domain HTTP server (mirror `cmd/pdp`)
**What:** Boot order and middleware chain identical to `cmd/pdp/main.go`, plus the receiving service-auth middleware and a lazy PEP client.
**When to use:** Both `cmd/user` and `cmd/expense`.
```go
// Source: derived from cmd/pdp/router.go chi chain + gatewaytest.StubServer chain + internal/gateway.ServiceAuthMiddleware
// Boot: config (DSN + Redis only for audit/data; + APP_PDP_TARGET + APP_SERVICE_JWKS_URL + self-aud)
//   -> RunMigrations (owner) -> pgxpool app_user -> audit.NewWriter(pool)
//   -> authz.NewClient(cfg.PDPTarget)          // PEP, lazy, fail-closed
//   -> jwt.NewJWKSCache(ctx, cfg.ServiceJWKSURL); verifier := gateway.NewServiceVerifier(resolver, jwt.ServiceIssuer, selfAud)
r := chi.NewRouter()
r.Use(
    requestIDMiddleware,                  // reuse cmd/pdp helper (X-Request-Id)
    logging.Middleware(log),
    recovery.Middleware(panicToInternal(log)),
    gateway.ServiceAuthMiddleware(verifier), // INNERMOST: no request reaches a handler without aud==self svc-JWT
)
// selfAud for cmd/user MUST equal the gateway's APP_USER_SVC audience; for cmd/expense the expense audience.
// (Phase 3 used DefaultUserSvcAudience="echo-svc"; Phase 4 replaces echo with the real "user-svc" / "expense-svc".)
```
**Critical:** the handler reads tenant/subject/roles ONLY from `gateway.ServiceClaimsFromContext(ctx)` — never from an HTTP header (confused-deputy guard, S2S-02/D-06). Then `db.RunInTenantTx(ctx, pool, claims.TenantID, fn)`.

### Pattern 2: Per-request PEP check (fail-closed, D-05)
**What:** Every request handler calls `PEP.CheckPermission` and denies on anything but an explicit ALLOW.
```go
// Source: internal/authz/pep.go + internal/authz/client.go (existing, fail-closed)
claims, ok := gateway.ServiceClaimsFromContext(ctx)
if !ok { http.Error(w, "no service claims", http.StatusUnauthorized); return } // fail closed
dec := pep.CheckPermission(ctx, authz.Request{
    TenantID: claims.TenantID, SubjectID: claims.Subject,
    ResourceType: "user", ResourceID: targetID, Action: "create", // or list/read/deactivate/assign_role
})
if !dec.Allowed { writeError(w, http.StatusForbidden, "denied"); return } // audit DENY with dec.Reason/MatchedPolicy
```

### Pattern 3: Expense Approve — resource attrs from the persisted row (D-04)
**What:** Load the expense under RLS, then pass `resource.department` + `resource.amount` *from the loaded row* into the PEP context. The client never supplies them.
```go
// Source: D-04 + store.UserAttributes pattern (subject attrs are PDP-resolved server-side already)
err := db.RunInTenantTx(ctx, pool, claims.TenantID, func(q *gen.Queries) error {
    row, err := q.GetExpenseByID(ctx, gen.GetExpenseByIDParams{ID: toPg(id), TenantID: toPg(tenant)}) // RLS-scoped
    if err != nil { return err } // pgx.ErrNoRows -> 404 Not Found (also the IDOR path: another tenant's id -> 0 rows)
    dec := pep.CheckPermission(ctx, authz.Request{
        TenantID: claims.TenantID, SubjectID: claims.Subject,
        ResourceType: "expense", ResourceID: id.String(), Action: "approve",
        Context: map[string]string{                       // resource.* ONLY; subject.* is stripped PDP-side (D-07)
            "resource.department": row.Department,
            "resource.amount":     amountToString(row.Amount), // numeric whole units, matches approval_limit=1000
        },
    })
    if !dec.Allowed { return errDenied{dec} }             // -> 403 Forbidden + audit DENY (reason+matched_policy)
    return q.ApproveExpense(ctx, gen.ApproveExpenseParams{ID: toPg(id), TenantID: toPg(tenant)}) // status=approved
})
```
**Why this is the headline:** the seeded policy (`SeedDemoFixtures`) is `subject.department eq @resource.department AND resource.amount lte @subject.approval_limit`. Sourcing `resource.amount` from the row defeats the "understate the amount to bypass the limit" attack. Within-limit+dept-match → ALLOW → 200; over-limit → DENY → 403 (the service returns 403 Forbidden, mapped through by D-16). Both audited (SC-3).

### Pattern 4: AssignRole escalation guard (D-06)
**What:** Two checks composed with the PEP check: (1) caller cannot modify their own roles; (2) caller may only grant a role they hold or that is a descendant (lower) in the hierarchy.
```go
// Source: D-06 + GetEffectivePermissions recursive CTE (pdp_queries.sql) as the hierarchy precedent.
// 1. Self-mod reject: target user_id == claims.Subject -> 403 Forbidden ("self_role_modification"), audited.
// 2. Hierarchy/hold check: resolve the CALLER's effective role set (own + ancestors via parent_role_id CTE);
//    the role being granted must be in the caller's effective set OR be a strict descendant of a role the
//    caller holds. tenant_admin (root) may grant anything below it; member may grant nothing above it.
//    A grant the caller does not outrank -> 403 Forbidden ("role_escalation_blocked"), audited.
// 3. Then the standard PEP.CheckPermission(subject, "user", target, "assign_role") still runs (defense-in-depth).
```
**Implementation note:** add a query `GetRoleAncestors`/`GetEffectiveRolesForUser` (a recursive CTE over `parent_role_id` returning role *ids/names*, sibling to `GetEffectivePermissions`) so the guard compares role sets, not permission sets. Reuse `roleTenantAdmin`/`RoleApprover`/`RoleMember` ordering as the documented hierarchy.

### Pattern 5: Gateway wiring (D-14/D-16) — retire the echo stub
**What:** Add `User`/`Expense` HTTP client fields to `HTTPClients`, add REST handlers + tenant-addressable routes to `protectedHandler`, extend the route→role map, and map downstream service statuses to the edge HTTP.
```go
// Source: internal/gateway/httpclients.go (add fields), exchange.go (NewProtectedHandler mux), routemap.go (DefaultRouteRules)
// 1. HTTPClients gains: User (a user-svc HTTP client); Expense (an expense-svc HTTP client) keyed by APP_USER_SVC_ADDR / APP_EXPENSE_SVC_ADDR.
// 2. mux routes (replace GET .../echo):
//    POST   /api/v1/tenants/{tid}/users
//    GET    /api/v1/tenants/{tid}/users
//    GET    /api/v1/tenants/{tid}/users/{uid}
//    DELETE /api/v1/tenants/{tid}/users/{uid}          (deactivate)
//    POST   /api/v1/tenants/{tid}/users/{uid}/roles    (assign role)
//    POST   /api/v1/tenants/{tid}/expenses
//    GET    /api/v1/tenants/{tid}/expenses
//    POST   /api/v1/tenants/{tid}/expenses/{eid}/approve
//    Each handler: claims := h.claims(ctx); MintAndAttach(ctx, signer, <target-aud>, claims); call client; map error.
// 3. Route→role: admin user ops require tenant_admin. Add rule(s) for /api/v1/tenants/{tid}/users (admin actions).
//    NOTE: DefaultRouteRules currently matches on a flat PathPrefix; tenant-addressed paths embed {tid}, so either
//    (a) add a method+prefix rule that matches the literal "/api/v1/tenants/" prefix for the admin verbs, or
//    (b) keep coarse RBAC permissive and rely on the service PEP (D-05) as the authoritative check. Recommend (a)
//        for the user-write verbs (POST/DELETE users, POST roles) so the gateway is a real fast pre-filter (SC-4).
```
**Downstream service-status → edge-HTTP map (D-16), wrapped in the D-19 `{error,message,request_id}` envelope:**
```go
// Source: D-16 + cmd/gateway/errors.go envelope shape + the downstream resp.StatusCode
switch resp.StatusCode {
case http.StatusForbidden:    // 403  (the SC-3 over-limit outcome)
case http.StatusUnauthorized: // 401
case http.StatusNotFound:     // 404  (IDOR / missing -> 404 from RLS zero rows)
case http.StatusBadRequest:   // 400
case http.StatusConflict:     // 409
default:                      // 500  (5xx/unknown — no internal detail leaked)
}
```

### Anti-Patterns to Avoid
- **Reading tenant_id from an HTTP header** instead of `ServiceClaimsFromContext` — confused deputy. The middleware already strips this concern; the handler must use the context accessor.
- **Approve reading amount/department from the request** — resource-attr spoofing. Source from the loaded row (D-04).
- **AssignRole authorizing on "is authenticated + tenant match" only** — privilege escalation. Always run the D-06 guard *before* the mutation.
- **`SELECT ... WHERE id = $1` without the tenant predicate AND outside `RunInTenantTx`** — IDOR. Every expense/user read goes through `RunInTenantTx`; RLS is the safety net, the explicit `tenant_id` predicate is defense-in-depth (existing `CountUserByID` precedent).
- **Leaking the downstream service status detail to the REST client** — map to the D-19 envelope with a generic message; log detail server-side only.
- **Returning ALLOW on a PEP error** — `pep.CheckPermission` already returns a `Decision` value (never an error) and denies on any failure; do not re-introduce an error path that could be mistaken for allow.
- **A non-idempotent seed** — `SeedDemoFixtures` already checks existence; the expense seed must do the same (idempotent re-run leaves exactly the demo set).

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Service-JWT verification on inbound HTTP | A new middleware | `gateway.ServiceAuthMiddleware(verifier)` + `gateway.NewServiceVerifier` | aud==self pin, alg allowlist, kid resolution all handled; tested in Phase 3 |
| Reading the acting identity | Parse HTTP headers | `gateway.ServiceClaimsFromContext(ctx)` | The single trust-boundary accessor (S2S-02) |
| Tenant-scoped DB access | Manual `SET LOCAL` + tx | `db.RunInTenantTx(ctx, pool, tenantID, fn)` | SET LOCAL-in-tx, rollback safety, RLS contract (Pitfall 1) |
| Authorization decision | New RBAC/ABAC logic in the service | `authz.Client.CheckPermission` (PEP) → PDP | The PDP is the single decision point; services are PEPs only (ABAC-03) |
| Audit rows | New insert path | `audit.Writer.Write(ctx, AuditEvent{...})` | append-only, RLS-scoped, no-leak schema (AUDIT-01/02) |
| Token exchange (OBO) | Forward the user token | `gateway.MintAndAttach(ctx, signer, aud, claims)` | mints fresh aud-bound svc-JWT, never leaks user token (D-04) |
| Real PG+Redis in tests | sqlmock / miniredis | `testsupport.StartPostgres/StartRedis` | real RLS, real role model, no stubs for the data/cache layer (D-22) |
| In-process JWKS + user/service token minting in tests | Hand-craft JWTs | `gatewaytest.NewGatewayJWKS / MintUserToken / NewUserKeyMaterial` | exact claim shapes + kid wiring already correct |
| Service-status→edge-HTTP status | A bespoke table everywhere | one mapper in the gateway (D-16) | single source, D-19 envelope, no detail leak |

**Key insight:** Phase 4 should add almost no *mechanism*. If a task is writing new auth, cache, JWT, or RLS logic, it is almost certainly re-implementing something Phases 1-3 already built and tested — stop and compose instead.

## Runtime State Inventory

> Not a rename/refactor phase, but it RETIRES the Phase-3 echo demo route and replaces the `echo-svc` audience with real `user-svc`/`expense-svc` audiences. Inventory of the change surface:

| Category | Items Found | Action Required |
|----------|-------------|------------------|
| Stored data | New `expenses` table (00006); demo expenses seeded per tenant | code (migration) + data (seed extension) |
| Live service config | docker-compose: `user`/`expense` services NOT yet present; gateway already has `APP_USER_SVC_ADDR: user:9091`, `APP_EXPENSE_SVC_ADDR: expense:9092` placeholders | add two compose service blocks + a one-shot `seed` block; no rename of existing vars |
| Routes / contracts | Phase-3 demo route `POST /api/v1/tenants/{tid}/echo` + `DefaultUserSvcAudience="echo-svc"` + the gatewaytest echo DTO | retire/repurpose the echo route; introduce real audiences; the echo DTO can stay for the round-trip test or be retired (discretion) |
| Secrets/env vars | Existing dev keys (`keys/ed25519_dev.pem`, `ed25519_service_dev.pem`) baked into the image | none — reused; new services need NO signing key (they verify, not mint), only `APP_SERVICE_JWKS_URL` + self-aud |
| Build artifacts | `internal/user/dto`, `internal/expense/dto` (new hand-written DTOs); regenerated `internal/auth/db` after adding expense queries | `make sqlc`; commit generated data-layer code (project convention) |

**Verified by reading:** `deploy/docker-compose.yml` (placeholders present), `internal/gateway/exchange.go` (`DefaultUserSvcAudience`), `internal/gateway/httpclients.go` (Echo field), `config.go` (`UserSvcAddr`/`ExpenseSvcAddr` already parsed).

## Common Pitfalls

### Pitfall 1: Confused deputy — trusting caller-supplied identity
**What goes wrong:** A service reads `tenant_id`/`subject` from an HTTP header or request field instead of the validated service-claim, so any internal caller can impersonate a tenant.
**Why it happens:** "The gateway already validated it" / convenience.
**How to avoid:** `gateway.ServiceClaimsFromContext(ctx)` is the *only* identity source; feed `claims.TenantID` into `RunInTenantTx`. The middleware guarantees claims on ctx; absent claims → fail closed (401 Unauthorized).
**Warning signs:** any `md.Get("x-tenant-id")` for identity; a handler accepting a `tenant_id` request field.

### Pitfall 2: Resource-attr spoofing on approve (D-04)
**What goes wrong:** Approve reads `amount`/`department` from the request, letting a client understate the amount to pass the limit.
**How to avoid:** Load the row under RLS; source `resource.*` from the row only. Test: submit an over-limit expense, attempt approve with a request claiming a small amount — must still 403.
**Warning signs:** `ApproveExpenseRequest` carries an `amount` field; the PEP context is built from request fields.

### Pitfall 3: Privilege escalation via self/over-rank role assignment (D-06)
**What goes wrong:** A member assigns themselves `tenant_admin`.
**How to avoid:** Reject `target == caller.Subject`; require the granted role to be held-or-outranked via the recursive-CTE role set. Audit denials.
**Warning signs:** AssignRole with no caller-role comparison; no self-mod check.

### Pitfall 4: IDOR across tenants via any endpoint
**What goes wrong:** Tenant B fetches/approves tenant A's expense by id.
**How to avoid:** Gateway tenant-guard ({tid}==claim, already built) + `RunInTenantTx` RLS (zero rows → 404 Not Found). Test both the gateway path AND a *direct mis-tenant'd internal HTTP call* (bypassing the gateway) to prove RLS is the backstop.
**Warning signs:** a query reachable without `RunInTenantTx`; relying solely on the gateway guard.

### Pitfall 5: Audit incompleteness / leak
**What goes wrong:** A DENY path returns early without an audit row; or a reason echoes an attribute value.
**How to avoid:** Audit on BOTH ALLOW and DENY for approve and the user mutations; `Reason` is a non-secret tag (`dec.Reason`/`dec.MatchedPolicy`), never a value. Propagate `X-Request-Id` (the request-id middleware already reads the inbound header; `MintAndAttach` already sets it).
**Warning signs:** an early `return` on DENY before `audit.Write`; a `Reason` containing `row.Amount`.

### Pitfall 6: `alg=none` reaching a service
**What goes wrong:** A crafted `alg=none` user token is accepted.
**How to avoid:** The gateway `middleware.Auth` (JWKS + EdDSA allowlist) rejects it at the edge with 401 before any mint/hop. The e2e test drives the token through the *real gateway HTTP server* (not a unit) and asserts 401 + zero downstream calls.
**Warning signs:** the test calls a verifier directly instead of going through the gateway.

### Pitfall 7: Stale cross-tenant ALLOW after a role change
**What goes wrong:** A role change in tenant A produces a stale ALLOW for a user in tenant B (cache key collision).
**How to avoid:** The versioned tenant/user cache keys + PAP `BumpUserVersion`/`BumpTenantVersion` already make this structurally impossible. The test: warm an ALLOW for user X in tenant A, change a role via the PAP (bumps version), assert the next decision re-evaluates; and assert a *different user in tenant B* never sees A's decision (distinct key prefix).
**Warning signs:** asserting only the same-tenant invalidation and forgetting the cross-tenant non-collision control.

## Code Examples

### In-process full-stack e2e harness shape (D-07/D-08)
```go
// Source: composes testsupport.StartPostgres/StartRedis + gatewaytest helpers + cmd/* server constructors.
// File: test/e2e/harness.go
type Stack struct {
    GatewayURL string                 // httptest.Server.URL
    AuthURL    string                 // in-process auth REST (httptest) for /login + PAP
    Pool       *pgxpool.Pool          // app_user pool (assertions read audit rows here, as migrations_user for owner reads)
    Redis      *redis.Client
    // ... user/expense/pdp HTTP server handles for Close
}

func StartStack(t *testing.T) *Stack {
    pg := testsupport.StartPostgres(t)         // real PG, role model, migrations applied
    rd := testsupport.StartRedis(t)
    pool := pg.AppPool()
    rdb := redisClient(t, rd.URL())

    // 1. Key material (in-process, no disk): user keypair + service signer.
    userKM := gatewaytest.NewUserKeyMaterial(t, "e2e-user-kid")
    svcSigner := newServiceSigner(t)           // reuse the service_signer_test helper pattern
    jwks := gatewaytest.NewGatewayJWKS(t, userKM, svcSigner) // serves BOTH user + service public keys (one URL)

    // 2. PDP HTTP server (real impl) on 127.0.0.1:0 over pool+rdb+audit.
    pdpAddr := startPDP(t, pool, rdb)          // newPDPServer(pool, rdb, audit.NewWriter(pool), log) on a loopback listener
    pep, _ := authz.NewClient(pdpAddr)

    // 3. user + expense HTTP servers on 127.0.0.1:0 — production chain incl. ServiceAuthMiddleware.
    userVerifier, _ := gateway.NewServiceVerifier(serviceResolver(jwks.URL), jwt.ServiceIssuer, "user-svc")
    expVerifier,  _ := gateway.NewServiceVerifier(serviceResolver(jwks.URL), jwt.ServiceIssuer, "expense-svc")
    userAddr := startUser(t, pool, pep, userVerifier)
    expAddr  := startExpense(t, pool, pep, expVerifier)

    // 4. Gateway as a real in-process HTTP server (httptest) wired to the loopback HTTP backends.
    clients := gateway.NewHTTPClientsForBackends(userClient(userAddr), expenseClient(expAddr)) // new seam mirroring NewHTTPClientsForEcho
    userVer := middleware.NewUserVerifier(userResolver(jwks.URL), "auth-service")
    router := NewRouter(RouterDeps{ Log: nop, UserVerifier: userVer,
        ProtectedHandler: gateway.NewProtectedHandler(gateway.ProtectedHandlerDeps{
            Clients: clients, Signer: svcSigner, Claims: middleware.ClaimsFromContext,
            UserSvcAudience: "user-svc", ExpenseSvcAudience: "expense-svc" }),
        PublicProxy: authHTTPHandler, PublicJWKS: gateway.JWKSHandler(userKM.JWKSet(), svcSigner) })
    gw := httptest.NewServer(router); t.Cleanup(gw.Close)

    // 5. Seed two tenants + demo fixtures (+ demo expenses) via the same TenantService the seed binary uses.
    seedDemo(t, pool)
    return &Stack{GatewayURL: gw.URL, ...}
}
```
*Key points:* real loopback HTTP listeners (matches `gatewaytest.StubServer`), one JWKS URL feeds both user-token and service-token resolvers (Phase-3 `NewGatewayJWKS` already does this), the gateway is a real `httptest` HTTP server so requests traverse the full middleware chain. New seams needed: an `HTTPClients` constructor that takes user+expense clients (mirror `NewHTTPClientsForEcho`), and `ExpenseSvcAudience` on `ProtectedHandlerDeps`.

### The 3 guarantee tests — seams + assertions (D-09)
```go
// (a) Cross-tenant IDOR — BOTH services, BOTH paths.
//   - login as tenant A admin via gateway /login; create expense in A; capture its id.
//   - via GATEWAY as tenant B (B's token), GET /api/v1/tenants/{A}/expenses/{id} -> 403 (tenant-guard, before any hop).
//   - via GATEWAY as tenant B, GET /api/v1/tenants/{B}/expenses/{A-id} (own tid, foreign id) -> 404 (RLS zero rows).
//   - DIRECT mis-tenant'd internal HTTP: mint a svc-JWT with tenant=B, GET the expense by A-id -> 404 Not Found (RLS backstop).
//   - same for user-mgmt GetUser. Assert downstream Calls()==0 for the gateway-path-guard case.
//
// (b) alg=none through the gateway:
//   - craft a token with header {"alg":"none"} (gojwt unsigned) carrying valid-looking claims.
//   - real HTTP GET through gw to a protected route -> 401, D-19 envelope, and NO backend HTTP call happened.
//   - positive control: a valid EdDSA token to the same route -> 2xx (proves the route works).
//
// (c) Cache isolation:
//   - warm: CheckPermission(tenantA, userX, expense, approve) -> ALLOW (cached).
//   - change userX's role/attr via the PAP (BumpUserVersion) -> next CheckPermission re-evaluates (no stale ALLOW).
//   - cross-tenant control: CheckPermission(tenantB, userX-equivalent) NEVER returns A's cached decision
//     (distinct authz:{tenant}:... key prefix). Assert both: invalidation AND non-collision.
```
*Assertion oracles:* HTTP status + parsed D-19 envelope; `audit_events` rows queried as the owner (verdict + matched_policy + shared request_id across edge→PDP→service); the stub-style call counter for "stopped before the hop."

### Expense ABAC 200/403 test (SC-3)
```go
// approver user (department=sales, approval_limit=1000) approves a sales expense amount=500 -> 200.
// same approver approves amount=5000 -> 403 Forbidden -> envelope {error:"permission_denied"...}.
// assert TWO audit rows: expense.approve ALLOW (matched_policy=<id>) and DENY (reason carries policy id, not the amount).
```

### Mermaid diagrams (D-12) — native GitHub rendering, no tooling
GitHub renders Mermaid in fenced ```` ```mermaid ```` blocks natively. `[CITED: GitHub Docs — Creating diagrams / mermaid in Markdown]` Three required:
```markdown
```mermaid
graph TB
  client[REST Client] --> gw[API Gateway :8081]
  gw -->|aud=user-svc svc-JWT| user[User-Mgmt :9091]
  gw -->|aud=expense-svc svc-JWT| exp[Expense :9092]
  user --> pep1[PEP] --> pdp[PDP :9090]
  exp --> pep2[PEP] --> pdp
  user --> pg[(PostgreSQL RLS)]
  exp --> pg
  pdp --> redis[(Redis cache)]
  auth[Auth/IAM :8080] -->|PAP version INCR| redis
  gw -->|reverse-proxy /auth/*| auth
```
```
```markdown
```mermaid
sequenceDiagram
  participant C as Client
  participant G as Gateway
  participant A as Auth/IAM
  C->>G: POST /api/v1/auth/login {email,pw,tenant}
  G->>A: reverse-proxy login
  A->>A: argon2id verify, resolve roles
  A-->>C: access JWT (EdDSA,15m) + refresh
  C->>G: GET /.well-known/jwks.json
  G-->>C: merged JWKS (user + service keys)
```
```
```markdown
```mermaid
sequenceDiagram
  participant C as Client
  participant G as Gateway
  participant E as Expense svc
  participant P as PDP
  participant DB as Postgres(RLS)
  C->>G: POST /tenants/{tid}/expenses/{id}/approve (Bearer user-JWT)
  G->>G: verify JWT, route->role, tenant-guard {tid}==claim
  G->>E: ApproveExpense (svc-JWT aud=expense-svc, X-Request-Id)
  E->>E: ServiceClaims from ctx; RunInTenantTx
  E->>DB: load expense row (RLS)
  E->>P: CheckPermission(subject,expense,id,approve,{dept,amount from ROW})
  P-->>E: ALLOW (matched_policy) / DENY
  alt ALLOW
    E->>DB: UPDATE status=approved
    E->>DB: audit ALLOW
    E-->>G: OK
    G-->>C: 200
  else DENY
    E->>DB: audit DENY
    E-->>G: 403 Forbidden
    G-->>C: 403 {error,message,request_id}
  end
```
```

### docker-compose service blocks (D-10)
```yaml
# Source: extend deploy/docker-compose.yml (existing postgres/redis/auth/pdp/gateway).
  user:
    build: { context: .., dockerfile: Dockerfile, args: { SERVICE: user } }
    depends_on: { postgres: {condition: service_healthy}, redis: {condition: service_healthy}, pdp: {condition: service_healthy} }
    environment:
      APP_DATABASE_URL: postgres://app_user:app_pw@postgres:5432/access_control?sslmode=disable
      APP_MIGRATIONS_DATABASE_URL: postgres://migrations_user:migrations_pw@postgres:5432/access_control?sslmode=disable
      APP_REDIS_URL: redis://redis:6379/0
      APP_PDP_TARGET: http://pdp:9090
      APP_SERVICE_JWKS_URL: http://gateway:8081/.well-known/jwks.json   # verifies inbound svc-JWT
      APP_HTTP_ADDR: ":9091"
      APP_SERVICE_AUDIENCE: user-svc                                    # selfAud pin
    healthcheck: { test: ["CMD","/app/healthcheck","-url=http://localhost:9091/healthz"], interval: 5s, timeout: 3s, retries: 10 }
  expense:
    # identical shape; SERVICE: expense, :9092, APP_SERVICE_AUDIENCE: expense-svc
  seed:
    build: { context: .., dockerfile: Dockerfile, args: { SERVICE: seed } }
    depends_on: { postgres: { condition: service_healthy } }
    environment: { APP_DATABASE_URL: ..., APP_MIGRATIONS_DATABASE_URL: ..., APP_REDIS_URL: redis://redis:6379/0, APP_SIGNING_KID: ..., APP_SIGNING_KEY_PATH: /app/keys/ed25519_dev.pem }
    restart: "no"     # one-shot: cmd/seed runs once, exits 0 (idempotent)
```
*Note:* the gateway depends_on currently waits for `auth` + `pdp`; add `user` + `expense` healthy so the full demo is up before a client hits it (OPS-01). The gateway needs a new env (e.g. `APP_USER_SVC_AUDIENCE`/`APP_EXPENSE_SVC_AUDIENCE`) to mint the right `aud` per backend, and a `LoadGateway` config field per the new `ProtectedHandlerDeps`.

## State of the Art

| Old (Phase 3) | Current (Phase 4) | Impact |
|---------------|-------------------|--------|
| `echo-svc` audience + `GET .../echo` demo route | real `user-svc`/`expense-svc` audiences + real REST routes | retires the placeholder; gateway becomes the real edge |
| gateway depends_on auth+pdp (domain backends absent, lazy clients) | depends_on auth+pdp+user+expense healthy; one-shot seed | `docker compose up` is the full runnable slice (OPS-01) |
| guarantee tests proven per-phase in isolation | the 3 guarantees proven through the real assembled stack | SC-2 acceptance gate |

**Deprecated/outdated:** none — no library churn this phase.

## Project Constraints (from CLAUDE.md)
- REST/JSON over HTTP via chi (edge + internal S2S); hand-written JSON DTOs, no IDL/codegen toolchain.
- sqlc for all DB access (no GORM); every generated method forces `tenant_id`.
- FORCE RLS + NULLIF GUC + GRANT app_user on the new `expenses` table (00006); UUIDv7 PKs app-side.
- D-19 envelope `{error,message,request_id}` on all REST errors; no internal detail leak.
- Signed service JWTs for S2S (not mTLS in PoC); `aud`-bound, verified by the receiving middleware.
- `zerolog` structured logs with `tenant_id`/`user_id`/`request_id`; never log raw tokens (AUDIT-02).
- What-NOT-to-use: GORM, `dgrijalva/jwt-go`, `gorilla/mux`, `database/sql` as primary pgx interface, IDL/codegen contract toolchains, jwx v4.
- Go coding style (user rules): wrap errors with `%w`; small interfaces; files < 800 lines; table-driven tests with `-race`; 80% coverage target.

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | Expense `amount` is a Postgres `numeric` in whole units (matches seed `approval_limit=1000`, A6) | D-02 / Approve flow | LOW — D-02 fixes this explicitly; a cents model would change the comparison but the policy uses the same scale |
| A2 | Expense queries can live in the existing `internal/auth/db` sqlc package (add `.sql` to `sqlc.yaml`) | Standard Stack | LOW — `sqlc.yaml` already lists multiple query files into one package; verified |
| A3 | The escalation guard needs a new recursive-CTE query for caller *role ids/names* (sibling to `GetEffectivePermissions`) | Pattern 4 | MEDIUM — if a simpler "role name ∈ caller.roles claim" check is accepted, no new query is needed; the CTE version is stronger (covers inherited roles) and is recommended |
| A4 | Real loopback HTTP listeners (httptest) for the e2e harness | Code Examples | LOW — matches existing `StubServer`; `httptest.Server` is an equivalent alternative |
| A5 | The gateway mints a *per-backend* audience (`user-svc` vs `expense-svc`); `ProtectedHandlerDeps`/`LoadGateway` gain an expense-audience field | Pattern 5 / compose | LOW — `DefaultUserSvcAudience` precedent + `ExpenseSvcAddr` already parsed; a single shared audience would weaken aud-replay protection and is discouraged |
| A6 | The echo DTO/route may be retired (or kept only for the round-trip unit test) | Runtime State Inventory | LOW — discretion (D-50 area); no functional dependency once real routes exist |
| A7 | `cmd/seed` is added as a `SERVICE` build arg target in the Dockerfile (it already exists as a binary) | compose seed block | LOW — Dockerfile `ARG SERVICE` + `./cmd/${SERVICE}` already supports this |

**If this table is empty:** it is not — these are the few discretion points the planner/discuss-phase should confirm. All are LOW risk except A3 (which is a "stronger vs simpler" choice, not a correctness risk).

## Open Questions

1. **Coarse-RBAC rule shape for tenant-addressed admin routes.**
   - What we know: `DefaultRouteRules` matches a flat `PathPrefix`; tenant routes embed `{tid}`.
   - What's unclear: whether to add a `/api/v1/tenants/` admin-verb rule or rely solely on the service PEP for user writes.
   - Recommendation: add a gateway rule for the user-write verbs (POST/DELETE users, POST roles) requiring `tenant_admin` so the gateway is a real fast pre-filter (SC-4), with the service PEP as the authoritative check (D-05). Resolve in planning.

2. **Whether to keep the echo DTO/round-trip test or retire it.**
   - Recommendation: retire the production echo *route*; optionally keep the round-trip unit test against the stub if it adds signal, otherwise remove. Discretion.

3. **Expense `ListExpenses` pagination.**
   - Recommendation: simple `LIMIT/OFFSET` or a `created_at` cursor; small for the demo. Discretion (D-50).

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| Docker daemon | testcontainers e2e + `docker compose up` | assumed ✓ (Phase 1-3 tests use it) | — | tests skip if absent (`testsupport` skips) |
| `sqlc` CLI | expense query codegen | per `make sqlc` | v1.31.1 | committed `internal/auth/db` |
| `cmd/healthcheck` (static Go binary) | compose healthchecks for user/expense (GET /healthz) | built in Dockerfile | — | — |
| Go | build | 1.25 (Dockerfile) / 1.24+ | — | — |

**Missing dependencies with no fallback:** none identified — the entire toolchain is already used by Phases 1-3.

## Validation Architecture

> `workflow.nyquist_validation: true` → this section is REQUIRED.

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Go standard `go test` (table-driven) + testify + testcontainers-go |
| Config file | none — `go test ./...`; containers via `testsupport` |
| Quick run command | `go test ./internal/expense/... ./internal/user/... -short -count=1` (unit: guard logic, status mapping, attr sourcing) |
| Full suite command | `make test` (`go test ./... -count=1` incl. real PG+Redis e2e) |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| DOM-02 | User CRUD gated by RBAC/ABAC (per-request PEP) | integration | `go test ./test/e2e -run TestUserCRUDAuthz` | ❌ Wave 0 |
| DOM-02 | AssignRole escalation guard (self + over-rank) | unit + integration | `go test ./internal/user -run TestEscalationGuard` | ❌ Wave 0 |
| DOM-03 | Expense create/list/approve | integration | `go test ./test/e2e -run TestExpenseLifecycle` | ❌ Wave 0 |
| DOM-03 / SC-3 | Approve within-limit+dept → 200; over-limit → 403; both audited | integration | `go test ./test/e2e -run TestExpenseApproveABAC` | ❌ Wave 0 |
| DOM-03 | Approve sources amount/dept from ROW (anti-spoof) | integration | `go test ./test/e2e -run TestApproveResourceAttrFromRow` | ❌ Wave 0 |
| AUDIT-01 | Every authz/action decision audited (verdict+matched_policy+request_id) | integration | `go test ./test/e2e -run TestAuditCompleteness` | ❌ Wave 0 |
| AUDIT-02 | No raw token/secret in audit rows | integration | `go test ./test/e2e -run TestAuditNoLeak` (grep `eyJ`) | ❌ Wave 0 |
| OPS-02 (a) | Cross-tenant IDOR denied via any endpoint (both services, gateway + direct internal HTTP) | integration | `go test ./test/e2e -run TestCrossTenantIDOR` | ❌ Wave 0 |
| OPS-02 (b) | `alg=none` rejected e2e through the gateway → 401, no hop | integration | `go test ./test/e2e -run TestAlgNoneRejected` | ❌ Wave 0 |
| OPS-02 (c) | Cache isolation: role change A → no stale ALLOW for B | integration | `go test ./test/e2e -run TestCacheIsolation` | ❌ Wave 0 |
| OPS-01 | `docker compose up` + seed starts the full slice, demo flows run | smoke (manual/scripted) | `docker compose up` + README curl flows | ❌ Wave 0 (manual smoke) |
| OPS-03 | README documents setup + demo flows + 3 guarantees | doc-only (checklist) | manual review | ❌ doc |
| DOC-01 | DESIGN.md covers all required sections | doc-only (checklist) | manual review against the section list | ❌ doc |
| DOC-02 | Architecture + login + cross-service sequence diagrams | doc-only (checklist) | render on GitHub / mermaid lint | ❌ doc |
| DOC-03 | API examples + the 3 tradeoffs argued | doc-only (checklist) | manual review | ❌ doc |

### Sampling Rate
- **Per task commit:** `go test ./internal/<pkg>/... -race -short -count=1` for the touched package.
- **Per wave merge:** `make test` (full suite incl. e2e containers).
- **Phase gate:** full suite green + the 3 guarantee tests named-and-passing + a manual `docker compose up` smoke before `/gsd-verify-work`.

### Wave 0 Gaps
- [ ] `test/e2e/harness.go` — the in-process full-stack harness (the prerequisite for all e2e tests).
- [ ] `test/e2e/{idor,algnone,cache_isolation,expense_abac,audit}_test.go` — the guarantee + ABAC + audit tests.
- [ ] `internal/user/escalation_test.go` — table-driven guard unit tests (self-mod, over-rank, allowed).
- [ ] `internal/expense/approve_test.go` — resource-attr-from-row + status-mapping unit tests.
- [ ] New gateway seams under test: `HTTPClients` user+expense constructor; service-status→edge-HTTP mapper.
- [ ] **Automated items vs doc-only:** all OPS-02 guarantees + DOM-02/03 + AUDIT-01/02 are AUTOMATED; OPS-03 + DOC-01/02/03 are DOC-ONLY (checklist/manual verification); OPS-01 is a scripted/manual compose smoke.

## Security Domain

> `security_enforcement: true`, ASVS L1 → REQUIRED.

### Applicable ASVS Categories
| ASVS Category | Applies | Standard Control (existing, reused) |
|---------------|---------|-------------------------------------|
| V2 Authentication | yes | EdDSA JWT + JWKS verify at the gateway (`middleware.Auth`); alg allowlist |
| V3 Session Management | yes | short-lived access token + refresh/revoke (Phase 1); svc-JWT ~60s aud-bound |
| V4 Access Control | yes | gateway coarse RBAC + service PEP→PDP fine-grained; **AssignRole escalation guard (D-06)**; tenant-guard + RLS (IDOR) |
| V5 Input Validation | yes | request decode + validation in handlers; JSON DTO types; UUID parse; reject unknown fields (PAP `decode` precedent) |
| V6 Cryptography | yes | EdDSA signing (never hand-rolled); argon2id for any new seeded user (`crypto.Hash`) |
| V7 Error/Logging | yes | D-19 envelope (no detail leak); append-only audit; no token in logs (AUDIT-02) |
| V8 Data Protection | yes | tenant isolation (RLS FORCE + NULLIF GUC) on `expenses` |

### Known Threat Patterns for this stack
| Pattern | STRIDE | Standard Mitigation (this phase) |
|---------|--------|----------------------------------|
| Confused deputy (service trusts caller identity) | Spoofing/Elevation | identity ONLY from `ServiceClaimsFromContext` (S2S-02) |
| Privilege escalation via self/over-rank role grant | Elevation | D-06 guard (self-mod reject + CTE rank check), audited |
| Resource-attr spoofing on approve | Tampering | attrs sourced from the persisted row (D-04) |
| IDOR across tenants | Information Disclosure | tenant-guard ({tid}==claim) + RLS zero-rows→404; tested via gateway AND direct internal HTTP |
| Cross-tenant cache poisoning | Information Disclosure | versioned tenant-scoped Redis keys (unchanged); tested |
| alg=none / alg confusion | Spoofing | EdDSA allowlist at the edge; tested e2e |
| Audit tampering / leak | Repudiation/Info Disclosure | append-only table (no UPDATE/DELETE for app_user); non-secret reasons only |
| SQL injection | Tampering | sqlc parameterized queries only (no string-built SQL) |
| Stack/internal-detail leak | Information Disclosure | recovery→Internal; D-19 generic messages |

## Sources

### Primary (HIGH confidence)
- Codebase (read this session): `cmd/pdp/{main,server,router}.go`, `internal/gateway/*` (serviceauth, serviceclaims_ctx, exchange, httpclients, proxy, routemap), `internal/gateway/middleware/{rbac,tenantguard}.go`, `cmd/gateway/{main,router,errors}.go`, `internal/authz/{client,pep}.go`, `internal/authz/dto/authz.go`, `internal/platform/db/tx.go`, `internal/platform/audit/writer.go`, `internal/auth/pap/{handlers,version}.go`, `internal/auth/service/tenant.go`, `internal/pdp/{decider.go,store/store.go,rbac/cte.go}`, `migrations/{00003,00005}.sql`, `internal/auth/repo/{queries,pdp_queries}.sql`, `cmd/seed/main.go`, `internal/testsupport/containers.go`, `internal/gatewaytest/{stub_server,jwks_helper}.go`, `sqlc.yaml`, `internal/platform/config/config.go`, `Dockerfile`, `Makefile`, `deploy/docker-compose.yml` — the authoritative source for every reuse pattern.
- `.claude/CLAUDE.md` — locked stack + version compatibility + what-NOT-to-use (HIGH).
- `Take-Home_Assignment.pdf` — the graded deliverables list (design doc sections, diagrams, API examples, tradeoffs).

### Secondary (MEDIUM confidence)
- `.planning/research/{SUMMARY,PITFALLS,FEATURES,ARCHITECTURE}.md` — Phase-4 flags + "Looks Done But Isn't" checklist.
- [net/http/httptest](https://pkg.go.dev/net/http/httptest) — in-process loopback HTTP server for the e2e harness.

### Tertiary (LOW confidence, supplemental)
- [Testing Go HTTP services with httptest](https://pkg.go.dev/net/http/httptest) — confirms in-process loopback servers exercise the full HTTP stack.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH — no new packages; all locked + already built/tested.
- Architecture / reuse patterns: HIGH — read directly from the existing code that this phase composes.
- e2e harness shape: MEDIUM-HIGH — composed from existing `testsupport`/`gatewaytest` seams; two small new seams (multi-backend `HTTPClients`, expense audience) required.
- Pitfalls: HIGH — every pitfall maps to an existing, tested mitigation that this phase reuses.
- Diagrams / docs: HIGH — Mermaid renders natively on GitHub; section list comes straight from the assignment + DOC-01.

**Research date:** 2026-06-27
**Valid until:** 2026-07-27 (stable — internal composition phase, no fast-moving external deps)
