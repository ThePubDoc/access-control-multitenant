# Phase 2: PDP + PEP Library - Research

**Researched:** 2026-06-27
**Domain:** Central authorization engine (RBAC+ABAC PDP) over REST/JSON HTTP, Redis decision cache, shared PEP library — Go, multi-tenant, default-deny
**Confidence:** HIGH (Phase-1 contracts read directly from source; chi/net-http versions verified live against the Go module proxy; SQL/CTE/Redis patterns are standard and cross-checked)

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions
- **D-01:** Separate `cmd/pdp` HTTP service — the central, read-only decision point that owns policy/RBAC reads + the Redis decision cache. Authz logic lives in exactly one place.
- **D-02:** Decision cache lives **PDP-side** in Redis; the PEP just calls `POST /v1/authz/check` over HTTP and stays thin. (An in-process PEP LRU is a Phase-3 latency option, not now.)
- **D-03:** Phase 2 PDP HTTP trusts the internal network; `tenant_id` + `subject_id` are passed explicitly in the request. The audience-bound **service-JWT middleware + on-behalf-of propagation are deferred to Phase 3** (S2S-01/02) — documented known gap.
- **D-04:** Service contract = **hand-written JSON DTOs** (`internal/authz/dto`) + **chi routers** (`POST /v1/authz/check`); no IDL/codegen toolchain (consistent with the Phase-1 chi/net-http edge). The DTOs are plain Go structs with JSON tags shared by `cmd/pdp` and `internal/authz`.
- **D-05:** `CheckPermissionRequest{tenant_id, subject_id, resource_type, resource_id, action, context map}` → `CheckPermissionResponse{allowed, reason, matched_policy}`. Structured reasoning, not a bare bool.
- **D-06:** Combining algorithm = **RBAC-gate → ABAC, deny-overrides, default-deny (closed-world)**: if no role (incl. inherited) grants the permission → DENY; if RBAC allows, evaluate applicable ABAC policies — any matching DENY overrides → DENY; else ALLOW. (ABAC-02)
- **D-07:** Resource/env attributes are supplied by the **caller** in the request `context` map. **SUBJECT attributes are resolved server-side by the PDP from the DB and NEVER trusted from the caller** — prevents a service from spoofing `user.approval_limit`. Security-critical.
- **D-08:** Permissions named structured **`resource_type:action`** (e.g. `expense:approve`, `user:create`). Wildcards supported (`expense:*`, `*:*`) for admin roles.
- **D-09:** Role hierarchy (`parent_role_id`) resolved at decision time via a **recursive CTE with a cycle guard** (CYCLE clause / depth cap), run under the tenant RLS context. (RBAC-03)
- **D-10:** ABAC rules stored as **typed condition rows**: `policies(id, tenant_id, resource_type, action, effect allow|deny, priority)` + `policy_conditions(policy_id, attribute_key, operator, value, value_type)`. Conditions within a policy are AND'd; OR = multiple policies. ENABLE+FORCE RLS + `tenant_isolation` policy (NULLIF GUC form) + GRANT to `app_user`.
- **D-11:** Subject attributes stored in a tenant-scoped **`user_attributes`** table (`user_id, tenant_id, key, value, value_type`) under FORCE RLS. Seed sets `department` + `approval_limit`.
- **D-12:** Operator set = **fixed typed enum**: `eq, neq, lt, lte, gt, gte, in, contains`; each condition's `value_type` (string|number|bool) drives comparison/coercion. No CEL / expression language.
- **D-13:** Composite cache key built by a single builder function: `authz:{tenant_id}:vt{tenantVer}:vu{userVer}:{subject_id}:{resource_type}:{resource_id}:{action}`. tenant_id prefix makes cross-tenant collision structurally impossible.
- **D-14:** Invalidation via **versioned keys**: a composite **tenant version** (bumped on policy/role-definition change) + **per-user version** (bumped on that user's role-assignment change). INCR'ing a version logically invalidates all old keys instantly (lazy TTL cleanup). SCAN-free, no pub/sub. Short ~30s TTL backstop.
- **D-15:** Cache **both ALLOW and DENY** (negative caching), ~30s TTL; both carry `reason`/`matched_policy`.
- **D-16:** Version counters live in **shared Redis**; the auth service (PAP) **INCRs** the tenant/user version key directly on mutation, the PDP **reads** it into the key. No invalidate RPC, no coupling.
- **D-17:** Role/permission/policy/assignment CRUD = **REST endpoints on the auth/IAM service**, gated by the caller's **`tenant_admin`** role. Every mutation bumps the appropriate Redis version (D-16). The PDP stays a pure read-only decision service.
- **D-18:** PEP is **fail-closed**: a PDP error or timeout → **DENY**; bounded HTTP deadline (~500ms–1s). A broken/unreachable PDP must never silently grant access. Asserted by a test.
- **D-19:** The PDP writes an **append-only audit row per decision** reusing `internal/platform/audit.Writer` (AUDIT-01). No secret/attribute-value leakage beyond what the decision needs.
- **D-20:** Required tests (testcontainers, real PG+Redis): (a) cache isolation; (b) role/policy change reflected within one cache cycle (ABAC-04); (c) default-deny for unconfigured resource type; (d) role-hierarchy inheritance (RBAC-03); (e) ABAC department+amount allow/deny; (f) fail-closed on PDP unavailable.
- **D-21:** Demo seed extended (`cmd/seed`): permissions (`expense:approve`, …), roles (`tenant_admin`, `approver`, `member`) with a hierarchy edge, `user_attributes` (department, approval_limit), and the `expense:approve` policy with conditions `subject.department == resource.department AND resource.amount <= subject.approval_limit`.

### Claude's Discretion
- Exact HTTP client deadline value; API path/versioning specifics beyond `/v1/authz/check`.
- Whether a cache HIT also writes an audit row vs only the evaluating call (settle volume/semantics during planning; sync vs deferred).
- `priority`/ordering semantics when multiple policies match; exact recursive-CTE depth cap; wildcard match precedence.
- Internal package layout of `cmd/pdp` and `internal/authz` (PEP) beyond the contracts above.

### Deferred Ideas (OUT OF SCOPE)
- S2S service-JWT auth on the PDP HTTP surface + on-behalf-of propagation — Phase 3 (S2S-01/02).
- API gateway edge PEP — Phase 3.
- Domain services calling the PDP end-to-end (User Mgmt, Expense) — Phase 4.
- In-process PEP LRU cache — Phase 3 latency optimization if needed.
- Redis pub/sub invalidation — deferred past v1 (versioned keys suffice, D-14).
- CEL / expression-language policies — fixed operator enum is enough (D-12).
- Async audit pipeline — Phase 4 (Phase 2 audits synchronously).
- Org hierarchy depth (tenant → department → user) — confirm design-doc vs implementation later.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| RBAC-01 | Per-tenant roles/permissions defined and assigned at runtime (no redeploy) | PAP REST endpoints on auth service (§PAP); version-bump on mutation reflects within one cache cycle |
| RBAC-02 | Coarse-grained decisions enforce role → permission mappings | RBAC eval via recursive CTE collecting effective permissions, `resource_type:action` + wildcard match (§RBAC Eval) |
| RBAC-03 | Role hierarchy (a role inherits another role's permissions) | `WITH RECURSIVE` over `parent_role_id` + CYCLE guard, run inside RunInTenantTx (§RBAC Eval) |
| ABAC-01 | Fine-grained rules evaluate subject/resource/action attributes | Typed `policies`+`policy_conditions` engine; server-resolved subject attrs (D-07) vs caller-supplied resource/env attrs (§ABAC Engine) |
| ABAC-02 | Default-deny; explicit deny overrides allow | Closed-world combiner: RBAC-gate → ABAC deny-overrides → default-deny (§Decision Model) |
| ABAC-03 | Central PDP exposes an HTTP permission-check API consumed via shared PEP library | `cmd/pdp` HTTP server (`POST /v1/authz/check`) + `internal/authz` PEP client (§HTTP + JSON DTOs) |
| ABAC-04 | Decisions cached in Redis with tenant-scoped key, invalidated on role/policy change | Composite versioned key + INCR invalidation (§Decision Cache) |
</phase_requirements>

## Summary

Phase 2 adds a standalone, read-only HTTP Policy Decision Point (`cmd/pdp`) and a thin shared PEP library (`internal/authz`). Every architectural primitive it needs already exists in Phase 1 and must be reused verbatim, not rebuilt: `db.RunInTenantTx` (the SET LOCAL tenant wrapper using `set_config('app.tenant_id',$1,true)`), the `redis` key-builder convention, `audit.Writer` (synchronous, append-only, RLS-scoped), the sqlc pipeline, goose embedded migrations, and the `testsupport` PG+Redis containers. The PDP introduces three new RLS-scoped tables (`policies`, `policy_conditions`, `user_attributes`) in sequential migration `00005`, mirroring the exact FORCE-RLS + `NULLIF(current_setting('app.tenant_id',true),'')::uuid` + GRANT-to-`app_user` form already proven in `00001`/`00003`.

The decision flow is a strict closed-world pipeline: resolve the subject's effective permissions via a `WITH RECURSIVE` CTE over `roles.parent_role_id` (with a CYCLE guard), gate on `resource_type:action` (+ wildcard); if RBAC denies, return DENY immediately (default-deny is the first invariant). If RBAC allows, load the applicable ABAC `policies` for `(resource_type, action)`, evaluate each policy's AND'd typed conditions against **server-resolved** subject attributes (`user_attributes`) and **caller-supplied** resource/env attributes (request `context` map) — never trusting subject attrs from the caller (D-07, the trust boundary). Deny-overrides: any matching `effect=deny` policy wins; otherwise an `effect=allow` match yields ALLOW; no matching policy yields the default (RBAC already gated, so a permission with no constraining policy is ALLOW). Every decision is cached under the composite versioned key and audited.

There is no new IDL/codegen toolchain — the service contract is hand-written JSON DTOs (plain Go structs with JSON tags) paired with chi routers, the same chi/net-http stack proven in Phase 1. The only absent dev tool is `sqlc` (needed to regenerate the data layer for the new queries); it must be installed.

**Primary recommendation:** Build the PDP as four vertical slices behind a single `POST /v1/authz/check` HTTP entry point — (1) JSON DTOs + chi server skeleton with default-DENY hardcoded and the default-deny + fail-closed tests green first; (2) RBAC recursive-CTE eval; (3) ABAC typed-condition engine + audit; (4) Redis versioned decision cache + cache-isolation test. The PAP REST endpoints + version-bump land alongside slice 4 on the auth service. Encode closed-world default-deny and the tenant-prefixed cache key before any "happy path" code exists.

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Authorization decision (RBAC+ABAC eval) | PDP service (`cmd/pdp`) | — | D-01: authz logic lives in exactly one place; central, read-only |
| Decision caching + versioned invalidation read | PDP service (Redis) | — | D-02/D-14: PDP owns the cache; PEP stays thin |
| Policy/role/permission/assignment mutation (PAP) | Auth/IAM service (REST) | PostgreSQL | D-17: reuses auth's DB access, tenant context, error envelope; PDP stays read-only |
| Version counter INCR (invalidation trigger) | Auth/IAM service (PAP, writer) | shared Redis | D-16: writer side; both services hold Redis clients |
| Version counter read (key construction) | PDP service (reader) | shared Redis | D-16: reader side |
| Subject attribute resolution | PDP service (DB, server-side) | PostgreSQL `user_attributes` | D-07 trust boundary: never from caller |
| Resource/env attribute supply | Caller (request `context` map) | — | D-07: calling service owns the resource |
| Permission check call site (fail-closed) | PEP library (`internal/authz`) | HTTP client → PDP | D-18: bounded deadline, error/timeout → DENY |
| Tenant-scoped data reads (CTE, policies, attrs) | `db.RunInTenantTx` (existing) | PostgreSQL RLS | Phase-1 contract; the CTE + policy reads run inside it |
| Per-decision audit | `audit.Writer` (existing) | PostgreSQL `audit_events` | D-19/AUDIT-01: synchronous, append-only, reused |

## Standard Stack

### Core (new in Phase 2)

| Library / Tool | Version | Purpose | Why Standard |
|----------------|---------|---------|--------------|
| `github.com/go-chi/chi/v5` | **v5.3.0** (already in go.mod) | PDP HTTP router (`cmd/pdp`) + PEP HTTP client target | Already the Phase-1 edge router; `net/http`-compatible, composable middleware (request-id, logging, recovery). One transport stack for edge + S2S. `[VERIFIED: go.mod]` |
| `net/http` (stdlib) | Go 1.25.7 | HTTP server + `http.Client` PEP transport | Standard library; no new dependency for the JSON-over-HTTP S2S hop. |
| `internal/authz/dto` (hand-written) | — | JSON request/response DTOs shared by PDP + PEP | Plain Go structs with JSON tags; no IDL/codegen — D-04. |
| `sqlc` CLI | **v1.31.1** | regenerate the data layer for the new queries | Already the Phase-1 data-access codegen. **NOT installed — must add.** `[VERIFIED: go module proxy — version stamped in generated models.go]` |

### Supporting (reused from Phase 1 — DO NOT rebuild)

| Asset | Location | Reuse In Phase 2 |
|-------|----------|------------------|
| `RunInTenantTx(ctx, pool, tenantID, fn)` | `internal/platform/db/tx.go` | All PDP policy/role/CTE/user_attribute reads run inside it |
| Redis key-builder convention | `internal/platform/redis/keys.go` | Add `AuthzDecisionKey`, `TenantVersionKey`, `UserVersionKey` builders here |
| go-redis client `Connect`/`MustConnect` | `internal/platform/redis/client.go` | PDP + PAP both connect; shared instance |
| `audit.Writer` + `audit.AuditEvent` | `internal/platform/audit/{writer,event}.go` | Per-decision row; `Verdict` ALLOW/DENY, `Reason` carries matched policy id |
| sqlc pipeline | `sqlc.yaml` → `internal/auth/db` | Add new query files; extend `queries` list |
| goose embedded migrations | `migrations/` + `migrations/migrations.go` (`//go:embed *.sql`) | Add `00005_*.sql`; auto-applied at boot |
| `testsupport.StartPostgres/StartRedis` | `internal/testsupport/containers.go` | Real PG+Redis for all D-20 guarantee tests |
| `config.MustLoad` (viper `APP_` prefix) | `internal/platform/config/config.go` | PDP needs `APP_PDP_HTTP_ADDR`, reuses `APP_DATABASE_URL`/`APP_REDIS_URL` |
| `jwt.Verify` + `jwt.Claims{TenantID, Roles}` | `internal/platform/jwt/{verify,claims}.go` | PEP local token validation; PAP `tenant_admin` gate reads `Roles` |
| RBAC schema (`roles.parent_role_id`, `permissions`, `role_permissions`, `user_roles`) | `migrations/00003_rbac.sql` | The recursive CTE + permission resolution build directly on these |

### Alternatives Considered

| Instead of | Could Use | Tradeoff / Why Not |
|------------|-----------|--------------------|
| Recursive CTE for hierarchy | Materialized path / closure table | CTE needs no extra table or write-time maintenance; depth is tiny (PoC roles), CYCLE guard handles loops. CTE is the right call (D-09). |
| Typed condition rows (D-10) | CEL / OPA Rego / JSON rules | Explicitly deferred (D-12); typed rows are transparent, type-checkable, and reviewable for a take-home. |
| Versioned keys (D-14) | `SCAN`+`DEL` or Redis pub/sub | SCAN is O(N) and blocks; pub/sub adds a subscriber lifecycle. INCR is O(1), SCAN-free, no coupling. Both alternatives explicitly deferred. |
| Hand-written JSON DTOs + chi | Binary RPC framework + IDL/codegen | A small fixed set of internal endpoints does not justify a codegen pipeline; plain JSON-over-HTTP is inspectable (curl, logs), reuses the Phase-1 chi middleware, and needs no extra toolchain. |
| chi recovery/logging middleware | Hand-rolled middleware | The recovery middleware correctly maps a panic to a 500 without leaking a stack; not worth hand-rolling. |

**Installation:**
```bash
# No new runtime modules: chi v5 + net/http are already in go.mod from Phase 1.

# Toolchain (NOT installed in this env — required to regenerate the data layer)
go install github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1
# No IDL/codegen contract toolchain is needed — the service contract is
# hand-written JSON DTOs (internal/authz/dto) + chi routers.
```

**Version verification (live, 2026-06-27):**
- `github.com/go-chi/chi/v5` — **v5.3.0**, already in go.mod (Phase-1 edge router); `net/http`-compatible, no transitive deps in core.
- `net/http` — Go standard library (go 1.25.7 in `go.mod`).
- `sqlc` CLI — **v1.31.1** (the version already stamped in generated `models.go`).
- Go toolchain in `go.mod`: **go 1.25.7**.

## Package Legitimacy Audit

All Phase-2 additions reuse Phase-1 dependencies (chi, net/http stdlib) or the sqlc dev tool; none are npm/PyPI packages, so registry-slopsquatting vectors do not apply. Verified live against the Go module proxy.

| Package | Registry | Age | Adoption | Source Repo | Verdict | Disposition |
|---------|----------|-----|----------|-------------|---------|-------------|
| `github.com/go-chi/chi/v5` | Go proxy | mature (years) | de-facto standard | github.com/go-chi/chi | OK | Approved (already in use) |
| `net/http` | stdlib | mature | universal | golang.org/x (stdlib) | OK | Approved |
| `github.com/sqlc-dev/sqlc` (tool) | Go proxy / GitHub | mature | industry standard | github.com/sqlc-dev/sqlc | OK | Approved (already in use) |

**Packages removed due to [SLOP] verdict:** none
**Packages flagged as suspicious [SUS]:** none

## Architecture Patterns

### System Architecture Diagram

```
                        REST (tenant_admin JWT)            POST /v1/authz/check
  Admin client ──► Auth/IAM service (PAP, D-17) ──┐        ┌── PEP library (internal/authz)
                     │ role/perm/policy CRUD       │        │   - jwt.Verify (local)        ◄── (Phase 3/4 callers)
                     │ writes PG (RunInTenantTx)    │        │   - HTTP client, bounded deadline
                     │ INCR version key ───────────┼──┐     │   - error/timeout ⇒ DENY (D-18, fail-closed)
                     ▼                              │  │     └──────────┬───────────────────
              ┌─────────────┐                       │  │                │ HTTP (internal net, trusted D-03)
              │ PostgreSQL  │                       │  │                ▼
              │  roles      │◄──────────────────────┼──┼────► ┌──────────────────────────────┐
              │  permissions│   read (CTE, RLS)     │  │      │   PDP service (cmd/pdp, D-01) │
              │  role_perms │                       │  │      │                              │
              │  user_roles │                       │  │  read│  1. cache GET (versioned key)│
              │  policies   │                       │  │ ─────┤  2. RBAC: recursive CTE      │
              │  policy_cond│                       │  │      │     parent_role_id + CYCLE   │
              │  user_attrs │                       │  │      │     gate resource_type:action│
              │  audit_events│◄── audit.Writer ─────┼──┼──────┤  3. if RBAC deny ⇒ DENY (def) │
              │  (RLS+FORCE)│   per decision (D-19) │  │      │  4. ABAC: load policies,     │
              └─────────────┘                       │  │      │     eval typed conditions    │
                                                    │  │      │     subject attrs: server-side│
              ┌─────────────┐   read version (D-16) │  │      │     resource/env: ctx map    │
              │   Redis     │◄──────────────────────┘  │      │     deny-overrides           │
              │ authz:{...} │   decision cache (D-15)   │      │  5. cache SET (TTL ~30s)     │
              │ vt:{tenant} │◄─────INCR─────────────────┘      │  6. audit row + return       │
              │ vu:{user}   │   read by PDP into key (D-13)    │     {allowed,reason,matched} │
              └─────────────┘                                  └──────────────────────────────┘
```

Trace the demo `expense:approve` case: caller → PEP (validates token, bounded-deadline HTTP POST) → PDP cache GET (miss) → RBAC CTE (approver inherits member; has `expense:approve`) → ABAC policy load → eval `subject.department == resource.department` (subject.department server-resolved from `user_attributes`; resource.department from ctx map) AND `resource.amount <= subject.approval_limit` → ALLOW/DENY → cache SET → audit → response.

### Recommended Project Structure (Claude's discretion — D-04 fixes the DTO + route paths)
```
internal/authz/dto/
└── authz.go                      # CheckPermissionRequest / CheckPermissionResponse (JSON tags)
cmd/pdp/
├── main.go                       # config, pools, redis, http.Server, Serve
├── router.go                     # chi router + middleware (request-id, logging, recovery)
└── server.go                     # POST /v1/authz/check handler wiring engine + cache + audit
internal/pdp/
├── engine/                       # RBAC gate + ABAC combiner (pure-ish, testable)
├── rbac/                         # recursive-CTE effective-permission resolution
├── abac/                         # typed condition evaluation + operator/value_type coercion
├── cache/                        # versioned decision cache (wraps redis key builders)
└── store/                        # sqlc-backed policy/attr reads via RunInTenantTx
internal/authz/                   # shared PEP library
├── pep.go                        # CheckPermission(ctx, req) — fail-closed wrapper
└── client.go                     # HTTP client, bounded deadline (D-18)
internal/auth/pap/                # PAP REST handlers on auth service (D-17)
migrations/00005_pdp_policies.sql # policies, policy_conditions, user_attributes
internal/auth/repo/pdp_queries.sql # new sqlc queries (CTE, policies, attrs, assignments)
```

### Pattern 1: chi router with logging + recovery middleware
**What:** Chain a recovery middleware (panic→500, never leak a stack) and a logging middleware on the PDP router.
**When to use:** PDP HTTP server boot in `cmd/pdp/main.go` / `cmd/pdp/router.go`.
**Example:**
```go
// Source: chi middleware pattern (mirrors cmd/auth/router.go) [CITED]
import (
    "net/http"
    "github.com/go-chi/chi/v5"
)

r := chi.NewRouter()
r.Use(logging.RequestID)        // request_id on ctx + response header
r.Use(logging.Middleware(log))  // request_id/tenant_id structured fields
r.Use(recovery.Middleware)      // panic -> 500, no stack to caller
r.Post("/v1/authz/check", pdpServer.CheckPermission)
r.Get("/healthz", healthHandler)
```

### Pattern 2: PEP fail-closed client (D-18 — the resilience invariant)
**What:** A bounded-deadline HTTP POST where ANY error/timeout/non-2xx maps to DENY, never propagated as "unknown → allow".
**When to use:** Every PEP `CheckPermission` call site.
**Example:**
```go
// Source: derived from D-18 + net/http semantics [ASSUMED shape]
func (p *PEP) CheckPermission(ctx context.Context, req Request) Decision {
    ctx, cancel := context.WithTimeout(ctx, p.deadline) // ~500ms–1s (discretion)
    defer cancel()
    resp, err := p.client.CheckPermission(ctx, req) // POST /v1/authz/check
    if err != nil {
        // timeout, connection refused, non-2xx, decode failure, anything -> DENY. Fail CLOSED.
        return Decision{Allowed: false, Reason: "pdp_unavailable"}
    }
    return Decision{Allowed: resp.Allowed, Reason: resp.Reason, MatchedPolicy: resp.MatchedPolicy}
}
```

### Pattern 3: Closed-world decision combiner (D-06 — the first invariant)
**What:** RBAC gate → (deny if no grant) → ABAC deny-overrides → default-deny.
**Example:**
```go
// Source: D-06 combining algorithm [ASSUMED shape]
func Decide(rbacGranted bool, policies []Policy, subjAttrs, resAttrs Attrs) Decision {
    if !rbacGranted {
        return deny("no_role_grants_permission") // closed-world: unconfigured ⇒ DENY
    }
    var sawAllow bool; var allowPolicyID string
    for _, pol := range policies { // applicable = matched (resource_type, action)
        if pol.Matches(subjAttrs, resAttrs) { // all AND'd conditions pass
            if pol.Effect == Deny {
                return deny("policy_deny:" + pol.ID) // deny-overrides: wins immediately
            }
            sawAllow = true; allowPolicyID = pol.ID
        }
    }
    if sawAllow {
        return allow("policy_allow:" + allowPolicyID)
    }
    // RBAC already granted and no policy constrains this perm ⇒ ALLOW (RBAC-only perms).
    return allow("rbac_grant")
}
```
> NOTE for planner: settle the "RBAC-granted permission with NO applicable ABAC policy" semantics explicitly. The seed `expense:approve` HAS a constraining policy, so the demo exercises the policy path. For permissions with no policy, RBAC-allow stands (otherwise pure-RBAC permissions could never pass). This is consistent with D-06 ("if RBAC allows, evaluate applicable ABAC policies — any matching DENY overrides; else ALLOW").

### Anti-Patterns to Avoid
- **Default-allow on empty policy set** (PITFALLS #5/#11): the engine must DENY when no role grants the permission. Encode + test this before any happy path.
- **Cache key without tenant_id** (PITFALLS #4/#7): never construct an authz key inline — only via the key builder (`AuthzDecisionKey`). The `authz:{tenant_id}:...` prefix is the structural isolation.
- **Trusting subject attributes from the caller** (D-07): subject attrs come ONLY from `user_attributes` resolved server-side. A `context` map key like `subject.*` or `user.*` from the caller must be ignored for subject facts.
- **Empty-string GUC fail-open** (Phase-1 lesson): reuse the `NULLIF(current_setting('app.tenant_id',true),'')::uuid` policy form so an unset/empty GUC yields zero rows, not all rows.
- **Bare `SET` for tenant context**: use `RunInTenantTx` only; never set tenant context outside a transaction (Pitfall #1).

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Tenant-scoped DB access | Manual `SET LOCAL` + tx | `db.RunInTenantTx` | Proven fail-closed wrapper; the CTE runs inside it |
| Redis key construction | Inline `fmt.Sprintf` keys | New builders in `redis/keys.go` | Pitfall #7; tenant prefix must be structural |
| Audit rows | New writer/table | `audit.Writer` + `audit_events` | Append-only, RLS-scoped, no-secret-field by design (D-19) |
| Role hierarchy traversal | Recursive Go loop loading roles | `WITH RECURSIVE` + CYCLE clause | One round-trip, DB-side cycle protection, RLS-scoped |
| Service contract | Bespoke RPC framework / IDL | hand-written JSON DTOs + chi router | A small fixed endpoint set; readable, diffable, no codegen pipeline |
| Panic handling in HTTP | manual `recover()` per handler | chi recovery middleware | Correct 500 mapping, no stack to caller |
| Type-safe SQL | hand-written row scanning | sqlc generated `Queries` | Compile-time tenant-param enforcement (Phase-1 convention) |
| JWT validation in PEP | new parser | `jwt.Verify` | EdDSA-allowlist already hardened (alg=none safe) |

**Key insight:** Phase 2 is ~80% composition of Phase-1 primitives. The genuinely new code is: the JSON DTO contract + chi route, the recursive CTE, the ABAC typed-condition evaluator, the versioned cache builder, and the PAP REST handlers. Everything else is wiring existing, tested platform packages.

## Runtime State Inventory

Not applicable — Phase 2 is greenfield (new tables, new service, new package). No rename/refactor/migration of existing state. No stored data, live-service config, OS-registered state, secrets, or build artifacts carry a string being changed. **None — verified by reading all Phase-1 source and migrations 00001–00004.**

## Migrations (sequential `00005`)

Add `migrations/00005_pdp_policies.sql` (auto-discovered by `//go:embed *.sql`). Mirror the exact `00003_rbac.sql` form: app-side UUIDv7 PKs (no DB default), tenant_id FK, ENABLE+FORCE RLS, `tenant_isolation` policy with the NULLIF GUC form, GRANT to `app_user`, tenant_id index.

```sql
-- +goose Up
-- +goose StatementBegin

-- policies: one ABAC rule head per (resource_type, action, effect). Conditions
-- live in policy_conditions and are AND'd. OR across rules = multiple policies.
CREATE TABLE policies (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    resource_type text NOT NULL,                 -- 'expense'
    action        text NOT NULL,                 -- 'approve'
    effect        text NOT NULL CHECK (effect IN ('allow','deny')),
    priority      int  NOT NULL DEFAULT 0,        -- ordering when multiple match (discretion)
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX policies_tenant_id_idx ON policies (tenant_id);
CREATE INDEX policies_lookup_idx ON policies (tenant_id, resource_type, action);

-- policy_conditions: typed condition rows. operator + value_type are constrained
-- to the fixed enums (D-12). attribute_key is namespaced: 'subject.department',
-- 'resource.amount', 'env.*'. value holds the comparison RHS as text; value_type
-- drives coercion at eval time.
CREATE TABLE policy_conditions (
    id            uuid PRIMARY KEY,
    policy_id     uuid NOT NULL REFERENCES policies (id) ON DELETE CASCADE,
    tenant_id     uuid NOT NULL REFERENCES tenants (id),
    attribute_key text NOT NULL,                 -- 'subject.department' | 'resource.amount'
    operator      text NOT NULL
                      CHECK (operator IN ('eq','neq','lt','lte','gt','gte','in','contains')),
    value         text NOT NULL,                 -- RHS, coerced via value_type
    value_type    text NOT NULL CHECK (value_type IN ('string','number','bool')),
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX policy_conditions_tenant_id_idx ON policy_conditions (tenant_id);
CREATE INDEX policy_conditions_policy_id_idx ON policy_conditions (policy_id);

-- user_attributes: subject attributes resolved SERVER-SIDE only (D-07/D-11).
-- (user_id, key) unique within tenant. Seed sets department + approval_limit.
CREATE TABLE user_attributes (
    id         uuid PRIMARY KEY,
    user_id    uuid NOT NULL REFERENCES users (id),
    tenant_id  uuid NOT NULL REFERENCES tenants (id),
    key        text NOT NULL,                    -- 'department' | 'approval_limit'
    value      text NOT NULL,
    value_type text NOT NULL CHECK (value_type IN ('string','number','bool')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id, key)
);
CREATE INDEX user_attributes_tenant_id_idx ON user_attributes (tenant_id);
CREATE INDEX user_attributes_user_idx ON user_attributes (tenant_id, user_id);

-- RLS: ENABLE + FORCE + tenant_isolation (NULLIF GUC form) on all three.
ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON policies
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE policy_conditions ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_conditions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON policy_conditions
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE user_attributes ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_attributes FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_attributes
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON policies TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON policy_conditions TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON user_attributes TO app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS user_attributes;
DROP TABLE IF EXISTS policy_conditions;
DROP TABLE IF EXISTS policies;
-- +goose StatementEnd
```

> The `sqlc.yaml` `queries` list must gain the new query file (e.g. `internal/auth/repo/pdp_queries.sql`). sqlc type-checks against `migrations/`, so `00005` must exist before `sqlc generate`. **sqlc is not installed in this env — install `sqlc@v1.31.1` (the version already stamped in generated `models.go`).** New `models.go` structs (`Policy`, `PolicyCondition`, `UserAttribute`) follow the existing `pgtype.UUID`/`*string`/`pgtype.Timestamptz` conventions.

### sqlc query shapes to add
```sql
-- name: GetEffectivePermissions :many  -- RBAC recursive CTE (see §RBAC Eval)
-- name: GetPoliciesForResourceAction :many
--   SELECT id, effect, priority FROM policies
--   WHERE tenant_id=$1 AND resource_type=$2 AND action=$3 ORDER BY priority DESC, id;
-- name: GetConditionsForPolicies :many
--   SELECT policy_id, attribute_key, operator, value, value_type
--   FROM policy_conditions WHERE policy_id = ANY($1::uuid[]);
-- name: GetUserAttributes :many
--   SELECT key, value, value_type FROM user_attributes
--   WHERE tenant_id=$1 AND user_id=$2;
-- PAP mutations (D-17), each followed by an INCR version bump in Go:
-- name: CreatePermission :one
-- name: AssignPermissionToRole :exec  -- INSERT role_permissions ON CONFLICT DO NOTHING
-- name: CreatePolicy :one
-- name: CreatePolicyCondition :exec
-- name: UpsertUserAttribute :exec      -- ON CONFLICT (tenant_id,user_id,key) DO UPDATE
-- name: CreateRole / AssignUserRole already exist (00003 / auth_queries.sql)
```

## RBAC Eval + Recursive CTE (D-09, RBAC-03)

Resolve a user's **effective** permissions (own roles + all ancestor roles via `parent_role_id`) in one query, run inside `RunInTenantTx`. Postgres 16 (the project image is `postgres:16-alpine`) supports the SQL-standard `CYCLE` clause, which is the clean cycle guard.

```sql
-- name: GetEffectivePermissions :many
-- Runs inside RunInTenantTx(tenantID): RLS scopes every joined table to the tenant.
-- Walks roles upward via parent_role_id, collects permission names, dedupes.
WITH RECURSIVE effective_roles AS (
    -- anchor: the roles directly assigned to the user
    SELECT r.id, r.parent_role_id
    FROM user_roles ur
    JOIN roles r ON r.id = ur.role_id
    WHERE ur.user_id = $1 AND ur.tenant_id = $2
  UNION
    -- recurse: each role's parent
    SELECT pr.id, pr.parent_role_id
    FROM roles pr
    JOIN effective_roles er ON pr.id = er.parent_role_id
)
CYCLE id SET is_cycle USING path          -- Postgres 14+ cycle guard; stops loops
SELECT DISTINCT p.name AS permission_name
FROM effective_roles er
JOIN role_permissions rp ON rp.role_id = er.id
JOIN permissions p ON p.id = rp.permission_id;
```

- **Cycle guard:** `CYCLE id SET is_cycle USING path` makes Postgres detect a revisited `id` and stop recursing (no infinite loop even if a bad `parent_role_id` edge forms a cycle). A defensive depth cap (e.g. `WHERE array_length(path,1) <= 32`) is an optional belt-and-suspenders (discretion). Tag: `[VERIFIED: PostgreSQL CYCLE clause, supported 14+; project runs PG16]`.
- **Permission match (RBAC-02, D-08):** the returned set is `resource_type:action` strings. For `CheckPermission(resource_type, action)`, the engine grants if the set contains `"{resource_type}:{action}"` OR `"{resource_type}:*"` OR `"*:*"`. Wildcard precedence is a pure exact-or-wildcard membership check (discretion: exact and wildcard are equivalent grants; no ordering needed since RBAC is a gate, not a deny source).
- **Why one query:** avoids N+1 role loads; the CTE + joins are all RLS-scoped, so a cross-tenant role can never surface (mirrors the `GetUserRoleNames` join already in `auth_queries.sql`).

## ABAC Engine (ABAC-01, D-07/D-10/D-12)

Inputs to evaluation:
1. **Applicable policies** = `GetPoliciesForResourceAction(tenant, resource_type, action)` (ordered by `priority DESC` — discretion on tie-break semantics).
2. **Conditions** for those policies = `GetConditionsForPolicies(policyIDs)`; group by `policy_id`. A policy matches iff **all** its conditions evaluate true (AND).
3. **Subject attributes** = `GetUserAttributes(tenant, subject_id)` — **server-resolved, the trust boundary (D-07).** Keyed `subject.<key>` (e.g. `subject.department`, `subject.approval_limit`).
4. **Resource/env attributes** = the request `context` map (caller-supplied), keyed `resource.<key>` / `env.<key>`.

**Attribute resolution rule (security-critical):** when a condition's `attribute_key` starts with `subject.`, the value MUST come from the server-resolved `user_attributes` map; a `subject.*`/`user.*` key present in the caller's `context` map is IGNORED. Only `resource.*` and `env.*` come from the caller. This prevents a calling service from spoofing `subject.approval_limit`.

**Operator/value_type coercion (D-12):**
```go
// Source: D-12 fixed operator enum [ASSUMED shape]
// value_type drives parsing of BOTH the stored condition value and the live attr.
//   string : direct string compare (eq/neq/in/contains); lt/lte/gt/gte → invalid (DENY-safe: condition fails)
//   number : strconv.ParseFloat both sides; supports eq/neq/lt/lte/gt/gte
//   bool   : strconv.ParseBool; eq/neq only
// in       : RHS is a delimited set; membership test
// contains : substring (string) or set membership (number/string list)
// A coercion error (e.g. non-numeric attr where number expected, or a missing
// subject attr) makes the condition evaluate FALSE → the policy does not match.
// For an effect=allow policy this means "no allow" (closed-world safe). Never
// treat a coercion error as "pass".
```

**Combining (D-06, ABAC-02):** see Pattern 3. Deny-overrides — any matched `effect=deny` policy returns DENY immediately; otherwise a matched `effect=allow` returns ALLOW; if RBAC granted and no policy constrains the permission, ALLOW. `matched_policy` = the deciding policy id; `reason` = a short non-secret tag (`policy_deny:<id>` / `policy_allow:<id>` / `rbac_grant` / `no_role_grants_permission`). **Reason/matched_policy must not echo attribute VALUES** (D-19 no-leak).

**Demo policy (D-21):** `expense:approve`, `effect=allow`, two conditions both required:
- `subject.department` `eq` `resource.department` — *(note: this is attribute-to-attribute; the typed-row model stores a literal RHS. Implementation choice for the planner: either (a) store `value` as a reference token `@resource.department` that the evaluator resolves, or (b) special-case "dynamic RHS" attribute keys. Recommend (a): a `value_type` of `string` plus a convention that a `@`-prefixed value is a live attribute reference. Document this in the plan.)*
- `resource.amount` `lte` `subject.approval_limit` — same dynamic-RHS consideration; `value=@subject.approval_limit`, `value_type=number`.

> **Planner action required:** the typed-condition schema as written (D-10) compares an attribute to a literal `value`. The seed policy compares two *attributes* to each other. Resolve with the `@`-reference convention above (RHS may be a literal OR an `@attr` reference resolved from the same subject/resource/env maps). This keeps D-10's schema intact while expressing the PDF's expense rule. This is the single most important design detail to lock during planning.

## Decision Cache + Versioned Invalidation (ABAC-04, D-13/D-14/D-15/D-16)

### Key builders (add to `internal/platform/redis/keys.go`)
```go
// AuthzDecisionKey is the ONLY constructor for a decision cache key (PITFALLS 7).
// tenant_id is the FIRST segment after the prefix: cross-tenant collision is
// structurally impossible. Version segments (vt/vu) make stale entries unreachable
// after an INCR without any SCAN/DEL.
func AuthzDecisionKey(tenantID string, tenantVer, userVer int64, subjectID, resourceType, resourceID, action string) string {
    return fmt.Sprintf("authz:%s:vt%d:vu%d:%s:%s:%s:%s",
        tenantID, tenantVer, userVer, subjectID, resourceType, resourceID, action)
}
// Version counters (shared Redis, D-16). Auth/PAP INCRs; PDP GETs.
func TenantVersionKey(tenantID string) string         { return fmt.Sprintf("authz:ver:t:%s", tenantID) }
func UserVersionKey(tenantID, userID string) string   { return fmt.Sprintf("authz:ver:u:%s:%s", tenantID, userID) }
```

### Mechanics
- **PDP read path:** `GET authz:ver:t:{tenant}` and `authz:ver:u:{tenant}:{user}` (missing key ⇒ treat as version `0`; do NOT INCR on read). Build the decision key with those versions. `GET` the decision key; on hit, return cached `{allowed,reason,matched_policy}`; on miss, evaluate, then `SET` with `~30s TTL` (D-15, both ALLOW and DENY cached).
- **PAP write path (D-16):** after any role/permission/**definition** change → `INCR authz:ver:t:{tenant}` (bumps the tenant segment, logically invalidating ALL of that tenant's cached decisions). After a specific user's role-**assignment** change → `INCR authz:ver:u:{tenant}:{user}` (invalidates just that user's decisions). The auth service already holds a Redis client; this is a direct INCR, no RPC to the PDP (no coupling).
- **Why SCAN-free:** the next PDP read computes a *new* key (higher version), so old keys are simply never read again and expire via their ~30s TTL. INCR is O(1).
- **One-cache-cycle guarantee (success criterion 2 / ABAC-04):** because the version is part of the key, a mutation+INCR makes the very next `CheckPermission` compute a fresh key → guaranteed cache miss → fresh DB eval. There is no stale window beyond the request that raced the INCR. (The ~30s TTL is only a backstop for keys that are never re-read.)
- **Read/INCR atomicity note for planner:** the PDP reads version then the decision in two GETs; an INCR landing between them at worst causes one extra miss (safe). Negative caching (DENY cached) is fine because an INCR after a grant invalidates it immediately. No Lua script needed for the PoC.

## PAP — Runtime Administration (RBAC-01, D-17)

REST on the **auth/IAM service** (reuses chi router, `RunInTenantTx`, `audit.Writer`, the `APIError` envelope in `internal/auth/handler/errors.go`). New routes under `/api/v1/admin` (or similar), each:
1. **Authenticated + `tenant_admin`-gated:** validate the bearer token with `jwt.Verify` (EdDSA allowlist), then require `"tenant_admin"` ∈ `claims.Roles`. Reuse the `Claims{TenantID, Roles}` shape. A non-admin → `403` with the existing envelope (`codeForbidden` — add the code; `401` vs `403` semantics already documented in `errors.go`).
2. **Tenant-scoped writes** via `RunInTenantTx(claims.TenantID, …)` calling the new sqlc PAP mutations.
3. **Version bump** (D-16): role/permission/policy *definition* change → `INCR TenantVersionKey(tenant)`; user role *assignment* change → `INCR UserVersionKey(tenant, user)`.
4. **Audit** the mutation via `audit.Writer` (`Action` e.g. `policy.create`, `role.assign`; `Verdict=ALLOW`; `Reason` = non-secret summary).

Suggested endpoints (CRUD surface sufficient for RBAC-01 + the demo):
```
POST /api/v1/admin/roles                         (create role, optional parent_role_id)
POST /api/v1/admin/permissions                    (create permission resource_type:action)
POST /api/v1/admin/roles/{roleID}/permissions     (attach permission → role)         → INCR tenant ver
POST /api/v1/admin/users/{userID}/roles           (assign role → user)               → INCR user ver
POST /api/v1/admin/policies                        (create policy + conditions)       → INCR tenant ver
PUT  /api/v1/admin/users/{userID}/attributes      (upsert user_attribute)            → INCR user ver
```
> **Privilege-escalation note (PITFALLS #12):** full hierarchy-level escalation defense is a Phase-4 concern, but the `tenant_admin` gate is the minimum here. The planner should at least prevent a non-`tenant_admin` from reaching these endpoints; deeper "can only assign roles below your level" is documented as a Phase-4 hardening item.

## Common Pitfalls

### Pitfall 1: Default-allow PDP (PITFALLS #5/#11 — the first invariant)
**What goes wrong:** an unconfigured `resource_type` (no policy, no role grant) resolves to ALLOW, making new resources world-accessible.
**Why:** "no rule matched ⇒ permit" is the path of least resistance.
**Avoid:** the RBAC gate returns DENY when the effective-permission set lacks the permission (and its wildcards). Encode this FIRST; the `POST /v1/authz/check` handler should literally return DENY before any eval code exists, with the default-deny test green, then build up.
**Warning signs:** a test for "unregistered resource type" is missing; the engine returns `Allowed:true` on an empty policy/permission set.

### Pitfall 2: Cache key missing tenant_id (PITFALLS #4/#7)
**What goes wrong:** two tenants' decisions collide; tenant A's ALLOW served to tenant B.
**Avoid:** only `AuthzDecisionKey` constructs keys; `tenant_id` is the first segment. The cache-isolation test (D-20a) writes for tenant A and asserts a miss under tenant B's prefix.
**Warning signs:** inline `fmt.Sprintf("authz:...")` anywhere; key built without tenant.

### Pitfall 3: Empty-string / unset GUC fail-open (Phase-1 lesson)
**What goes wrong:** running a policy/attr read outside `RunInTenantTx` (unset `app.tenant_id`) could fail-open if the RLS policy used a non-NULLIF form.
**Avoid:** reuse the exact `NULLIF(current_setting('app.tenant_id', true),'')::uuid` policy form on all 00005 tables; always read via `RunInTenantTx`. Unset GUC ⇒ NULL ⇒ zero rows ⇒ DENY.
**Warning signs:** any 00005 RLS policy missing `NULLIF`; any PDP DB read not wrapped in `RunInTenantTx`.

### Pitfall 4: Subject-attribute spoofing (D-07 — trust boundary)
**What goes wrong:** the caller passes `subject.approval_limit=1000000` in the `context` map and the engine uses it, letting a service forge subject facts.
**Avoid:** subject attributes are resolved ONLY from `user_attributes` server-side; caller `context` keys under `subject.*`/`user.*` are ignored. Add a test asserting a spoofed `subject.*` ctx key does not change the decision.
**Warning signs:** the evaluator reads `subject.*` from the request `context` map.

### Pitfall 5: PEP fails open on PDP error (D-18)
**What goes wrong:** an HTTP timeout/5xx returns `Allowed:true` or an unhandled error path that the caller treats as allow.
**Avoid:** the PEP maps every error (timeout, connection refused, non-2xx status, decode failure) to DENY; bounded deadline ~500ms–1s. Test with the PDP stopped/unreachable.
**Warning signs:** PEP returns `(Decision, error)` and a caller ignores the error; no fail-closed test.

### Pitfall 6: Recursive CTE infinite loop on a bad parent edge
**What goes wrong:** a `parent_role_id` cycle makes the CTE recurse forever.
**Avoid:** the `CYCLE id SET is_cycle USING path` clause (PG16) stops on a revisited id; optional depth cap as belt-and-suspenders.
**Warning signs:** CTE without a CYCLE clause or depth bound.

## Code Examples

### internal/authz/dto/authz.go (D-05 contract)
```go
// Source: D-05 CheckPermission contract [ASSUMED shape]
package dto

// CheckPermissionRequest is the body of POST /v1/authz/check.
type CheckPermissionRequest struct {
    TenantID     string `json:"tenant_id"`
    SubjectID    string `json:"subject_id"`
    ResourceType string `json:"resource_type"`
    ResourceID   string `json:"resource_id"`
    Action       string `json:"action"`
    // Context carries caller-supplied resource/env attributes ONLY
    // (resource.* / env.*). subject.* keys here are IGNORED by the PDP (D-07).
    Context map[string]string `json:"context,omitempty"`
}

// CheckPermissionResponse is the JSON body returned by the PDP.
type CheckPermissionResponse struct {
    Allowed       bool   `json:"allowed"`
    Reason        string `json:"reason"`         // non-secret tag; never an attribute value (D-19)
    MatchedPolicy string `json:"matched_policy"` // policy id or ""
}
```

### cmd/pdp/router.go (chi route + middleware)
```go
// Source: chi router pattern (mirrors cmd/auth/router.go) [CITED]
r := chi.NewRouter()
r.Use(logging.RequestID, logging.Middleware(log), recovery.Middleware)
r.Post("/v1/authz/check", pdpServer.CheckPermission) // decodes dto.CheckPermissionRequest
r.Get("/healthz", healthHandler)                     // compose healthcheck target
```

### PEP client call (HTTP POST)
```bash
# The PEP issues a single bounded-deadline POST; no code generation involved.
curl -s -X POST http://pdp:9090/v1/authz/check \
  -H 'Content-Type: application/json' \
  -d '{"tenant_id":"...","subject_id":"...","resource_type":"expense","resource_id":"...","action":"approve","context":{"resource.department":"sales","resource.amount":"500"}}'
```

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| IDL/codegen contract pipeline | Hand-written JSON DTOs + chi routers | design choice (D-04) | No codegen toolchain; the contract is plain Go structs reviewed in PRs |
| Re-wrapping internal calls in a binary RPC framework | One JSON-over-HTTP stack for edge + S2S | design choice | Same chi middleware, same observability, trivially inspectable |
| `WITH RECURSIVE` + manual depth/visited tracking | SQL-standard **`CYCLE` clause** | PostgreSQL 14+ | Cleaner cycle guard; project runs PG16 |

**Deprecated/outdated:**
- None for the transport layer — chi v5 + net/http are current and already in use.

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | sqlc CLI v1.31.1 is the current pin (matches generated models.go) | Standard Stack | Low — the pin is read from the existing generated files; install to match |
| A2 | Demo policy's attribute-to-attribute comparison is expressed via an `@attr` dynamic-RHS reference convention layered on D-10's typed rows | ABAC Engine | **Medium-High** — if the planner chooses a different encoding, the seed policy + ABAC tests change shape. MUST be locked in planning |
| A3 | An RBAC-granted permission with NO applicable ABAC policy yields ALLOW | Decision Model | Medium — alters semantics for pure-RBAC permissions; consistent with D-06 but confirm with user |
| A4 | HTTP client deadline ~500ms–1s, API path `/v1/authz/check`, JSON DTOs in `internal/authz/dto` | HTTP + JSON DTOs | Low — explicitly Claude's discretion |
| A5 | PAP routes under `/api/v1/admin/*`, `tenant_admin` gate via `claims.Roles` | PAP | Low — discretion; matches existing `/api/v1` routing |
| A6 | `value_type=number` parsed as float64 via `strconv.ParseFloat`; `approval_limit`/`amount` are numeric | ABAC Engine | Low — standard; confirm money is not cents-as-int (decide units in seed) |
| A7 | Cache-version missing key treated as version 0 (no INCR on read) | Decision Cache | Low — standard Redis INCR-on-write pattern |

**These (especially A2 and A3) need user/planner confirmation before becoming locked decisions.**

## Open Questions

1. **Attribute-to-attribute conditions vs literal RHS (A2).**
   - What we know: D-10 stores a literal `value`; the PDF demo compares two attributes.
   - What's unclear: the exact encoding for "RHS is another attribute."
   - Recommendation: adopt the `@`-prefixed dynamic-RHS convention (`value=@resource.department`); document in the plan and seed accordingly.
2. **RBAC-only permission semantics (A3).**
   - What we know: D-06 says "if RBAC allows, evaluate applicable ABAC policies … else ALLOW."
   - What's unclear: whether a permission that has NO policy at all should ALLOW (it should, per D-06) — confirm so the engine isn't accidentally default-deny *after* an RBAC grant.
   - Recommendation: ALLOW when RBAC granted and no applicable policy; assert with a test.
3. **Cache HIT auditing volume (D-19 discretion).**
   - What we know: AUDIT-01 wants every decision audited; cache hits could be high-volume.
   - Recommendation: audit on the evaluating (cache-miss) path synchronously; for cache hits, either skip the audit row (documented) or emit a lightweight one. Settle in planning; lean toward auditing the evaluating call to keep volume sane for the PoC.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| Docker daemon | testcontainers (all D-20 tests) | ✓ | running | — |
| Go toolchain | build/test | ✓ | go1.25.7 | — |
| `github.com/go-chi/chi/v5` | PDP HTTP router + PEP target | ✓ | v5.3.0 (go.mod) | already present from Phase 1 |
| `net/http` (stdlib) | HTTP server + PEP `http.Client` | ✓ | go1.25.7 | — |
| `sqlc` CLI | regenerate data layer for new queries | ✗ | — | `go install github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1` |

**Missing dependencies with no fallback:** none block — all are installable.
**Missing dependencies with fallback:** only `sqlc` must be installed before regenerating the data layer; there is no IDL/codegen contract toolchain to install (hand-written JSON DTOs). The plan should include an install/setup task (sqlc) as an early step.

## Validation Architecture

> Nyquist validation: enabled (no `.planning/config.json` `workflow.nyquist_validation:false` found; treat as enabled).

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Go standard `testing` + `stretchr/testify` (assert/require), table-driven |
| Config file | none (go test); `testsupport` provides container harness |
| Quick run command | `go test ./internal/pdp/... ./internal/authz/...` |
| Full suite command | `go test -race ./...` |
| Real infra | testcontainers-go (PG `postgres:16-alpine`, Redis `redis:7-alpine`) via `testsupport.StartPostgres/StartRedis` |

### Phase Requirements → Test Map
| Req / Criterion | Behavior | Test Type | Automated Command | File Exists? |
|-----------------|----------|-----------|-------------------|-------------|
| ABAC-02 / SC-1 | Unconfigured resource type ⇒ DENY (closed-world default-deny) | integration (PG) | `go test ./internal/pdp/... -run TestDefaultDeny` | ❌ Wave 0 |
| RBAC-01 / SC-2 | Admin creates role+perm+policy+assignment at runtime; next CheckPermission reflects within one cache cycle | integration (PG+Redis) | `go test ./internal/pdp/... -run TestRuntimeChangeReflected` | ❌ Wave 0 |
| RBAC-03 / SC-3 | Child role inherits parent permission (CTE) | integration (PG) | `go test ./internal/pdp/... -run TestRoleHierarchyInheritance` | ❌ Wave 0 |
| ABAC-01 / SC-4 | dept match AND amount<=limit ⇒ ALLOW; over-limit ⇒ DENY even when role allows | integration (PG) | `go test ./internal/pdp/... -run TestABACDepartmentAmount` | ❌ Wave 0 |
| ABAC-04 / SC-5 | tenant A cached ALLOW never resolves under tenant B prefix (cache isolation) | integration (Redis) | `go test ./internal/pdp/cache/... -run TestCacheIsolation` | ❌ Wave 0 |
| D-07 | spoofed `subject.*` ctx key does not alter decision | integration (PG) | `go test ./internal/pdp/... -run TestSubjectAttrNotTrusted` | ❌ Wave 0 |
| D-18 | PDP unavailable ⇒ PEP returns DENY (fail-closed) | unit/integration | `go test ./internal/authz/... -run TestPEPFailClosed` | ❌ Wave 0 |

### Non-trivial assertions / seams (per required test)
- **TestCacheIsolation (D-20a):** seam = `AuthzDecisionKey` builder. Write tenant A's ALLOW under `authz:{A}:...` then `GET` the key computed for tenant B (same subject/resource/action) — assert Redis MISS (key string differs by tenant prefix). Also assert PDP returns B's *own* decision, not A's. Negative assertion: a manual `GET authz:{A}:...` from B's code path is impossible because the builder injects B's tenant.
- **TestRuntimeChangeReflected (D-20b / ABAC-04):** seam = version INCR. (1) CheckPermission for user → DENY, cached. (2) PAP assigns the granting role → `INCR UserVersionKey`. (3) Immediately CheckPermission again → ALLOW (different `vu` segment ⇒ cache miss ⇒ fresh eval). Assert no sleep needed beyond the request; assert the second call did NOT read the first cached entry (e.g. by inspecting the computed key version increased).
- **TestDefaultDeny (D-20c / SC-1):** seam = engine entry. CheckPermission for a `resource_type` with zero policies and a user with zero roles ⇒ `Allowed=false`, `reason="no_role_grants_permission"`. Also a configured user but an *unknown* resource type ⇒ DENY.
- **TestRoleHierarchyInheritance (D-20d / RBAC-03):** seam = `GetEffectivePermissions` CTE. Seed `approver` with `parent_role_id → member`; grant `expense:read` to `member` only; assign `approver` to user; assert CheckPermission(expense, read) ⇒ ALLOW via inheritance. Add a cycle fixture (role A↔B) and assert the query terminates (CYCLE guard).
- **TestABACDepartmentAmount (D-20e / ABAC-01):** seam = ABAC evaluator. user.department=`sales`, approval_limit=`1000`. (a) resource.department=`sales`, amount=`500` ⇒ ALLOW. (b) amount=`5000` ⇒ DENY (role allows but ABAC over-limit). (c) resource.department=`eng` ⇒ DENY (dept mismatch). Assert `matched_policy` set and `reason` carries no attribute value.
- **TestSubjectAttrNotTrusted (D-07):** seam = attribute resolution. Set real `user_attributes.approval_limit=1000`; pass `context["subject.approval_limit"]="999999"` + amount `5000`. Assert DENY (the spoofed ctx value is ignored; server value used).
- **TestPEPFailClosed (D-18):** seam = PEP client. Point the PEP at a closed/unreachable port (or an httptest server that returns 503/sleeps past the deadline). Assert `Decision.Allowed == false` and a `pdp_unavailable` reason; assert no panic and the bounded deadline fires.

### Sampling Rate
- **Per task commit:** `go test ./internal/pdp/... ./internal/authz/...` (the changed packages; race off for speed)
- **Per wave merge:** `go test -race ./...`
- **Phase gate:** full `-race` suite green + all 7 named tests above pass before `/gsd-verify-work`.

### Wave 0 Gaps
- [ ] `internal/pdp/engine/engine_test.go` — default-deny, combiner, RBAC-only-allow (SC-1, ABAC-02)
- [ ] `internal/pdp/rbac/cte_test.go` — hierarchy inheritance + cycle termination (RBAC-03)
- [ ] `internal/pdp/abac/eval_test.go` — operator/value_type coercion + dept/amount + subject-attr trust boundary (ABAC-01, D-07)
- [ ] `internal/pdp/cache/cache_test.go` — cache isolation + versioned invalidation (ABAC-04)
- [ ] `internal/authz/pep_test.go` — fail-closed on PDP unavailable (D-18)
- [ ] PAP handler test on auth service — `tenant_admin` gate + version bump (RBAC-01)
- [ ] No new framework install needed (testify + testcontainers already in go.mod); `sqlc` CLI install IS a prerequisite task for the data-layer codegen (no IDL/contract toolchain).

## Security Domain

> `security_enforcement` not disabled in config — included.

### Applicable ASVS Categories
| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V1 Architecture / Trust Boundaries | yes | D-07 subject-attr server-resolution; D-03 internal-network trust (documented gap, Phase-3 S2S) |
| V2 Authentication | partial | PEP reuses `jwt.Verify` (EdDSA allowlist); PDP itself does not authenticate callers in Phase 2 (D-03) |
| V4 Access Control | **yes (core)** | Closed-world default-deny (D-06), deny-overrides, RBAC gate + ABAC; tenant RLS; cache tenant-isolation |
| V5 Input Validation | yes | Operator/value_type CHECK constraints (D-12); coercion errors fail-closed; ignore `subject.*` from caller |
| V7 Error Handling / Logging | yes | `audit.Writer` per-decision (D-19); no attribute values / secrets in `reason`; recovery middleware hides stack (500) |
| V8 Data Protection | yes | RLS FORCE on all 00005 tables; no secret fields in audit (structural) |

### Known Threat Patterns for this stack
| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Default-allow on unconfigured resource | Elevation of Privilege | Closed-world DENY first invariant (D-06); test SC-1 |
| Cross-tenant cache poisoning | Information Disclosure / Spoofing | `tenant_id`-prefixed key via single builder (D-13); test SC-5 |
| Subject-attribute spoofing by caller | Spoofing / EoP | Server-side `user_attributes` only; ignore caller `subject.*` (D-07); test |
| Stale ALLOW after role revoke | Elevation of Privilege | Versioned-key INCR invalidation (D-14); test SC-2 |
| Fail-open on PDP outage | EoP | PEP fail-closed, bounded deadline (D-18); test |
| Role-hierarchy cycle ⇒ DoS (infinite CTE) | Denial of Service | `CYCLE` clause / depth cap (D-09) |
| RLS bypass via unset GUC | Information Disclosure | `NULLIF` GUC policy form; reads via `RunInTenantTx` only |
| Audit log leaking attribute values | Information Disclosure | `reason`/`matched_policy` carry tags/ids only (D-19); `AuditEvent` has no secret field |

## Sources

### Primary (HIGH confidence)
- Phase-1 source read directly: `internal/platform/db/tx.go`, `internal/platform/redis/{client,keys,blocklist}.go`, `internal/platform/audit/{writer,event}.go`, `internal/platform/jwt/{verify,claims}.go`, `internal/platform/config/config.go`, `internal/auth/service/tenant.go`, `internal/auth/repo/{queries,auth_queries}.sql`, `internal/auth/db/models.go`, `internal/auth/handler/errors.go`, `cmd/auth/router.go`, `cmd/seed/main.go`, `migrations/00001_init.sql`, `migrations/00003_rbac.sql`, `migrations/migrations.go`, `sqlc.yaml`, `internal/testsupport/containers.go`, `go.mod`.
- Go module proxy (live, 2026-06-27): chi v5.3.0 (already in go.mod), sqlc v1.31.1.
- `.planning/research/{SUMMARY,ARCHITECTURE,PITFALLS,STACK}.md` and `02-CONTEXT.md` (locked decisions).

### Secondary (MEDIUM confidence)
- `net/http` + `github.com/go-chi/chi/v5` server/client patterns — standard library + the Phase-1 `cmd/auth/router.go` already in the repo.
- PostgreSQL `WITH RECURSIVE … CYCLE` clause (SQL-standard, PG14+; project runs PG16) — standard knowledge cross-checked against PG docs.

### Tertiary (LOW confidence)
- [chi releases / version](https://github.com/go-chi/chi/releases) — chi v5.3.0 via WebSearch.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH — module versions live-verified; Phase-1 reuse read from source.
- Architecture: HIGH — composed from existing, proven Phase-1 contracts + locked decisions.
- Pitfalls: HIGH — drawn from the project's own PITFALLS.md and Phase-1 hardening, mapped to concrete tests.
- ABAC encoding (A2/A3): MEDIUM — typed-row schema is fixed (D-10) but the attribute-to-attribute comparison needs the `@`-reference decision locked in planning.

**Research date:** 2026-06-27
**Valid until:** 2026-07-27 (stack stable; re-verify chi/sqlc pins if planning slips)
