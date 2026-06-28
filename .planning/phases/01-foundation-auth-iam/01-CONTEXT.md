# Phase 1: Foundation + Auth/IAM - Context

**Gathered:** 2026-06-26
**Status:** Ready for planning

<domain>
## Phase Boundary

Phase 1 builds the substrate every later phase depends on: the PostgreSQL schema (with three-layer tenant isolation primitives), Redis, tenant + user CRUD, EdDSA JWT issuance, a JWKS endpoint, refresh + revoke, and the append-only audit schema. The three most critical security invariants — RLS role model (`SET LOCAL` + `FORCE ROW LEVEL SECURITY` + non-owner `app_user`), JWT algorithm allowlist (`WithValidMethods([]string{"EdDSA"})`), and append-only audit with no secret leakage — are encoded from the first commit, never retrofitted.

**In scope:** tenant CRUD + tenant-scoped user registration/login → access (EdDSA, 15 min) + refresh (7 day, rotated) tokens; JWKS endpoint; refresh rotation + revocation (Redis jti blocklist); append-only audit schema + synchronous auth-event writes; full RBAC *schema* (enforcement deferred to Phase 2); docker-compose (Postgres + Redis + auth service); the three foundational guarantee tests.

**Out of scope (later phases):** PDP / ABAC evaluation engine + decision cache (Phase 2); API gateway + S2S service JWTs + tenant-context propagation (Phase 3); User Management + Expense domain services + async audit pipeline + full integration/design doc (Phase 4). Authorization *enforcement* is Phase 2 — Phase 1 only issues `roles[]` in the token and defines the RBAC tables.

Phase requirements (from REQUIREMENTS.md / ROADMAP.md): TEN-01, TEN-02, TEN-03, TEN-04, AUTH-01, AUTH-02, AUTH-03, AUTH-04, AUTH-05, AUDIT-01, AUDIT-02.

</domain>

<decisions>
## Implementation Decisions

### Repository & Build Structure
- **D-01:** Single Go module monorepo — one root `go.mod`. No `go.work` multi-module split for the PoC (simplest builds, one dependency set, fast docker build).
- **D-02:** Standard idiomatic Go layout: `cmd/<svc>/main.go` (entrypoints), `internal/<svc>/` (per-service code), `internal/platform/` (shared: db, jwt, audit, config, logging), `internal/<svc>/dto/` (hand-written JSON DTOs), `migrations/`.
- **D-03:** Service contracts are **hand-written JSON DTOs + chi routers** — no IDL/codegen toolchain; the DTOs are plain Go structs with JSON tags, reviewed in PRs. Matches CLAUDE.md REST/JSON-over-HTTP guidance.

### Authentication — Credentials
- **D-04:** Password hashing = **argon2id** (`golang.org/x/crypto/argon2`); tunable params documented. OWASP-preferred memory-hard KDF.
- **D-05:** Email uniqueness = **per-tenant**: `UNIQUE(tenant_id, email)`. The same email can exist in different tenants as distinct users; login is tenant-scoped (takes tenant context). Correct multi-tenant SaaS identity model.
- **D-06:** Brute-force posture = per-`(tenant, email)` failed-attempt counter in **Redis** + temporary lockout after N failures. Failed attempts are written to the audit log.

### Authentication — Tokens
- **D-07:** Access token TTL = **15 min**; refresh token TTL = **7 days** (rotated).
- **D-08:** Refresh rotation = **rotate-on-use** (one-time): each refresh issues a new refresh token and invalidates the old `jti`. Replay of a consumed refresh token is treated as a theft signal → **revoke the whole token family** + audit.
- **D-09:** Refresh tokens stored **hashed in Postgres** (`refresh_tokens` table, tenant-scoped, tracks rotation family); **Redis holds the revoked-jti blocklist** for fast rejection. Durable revocation record survives a Redis flush.

### Bootstrap & Signing Keys
- **D-10:** First tenant + admin seeded via an **idempotent seed script** (`make seed` / `cmd/seed`): 2 tenants + one admin each + base roles. Re-runnable; separate from schema migrations.
- **D-11:** Ed25519 signing keys = **committed dev keypair** (clearly marked dev-only), **overridable via env / secret mount**. Deterministic across restarts + tests (the `alg=none` test needs a stable key). KMS/Vault documented as the production path.
- **D-12:** Keys carry a **stable `kid`**; tokens include `kid` in the header; `/.well-known/jwks.json` returns a **key set (array)** so rotation is possible without breaking in-flight validation.

### Tenant Isolation & Data Layer
- **D-13:** RLS convention (canonical, propagates everywhere): GUC `current_setting('app.tenant_id')`; **every repository method runs inside a transaction that issues `SET LOCAL app.tenant_id`**; `migrations_user` owns tables, `app_user` is a **non-owner** role; `ALTER TABLE ... FORCE ROW LEVEL SECURITY` on every tenant-scoped table. (Directly avoids the SET-vs-SET-LOCAL pool-bleed and table-owner-bypass pitfalls.)
- **D-14:** Migrations run via **goose at service boot** from an embedded `embed.FS`, executed as `migrations_user` (owner). Single-command startup, no separate migrate step.
- **D-15:** All primary keys + `tenant_id` / `user_id` = **UUIDv7** (opaque + non-enumerable to kill IDOR-by-enumeration, time-ordered for index locality).

### Audit
- **D-16:** Phase 1 audit write path = **synchronous direct INSERT** in the request path (ordered, guaranteed-persisted, easy to test). Async buffered-channel batching is documented as the Phase 4 / scale upgrade.
- **D-17:** Audit event columns: `id, tenant_id, actor_id, action, resource_type, resource_id, verdict, reason, request_id, ip, created_at`. Append-only (no UPDATE/DELETE for `app_user`); **never stores raw tokens or secrets**; `request_id` correlates login → token → decision.

### Config, Errors & Service Contract
- **D-18:** Config via a **shared viper loader** in `internal/platform/config`: `AutomaticEnv` + `APP_` prefix; `.env` for docker-compose; required secrets (DB DSN, `REDIS_URL`, signing-key path) **validated at boot — fail-fast** (service refuses to start if missing).
- **D-19:** Auth REST error envelope = `{ "error": <code>, "message": <str>, "request_id": <str> }`; **401 = unauthenticated vs 403 = authorized-but-denied**; login always returns a generic "invalid credentials" message (no user/tenant enumeration).
- **D-20:** Access token `iss` = auth service id; `aud` = fixed `"platform-api"` (validated downstream in Phase 3). Each service exposes `/healthz` + `/readyz`; docker-compose healthchecks + DB/Redis connect-retry on boot.

### Authorization Data Model (schema only in Phase 1)
- **D-21:** Define the **full RBAC schema now**: `roles`, `permissions`, `role_permissions`, `user_roles`, and `parent_role_id` hierarchy. `roles[]` in the JWT is populated from real data. The evaluation/enforcement engine remains Phase 2 — defining the schema early avoids reshaping tables later.

### Testing & Observability
- **D-22:** Integration tests run against **real Postgres + Redis via testcontainers-go** (no DB/cache mocks). The three guarantee tests — `alg=none` rejection, RLS cross-tenant denial (IDOR), append-only audit — run against real RLS + crypto. `make test`.
- **D-23:** Logging = **zerolog** with structured fields (`tenant_id`, `actor_id`, `request_id`); a request-id middleware generates + propagates the id; **OTel span context is wired from the start** so audit logs/traces carry trace IDs (exporter backend optional/no-op for PoC).

### Service Surface
- **D-24:** Phase 1 Auth/IAM exposes only its **edge REST surface** (chi). No internal service endpoints yet — the internal HTTP surface (PDP `POST /v1/authz/check`, S2S) arrives in Phase 2/3. Smallest correct surface now.

### Entity Lifecycle & Policy
- **D-25:** **Soft delete** (`deleted_at`) + status enums — user: `active | suspended | invited`; tenant: `active | suspended`. A suspended/deleted tenant or user is denied **both login and token refresh** (status re-checked at refresh time). Preserves audit history.
- **D-26:** Password policy = **≥12 chars + basic complexity** enforced via `go-playground/validator` at the boundary (NIST-aligned rationale documented).
- **D-27:** JWKS caching = **jwx auto-refreshing cache** (~15 min) on validators + `Cache-Control: max-age` on the `/.well-known/jwks.json` response. Bounded rotation-propagation, no per-request fetch.
- **D-28:** Docker = **single multi-stage build → distroless/scratch image** containing all service binaries; docker-compose runs the same image with different entrypoints. Small, secure, simple for the PoC.

### Conventions & Developer UX
- **D-29:** REST versioning = **`/api/v1`** prefix: `/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/v1/auth/revoke`. JWKS stays at `/.well-known/jwks.json`; health at `/healthz`, `/readyz`. Defines the public contract the gateway proxies in Phase 3.
- **D-30:** Connection pools = pgxpool **sane defaults** (max ~10 / min ~2 + health-check period) + go-redis defaults, all **env-tunable**; boot does a connect + ping with retry/backoff (pairs with compose healthchecks).
- **D-31:** Migration files = **sequential goose numbering** (`00001_init.sql`, …) for readable ordering. Seed data = tenants **`acme`** + **`globex`**, one admin each, base roles **`tenant_admin`** + **`member`**. Deterministic + demo-ready (matches the IDOR-test two-tenant setup).
- **D-32:** Developer entrypoints = a **Makefile** (`up`, `seed`, `test`, `migrate`, `proto`) + a committed **`.env.example`** listing every `APP_` var with safe dev defaults. Serves OPS-01 (single command) + OPS-03 (README).

### Claude's Discretion
- Exact argon2id parameters (memory/time/parallelism) — pick OWASP-reasonable defaults and document them.
- Exact pool sizing numbers, OTel exporter choice (no-op/stdout for PoC), default log level.
- Specific `go-playground/validator` tags, REST handler internals, proto message field design beyond what Phase 1 consumes.
- `.env.example` exact variable naming (follow `APP_` + viper key-replacer convention from CLAUDE.md).
- Health-check / readiness implementation details.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Assignment & Project Scope
- `Take-Home_Assignment.pdf` (repo root) — original assignment / source requirements
- `.planning/PROJECT.md` — project constraints, core value, Key Decisions table
- `.planning/REQUIREMENTS.md` — Phase 1 reqs: TEN-01..04, AUTH-01..05, AUDIT-01..02 (+ full traceability)
- `.planning/ROADMAP.md` (Phase 1 section) — phase goal + the 5 success criteria

### Stack, Architecture & Pitfalls (project research)
- `.planning/research/SUMMARY.md` — stack synthesis + top-5 security pitfalls + build-order
- `.planning/research/ARCHITECTURE.md` — layered (Layer 0→5) component design + build order
- `.planning/research/STACK.md` — pinned library versions + compatibility constraints (e.g. jwx v2 not v4)
- `.planning/research/PITFALLS.md` — SET vs SET LOCAL, table-owner RLS bypass, JWT alg confusion, audit token leakage, default-allow PDP
- `.planning/research/FEATURES.md` — expected feature set (must-have / differentiator / defer)

### Conventions
- `.claude/CLAUDE.md` — tech-stack table, data-access pattern (sqlc tenant scoping + RLS), token-signing (EdDSA + JWKS), S2S approach, what-NOT-to-use

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- None — greenfield. Phase 1 establishes the patterns every later phase reuses.

### Established Patterns (to set, per research + decisions above)
- sqlc-generated `Queries` with `tenantID` in every method signature (compile-time tenant scoping); pgxpool as the `DBTX`.
- Transaction-wrapped repository methods that `SET LOCAL app.tenant_id` (D-13) — the single convention the whole data layer follows.
- Composite, builder-function-enforced keys for any Redis usage (sets the habit before Phase 2's authz cache).

### Integration Points
- JWKS endpoint (`/.well-known/jwks.json`) is the contract Phase 2/3 validators consume.
- `roles[]` + `tenant_id` JWT claim shape (D-20, AUTH-05) is the contract the gateway (Phase 3) reads.
- `app.tenant_id` GUC + `app_user`/`migrations_user` role split is the data-layer contract every domain service (Phase 4) inherits.

</code_context>

<specifics>
## Specific Ideas

- Committed dev Ed25519 keypair must be unmistakably labelled dev-only (path/README note); prod uses env/secret-mount + KMS.
- Seed tenants named `acme` and `globex`; base roles `tenant_admin` and `member`; two tenants exist specifically so the cross-tenant IDOR test has A and B.
- Three guarantee tests are first-class deliverables of this phase, not afterthoughts: `alg=none` rejection, RLS cross-tenant denial, append-only audit.

</specifics>

<deferred>
## Deferred Ideas

- **Async audit pipeline** (buffered channel → batch writer) — Phase 4 / scale upgrade. Phase 1 writes synchronously (D-16).
- **Internal service HTTP surface on Auth/IAM** — considered; deferred to Phase 2/3 when PDP + S2S need it (D-24).
- **Bootstrap REST endpoint** for first tenant/admin — considered; chose idempotent seed script instead (D-10).
- **Image-per-service** Docker layout — considered; chose single multi-stage image (D-28).
- **RFC 7807 problem+json** error format — considered; chose lighter custom envelope (D-19).
- **OTel exporter / tracing backend** — span context wired now, but choosing/standing up a backend is out of scope (D-23).
- **MFA, OIDC/SAML federation, SCIM** — v2 (out of scope per REQUIREMENTS.md).

</deferred>

---

*Phase: 01-foundation-auth-iam*
*Context gathered: 2026-06-26*
