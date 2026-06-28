# Phase 2: PDP + PEP Library - Context

**Gathered:** 2026-06-27
**Status:** Ready for planning

<domain>
## Phase Boundary

Phase 2 builds the central authorization brain: a standalone Policy Decision Point (PDP) that answers "can this subject perform this action on this resource in this tenant?" with a fast, correct, **default-deny** decision combining coarse RBAC (roles → permissions, with hierarchy) and fine-grained ABAC (attribute policy rules). Decisions are cached in Redis under a tenant-scoped, versioned composite key so cross-tenant cache poisoning is structurally impossible and a role/policy change is reflected within one cache cycle. A shared PEP library is the thin client every downstream service uses to consult the PDP.

**In scope:** `cmd/pdp` HTTP service exposing `POST /v1/authz/check`; RBAC evaluation incl. `parent_role_id` hierarchy; ABAC policy engine (typed condition rows, default-deny, deny-overrides); `policies`/`policy_conditions`/`user_attributes` schema; Redis decision cache + versioned-key invalidation; shared `internal/authz` PEP library (HTTP client + cache contract + JWT validation reuse); the PAP (runtime role/permission/policy CRUD) as REST on the auth service; per-decision audit; the cache-isolation + role-change + default-deny guarantee tests; demo seed policies.

**Out of scope (later phases):** S2S service-JWT auth on the PDP HTTP surface + on-behalf-of user-context propagation (Phase 3); API gateway edge PEP (Phase 3); User Management + Expense domain services that actually CALL the PDP end-to-end (Phase 4); async audit pipeline (Phase 4); in-process PEP LRU + pub/sub invalidation (deferred).

Phase requirements (REQUIREMENTS.md / ROADMAP.md): RBAC-01, RBAC-02, RBAC-03, ABAC-01, ABAC-02, ABAC-03, ABAC-04.

**Depends on:** Phase 1 (RunInTenantTx, RBAC schema, redis client + key-builders, audit.Writer, jwt.Verify, sqlc/goose/testsupport).
</domain>

<decisions>
## Implementation Decisions

### PDP Architecture & Transport
- **D-01:** Separate `cmd/pdp` HTTP service — the central, read-only decision point that owns policy/RBAC reads + the Redis decision cache. Authz logic lives in exactly one place.
- **D-02:** Decision cache lives **PDP-side** in Redis; the PEP just calls `POST /v1/authz/check` over HTTP and stays thin. (An in-process PEP LRU is a Phase-3 latency option, not now.)
- **D-03:** Phase 2 PDP HTTP trusts the internal network; `tenant_id` + `subject_id` are passed explicitly in the request. The audience-bound **service-JWT middleware + on-behalf-of propagation are deferred to Phase 3** (S2S-01/02) — documented known gap.
- **D-04:** Service contract = **hand-written JSON DTOs** (`internal/authz/dto`) + **chi routers** (`POST /v1/authz/check`); no IDL/codegen toolchain (consistent with the Phase-1 chi/net-http edge). The DTOs are plain Go structs with JSON tags shared by `cmd/pdp` and `internal/authz`.

### CheckPermission Contract & Decision Model
- **D-05:** `CheckPermission(tenant_id, subject_id, resource_type, resource_id, action, context map)` → `Decision{allowed, reason, matched_policy}`. Structured reasoning, not a bare bool.
- **D-06:** Combining algorithm = **RBAC-gate → ABAC, deny-overrides, default-deny (closed-world)**: if no role (incl. inherited) grants the permission → DENY; if RBAC allows, evaluate applicable ABAC policies — any matching DENY overrides → DENY; else ALLOW. (ABAC-02)
- **D-07:** Resource/env attributes are supplied by the **caller** in the request `context` map (the calling service owns the resource, e.g. `expense.amount`/`expense.department`). **SUBJECT attributes are resolved server-side by the PDP from the DB and NEVER trusted from the caller** — prevents a service from spoofing `user.approval_limit`. Security-critical.

### RBAC Model
- **D-08:** Permissions named structured **`resource_type:action`** (e.g. `expense:approve`, `user:create`); `CheckPermission(resource_type, action)` maps to the `resource_type:action` permission. Wildcards supported (`expense:*`, `*:*`) for admin roles.
- **D-09:** Role hierarchy (`parent_role_id`) resolved at decision time via a **recursive CTE with a cycle guard** (CYCLE clause / depth cap), run under the tenant RLS context. (RBAC-03)

### ABAC Policy Schema & Engine
- **D-10:** ABAC rules stored as **typed condition rows**: `policies(id, tenant_id, resource_type, action, effect allow|deny, priority)` + `policy_conditions(policy_id, attribute_key, operator, value, value_type)`. Conditions within a policy are AND'd; OR = multiple policies. ENABLE+FORCE RLS + `tenant_isolation` policy (NULLIF GUC form from Phase 1) + GRANT to `app_user`.
- **D-11:** Subject attributes stored in a tenant-scoped **`user_attributes`** table (`user_id, tenant_id, key, value, value_type`) under FORCE RLS. Seed sets `department` + `approval_limit`.
- **D-12:** Operator set = **fixed typed enum**: `eq, neq, lt, lte, gt, gte, in, contains`; each condition's `value_type` (string|number|bool) drives comparison/coercion. No CEL / expression language.

### Decision Cache & Invalidation
- **D-13:** Composite cache key built by a single builder function: `authz:{tenant_id}:vt{tenantVer}:vu{userVer}:{subject_id}:{resource_type}:{resource_id}:{action}` — the research-pinned tenant-scoped key, extended with version segments. tenant_id prefix makes cross-tenant collision structurally impossible.
- **D-14:** Invalidation via **versioned keys**: a composite **tenant version** (bumped on policy/role-definition change) + **per-user version** (bumped on that user's role-assignment change). INCR'ing a version logically invalidates all old keys instantly (lazy TTL cleanup). SCAN-free, no pub/sub. Short ~30s TTL backstop.
- **D-15:** Cache **both ALLOW and DENY** (negative caching), ~30s TTL; both carry `reason`/`matched_policy`.
- **D-16:** Version counters live in **shared Redis**; the auth service (PAP) **INCRs** the tenant/user version key directly on mutation, the PDP **reads** it into the key. No invalidate RPC, no coupling — both already hold Redis clients.

### PAP — Runtime Administration (RBAC-01)
- **D-17:** Role/permission/policy/assignment CRUD = **REST endpoints on the auth/IAM service** (reuses its DB access, tenant context, handlers, D-19 error envelope), gated by the caller's **`tenant_admin`** role. Every mutation bumps the appropriate Redis version (D-16). The PDP stays a pure read-only decision service.

### Resilience
- **D-18:** PEP is **fail-closed**: a PDP error or timeout → **DENY**; bounded HTTP deadline (~500ms–1s). A broken/unreachable PDP must never silently grant access. Asserted by a test.

### Audit & Tests
- **D-19:** The PDP writes an **append-only audit row per decision** (tenant_id, actor/subject_id, resource_type, resource_id, action, verdict, matched_policy, reason) reusing `internal/platform/audit.Writer` (AUDIT-01). No secret/attribute-value leakage beyond what the decision needs.
- **D-20:** Required tests (testcontainers, real PG+Redis): (a) **cache isolation** — tenant A's cached ALLOW never resolves under tenant B's key prefix; (b) **role/policy change reflected within one cache cycle** (ABAC-04); (c) **default-deny** for an unconfigured resource type; (d) **role-hierarchy inheritance** (RBAC-03); (e) **ABAC department+amount** allow above-limit→DENY / within-limit→ALLOW; (f) **fail-closed** on PDP unavailable.
- **D-21:** Demo seed extended (`cmd/seed`): permissions (`expense:approve`, …), roles (`tenant_admin`, `approver`, `member`) with a hierarchy edge, `user_attributes` (department, approval_limit), and the `expense:approve` policy with conditions `subject.department == resource.department AND resource.amount <= subject.approval_limit`. Gives Phase 4's cross-service demo + the cache/role tests real data.

### Claude's Discretion
- Exact HTTP client deadline value; API path/versioning specifics beyond `/v1/authz/check`.
- Whether a cache HIT also writes an audit row vs only the evaluating call (AUDIT-01 wants every decision — settle the volume/semantics during planning; sync vs deferred).
- `priority`/ordering semantics when multiple policies match; exact recursive-CTE depth cap; wildcard match precedence.
- Internal package layout of `cmd/pdp` and `internal/authz` (PEP) beyond the contracts above.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Project Scope
- `.planning/PROJECT.md` — constraints, core value
- `.planning/REQUIREMENTS.md` — Phase 2 reqs: RBAC-01/02/03, ABAC-01/02/03/04
- `.planning/ROADMAP.md` (Phase 2 section) — goal + the 5 success criteria

### Research
- `.planning/research/SUMMARY.md` — PDP design, composite cache key, default-allow pitfall, Phase-2 flags (ABAC schema, pub/sub timing, hierarchy query)
- `.planning/research/ARCHITECTURE.md` — PDP + PEP layered design, decision cache, build order
- `.planning/research/PITFALLS.md` — default-allow PDP (pitfall 5), Redis cache key tenant_id omission (pitfall 4)
- `.planning/research/STACK.md` — chi, go-redis versions

### Phase 1 (dependency — reuse, do not rebuild)
- `.planning/phases/01-foundation-auth-iam/01-CONTEXT.md` — locked Phase-1 decisions (RLS NULLIF GUC convention, /api/v1 routing, D-19 envelope, audit shape, seed tenants acme/globex)
- `.planning/phases/01-foundation-auth-iam/01-0{1..5}-SUMMARY.md` — built contracts: `db.RunInTenantTx`, `jwt.Verify`, `audit.Writer`, `redis` client + key-builders, RBAC schema tables, `testsupport.StartPostgres/StartRedis`

### Conventions
- `.claude/CLAUDE.md` — REST/JSON over HTTP + chi, sqlc, go-redis, S2S (signed service JWTs), what-NOT-to-use

</canonical_refs>

<code_context>
## Existing Code Insights (Phase 1 — reuse)

### Reusable Assets
- `internal/platform/db.RunInTenantTx` — all PDP policy/role/user_attribute reads run through it (tenant RLS context; the recursive CTE runs inside it).
- `internal/platform/redis` (`MustConnect` + key-builder pattern) — decision cache + version counters; add an `authz` decision-key builder and version-key builders alongside the existing `BruteForceKey`/`RevokedJTIKey`.
- `internal/platform/audit.Writer` — per-decision audit rows (D-19), synchronous, append-only.
- `internal/platform/jwt.Verify` — the PEP library validates the user token locally before/around calling the PDP.
- RBAC schema already migrated in `migrations/00003_rbac.sql` (`roles` w/ `parent_role_id`, `permissions`, `role_permissions`, `user_roles`).
- sqlc pipeline (`sqlc.yaml`, `internal/auth/db`), goose migrations at boot, `testsupport` containers.

### Established Patterns (extend)
- New migrations `00005+` (sequential, D-31) for `policies`, `policy_conditions`, `user_attributes` — mirror the FORCE-RLS + NULLIF-GUC + GRANT-to-app_user pattern.
- Single-builder Redis keys (no inline keys) — the composite authz key + version keys follow this.

### Integration Points
- `POST /v1/authz/check` (HTTP/JSON) is the contract the Phase-3 gateway and Phase-4 domain services consume.
- The `internal/authz` PEP library is imported by those consumers.
- Shared Redis version counters are the coordination point between the auth service (PAP, writer) and the PDP (reader).

</code_context>

<specifics>
## Specific Ideas

- Demo policy is the PDF's expense rule: `expense:approve` allowed iff `subject.department == resource.department AND resource.amount <= subject.approval_limit`. Seed two tenants' worth so the cache-isolation + Phase-4 cross-service tests have data.
- Roles `tenant_admin` > `approver` > `member` give a hierarchy edge to prove RBAC-03 inheritance.
- The mandated cache-isolation guarantee test is a first-class deliverable (parallels Phase 1's three guarantee tests).
</specifics>

<deferred>
## Deferred Ideas

- **S2S service-JWT auth on the PDP HTTP surface + on-behalf-of propagation** — Phase 3 (S2S-01/02). Phase 2 trusts the internal network (D-03).
- **API gateway edge PEP** — Phase 3.
- **Domain services calling the PDP end-to-end (User Mgmt, Expense)** — Phase 4.
- **In-process PEP LRU cache** — Phase 3 latency optimization if needed.
- **Redis pub/sub invalidation** — deferred past v1 (versioned keys suffice, D-14).
- **CEL / expression-language policies** — fixed operator enum is enough (D-12).
- **Async audit pipeline** — Phase 4 (Phase 2 audits synchronously like Phase 1).
- **Org hierarchy depth (tenant → department → user)** — confirm design-doc vs implementation later.

</deferred>

---

*Phase: 02-pdp-pep-library*
*Context gathered: 2026-06-27*
