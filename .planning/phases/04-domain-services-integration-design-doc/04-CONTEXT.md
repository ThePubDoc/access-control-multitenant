# Phase 4: Domain Services + Integration + Design Doc - Context

**Gathered:** 2026-06-27
**Status:** Ready for planning

<domain>
## Phase Boundary

The finale: two domain HTTP services (User Management + Expense) that consume the full chain built in Phases 1-3 — gateway → audience-bound service JWT → receiving middleware → PEP → PDP → RLS — proving cross-service authorization end-to-end. Plus the full `docker-compose up` topology with auto-seed, the three mandated guarantee tests through the real stack, a README with runnable demo flows, and the complete design document with diagrams.

**In scope:** `cmd/user` + `cmd/expense` HTTP services; their JSON DTOs + chi routers + the `expenses` migration; per-request PEP→PDP fine-grained authz; expense ABAC approve (resource attrs from the persisted row); user CRUD + role assignment with a privilege-escalation guard; gateway routes wired to the new services (retiring the echo stub); per-service audit (AUDIT-01/02); the one-shot compose seed; the in-process full-stack e2e harness + the 3 guarantee tests; README (OPS-03); `docs/DESIGN.md` + Mermaid diagrams (DOC-01/02/03).

**Out of scope / deferred:** the remaining 5 platform services, admin UI, multi-region (v2); a running tenant→department→user org-hierarchy table (design-doc treatment only — `department` already exists as a user_attribute); mTLS/SPIFFE, external OPA/Cedar, Zanzibar (design-doc tradeoff sections only).

Phase requirements (REQUIREMENTS.md / ROADMAP.md): DOM-02, DOM-03, AUDIT-01, AUDIT-02, OPS-01, OPS-02, OPS-03, DOC-01, DOC-02, DOC-03.

**Depends on:** Phases 1-3 (RunInTenantTx, audit.Writer, jwt, PEP/PDP, gateway, receiving service-auth middleware, seeded policy/roles/attrs, JSON DTO + chi pattern).
</domain>

<decisions>
## Implementation Decisions

### Domain Service Shape & Data Model
- **D-01:** Two separate HTTP services — **`cmd/user`** + **`cmd/expense`** (own JSON DTOs + chi routers, own receiving service-auth middleware + PEP client + audit.Writer), both fronted by the gateway. Best demonstrates the cross-service + S2S story.
- **D-02:** Expense data model (migration `00006`): `expenses(id UUIDv7, tenant_id, department text, amount numeric, status pending|approved|rejected, created_by uuid, created_at)` under `ENABLE`+`FORCE ROW LEVEL SECURITY` + NULLIF GUC `tenant_isolation` policy + GRANT to `app_user`. Create→pending; Approve→approved (ABAC-gated). `amount` numeric in whole units (matches seed `approval_limit=1000`).
- **D-03:** Ownership split: **User-Mgmt owns user lifecycle** (list/get/create/deactivate) **+ user→role assignment** (with the escalation guard). The **auth service keeps login/refresh/JWKS + the Phase-2 PAP** for role/permission/**policy definitions**. The gateway routes user requests to `cmd/user`; no duplicate role-assignment path.

### Authz Enforcement in Services
- **D-04:** Expense Approve resolves ABAC resource attributes **from the persisted expense row, server-side**: load the row under RLS, then `PEP.CheckPermission(subject, "expense", id, "approve", context={resource.department, resource.amount} from the ROW)`. Subject attrs resolved by the PDP (D-07). The client NEVER supplies resource attrs — can't understate the amount to bypass the limit.
- **D-05:** Every user request (create/list/read/deactivate/assign_role) calls **`PEP.CheckPermission(subject, "user", id, <action>)`** — fail-closed (deny → `403 Forbidden`). The gateway's coarse RBAC is a fast pre-filter; the **service is the authoritative fine-grained check** (defense-in-depth; proves DOM-02 + cross-service PDP consumption).
- **D-06:** Privilege-escalation guard on AssignRole: the caller may only grant a role they **hold or that is below theirs in the hierarchy**, and **cannot modify their own roles**. Blocks self-escalation + confused-deputy; denials audited with reason.

### End-to-End Guarantee Tests (OPS-02)
- **D-07:** Strategy = **in-process full-stack + testcontainers**: a Go test boots gateway (httptest) + auth + pdp + user + expense as in-process servers over REAL Postgres+Redis (testcontainers), driving real HTTP through the gateway and real internal HTTP+PEP→PDP+RLS underneath. Deterministic, runs in `go test`. A compose smoke covers the live-stack manual demo (OPS-01).
- **D-08:** A dedicated **`test/e2e`** (or `internal/e2e`) package owns the full-stack harness + the 3 guarantee tests, reusing `testsupport.StartPostgres/StartRedis` + the gatewaytest helpers.
- **D-09:** The 3 guarantee tests (SC-2): (a) **cross-tenant IDOR** denial across **both** user-mgmt AND expense endpoints (gateway path-guard + RLS + a direct mis-tenant'd internal HTTP attempt); (b) **`alg=none`** rejected **end-to-end through the gateway** → 401 before any service; (c) **cache isolation** — a role change in tenant A (via PAP) does NOT produce a stale ALLOW for a different user in tenant B (versioned key). Each non-trivial (positive control alongside the negative).

### Ops, Docs & Diagrams
- **D-10:** docker-compose full topology (gateway, auth, pdp, user, expense, postgres, redis) + a **one-shot `seed` service** (same image, runs `cmd/seed` once, `depends_on` postgres healthy, exits 0) so `docker compose up` populates the demo data with **no manual steps** (OPS-01). Healthchecks gate startup order.
- **D-11:** Design doc = single **`docs/DESIGN.md`** covering all required sections (HLD, authn/authz flows, isolation strategy, RBAC+ABAC model, S2S security, data models, scalability/reliability, security/compliance, operations) + the **3 mandated tradeoffs** (in-house RBAC+ABAC vs OPA/Cedar; shared-DB+RLS vs schema-per-tenant; service JWTs vs mTLS/SPIFFE) (DOC-01/03). **README** (OPS-03) = quickstart + runnable demo flows + the 3 guarantees.
- **D-12:** Diagrams = **Mermaid embedded in Markdown** (DOC-02): architecture diagram + login sequence + cross-service authorized-call sequence — render natively on GitHub, version-controlled, no external tooling, consistent with the code.
- **D-13:** Org hierarchy (tenant→department→user) = **design-doc treatment only**: `department` already exists as a user_attribute driving the ABAC demo; the full hierarchy table is documented in DESIGN.md as a v1.x extension (schema sketch + why deferred).

### Integration Wiring
- **D-14:** Gateway registers **real tenant-addressable routes** — `/api/v1/tenants/{tid}/users[...]` → `cmd/user`, `/api/v1/tenants/{tid}/expenses[...]` → `cmd/expense` (edge REST → internal HTTP); the tenant-guard compares `{tid}` to the JWT `tenant_id` (enables IDOR-via-any-endpoint); the route→role map is extended (admin user ops → `tenant_admin`). The Phase-3 echo demo route is removed/repurposed.
- **D-15:** Each domain service writes **append-only audit rows for the action it took** (e.g. `expense.approve` ALLOW/DENY + matched_policy, `user.create`) via `audit.Writer`; the gateway `request_id` propagates through the service JWT + `X-Request-Id` header so edge request → PDP decision → service action share one `request_id` (AUDIT-01/02). The PDP still audits its CheckPermission decision (D-19) — complementary, not duplicate.
- **D-16:** Gateway maps downstream service HTTP statuses → edge HTTP: `403`→403, `401`→401, `404`→404, `400`→400, `409`→409, `500`/unknown→500 — wrapped in the D-19 `{error,message,request_id}` envelope (no internal detail leak; the downstream message is logged server-side only). Required for the SC-3 over-limit→403 outcome.

### Claude's Discretion
- Exact user/expense DTO field names + endpoint set details; the edge-REST↔internal-HTTP request/response mapping shapes; pagination on List; the readme curl exact commands; DESIGN.md prose depth per section; compose healthcheck specifics for the new services.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Project Scope
- `.planning/PROJECT.md` — constraints, core value, deferred/out-of-scope (the design-doc tradeoffs)
- `.planning/REQUIREMENTS.md` — Phase 4 reqs: DOM-02/03, AUDIT-01/02, OPS-01/02/03, DOC-01/02/03
- `.planning/ROADMAP.md` (Phase 4 section) — goal + 5 success criteria
- `Take-Home_Assignment.pdf` (root) — original deliverables list (design doc sections, diagrams, API examples)

### Research
- `.planning/research/SUMMARY.md`, `ARCHITECTURE.md`, `PITFALLS.md` — Phase-4 flags (confused deputy, privilege escalation via self-role-assignment, IDOR across tenants), the "Looks Done But Isn't" final checklist
- `.planning/research/FEATURES.md` — expense ABAC demo expectations

### Prior phases (dependency — reuse, do not rebuild)
- Phases 1-3 CONTEXT + SUMMARYs; the built contracts: `db.RunInTenantTx`, `audit.Writer`, `jwt` (Verify + ServiceSigner), `internal/authz` PEP `CheckPermission`, the gateway + `internal/gateway` receiving service-auth middleware + `ServiceClaimsFromContext`, `internal/authz/dto`, seeded policy/roles/user_attributes (D-21), `internal/testsupport`, `internal/gatewaytest` helpers, `cmd/seed`.

### Conventions
- `.claude/CLAUDE.md` — REST/JSON over HTTP + chi, sqlc, FORCE RLS + NULLIF GUC, D-19 envelope, what-NOT-to-use

</canonical_refs>

<code_context>
## Existing Code Insights (reuse)

### Reusable Assets
- `internal/gateway` receiving service-auth middleware + `ServiceClaimsFromContext` — each domain service mounts this to validate the inbound service JWT (aud==self) and extract tenant_id/sub/roles → `RunInTenantTx`.
- `internal/authz` PEP `CheckPermission` (bounded, fail-closed) — both services call it for fine-grained authz.
- `audit.Writer`, `db.RunInTenantTx`/`MustConnect`, sqlc pipeline, goose migrations (next is `00006`), `internal/testsupport` containers, `internal/gatewaytest` (stub/JWKS helpers — the e2e harness builds on these).
- `cmd/seed` — extend to seed demo expenses + the demo users/departments for the e2e + README flows.
- Gateway `RouterDeps` (PublicProxy + ProtectedHandler + HTTP clients) — extend with user/expense clients + routes.

### Established Patterns (extend)
- The Phase-3 receiving middleware + token-exchange is the template for service↔service trust; domain services are its first real consumers.
- migration FORCE-RLS + NULLIF GUC + GRANT app_user; UUIDv7 PKs; single-builder Redis keys; D-19 envelope.

### Integration Points
- Gateway routes (D-14) are the public contract; domain services validate the service JWT (D-06 trust boundary) and call the PDP.
- `request_id` correlation (D-15) ties the whole chain in the audit log.

</code_context>

<specifics>
## Specific Ideas

- The expense ABAC demo is the PDF's headline: within-limit + dept-match → 200 ALLOW; over-limit → 403 DENY; both audited with verdict + matched_policy (SC-3).
- The 3 guarantee tests are the acceptance gate (SC-2) and the culmination of the per-phase guarantee tests — proven here through the real stack.
- DESIGN.md must explicitly argue the 3 tradeoffs — that's what the take-home is graded on (depth + awareness), not just running code.
- This phase finally cashes the Phase 1-3 "live stack" manual-pending UAT items via the compose demo + the e2e harness.
</specifics>

<deferred>
## Deferred Ideas

- Running tenant→department→user org-hierarchy table — design-doc only (D-13).
- Remaining 5 platform services, admin UI, multi-region — v2.
- mTLS/SPIFFE, external OPA/Cedar, Zanzibar/OpenFGA — design-doc tradeoff sections only.
- Async audit pipeline — noted as the scale upgrade in DESIGN.md (Phase 1 D-16 deferred it).
- Load/perf testing — addressed by reasoning in DESIGN.md scalability section, not benchmarked.

</deferred>

---

*Phase: 04-domain-services-integration-design-doc*
*Context gathered: 2026-06-27*
