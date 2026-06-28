# Feature Research

**Domain:** Enterprise Multi-Tenant Access Control / IAM Platform
**Researched:** 2026-06-26
**Confidence:** MEDIUM (cross-checked websearch — verified across AWS, Auth0, WorkOS, OWASP, Permify, Cerbos sources)

---

## Context: This Is a Take-Home, Not a Production IAM Product

The downstream consumer is a roadmap for a vertical-slice PoC + full design document. The vertical slice covers: API Gateway + Auth/IAM service + User Management + Expense Management. The grading rubric values technical depth, correct security thinking, distributed-systems knowledge, and clean design — not feature completeness across all 7 services.

Table stakes here means "must be present in the PoC code or design doc to be credible." Differentiators means "adds real signal without blowing time budget." Anti-features means "looks like it belongs but actively hurts scope / demonstrates wrong priorities."

---

## Feature Landscape

### Table Stakes (Evaluators Expect These)

Features that must exist — in running code or the design doc — for the submission to read as credible enterprise IAM work.

| Feature | Why Expected | Complexity | Notes |
|---------|--------------|------------|-------|
| Tenant-aware login / token issuance | Core of multi-tenant IAM; without it nothing is tenant-isolated | MEDIUM | POST /auth/login → short-lived JWT (15–60 min) + refresh token. JWT carries: sub, tenant_id, roles[], jti, iss, aud, exp. Must validate tenant exists and is active before issuing. |
| Short-lived access token + refresh token lifecycle | Industry standard (JWT best practices); evaluators expect to see token TTLs and rotation | MEDIUM | Access token: 15–60 min. Refresh token: 7–14 days, rotated on use, stored server-side (Redis). Revocation via jti deny-list in Redis (TTL = access token lifetime). |
| Token revocation (logout / compromise) | Security hygiene; missing it is a red flag | LOW | On logout or compromise: write jti to Redis deny-list. Refresh token family invalidation on reuse detection. |
| Tenant CRUD + tenant-scoped user registration | Foundation of multi-tenancy — every user belongs to exactly one tenant | LOW | Tenant: id, name, slug, status, created_at. User: id, tenant_id (FK, never cross-tenant), email, status. All queries filter by tenant_id at the data layer. |
| RBAC: system-defined roles, role assignment, permission checks | Assignment evaluators will check for real RBAC — not just a boolean flag | MEDIUM | Roles table (tenant_id, name, is_system). Permissions table (resource, action, scope). role_permissions join. user_roles join. Permission check: does user have permission(resource, action) in this tenant? |
| RBAC: per-tenant custom roles (runtime mutable) | Enterprise SaaS requirement; fixed roles are for SMBs only | MEDIUM | Roles mutable at runtime without restart. Custom roles created by tenant admins within permission bounds they already hold. Permission inheritance via role hierarchy (optional for v1 design, flag it). |
| ABAC: attribute/policy layer on top of RBAC | "Fine-grained authorization" is explicitly called out in the assignment PDF; RBAC alone is insufficient | HIGH | Policy engine evaluates: (user_attrs, resource_attrs, env_attrs) → allow/deny. E.g., expense:approve only if user.department == resource.department AND resource.amount <= user.approval_limit. Stored as policy rules in DB, evaluated in-process. |
| Central Policy Decision Point (PDP) consumed by services | Assignment requires a "central authz decision point consumable by services" | HIGH | Pattern: gateway enforces coarse-grained (role check); per-service authz library enforces fine-grained (ABAC policy). PDP exposes: POST /v1/authz/check {subject, resource, action, context} → allow/deny. Services call PDP via HTTP/JSON; decisions cached in Redis (with invalidation on role/policy change). |
| Tenant isolation at token + data + query layers | The core value stated in PROJECT.md; single-layer isolation is not enterprise-grade | HIGH | Layer 1: JWT carries tenant_id, verified by gateway middleware. Layer 2: all DB queries include WHERE tenant_id = $1. Layer 3: service-level authz re-verifies tenant context. Defense in depth — if one layer fails, others hold. |
| Service-to-service authorization (scoped service tokens) | Assignment explicitly lists this; without it the cross-service demo is incomplete | MEDIUM | Approach: signed service JWTs with audience-bound claims (aud: expense-service) and service identity (service_id). Optionally: mTLS between services. On-behalf-of pattern (RFC 8693 semantics): service carries user context in act claim. The design doc must discuss mTLS vs signed tokens tradeoff. |
| Structured audit log: authn + authz decisions | Assignment explicitly requires "structured audit log of authn/authz decisions with tenant + actor + resource + verdict" | MEDIUM | Every login attempt, token refresh, and PDP decision emits a structured JSON event: {timestamp, tenant_id, actor_id, action, resource_type, resource_id, verdict, reason, ip, request_id}. Async write (channel/queue) to not block hot path. Separate audit_events table or forwarded to log sink. |
| Admin management APIs (tenant admin self-service) | Enterprise SaaS expects delegated admin; tenant admins must manage their own users/roles | MEDIUM | APIs: create/list/update/deactivate user, assign/revoke role, create/update/delete custom role, view audit log for own tenant. Tenant admin cannot escalate beyond their own permissions. |
| Permission check API (PDP endpoint) | Services need a callable authz API; baking logic into each service is the wrong pattern | LOW | HTTP/JSON: POST /v1/authz/check {token, resource_type, resource_id, action} → {allowed: bool, reason: string}. Internal-only, rate-limited; not a public endpoint. |
| Org hierarchy awareness in design (even if not fully built) | The assignment lists "org hierarchy" explicitly; evaluators expect to see it addressed | LOW | Design doc must model: Tenant → Departments/Teams → Users. Role assignments can be department-scoped. Full implementation is v2; design must show the data model and inheritance rules. |

---

### Differentiators (Adds Signal Without Blowing Time Budget)

Features that demonstrate depth and domain sophistication. Build the ones that fit in the time box; document the rest in the design doc as "production extension."

| Feature | Value Proposition | Complexity | Notes |
|---------|-------------------|------------|-------|
| Decision caching with policy invalidation | Shows distributed-systems thinking: PDP at scale needs sub-millisecond decisions | MEDIUM | Redis caches (tenant_id, user_id, resource, action) → verdict with short TTL (60s). On role/policy change, emit invalidation event; services evict affected cache keys. Demonstrates awareness of cache coherence in distributed authz. |
| Role hierarchy / permission inheritance | Enterprise roles nest; "Manager" inherits "Employee" permissions | MEDIUM | Implement as a directed acyclic graph (roles table has parent_role_id). Permission resolution walks the hierarchy. Show in data model; can simplify implementation to 2-level inheritance for PoC. |
| Who-can-access / reverse lookup query | "List all users who can perform action X on resource Y" — useful for auditors and admins | HIGH | Non-trivial to implement efficiently with RBAC+ABAC. For PoC: implement for RBAC only (join users → user_roles → role_permissions). Design doc discusses full ABAC reverse lookup complexity (why Zanzibar-style engines exist). |
| Structured PDP decision reasoning | Return why a decision was made, not just allow/deny — enables better error messages and audit trails | LOW | PDP returns: {allowed: false, reason: "missing permission expense:approve", matched_policy: null, evaluated_policies: [...]}. Low cost, high signal. |
| Token claims minimalism + token metadata service | Demonstrates awareness of over-stuffed JWTs causing staleness | LOW | Keep JWT minimal (sub, tenant_id, roles[], exp, jti). Mutable state (current permissions, department) fetched from token introspection endpoint or attached by PIP at decision time, not baked into the token. |
| Idempotent role/permission mutations | Production-quality admin API design | LOW | Assign-role and revoke-role are idempotent (re-assigning an existing role is a no-op, not an error). Shows API maturity. |
| Graceful PDP degradation | Demonstrates reliability thinking: what happens if Redis is unavailable? | MEDIUM | PDP has a configurable fail-open/fail-closed mode per resource type. Design doc discusses the tradeoff. PoC can hardcode fail-closed. |

---

### Anti-Features (Deliberately NOT Building in This Take-Home)

Features that seem like they belong but are scope traps, proof-of-distraction, or wrong for the assignment.

| Anti-Feature | Why Requested | Why Problematic for This Assignment | What to Do Instead |
|--------------|---------------|-------------------------------------|-------------------|
| Full MFA implementation (TOTP/FIDO2/SMS) | Enterprise IAM always has MFA | Weeks of implementation work; evaluators want authz depth, not authn breadth. Auth0/Okta solve this. | Design doc: note MFA as a production requirement; reference TOTP (RFC 6238) and FIDO2 standards. State it's out of scope for the PoC. |
| SAML / OIDC federation / SSO per tenant | Real enterprise orgs bring their own IdP | Complex protocol implementation with no payoff on the authz mechanics being graded | Design doc: show IdP brokering architecture (per-tenant OIDC connection → internal token issuance). Mark as v2. |
| Admin UI / web console | Every IAM product has one | The assignment is explicitly API-first; UI burns time on frontend work that demonstrates nothing about IAM | API examples in README + OpenAPI spec demonstrate the same competence. |
| Full ReBAC / Zanzibar tuple engine | Google Zanzibar / OpenFGA / SpiceDB can express fine-grained relationship-based authz | Requires graph database, specialized query language, weeks to implement correctly. RBAC+ABAC hybrid is what the assignment asks for. | Design doc: explain Zanzibar/OpenFGA as the production path for relationship-based authz; explain why the PoC uses RBAC+ABAC instead and what the migration would look like. |
| External OPA / Cedar PDP | Production-grade policy engine used by Netflix, AWS | Adds an external dependency and obscures the authz logic being evaluated; evaluators want to see the logic, not a config file | Implement RBAC+ABAC in-process in Go. Design doc: position OPA/Cedar as the scalability path. |
| Real KMS / HSM / secret manager | JWT signing keys should be in Vault/KMS | Correct for production; wrong for a PoC that needs to be `docker-compose up` | Use env-var secrets for PoC. Design doc: describe Vault/KMS integration, key rotation, key-per-tenant signing options. |
| Password complexity rules + email verification flows | Standard user management features | Diverts implementation time from authz mechanics with no grading signal | Note in design doc as standard ops; use a simple bcrypt hash in the PoC with no email flow. |
| Conditional access / device trust / IP allowlisting | Enterprise Zero Trust features | Complex context gathering with marginal authz complexity — the ABAC engine already demonstrates conditional logic | ABAC policy rules can reference IP/device as attributes; demonstrate with a simpler example (department, amount). |
| Multi-region / geo-sharding implementation | Enterprise tenants need data residency | Not buildable in a take-home; architectural discussion is sufficient | Scalability section of design doc. |
| Tenant-per-database or schema-per-tenant isolation | Strongest isolation model | Operationally complex, migration-heavy, and harder to demo in docker-compose. Shared-DB with tenant_id + RLS is industry standard for SaaS PoCs and demonstrates the same isolation thinking. | Shared-DB with tenant_id FK on every table + PostgreSQL Row-Level Security (RLS) for defense in depth. Design doc discusses isolation model tradeoffs. |
| Full provisioning / SCIM 2.0 | Enterprise provisioning standard | Complex protocol; evaluators want authz, not provisioning | Note SCIM as the production provisioning standard; design doc shows how user lifecycle integrates with the authz model. |

---

## Feature Dependencies

```
Tenant CRUD
    └──required by──> User Registration (users belong to a tenant)
                          └──required by──> Token Issuance (subject must exist)
                                                └──required by──> Permission Check API
                                                └──required by──> Audit Log (actor_id from token)

RBAC (roles/permissions data model)
    └──required by──> Role Assignment APIs
    └──required by──> PDP (coarse-grained decision)
                          └──enhanced by──> ABAC Policy Engine (fine-grained layer on top)
                          └──enhanced by──> Decision Caching (Redis, TTL + invalidation)

Token Issuance
    └──required by──> Service-to-Service Auth (services exchange/validate tokens)
    └──required by──> Audit Log (every event tied to a token/actor)

ABAC Policy Engine
    └──required by──> Expense approval use case (cross-service authz demo)
    └──requires──> RBAC (ABAC refines, not replaces, coarse RBAC decision)

Org Hierarchy (data model only for v1)
    └──enhances──> RBAC (department-scoped role assignments)
    └──enhances──> ABAC (user.department attribute in policies)
```

### Dependency Notes

- **Tenant CRUD before everything:** No user, token, role, or audit event exists without a tenant. This is the Phase 1 foundation.
- **RBAC before ABAC:** ABAC acts as a refinement layer on top of a coarse RBAC allow; you cannot skip RBAC and go straight to ABAC.
- **PDP before cross-service demo:** The Expense service demo requires a callable PDP; that means the PDP interface must be stable before building Expense.
- **Token issuance before service tokens:** Service-to-service tokens are derived from the same signing infrastructure as user tokens; build user token issuance first.
- **Audit log is a side-effect, not a blocker:** Audit events can be added after the main flows work; use an async channel to avoid blocking the hot path.

---

## MVP Definition

### Launch With (v1 — the vertical slice PoC)

- [x] Tenant CRUD (create, get, list, deactivate) — foundation of isolation
- [x] User registration + login → JWT access token + refresh token — proves authn
- [x] Token refresh + logout (revocation via jti deny-list) — proves token lifecycle
- [x] RBAC: role definitions, permission definitions, role assignment, permission check — proves coarse authz
- [x] Per-tenant custom roles (runtime mutable) — proves dynamic RBAC
- [x] ABAC policy engine: define rules, evaluate against (user, resource, context) attributes — proves fine-grained authz
- [x] Central PDP (HTTP/JSON): POST /v1/authz/check endpoint — proves consumable authz
- [x] API Gateway middleware: validate JWT, extract tenant_id, call PDP for coarse check — proves gateway enforcement
- [x] Service-to-service tokens: scoped, audience-bound service JWTs — proves S2S authz
- [x] Tenant isolation: tenant_id on all entities, all queries filtered, gateway re-validates — proves isolation
- [x] Audit log: structured events for login + authz decisions — proves auditability
- [x] User Management service: user CRUD, role assignment APIs (tenant-admin scoped) — proves admin delegation
- [x] Expense service: submit expense + approve expense, approval gated by ABAC policy (amount + department rule) — proves cross-service authz in action

### Add After Validation (v1.x — design doc discusses, optional PoC extension)

- [ ] Decision caching in Redis with invalidation — add when load testing reveals PDP latency
- [ ] Role hierarchy (DAG-based permission inheritance) — add when custom roles become numerous
- [ ] Who-can-access / reverse lookup — add when audit/admin use cases need it
- [ ] Org hierarchy (department-scoped role assignments) — add when multi-department tenant is tested

### Future Consideration (v2+ — design doc only)

- [ ] MFA (TOTP/FIDO2) — requires authn service expansion
- [ ] SAML/OIDC federation per tenant — requires IdP brokering layer
- [ ] ReBAC / Zanzibar tuple engine — for relationship-based authz at scale
- [ ] SCIM 2.0 provisioning — for enterprise directory sync
- [ ] External OPA/Cedar PDP — as policy complexity grows beyond in-process evaluation
- [ ] KMS/Vault integration for JWT signing keys — for production key management
- [ ] Conditional access (device trust, IP allowlisting) — Zero Trust extension

---

## Feature Prioritization Matrix

| Feature | Grading Signal | Implementation Cost | Priority |
|---------|----------------|---------------------|----------|
| Tenant CRUD + tenant isolation | HIGH (core value) | LOW | P1 |
| Token issuance + lifecycle | HIGH (authn foundation) | MEDIUM | P1 |
| RBAC: roles + permissions + check | HIGH (authz foundation) | MEDIUM | P1 |
| ABAC policy engine | HIGH (fine-grained requirement) | HIGH | P1 |
| Central PDP (CheckPermission API) | HIGH (cross-service requirement) | MEDIUM | P1 |
| API Gateway JWT + tenant validation | HIGH (isolation enforcement) | MEDIUM | P1 |
| Service-to-service tokens | HIGH (explicit requirement) | MEDIUM | P1 |
| Audit log (structured events) | HIGH (explicit requirement) | LOW | P1 |
| Per-tenant custom roles | MEDIUM (dynamic roles requirement) | MEDIUM | P1 |
| Expense ABAC demo (approve by amount+dept) | HIGH (proves ABAC in practice) | LOW | P1 |
| Decision caching + invalidation | MEDIUM (scalability awareness) | MEDIUM | P2 |
| Role hierarchy / permission inheritance | MEDIUM (enterprise depth) | MEDIUM | P2 |
| PDP structured reasoning (why denied) | MEDIUM (observability depth) | LOW | P2 |
| Org hierarchy data model | MEDIUM (mentioned in assignment) | LOW | P2 |
| Who-can-access reverse lookup | LOW (advanced feature) | HIGH | P3 |
| MFA, SSO, SCIM | LOW (scope trap) | HIGH | OUT |
| Admin UI | LOW (distraction) | HIGH | OUT |

---

## Reference Implementations to Study

| System | What to Learn |
|--------|---------------|
| AWS IAM (ABAC with tags) | How attribute-based conditions attach to policies without over-complexity |
| WorkOS multi-tenant RBAC | Per-tenant role scoping; why "org admin" ≠ "platform admin" |
| Permify / OpenFGA | What a production PDP API surface looks like (CheckPermission, LookupEntity) |
| Cerbos embedded PDP | Library-vs-sidecar tradeoff; how to ship authz without a separate service |
| OWASP Microservices Security Cheat Sheet | PDP placement patterns; defense in depth principle |

---

## Sources

- [AWS Prescriptive Guidance: Multi-tenant RBAC+ABAC](https://docs.aws.amazon.com/prescriptive-guidance/latest/saas-multitenant-api-access-authorization/avp-mt-abac-rbac-examples.html)
- [Auth0: Choosing Authorization Model for Multi-Tenant SaaS](https://auth0.com/blog/how-to-choose-the-right-authorization-model-for-your-multi-tenant-saas-application/)
- [WorkOS: How to Design RBAC for Multi-Tenant SaaS](https://workos.com/blog/how-to-design-multi-tenant-rbac-saas)
- [Aserto: Building Dynamic RBAC with Custom Roles](https://www.aserto.com/blog/building-dynamic-multitenant-rbac-custom-roles)
- [OWASP: Microservices Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html)
- [OWASP: Authorization Patterns Update 2025](https://www.innoq.com/en/blog/2025/06/owasp-microservice-security-cheat-sheet-update-authorization-patterns/)
- [Cerbos: Rise of Embeddable PDPs](https://www.cerbos.dev/news/rise-of-embeddable-pdps-in-architectures)
- [RFC 8693: OAuth 2.0 Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693)
- [Auth0: OAuth 2.0 Token Exchange (On-Behalf-Of)](https://auth0.com/blog/the-many-faces-of-oauth2-token-exchange/)
- [JWT Lifecycle Management: Expiration, Refresh, Revocation](https://skycloak.io/blog/jwt-token-lifecycle-management-expiration-refresh-revocation-strategies/)
- [Permit.io: Best Practices for Multi-Tenant Authorization](https://www.permit.io/blog/best-practices-for-multi-tenant-authorization)
- [Redis: Data Isolation in Multi-Tenant SaaS](https://redis.io/blog/data-isolation-multi-tenant-saas/)
- [SOC2 Audit Log Requirements](https://auditkit.dev/blog/soc-2-audit-log-requirements)
- [Permify Docs: Reverse Permission Lookup](https://docs.permify.co/api-reference/permission/lookup-entity)
- [arxiv: Authentication and Authorization in Microservice-Based Systems](https://arxiv.org/pdf/2009.02114)

---
*Feature research for: Enterprise Multi-Tenant Access Control / IAM Platform*
*Researched: 2026-06-26*
