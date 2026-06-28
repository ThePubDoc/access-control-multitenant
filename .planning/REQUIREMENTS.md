# Requirements: Multi-Tenant Access Control System

**Defined:** 2026-06-26
**Core Value:** A request from tenant A can never read or act on tenant B's data, and every authorization decision (coarse role + fine-grained attribute/policy) is enforced consistently across services.

## v1 Requirements

Vertical-slice PoC + full design document. Each maps to a roadmap phase.

### Tenant & Isolation

- [ ] **TEN-01**: Platform admin can create a tenant (organization) with a unique tenant ID and seed its first admin user
- [ ] **TEN-02**: Every domain entity is tenant-scoped; no API returns or mutates data outside the caller's tenant
- [ ] **TEN-03**: Tenant isolation is enforced in depth — token claim + application query (`WHERE tenant_id`) + PostgreSQL Row-Level Security (`SET LOCAL`, `FORCE ROW LEVEL SECURITY`, non-owner DB role)
- [ ] **TEN-04**: A cross-tenant access attempt (IDOR) is denied and audited — proven by an automated test

### Authentication

- [ ] **AUTH-01**: User authenticates with email/password scoped to their tenant and receives a signed access token (JWT, EdDSA) + refresh token
- [ ] **AUTH-02**: Access tokens are short-lived (~15 min); user refreshes without re-login
- [ ] **AUTH-03**: Refresh tokens can be revoked; revoked tokens are rejected (Redis blocklist)
- [ ] **AUTH-04**: Every service validates tokens locally via JWKS with an explicit algorithm allowlist — rejects `alg=none` and alg-confusion (proven by test)
- [ ] **AUTH-05**: Access token carries `tenant_id` + `roles[]` only; fine-grained permissions are never embedded (staleness)

### Authorization — RBAC

- [ ] **RBAC-01**: Per-tenant roles and permissions are defined and assigned to users at runtime (dynamic — no redeploy)
- [ ] **RBAC-02**: Coarse-grained decisions enforce role → permission mappings
- [ ] **RBAC-03**: Role hierarchy supported (a role inherits another role's permissions)

### Authorization — ABAC / Policy Decision Point

- [ ] **ABAC-01**: Fine-grained policy rules evaluate subject/resource/action attributes (e.g. expense amount, ownership, department)
- [ ] **ABAC-02**: Authorization is default-deny; explicit deny overrides allow
- [ ] **ABAC-03**: A central PDP exposes a permission-check API (HTTP/JSON, `POST /v1/authz/check`) consumed by the gateway and domain services via a shared PEP library
- [ ] **ABAC-04**: Authorization decisions are cached in Redis with a tenant-scoped key and invalidated on role/policy change

### Service-to-Service Security

- [ ] **S2S-01**: Internal HTTP calls are authenticated with short-lived, audience-bound signed service tokens
- [ ] **S2S-02**: User context propagates across hops (on-behalf-of) without trusting forwarded plaintext identity headers

### Domain Services (vertical slice)

- [ ] **DOM-01**: API gateway terminates REST, validates tokens, applies coarse authz at the edge, and routes to internal HTTP services
- [ ] **DOM-02**: User Management service exposes tenant-scoped user CRUD gated by RBAC/ABAC
- [ ] **DOM-03**: Expense Management service exposes expense create/list/approve, with approval gated by an ABAC policy (amount threshold + role) — demonstrates cross-service authorization end-to-end

### Auditability

- [ ] **AUDIT-01**: Every authn and authz decision is written to an append-only audit log (tenant, actor, resource, action, verdict, timestamp)
- [ ] **AUDIT-02**: Audit log never contains secrets or raw tokens

### Operations & Deliverables

- [ ] **OPS-01**: The entire vertical slice starts with a single `docker-compose up` (gateway, auth/IAM, PDP, user, expense, Postgres, Redis)
- [ ] **OPS-02**: Automated tests cover the three guarantees — cross-tenant IDOR denial, `alg=none` rejection, cache isolation
- [ ] **OPS-03**: README documents setup, architecture, and how to exercise the demo flows
- [ ] **DOC-01**: Design document covers functional + non-functional requirements, HLD, authn/authz flow, multi-tenant isolation strategy, access-control model, S2S security, APIs + data models, scalability/reliability, security/compliance, and operations
- [ ] **DOC-02**: Architecture diagram + sequence diagrams (login; cross-service authorized call) + schema/ERD
- [ ] **DOC-03**: API examples + schema definitions, with assumptions and tradeoffs documented (incl. why RBAC+ABAC in-house over Zanzibar/OPA/Cedar)

## v2 Requirements

Deferred — acknowledged, not in current roadmap.

### Identity
- **IDN-01**: Multi-factor authentication (TOTP)
- **IDN-02**: OAuth2 / OIDC / SAML federation (SSO)
- **IDN-03**: SCIM user provisioning

### Platform breadth
- **PLAT-01**: Build remaining services fully (Payroll, Reporting, Workflow, Notification, Invoice)
- **PLAT-02**: Admin console UI for role/policy management
- **PLAT-03**: Multi-region / sharded deployment implementation

## Out of Scope

| Feature | Reason |
|---------|--------|
| External PDP (OPA/Rego, AWS Cedar) | v1 implements RBAC+ABAC in-house for clarity; documented as the production upgrade path |
| ReBAC / Zanzibar tuple engine (OpenFGA, SpiceDB) | Powerful but disproportionate for a take-home slice; covered as an alternative in the design doc |
| Real KMS/HSM secret management | Local/env secrets in PoC; production approach described in design doc |
| SPIFFE/SPIRE + full mTLS mesh | Signed service JWTs demonstrate the same pattern without sidecar infra; mTLS noted as production path |
| Production UI / admin console | API-first; admin operations shown via API examples |
| Load / performance testing | Scale addressed in design (claims + reasoning), not benchmarked |

## Traceability

| Requirement | Phase | Status |
|-------------|-------|--------|
| TEN-01 | Phase 1 | Built |
| TEN-02 | Phase 1 | Built |
| TEN-03 | Phase 1 | Built |
| TEN-04 | Phase 1 | Built |
| AUTH-01 | Phase 1 | Built |
| AUTH-02 | Phase 1 | Built |
| AUTH-03 | Phase 1 | Built |
| AUTH-04 | Phase 1 | Built |
| AUTH-05 | Phase 1 | Built |
| AUDIT-01 | Phase 1 | Built |
| AUDIT-02 | Phase 1 | Built |
| RBAC-01 | Phase 2 | Built |
| RBAC-02 | Phase 2 | Built |
| RBAC-03 | Phase 2 | Built |
| ABAC-01 | Phase 2 | Built |
| ABAC-02 | Phase 2 | Built |
| ABAC-03 | Phase 2 | Built |
| ABAC-04 | Phase 2 | Built |
| DOM-01 | Phase 3 | Built |
| S2S-01 | Phase 3 | Built |
| S2S-02 | Phase 3 | Built |
| DOM-02 | Phase 4 | Built |
| DOM-03 | Phase 4 | Built |
| OPS-01 | Phase 4 | Built |
| OPS-02 | Phase 4 | Built |
| OPS-03 | Phase 4 | Built |
| DOC-01 | Phase 4 | Built |
| DOC-02 | Phase 4 | Built |
| DOC-03 | Phase 4 | Built |

**Coverage:**
- v1 requirements: 29 total
- Mapped to phases: 29 ✓
- Unmapped: 0 ✓

---
*Requirements defined: 2026-06-26*
*Last updated: 2026-06-26 — traceability table populated by roadmapper; all 29 v1 requirements mapped*
