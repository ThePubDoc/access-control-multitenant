# Phase 1: Foundation + Auth/IAM - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-06-26
**Phase:** 1-foundation-auth-iam
**Areas discussed:** Repo & module layout, Password & credentials, Refresh token lifecycle, Bootstrap & signing keys, Audit write path, RLS plumbing conventions, Migration execution, Primary key / ID strategy, Config & secrets, Auth REST error shape, Audit field schema, JWT iss/aud + healthchecks, RBAC schema scope, Testing strategy, Logging & observability, Auth service transport, Delete + status lifecycle, Password policy, JWKS caching, Docker image strategy, REST routing + versioning, Connection pool config, Migration & seed conventions, Makefile + .env.example

---

## Repo & module layout

| Option | Description | Selected |
|--------|-------------|----------|
| Single Go module | One root go.mod; cmd/ + internal/ | ✓ |
| go.work multi-module | Per-service go.mod tied by workspace | |

| Option | Description | Selected |
|--------|-------------|----------|
| Standard cmd/internal | cmd/<svc> + internal/<svc> + internal/platform + internal/<svc>/dto + migrations/ | ✓ |
| services/<svc> self-contained | services/<svc>/{cmd,internal} + shared/ | |

| Option | Description | Selected |
|--------|-------------|----------|
| Hand-written JSON DTOs | Plain Go structs with JSON tags, reviewed in PRs | ✓ |
| IDL/codegen contract pipeline | Generated contract code + a codegen toolchain | |

**User's choice:** Single module · standard cmd/internal · hand-written JSON DTOs + chi routers (D-01, D-02, D-03)

---

## Password & credentials

| Option | Description | Selected |
|--------|-------------|----------|
| argon2id | OWASP-preferred memory-hard KDF | ✓ |
| bcrypt | Battle-tested, simpler | |

| Option | Description | Selected |
|--------|-------------|----------|
| Per-tenant unique email | UNIQUE(tenant_id, email), tenant-scoped login | ✓ |
| Globally unique email | One email = one user platform-wide | |

| Option | Description | Selected |
|--------|-------------|----------|
| Redis counter + lockout | Per-(tenant,email) failed-attempt lockout, audited | ✓ |
| Document only | Defer rate-limit to gateway/design doc | |

**User's choice:** argon2id · per-tenant unique email · Redis failed-attempt counter + lockout (D-04, D-05, D-06)

---

## Refresh token lifecycle

| Option | Description | Selected |
|--------|-------------|----------|
| Rotate-on-use + reuse detect | New refresh each time; replay → revoke family + audit | ✓ |
| Reusable until expiry | Same token until expiry | |

| Option | Description | Selected |
|--------|-------------|----------|
| Hashed in Postgres + Redis blocklist | Durable hash + fast jti reject | ✓ |
| Redis-only | All refresh state in Redis | |

| Option | Description | Selected |
|--------|-------------|----------|
| 7 days, rotated | Access 15 min + refresh 7 day | ✓ |
| 24 hours | Tighter refresh window | |

**User's choice:** rotate-on-use + reuse detection · hashed in Postgres + Redis blocklist · 7-day refresh / 15-min access (D-07, D-08, D-09)

---

## Bootstrap & signing keys

| Option | Description | Selected |
|--------|-------------|----------|
| Seed script | Idempotent make seed / cmd/seed | ✓ |
| Migration-embedded seed | goose migration inserts bootstrap data | |
| Bootstrap REST endpoint | One-time /bootstrap endpoint | |

| Option | Description | Selected |
|--------|-------------|----------|
| Committed dev key, env-overridable | Deterministic dev key + env/secret override; KMS prod path | ✓ |
| Generate at boot | Ephemeral keypair on startup | |

| Option | Description | Selected |
|--------|-------------|----------|
| Stable kid + JWKS key array | kid header + key-set for rotation | ✓ |
| Single key, no kid | One key, no rotation story | |

**User's choice:** seed script · committed dev Ed25519 key (env-overridable) · stable kid + JWKS key array (D-10, D-11, D-12)

---

## Audit write path

| Option | Description | Selected |
|--------|-------------|----------|
| Synchronous INSERT | Ordered direct insert in request path | ✓ |
| Async buffered channel now | Channel → batch writer | |

**User's choice:** synchronous INSERT in Phase 1; async batching documented as Phase 4 upgrade (D-16)

---

## RLS plumbing conventions

| Option | Description | Selected |
|--------|-------------|----------|
| app.tenant_id + tx SET LOCAL + owner/app split | Canonical convention (matches research) | ✓ |
| app.current_tenant naming | Same mechanism, different GUC name | |

**User's choice:** app.tenant_id GUC + tx-wrapped SET LOCAL + migrations_user/app_user split + FORCE RLS (D-13)

---

## Migration execution

| Option | Description | Selected |
|--------|-------------|----------|
| goose at boot via embed.FS | Auto-run on startup as migrations_user | ✓ |
| Separate migrate step / CLI | Dedicated migrate container/step | |

**User's choice:** goose at service boot via embed.FS (D-14)

---

## Primary key / ID strategy

| Option | Description | Selected |
|--------|-------------|----------|
| UUIDv7 | Opaque, non-enumerable, time-ordered | ✓ |
| UUIDv4 | Opaque, random | |
| bigint identity | Sequential, enumerable | |

**User's choice:** UUIDv7 for all PKs + tenant_id/user_id (D-15)

---

## Config & secrets

| Option | Description | Selected |
|--------|-------------|----------|
| Shared viper loader, APP_ prefix, fail-fast | Validated required secrets at boot | ✓ |
| Minimal env structs (lazy) | os.Getenv, validated on use | |

**User's choice:** shared viper loader in internal/platform/config, APP_ prefix, .env, fail-fast (D-18)

---

## Auth REST error shape

| Option | Description | Selected |
|--------|-------------|----------|
| Custom envelope + 401/403 split | {error,message,request_id}; generic invalid-creds | ✓ |
| RFC 7807 problem+json | Standards-compliant problem details | |

**User's choice:** custom envelope + 401/403 semantics + generic invalid-credentials (D-19)

---

## Audit field schema

| Option | Description | Selected |
|--------|-------------|----------|
| Full set | id, tenant_id, actor_id, action, resource_type, resource_id, verdict, reason, request_id, ip, created_at | ✓ |
| Minimal set | tenant_id, actor_id, action, verdict, created_at | |

**User's choice:** full column set, append-only, request_id correlation, no secrets (D-17)

---

## JWT iss/aud + healthchecks

| Option | Description | Selected |
|--------|-------------|----------|
| iss=auth, fixed aud + /healthz+/readyz | aud=platform-api, compose healthchecks + retry | ✓ |
| Omit aud in Phase 1, basic health only | Defer aud to Phase 3 | |

**User's choice:** iss=auth, aud=platform-api, /healthz + /readyz, compose healthchecks + connect-retry (D-20)

---

## RBAC schema scope

| Option | Description | Selected |
|--------|-------------|----------|
| Full RBAC schema, no enforcement | roles, permissions, role_permissions, user_roles, parent_role_id | ✓ |
| Minimal (roles + user_roles only) | Rest deferred to Phase 2 | |

**User's choice:** full RBAC schema in Phase 1; enforcement engine stays Phase 2 (D-21)

---

## Testing strategy

| Option | Description | Selected |
|--------|-------------|----------|
| testcontainers real PG+Redis | 3 guarantee tests on real RLS/crypto, no DB mocks | ✓ |
| Mocks + thin integration | Mock data/cache layer | |

**User's choice:** testcontainers-go, real Postgres+Redis, 3 guarantee tests, make test (D-22)

---

## Logging & observability

| Option | Description | Selected |
|--------|-------------|----------|
| zerolog + request-id mw + OTel context now | Span context wired from start | ✓ |
| zerolog + request-id only, OTel later | Defer OTel | |

**User's choice:** zerolog structured fields + request-id middleware + OTel span context now (exporter optional) (D-23)

---

## Auth service surface

| Option | Description | Selected |
|--------|-------------|----------|
| Edge REST only | chi: /auth/* + JWKS + health | ✓ |
| Edge REST + early internal endpoints | Stand up internal service HTTP now | |

**User's choice:** Edge-REST-only Auth/IAM in Phase 1; internal service HTTP surface arrives Phase 2/3 (D-24)

---

## Delete + status lifecycle

| Option | Description | Selected |
|--------|-------------|----------|
| Soft delete + status enums, gate auth | deleted_at + status; suspended/deleted blocks login + refresh | ✓ |
| Hard delete + active bool | DELETE + is_active | |

**User's choice:** soft delete + status enums (user active/suspended/invited; tenant active/suspended), gate login + refresh (D-25)

---

## Password policy

| Option | Description | Selected |
|--------|-------------|----------|
| ≥12 chars + basic complexity via validator | NIST-aligned | ✓ |
| Length-only (≥8) | Minimal check | |

**User's choice:** ≥12 chars + basic complexity via go-playground/validator (D-26)

---

## JWKS caching

| Option | Description | Selected |
|--------|-------------|----------|
| jwx auto-refresh + Cache-Control max-age | Bounded rotation propagation | ✓ |
| No-cache, fetch per validation window | Instant rotation, more load | |

**User's choice:** jwx auto-refreshing cache (~15 min) + Cache-Control max-age on JWKS endpoint (D-27)

---

## Docker image strategy

| Option | Description | Selected |
|--------|-------------|----------|
| Multi-stage → distroless, one image, per-svc binary | Same image, different entrypoints | ✓ |
| Image per service | Separate Dockerfile/image per service | |

**User's choice:** single multi-stage distroless image, per-service binary via entrypoint (D-28)

---

## REST routing + versioning

| Option | Description | Selected |
|--------|-------------|----------|
| /api/v1 prefix | /api/v1/auth/...; JWKS at /.well-known/jwks.json | ✓ |
| Unversioned /auth | Flat, no version segment | |

**User's choice:** /api/v1 prefix; JWKS at /.well-known/jwks.json; health /healthz,/readyz (D-29)

---

## Connection pool config

| Option | Description | Selected |
|--------|-------------|----------|
| Sane defaults, env-tunable | pgxpool ~10/~2 + health-check; boot ping+retry | ✓ |
| Library defaults, no tuning | Out-of-box defaults | |

**User's choice:** env-tunable pgxpool + go-redis defaults + boot connect/ping retry-backoff (D-30)

---

## Migration & seed conventions

| Option | Description | Selected |
|--------|-------------|----------|
| Sequential goose + named seed data | 00001_init.sql…; acme+globex, tenant_admin+member | ✓ |
| Timestamped goose, minimal seed | Timestamped files, one tenant | |

**User's choice:** sequential goose numbering; seed acme+globex with admins + tenant_admin/member roles (D-31)

---

## Makefile + .env.example

| Option | Description | Selected |
|--------|-------------|----------|
| Makefile + committed .env.example | up/seed/test/migrate/proto + all APP_ vars | ✓ |
| Compose-only, no Makefile | Raw docker compose + README | |

**User's choice:** Makefile (up/seed/test/migrate/proto) + committed .env.example (D-32)

---

## Claude's Discretion

- Exact argon2id parameters (memory/time/parallelism) — OWASP-reasonable, documented
- Exact pool sizing numbers, OTel exporter choice (no-op/stdout for PoC), default log level
- Specific validator tags, REST handler internals, proto message field design beyond Phase 1 needs
- `.env.example` exact variable naming (APP_ + viper key-replacer convention)
- Health-check / readiness implementation details

## Deferred Ideas

- Async audit pipeline (buffered channel → batch writer) — Phase 4
- Internal service HTTP surface on Auth/IAM — Phase 2/3
- Bootstrap REST endpoint — considered, chose seed script
- Image-per-service Docker layout — considered, chose single multi-stage image
- RFC 7807 problem+json — considered, chose custom envelope
- OTel exporter/tracing backend — span context wired now, backend out of scope
- MFA, OIDC/SAML, SCIM — v2 (out of scope)
