---
phase: 02-pdp-pep-library
plan: 04
subsystem: api
tags: [redis, decision-cache, versioned-keys, pap, seed, docker-compose]
requires:
  - phase: 02-pdp-pep-library/03
    provides: "pdp.Decider.Decide (full evaluating path + audit)"
  - phase: 01-foundation-auth-iam
    provides: "redis key-builder convention, chi router + JWT middleware, cmd/seed, audit.Writer"
provides:
  - "internal/pdp/cache — versioned tenant-scoped decision cache wrapping Decider.Decide"
  - "single Redis key builders (AuthzDecisionKey, TenantVersionKey, UserVersionKey) in internal/platform/redis/keys.go"
  - "PAP REST CRUD on the auth service (/api/v1/admin/*), tenant_admin-gated, version-bumping"
  - "demo seed (expense:approve policy + role hierarchy + user_attributes); pdp docker-compose service"
affects: [phase-3-gateway, phase-4-domain]
tech-stack:
  added: [cmd/healthcheck (static Go binary hitting GET /healthz)]
  patterns: ["versioned-key cache invalidation (INCR, SCAN-free)", "negative caching", "tenant_admin-gated PAP", "shared Redis version counters"]
key-files:
  created: [internal/pdp/cache/{cache,cache_test}.go, internal/auth/pap/{handlers,dto,version,handlers_test}.go, internal/pdp/runtime_change_integration_test.go]
  modified: [internal/platform/redis/keys.go, cmd/pdp/server.go, cmd/auth/router.go, internal/auth/handler/errors.go, internal/auth/service/tenant.go, cmd/seed/main.go, internal/platform/jwt/signer.go, deploy/docker-compose.yml, Dockerfile]
key-decisions:
  - "Cache key: authz:{tenant_id}:vt{tenantVer}:vu{userVer}:{subject}:{rtype}:{rid}:{action} — tenant_id first, single builder only (D-13)"
  - "Version keys authz:ver:t:{tenant} + authz:ver:u:{tenant}:{user}; PAP INCRs (auth side), PDP reads only (D-16)"
  - "Cache ALLOW + DENY, ~30s TTL; cache HIT returns without re-audit (volume); Redis read error -> miss (never forged verdict)"
  - "Tenant version bumped on role/permission/policy definition changes; user version on role/attr assignment"
  - "PAP /api/v1/admin/* gated by tenant_admin from verified JWT roles[]; D-19 envelope; non-admin 403, no token 401"
  - "Seed: tenant_admin>approver>member hierarchy, member->expense:read, approver->expense:approve, approver user dept=sales approval_limit=1000, expense:approve policy (@-RHS conditions)"
requirements-completed: [ABAC-04, RBAC-01]
coverage:
  - id: D1
    description: "tenant A's cached ALLOW never resolves under tenant B's key prefix (tenant_id-first composite key)"
    requirement: "ABAC-04"
    verification: [{kind: integration, ref: "internal/pdp/cache/cache_test.go#TestCacheIsolation", status: pass}]
    human_judgment: false
  - id: D2
    description: "runtime PAP role assignment INCRs user version -> immediate re-check is a cache miss -> fresh ALLOW, no sleep (reflected within one cycle)"
    requirement: "RBAC-01 / ABAC-04"
    verification: [{kind: integration, ref: "internal/pdp/runtime_change_integration_test.go#TestRuntimeChangeReflected", status: pass}]
    human_judgment: false
  - id: D3
    description: "PAP mutations gated by tenant_admin; non-admin 403; each mutation bumps the correct version"
    requirement: "RBAC-01"
    verification: [{kind: integration, ref: "internal/auth/pap/handlers_test.go", status: pass}]
    human_judgment: false
---

## Accomplishments

Cache + administration slice closes Phase 2. Versioned tenant-scoped decision cache (single builder, tenant_id first) wraps `Decider.Decide`; ALLOW+DENY cached ~30s; invalidation is a Redis INCR of the tenant/user version (SCAN-free, no pub/sub). The PAP exposes runtime role/permission/policy/assignment CRUD on the auth service, `tenant_admin`-gated, each mutation bumping the right version. Demo seed populates the expense ABAC policy + role hierarchy + attributes; a `pdp` service joins docker-compose with an HTTP healthcheck (cmd/healthcheck hitting GET /healthz). `TestCacheIsolation` + `TestRuntimeChangeReflected` + PAP gate tests green.

All 7 Phase-2 requirements covered; full `go test ./...` green (all packages) incl. the 7 Phase-2 guarantee tests; race + vet clean.
