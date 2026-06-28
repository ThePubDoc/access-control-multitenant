---
phase: 01-foundation-auth-iam
plan: 01
subsystem: infra
tags: [go, postgres, pgx, sqlc, goose, rls, testcontainers, chi, docker]
requires: []
provides:
  - "Single Go module + idiomatic cmd/internal layout (module github.com/thepubdoc/access-control-multitenant)"
  - "RunInTenantTx — the one tenant-scoped data-access convention (set_config('app.tenant_id',$1,true))"
  - "migrations_user(owner)/app_user(non-owner) role split + FORCE ROW LEVEL SECURITY"
  - "goose-at-boot migrations via embed.FS (database/sql + pgx stdlib as owner)"
  - "testsupport.StartPostgres/StartRedis (real containers, role-scoped pools)"
  - "Walking Skeleton: docker-compose up -> migrate -> serve /healthz /readyz"
affects: [02-jwt, 03-audit, 04-login, 05-refresh, phase-2-pdp, phase-3-gateway, phase-4-domain]
tech-stack:
  added: [chi v5, pgx v5 + pgxpool, sqlc v1.31.1, goose v3, go-redis v9, zerolog, viper, google/uuid, testcontainers-go, lestrrat-go/jwx v2, golang-jwt v5]
  patterns: ["tx-wrapped SET LOCAL tenant context", "two-role RLS model", "embed.FS migrations at boot", "real-container integration tests"]
key-files:
  created: [go.mod, sqlc.yaml, Makefile, .env.example, Dockerfile, deploy/docker-compose.yml, deploy/initdb/00-roles.sql, migrations/00001_init.sql, migrations/migrations.go, internal/platform/db/{tx,pool,migrate,rls_test}.go, internal/platform/config/config.go, internal/platform/logging/logging.go, internal/testsupport/containers.go, cmd/auth/{main,router}.go, keys/ed25519_dev.pem]
  modified: []
key-decisions:
  - "UUIDv7 PKs generated app-side (uuid.NewV7); columns carry no DB default"
  - "Roles created in initdb SQL (not a goose tx) so they exist before migrations (PITFALLS 2)"
  - "pgxpool defaults max10/min2 + connect-ping retry, env-tunable (APP_DB_POOL_*)"
  - "Cross-cutting fix: all tenant_isolation policies use NULLIF(current_setting('app.tenant_id',true),'')::uuid so an empty/unset GUC fails closed (zero rows) rather than erroring on ''::uuid — a reused pooled connection reverts a SET LOCAL to '' not NULL"
  - "Cross-cutting fix: Dockerfile COPY --chmod=0555 keys/ so the distroless nonroot uid can traverse+read the dev signing key (0444 stripped the dir execute bit)"
patterns-established:
  - "RunInTenantTx is the ONLY path to tenant-scoped data; every repo call goes through it"
  - "Two DSNs: APP_DATABASE_URL (app_user runtime), APP_MIGRATIONS_DATABASE_URL (migrations_user boot)"
requirements-completed: [TEN-02, TEN-03, TEN-04]
coverage:
  - id: D1
    description: "app_user cannot read another tenant's rows even without WHERE tenant_id (FORCE RLS + SET LOCAL); same query under the other tenant returns its own row"
    requirement: "TEN-04"
    verification:
      - kind: integration
        ref: "internal/platform/db/rls_test.go#TestCrossTenantDenied"
        status: pass
    human_judgment: false
  - id: D2
    description: "FORCE ROW LEVEL SECURITY active; unset/empty tenant GUC yields zero rows (fail-closed), not an error"
    requirement: "TEN-03"
    verification:
      - kind: integration
        ref: "internal/platform/db/rls_test.go#TestRLSScoped"
        status: pass
    human_judgment: false
  - id: D3
    description: "docker-compose up brings up pg+redis+auth; auth migrates as owner then serves /healthz + /readyz"
    requirement: "TEN-02"
    verification:
      - kind: manual_procedural
        ref: "docker compose up; curl /healthz=200 /readyz=200 (verified live)"
        status: pass
    human_judgment: false
---

## Accomplishments

Walking Skeleton built and verified end-to-end. `go build ./...` clean, `go vet` clean, `TestCrossTenantDenied` + `TestRLSScoped` green against real Postgres via testcontainers. `docker compose up` confirmed live: postgres+redis healthy → auth applies migrations as `migrations_user` → connects pool as `app_user` → `/healthz` and `/readyz` return 200.

**Built directly (no git / no GSD executor).** Two cross-cutting fixes were applied during the live bring-up and folded back into the foundation: the `NULLIF` fail-closed guard on every tenant_isolation policy, and the Dockerfile key-permission fix for the distroless nonroot user. Both were caught only by standing the real stack up.
