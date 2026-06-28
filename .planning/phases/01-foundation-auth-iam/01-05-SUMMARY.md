---
phase: 01-foundation-auth-iam
plan: 05
subsystem: auth
tags: [refresh, rotation, reuse-detection, revoke, redis, blocklist, seed]
requires:
  - phase: 01-foundation-auth-iam/04
    provides: "LoginService (refresh-issue surface), TenantService.CreateTenantWithAdmin, D-19 envelope, redis client"
provides:
  - "POST /api/v1/auth/refresh — rotate-on-use + reuse detection -> family revoke (D-08)"
  - "POST /api/v1/auth/revoke — Redis blocklist (TTL) + durable Postgres revoked_at (AUTH-03)"
  - "refresh_tokens table (hashed, family + consumed/revoked tracking, FORCE RLS)"
  - "internal/platform/redis/blocklist.go (RevokedJTIKey, BlocklistAdd, IsBlocklisted)"
  - "cmd/seed — idempotent acme+globex seed (make seed)"
affects: [phase-3-gateway]
tech-stack:
  added: []
  patterns: ["rotate-on-use refresh", "reuse -> whole-family revoke", "opaque token = tenant_id.jti.secret with SHA-256-only storage", "Redis fast-reject + Postgres source-of-truth revocation"]
key-files:
  created: [migrations/00004_refresh_tokens.sql, internal/platform/redis/blocklist.go, internal/auth/repo/refresh_queries.sql, internal/auth/service/{refresh_token,refresh,revoke}.go, internal/auth/handler/{refresh,revoke}.go, cmd/seed/main.go, internal/auth/refresh_integration_test.go]
  modified: [cmd/auth/router.go, internal/auth/service/login.go, internal/auth/service/tenant.go, sqlc.yaml, Makefile]
key-decisions:
  - "Refresh wire format: opaque <tenant_id>.<jti>.<base64url(secret)>; only SHA-256(secret) persisted (token_hash bytea); constant-time compare"
  - "tenant_id segment is a routing hint (enters RLS context); carries no authority — a forged tenant lands where the real jti is invisible -> generic 401"
  - "consume(old)+insert(new) atomic in one RunInTenantTx; MarkRefreshConsumed WHERE consumed_at IS NULL is the serialization point"
  - "reuse of a consumed jti revokes the WHOLE family + blocklists all family jti + audits DENY reason=reuse_detected"
  - "revoke writes BOTH Redis blocklist (TTL=remaining life) AND Postgres revoked_at (survives Redis flush)"
  - "GetUserAndTenantStatus added for the D-25 status re-check at refresh"
patterns-established:
  - "Refresh path: blocklist fast-reject -> tenant tx (hash compare, status re-check, rotate) -> audit"
requirements-completed: [AUTH-02, AUTH-03]
coverage:
  - id: D1
    description: "valid refresh issues new access+refresh and consumes+blocklists the old jti (rotate-on-use)"
    requirement: "AUTH-02"
    verification:
      - kind: integration
        ref: "internal/auth/refresh_integration_test.go#TestRefreshRotation"
        status: pass
    human_judgment: false
  - id: D2
    description: "replay of a consumed token returns 401, revokes the whole family + blocklists all family jti, audits reuse_detected"
    verification:
      - kind: integration
        ref: "internal/auth/refresh_integration_test.go#TestRefreshReuseRevokesFamily"
        status: pass
    human_judgment: false
  - id: D3
    description: "revoke blocklists the jti + marks revoked_at; a subsequent refresh with that token returns 401"
    requirement: "AUTH-03"
    verification:
      - kind: integration
        ref: "internal/auth/refresh_integration_test.go#TestRevokeBlocksRefresh"
        status: pass
    human_judgment: false
  - id: D4
    description: "cmd/seed run twice yields exactly two tenants + admins + base roles, no duplicates, exit 0"
    verification:
      - kind: integration
        ref: "internal/auth/refresh_integration_test.go#TestSeedIdempotent"
        status: pass
    human_judgment: false
---

## Accomplishments

Token lifecycle complete. `TestRefreshRotation`, `TestRefreshReuseRevokesFamily`, `TestRefreshDeniedForSuspended`, `TestRevokeBlocksRefresh`, `TestSeedIdempotent` all green. Confirmed live over HTTP: login → refresh (rotation 200) → replay old token (401 reuse) → refresh rotated token after family revoke (401) → fresh login → revoke (204) → refresh after revoke (401). `make seed` run twice is idempotent (created=true then created=false, same IDs).

All 11 Phase-1 requirements are now covered across the five plans; the full `go test ./...` suite (incl. the three guarantee tests) is green.
