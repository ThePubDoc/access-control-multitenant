# Walking Skeleton — Multi-Tenant Access Control System

**Phase:** 1
**Generated:** 2026-06-26

## Capability Proven End-to-End

> One sentence: the smallest user-visible capability that exercises the full stack.

A developer can run `docker-compose up`, hit `POST /api/v1/auth/login` with seeded tenant-scoped credentials, and receive a cryptographically signed EdDSA access token + refresh token — while a Postgres `app_user` (non-owner, `FORCE ROW LEVEL SECURITY` + `SET LOCAL app.tenant_id`) cannot read another tenant's rows even without a `WHERE tenant_id` clause, and every auth event lands in an append-only `audit_events` table that contains no raw token.

## Architectural Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Language / runtime | Go 1.24+ | D-01; pinned stack (CLAUDE.md); pgx/otel/go-redis all require 1.24+ |
| Repo / build | Single Go module monorepo (one root `go.mod`), no `go.work` | D-01 — simplest builds, one dependency set, fast docker build |
| Layout | `cmd/<svc>/main.go` + `internal/<svc>/` + `internal/platform/` (db, jwt, audit, crypto, config, redis, logging) + `migrations/` + `keys/` + `deploy/` | D-02 — idiomatic Go; `internal/platform` holds the three security invariants every later phase inherits |
| REST router | chi v5 (`v5.3.0`) | D-24, D-29 — net/http-compatible, composable middleware; Phase 1 exposes only the edge REST surface (internal service HTTP arrives later) |
| Data driver | pgx v5 (`v5.10.0`) + pgxpool runtime; sqlc (`v1.31.1`) committed `internal/auth/db` | D-13 — full SQL control, `tenantID` in every generated signature; compile-time tenant scoping |
| Migrations | goose v3 (`v3.27.1`) `NewProvider` at boot via `embed.FS`, run as `migrations_user` (owner) | D-14 — single-command startup; owner role applies schema |
| Tenant isolation | Two DB roles (`migrations_user` owner / `app_user` non-owner) + `ENABLE`+`FORCE ROW LEVEL SECURITY` on every tenant table + `RunInTenantTx` issuing `set_config('app.tenant_id',$1,true)` | D-13 — defeats the SET-vs-SET-LOCAL pool-bleed and table-owner-bypass pitfalls (PITFALLS 1, 2) |
| Token signing | EdDSA / Ed25519 via golang-jwt v5 (`v5.3.1`); committed dev keypair under `keys/` (dev-only, env-overridable); stable `kid` | D-04(alg), D-11, D-12 — small sigs, fast verify, deterministic across restarts for the alg=none test |
| JWKS | lestrrat-go/jwx **v2** (`v2.1.6`) `jwk.FromRaw`/`NewSet`; `/.well-known/jwks.json` returns a key set (array) with `Cache-Control: max-age` | D-12, D-27 — NOT jwx v4 (needs `GOEXPERIMENT=jsonv2`); rotation-ready |
| Alg allowlist | `jwt.WithValidMethods([]string{"EdDSA"})` + `WithExpirationRequired/WithAudience/WithIssuer`; keyFunc returns public key only | AUTH-04 — closes alg=none / alg-confusion before keyFunc trust |
| Password hashing | argon2id (`golang.org/x/crypto/argon2`) m=19456 KiB, t=2, p=1, 16B salt, 32B hash, PHC-encoded | D-04, D-26 — OWASP memory-hard KDF |
| Tokens | access 15 min, refresh 7 day rotate-on-use; refresh stored hashed (SHA-256) in PG `refresh_tokens`, jti blocklist in Redis | D-07, D-08, D-09 — bounded staleness, durable + fast revocation |
| Audit | Synchronous direct INSERT into append-only `audit_events`; `REVOKE UPDATE,DELETE FROM app_user`; struct with no token field | D-16, D-17 — ordered, immutable, structurally cannot leak a token |
| Cache / counters | Redis go-redis v9 (`v9.21.0`); key-builder functions only (no inline keys) | D-06, D-09 — sets the composite-key habit before Phase 2's authz cache |
| Config | viper (`v1.21.0`) `AutomaticEnv` + `APP_` prefix; required secrets validated at boot (fail-fast) | D-18 — service refuses to start if DSN/key missing |
| Logging | zerolog structured (`tenant_id`,`actor_id`,`request_id`) + request-id middleware; OTel span context wired (no-op exporter ok) | D-23 |
| IDs | UUIDv7 (`google/uuid` `uuid.NewV7()`) for all PKs + `tenant_id`/`user_id` | D-15 — opaque, non-enumerable, time-ordered |
| Docker | Single multi-stage build → distroless/scratch image; docker-compose runs same image with different entrypoints | D-28 |
| Testing | Go `testing` + testify + testcontainers-go (`v0.43.0`) against real Postgres + Redis | D-22 — the three guarantee tests run against real RLS + crypto |

## Stack Touched in Phase 1

- [x] Project scaffold (Go module, `cmd/auth`, build, golangci, `make`)
- [x] Routing — `/api/v1/auth/{login,refresh,revoke}`, `/.well-known/jwks.json`, `/healthz`, `/readyz`
- [x] Database — `goose` migrations at boot; real read AND write of `tenants`/`users` through the RLS tx-wrapper
- [x] UI/interaction — REST round-trip (`POST /login` returns a real EdDSA JWT); no graphical UI (API-first PoC, D-24)
- [x] Deployment — `docker-compose up` brings up Postgres + Redis + auth service reachable on `/healthz`

## Out of Scope (Deferred to Later Slices)

> Explicit so future phases do not re-litigate Phase 1's minimalism.

- PDP / RBAC+ABAC **evaluation** engine + Redis decision cache + invalidation — Phase 2 (Phase 1 defines the RBAC *schema* only and emits `roles[]` in the token)
- Internal service HTTP surface on Auth/IAM (`POST /v1/authz/check`, S2S) — Phase 2/3 (D-24)
- API gateway, edge PEP, audience-bound service JWTs, on-behalf-of context propagation — Phase 3
- User Management + Expense domain services, async buffered audit pipeline, full integration/design doc — Phase 4
- Bootstrap REST endpoint for first tenant/admin — chose idempotent seed script (D-10)
- Image-per-service Docker layout, RFC 7807 problem+json errors, OTel exporter backend — deferred (D-28, D-19, D-23)
- MFA / OIDC / SAML / SCIM — v2 (out of scope per REQUIREMENTS.md)

## Subsequent Slice Plan

Each later phase adds one vertical slice on top of this skeleton without altering its architectural decisions (RLS role model, `SET LOCAL` tx-wrapper, EdDSA+JWKS contract, `app.tenant_id` GUC, append-only audit):

- **Phase 2:** Central PDP — `POST /v1/authz/check {tenant,user,resource,action}` default-deny RBAC+ABAC over HTTP/JSON + tenant-scoped Redis decision cache + shared PEP library.
- **Phase 3:** API Gateway — edge PEP (JWT validation middleware consuming this phase's JWKS, coarse RBAC from `roles[]` claim), audience-bound service JWTs, `tenant_id` into HTTP headers (`X-Tenant-Id`).
- **Phase 4:** Domain services (User Mgmt RBAC, Expense ABAC approval), full docker-compose wiring, the three automated guarantee tests end-to-end through the gateway, README + design doc.
