# Phase 1: Foundation + Auth/IAM - Research

**Researched:** 2026-06-26
**Domain:** Go multi-tenant IAM — PostgreSQL RLS, EdDSA JWT issuance + JWKS, refresh rotation/revocation, argon2id, append-only audit
**Confidence:** HIGH (locked stack; APIs cross-verified against pkg.go.dev for golang-jwt v5.3.x, jwx v2.1.6, goose v3.27.1, pgx v5.10; argon2id params from OWASP Password Storage Cheat Sheet)

## Summary

Phase 1 is the walking skeleton: project scaffold → goose migrations at boot → tenant + user write/read through an RLS-protected data layer → an EdDSA login round-trip with JWKS, refresh rotation, and revocation → synchronous append-only audit → `docker-compose up`. The locked stack (CLAUDE.md + CONTEXT.md D-01..D-32) removes all "which library" questions; this research is entirely about *how* to wire the three security invariants correctly from the first commit, because they are expensive to retrofit.

The three invariants and their exact mechanics: (1) **RLS role model** — `migrations_user` owns tables, `app_user` is a non-owner with no BYPASSRLS; every tenant table gets `ENABLE` + `FORCE ROW LEVEL SECURITY`; every repository call runs inside a pgx transaction whose first statement is `SET LOCAL app.tenant_id = $1` (never bare `SET`, which bleeds across the pool). (2) **Alg allowlist** — every `jwt.ParseWithClaims` call passes `jwt.WithValidMethods([]string{"EdDSA"})` plus `WithExpirationRequired/WithAudience/WithIssuer`; the keyFunc returns the Ed25519 public key only and never trusts the header `alg`. (3) **Append-only audit** — `app_user` gets `INSERT, SELECT` only on `audit_events` (no `UPDATE`/`DELETE`); the `AuditEvent` is a struct with an explicit column set that structurally cannot hold a raw token (store `jti` only).

**Primary recommendation:** Build a single shared `internal/platform` layer first (config, db pool + tx-wrapper, jwt signer/verifier, audit writer, logging), encode the three invariants there, and prove each with a testcontainers-go integration test before the auth handlers exist. The data-layer tx-wrapper that issues `SET LOCAL` is the one convention the entire codebase inherits — get it right once.

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Tenant context injection (`SET LOCAL app.tenant_id`) | Data layer (repo tx-wrapper) | Database (RLS policy reads GUC) | App sets context per-tx; DB enforces it as the safety net |
| Cross-tenant denial | Database (RLS `FORCE`) | Data layer (explicit `WHERE tenant_id`) | RLS is the guarantee; the WHERE clause is defense-in-depth |
| Password hashing | API/service (`internal/platform/crypto`) | — | argon2id is CPU/RAM work done in-process at register/login |
| Token signing (EdDSA) | API/service (`internal/platform/jwt`) | — | Auth service holds the private key, signs access+refresh |
| Token validation / alg allowlist | API/service (PEP/verifier) | CDN/Static (`/.well-known/jwks.json` cacheable) | Validators verify locally via cached JWKS; no auth round-trip |
| Refresh rotation + family revoke | API/service | Database (`refresh_tokens`) + Redis (jti blocklist) | Durable family record in PG; fast reject in Redis |
| Brute-force lockout | API/service | Redis (counter + lockout key) | Ephemeral counter, TTL-expiring, per `(tenant,email)` |
| Audit write | API/service (synchronous INSERT) | Database (append-only grants) | Phase 1 is synchronous; DB grants enforce immutability |
| Migrations at boot | API/service boot (goose `NewProvider`) | Database (run as `migrations_user`) | Single-command startup; owner role applies schema |

## Standard Stack

This is the locked Phase 1 subset of the project stack. Versions verified against pkg.go.dev / GitHub releases on 2026-06-26.

### Core
| Library | Version | Purpose | Why Standard |
|---------|---------|---------|--------------|
| Go | 1.24+ | Language | matches pinned go.mod; pgx/otel/go-redis all require 1.24+ [CITED: CLAUDE.md] |
| `github.com/go-chi/chi/v5` | v5.3.0 | REST router (`/api/v1/auth/*`, `/.well-known/jwks.json`, `/healthz`, `/readyz`) | net/http-compatible, composable middleware [CITED: STACK.md] |
| `github.com/jackc/pgx/v5` + `/pgxpool` | v5.10.0 | Postgres driver + pool; runtime `DBTX` for sqlc | full SQL control = explicit tenant scoping; `BeginTx` for `SET LOCAL` [VERIFIED: pkg.go.dev] |
| `github.com/sqlc-dev/sqlc` (tool) | v1.31.1 | Type-safe query codegen → committed `internal/auth/db` | every generated method takes `tenantID`; compile-time SQL validation [CITED: CLAUDE.md] |
| `github.com/pressly/goose/v3` | v3.27.1 | Migrations at boot via `embed.FS` + `NewProvider` | runs as owner role at startup; `MigrationResult` reporting [VERIFIED: pkg.go.dev] |
| `github.com/golang-jwt/jwt/v5` | v5.3.1 | EdDSA sign/verify, `WithValidMethods` | `SigningMethodEdDSA`; allowlist defeats alg confusion [VERIFIED: pkg.go.dev] |
| `github.com/lestrrat-go/jwx/v2` | v2.1.6 | JWKS construction + auto-refresh validator cache | `jwk.FromRaw`, `jwk.NewSet`, `jwk.NewCache`; **v2 NOT v4** [VERIFIED: pkg.go.dev] |
| `github.com/redis/go-redis/v9` | v9.21.0 | jti blocklist + brute-force counter | atomic `SET/GET/DEL/INCR` + TTL [CITED: STACK.md] |
| `golang.org/x/crypto/argon2` | (x/crypto latest) | argon2id password hashing | OWASP memory-hard KDF; `argon2.IDKey` [CITED: OWASP] |
| `github.com/spf13/viper` | v1.21.0 | Config (`APP_` prefix, `AutomaticEnv`) | env+`.env`; fail-fast required-secret validation [CITED: CLAUDE.md] |
| `github.com/rs/zerolog` | latest | Structured logging (`tenant_id`,`actor_id`,`request_id`) | zero-alloc; `zerolog.Ctx(ctx)` propagation [CITED: CLAUDE.md] |
| `github.com/go-playground/validator/v10` | v10.30.3 | Boundary request validation (password policy ≥12) | tag-based; `WithRequiredStructEnabled()` [CITED: STACK.md] |

### Supporting
| Library | Version | Purpose | When to Use |
|---------|---------|---------|-------------|
| `github.com/jackc/pgx/v5/stdlib` | (in pgx v5) | `database/sql` adapter | goose `NewProvider` needs a `*sql.DB`; use `stdlib.OpenDB(connConfig)` with the `migrations_user` DSN [VERIFIED: pkg.go.dev] |
| `github.com/google/uuid` | latest | UUIDv7 PK/`tenant_id`/`user_id` generation | `uuid.NewV7()` — opaque, time-ordered, non-enumerable (D-15) [ASSUMED] |
| `github.com/testcontainers/testcontainers-go` + `modules/postgres` + `modules/redis` | v0.43.0 | Real PG+Redis in integration tests | the three guarantee tests run against real RLS + crypto (D-22) [CITED: STACK.md] |
| `github.com/stretchr/testify` | v1.x | `require`/`assert` for tests | standard Go test ergonomics [CITED: STACK.md] |
| `go.opentelemetry.io/otel` | v1.39.0 | span context wired from start (no-op exporter ok) | audit/logs carry trace IDs (D-23) [CITED: STACK.md] |

### Alternatives Considered
All "instead of" choices are already locked in CLAUDE.md "What NOT to Use" — do not revisit. Key reminders for the planner: **GORM** (hides tenant filter) → pgx+sqlc; **jwx v4** (needs `GOEXPERIMENT=jsonv2`) → jwx v2; **`dgrijalva/jwt-go`** (abandoned) → golang-jwt v5; **bare `database/sql`** → pgxpool; **bcrypt** (not the locked choice) → argon2id.

**Installation:**
```bash
# runtime deps (added to root go.mod — D-01 single module)
go get github.com/go-chi/chi/v5@v5.3.0
go get github.com/jackc/pgx/v5@v5.10.0
go get github.com/pressly/goose/v3@v3.27.1
go get github.com/golang-jwt/jwt/v5@v5.3.1
go get github.com/lestrrat-go/jwx/v2@v2.1.6
go get github.com/redis/go-redis/v9@v9.21.0
go get golang.org/x/crypto@latest          # argon2
go get github.com/spf13/viper@v1.21.0
go get github.com/rs/zerolog@latest
go get github.com/go-playground/validator/v10@v10.30.3
go get github.com/google/uuid@latest
# test deps
go get github.com/testcontainers/testcontainers-go@v0.43.0
go get github.com/testcontainers/testcontainers-go/modules/postgres@v0.43.0
go get github.com/testcontainers/testcontainers-go/modules/redis@v0.43.0
go get github.com/stretchr/testify@latest
# tools (installed, not imported)
go install github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1
```

**Version verification (run before locking go.mod):**
```bash
go list -m -versions github.com/golang-jwt/jwt/v5
go list -m -versions github.com/lestrrat-go/jwx/v2     # confirm 2.1.6 line, NOT v4
go list -m -versions github.com/pressly/goose/v3
```

## Package Legitimacy Audit

All packages are the locked, well-established choices from CLAUDE.md/STACK.md (already vetted at project-research time). No new or unknown packages are introduced by this phase.

| Package | Registry | Age | Downloads | Source Repo | Verdict | Disposition |
|---------|----------|-----|-----------|-------------|---------|-------------|
| go-chi/chi/v5 | Go modules | 7+ yrs | very high | github.com/go-chi/chi | OK | Approved |
| jackc/pgx/v5 | Go modules | 8+ yrs | very high | github.com/jackc/pgx | OK | Approved |
| pressly/goose/v3 | Go modules | 8+ yrs | high | github.com/pressly/goose | OK | Approved |
| golang-jwt/jwt/v5 | Go modules | official successor to jwt-go | very high | github.com/golang-jwt/jwt | OK | Approved |
| lestrrat-go/jwx/v2 | Go modules | mature | high | github.com/lestrrat-go/jwx | OK | Approved (pin v2, NOT v4) |
| redis/go-redis/v9 | Go modules | official client | very high | github.com/redis/go-redis | OK | Approved |
| golang.org/x/crypto | Go (official x repo) | official | very high | cs.opensource.google/go/x/crypto | OK | Approved |
| sqlc-dev/sqlc | Go modules | mature | high | github.com/sqlc-dev/sqlc | OK | Approved (tool) |
| testcontainers-go | Go modules | mature | high | github.com/testcontainers/testcontainers-go | OK | Approved |

**Packages removed due to [SLOP] verdict:** none
**Packages flagged as suspicious [SUS]:** none
*Note: `google/uuid` UUIDv7 (`uuid.NewV7`) is tagged `[ASSUMED]` only on the exact method name — confirm `uuid.NewV7()` exists in the pinned version (it does in recent google/uuid; alternative is `github.com/gofrs/uuid` if not). The package itself is canonical.*

## Architecture Patterns

### System Architecture Diagram

```
                         docker-compose up
   ┌──────────────────────────────────────────────────────────────┐
   │  auth service (chi, :8080)                                     │
   │                                                                │
   │  POST /api/v1/auth/login ──► validate(body) ──► load user by   │
   │       (tenant_id, email, password)              (tenant,email) │
   │                                   │                            │
   │                                   ▼                            │
   │                       argon2id.Verify(hash, pw)                │
   │                          │ ok            │ fail                │
   │                          ▼               ▼                     │
   │             issue access(EdDSA,15m)   incr Redis fail-counter  │
   │             + refresh(7d, rotated)    + lockout check          │
   │             store refresh hash (PG)   + audit(FAILED)          │
   │             + audit(LOGIN)                                     │
   │                          │                                     │
   │  POST /api/v1/auth/refresh ──► verify refresh ──► rotate:      │
   │       (consume old jti, detect reuse → family revoke)          │
   │                          │                                     │
   │  POST /api/v1/auth/revoke ──► add jti → Redis blocklist        │
   │                                   + mark family revoked (PG)   │
   │                          │                                     │
   │  GET /.well-known/jwks.json ──► jwk.Set{ Ed25519 pub, kid }    │
   │       (Cache-Control: max-age)                                 │
   │                                                                │
   │  every DB op ─► pool.BeginTx ─► SET LOCAL app.tenant_id=$1     │
   │                 ─► sqlc query (WithTx) ─► Commit               │
   └────────┬──────────────────────────────────┬───────────────────┘
            │                                   │
   ┌────────▼─────────┐               ┌─────────▼──────────┐
   │ PostgreSQL       │               │ Redis              │
   │  app_user (runtime, non-owner)   │  bf:{tenant}:{email}  (counter+TTL) │
   │  migrations_user (owner, boot)   │  revoked:jti:{jti}    (blocklist)   │
   │  RLS FORCE on tenant tables      └────────────────────┘
   │  audit_events: INSERT/SELECT only for app_user
   └──────────────────┘
```

### Recommended Project Structure (Phase 1 subset of ARCHITECTURE.md)
```
cmd/
  auth/main.go            # entrypoint: load config → connect+ping (retry) → goose Up → start chi
  seed/main.go            # idempotent seed: acme+globex, one admin each, roles tenant_admin+member
internal/
  auth/
    handler/              # chi handlers: login, refresh, revoke, jwks, healthz
    service/              # token issuance, refresh rotation, revocation logic
    repo/                 # sqlc-backed repositories (all tx-wrapped, SET LOCAL)
    db/                   # sqlc generated code (committed)
  platform/
    config/               # viper loader, fail-fast required-secret validation
    db/                   # pgxpool init, tx-wrapper (RunInTenantTx), stdlib *sql.DB for goose
    jwt/                  # EdDSA signer, verifier (WithValidMethods), key loader, JWKS builder
    audit/                # AuditEvent struct + synchronous Writer
    crypto/               # argon2id hash + verify (encoded PHC string)
    redis/                # client init + key-builder functions
    logging/              # zerolog setup + request-id middleware
migrations/               # 00001_init.sql ... (goose, embed.FS), sequential
keys/                     # dev-only Ed25519 keypair (CLEARLY labelled dev-only)
internal/<svc>/dto/       # hand-written JSON DTOs (none in Phase 1 edge-REST-only; the PDP/S2S DTOs arrive in P2/P3)
deploy/docker-compose.yml
.env.example
Makefile                  # up, seed, test, migrate, proto
```

### Pattern 1: RLS Role Model + `SET LOCAL` Repository Wrapper (THE core invariant)
**What:** Two DB roles, `FORCE ROW LEVEL SECURITY`, and a transaction wrapper that sets the tenant GUC per transaction.
**When to use:** Every tenant-scoped data access in the entire codebase. No exceptions.

**Migration DDL (run as `migrations_user`, the table owner):**
```sql
-- Source: PostgreSQL docs + AWS RLS guidance [CITED: PITFALLS.md]
-- +goose Up
-- Roles: create the non-owner app role. migrations_user owns everything.
-- (CREATE ROLE typically lives in a bootstrap step; in PoC it can be a
--  -- +goose NO TRANSACTION migration or a docker init SQL.)
CREATE TABLE tenants (
    id          uuid PRIMARY KEY,            -- UUIDv7 (D-15)
    slug        text NOT NULL UNIQUE,        -- 'acme','globex'
    status      text NOT NULL DEFAULT 'active',  -- active|suspended
    created_at  timestamptz NOT NULL DEFAULT now(),
    deleted_at  timestamptz                  -- soft delete (D-25)
);

CREATE TABLE users (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants(id),
    email         text NOT NULL,
    password_hash text NOT NULL,             -- argon2id PHC string
    status        text NOT NULL DEFAULT 'active',  -- active|suspended|invited
    created_at    timestamptz NOT NULL DEFAULT now(),
    deleted_at    timestamptz,
    UNIQUE (tenant_id, email)                -- per-tenant uniqueness (D-05)
);

-- Tenant-scoped tables: enable + FORCE so even the owner is filtered.
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;   -- <-- without FORCE, owner bypasses RLS
CREATE POLICY tenant_isolation ON users
    USING (tenant_id = current_setting('app.tenant_id')::uuid);

-- app_user is a NON-OWNER. Grant only what runtime needs.
GRANT SELECT, INSERT, UPDATE, DELETE ON users TO app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON tenants TO app_user;
-- audit_events is append-only for app_user (see Audit pattern below).
```

**Go transaction wrapper — the single convention (D-13):**
```go
// internal/platform/db/tx.go
// Every repository method runs through this. SET LOCAL (NOT SET) is rolled
// back at tx end, so a pooled connection never bleeds tenant context.
func RunInTenantTx(ctx context.Context, pool *pgxpool.Pool, tenantID string,
    fn func(q *gen.Queries) error) error {
    tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
    if err != nil { return err }
    defer tx.Rollback(ctx) // no-op after Commit

    // SET LOCAL — scoped to THIS transaction only. Parameterize safely:
    // current_setting in the policy casts to uuid, so pass a validated UUID.
    if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenantID); err != nil {
        return err
    }
    if err := fn(gen.New(tx)); err != nil { // sqlc Queries bound to the tx (DBTX)
        return err
    }
    return tx.Commit(ctx)
}
```
**Why `set_config(..., true)` instead of `SET LOCAL`:** `SET LOCAL` cannot bind a `$1` placeholder; `set_config(key, value, is_local=true)` is the parameterizable equivalent and is local to the transaction. This avoids string-interpolating the tenant id into SQL. [VERIFIED: PostgreSQL set_config semantics]

**sqlc + pgxpool DBTX:** sqlc (with `sql_package: "pgx/v5"`) generates `type DBTX interface { Exec/Query/QueryRow... }`, which both `*pgxpool.Pool` and `pgx.Tx` satisfy. `gen.New(tx)` returns a `*Queries` bound to the transaction so every generated query inherits the `SET LOCAL` context. Generated method signatures carry `tenantID` as a parameter (e.g. `GetUserByEmail(ctx, GetUserByEmailParams{TenantID, Email})`) — compile-time tenant scoping (D-13, code_context). [VERIFIED: pkg.go.dev pgx v5 + CLAUDE.md]

### Pattern 2: EdDSA Issuance + JWKS Endpoint
**What:** Sign access/refresh with Ed25519; expose the public key as a JWK set with a stable `kid`.
**When to use:** Token issuance + the `/.well-known/jwks.json` route.

```go
// Source: pkg.go.dev golang-jwt/jwt v5.3.x [VERIFIED]
// Sign (access token, 15-min TTL)
claims := jwt.MapClaims{
    "iss":       cfg.AuthIssuer,            // D-20
    "aud":       "platform-api",            // fixed audience (D-20)
    "sub":       userID,
    "jti":       uuid.NewString(),
    "iat":       now.Unix(),
    "exp":       now.Add(15 * time.Minute).Unix(),
    "tenant_id": tenantID,
    "roles":     roles,                     // names only — NO permissions (AUTH-05)
}
tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
tok.Header["kid"] = cfg.SigningKID         // must set manually (D-12)
signed, err := tok.SignedString(edPrivKey) // ed25519.PrivateKey

// Verify (any validation path) — THE alg-allowlist invariant (AUTH-04)
parsed, err := jwt.ParseWithClaims(raw, &Claims{},
    func(t *jwt.Token) (any, error) { return edPubKey, nil }, // returns pub key, ignores header alg
    jwt.WithValidMethods([]string{"EdDSA"}), // rejects alg=none / HS256 BEFORE keyFunc trust
    jwt.WithExpirationRequired(),
    jwt.WithAudience("platform-api"),
    jwt.WithIssuer(cfg.AuthIssuer),
)
```

```go
// Source: pkg.go.dev lestrrat-go/jwx v2.1.6 [VERIFIED]
// Build JWKS once at boot (or per-request from a cached Set).
key, _ := jwk.FromRaw(edPubKey)            // ed25519.PublicKey -> jwk.Key
_ = key.Set(jwk.KeyIDKey, cfg.SigningKID)  // stable kid (D-12)
_ = key.Set(jwk.AlgorithmKey, jwa.EdDSA)
_ = key.Set(jwk.KeyUsageKey, "sig")
set := jwk.NewSet()
_ = set.AddKey(key)                        // ARRAY so rotation is possible (D-12)
// handler: w.Header().Set("Cache-Control","public, max-age=900"); json.NewEncoder(w).Encode(set)
```
Validators (Phase 2/3, and any internal check now) use `jwk.NewCache(ctx)` + `cache.Register(jwksURL, jwk.WithMinRefreshInterval(15*time.Minute))` + `cache.Get(ctx, jwksURL)` for the ~15-min auto-refresh (D-27). [VERIFIED: pkg.go.dev]

**Dev keys (D-11):** load Ed25519 from `keys/` (committed, dev-only, README-flagged) but allow `APP_SIGNING_KEY_PATH` / PEM env override. Deterministic across restarts so the `alg=none` test has a stable key. Use `crypto/ed25519` + `encoding/pem`. Production path = KMS/Vault (document only).

### Pattern 3: Refresh Rotation + Reuse Detection (rotate-on-use family revoke)
**What:** Each refresh consumes the old token and issues a new one in the same family; replay of a consumed token revokes the whole family.
**When to use:** `POST /api/v1/auth/refresh`.

```sql
-- refresh_tokens (tenant-scoped, hashed) — D-09
CREATE TABLE refresh_tokens (
    jti          uuid PRIMARY KEY,           -- the token's jti
    tenant_id    uuid NOT NULL,
    user_id      uuid NOT NULL,
    family_id    uuid NOT NULL,              -- rotation family root
    token_hash   bytea NOT NULL,             -- SHA-256 of the opaque refresh secret
    expires_at   timestamptz NOT NULL,       -- 7 days
    consumed_at  timestamptz,                -- set when rotated
    revoked_at   timestamptz,                -- set on family revoke
    created_at   timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON refresh_tokens
    USING (tenant_id = current_setting('app.tenant_id')::uuid);
```

**Algorithm:**
1. Client presents refresh token (opaque random string + its jti, or a JWT-shaped refresh — opaque is simpler/safer).
2. Look up by jti; recompute `SHA-256(presented)` and constant-time compare to `token_hash`.
3. **If row missing OR `revoked_at IS NOT NULL` OR `consumed_at IS NOT NULL` (already used) → REUSE/THEFT signal:** revoke the entire `family_id` (`UPDATE ... SET revoked_at = now() WHERE family_id = $1`), add all family jti to the Redis blocklist, audit `verdict=DENY action=refresh reason=reuse_detected`, return 401.
4. Else (valid, unconsumed, unexpired): set `consumed_at = now()` on the old row, insert a new row with the same `family_id` + new jti, add old jti to Redis blocklist, issue new access + refresh, audit `action=refresh verdict=ALLOW`.
5. Re-check user + tenant status (suspended/deleted → deny, D-25).

**What to hash with:** SHA-256 is correct here (the refresh secret is a high-entropy random value, not a low-entropy password — argon2id is unnecessary and slow for this). Generate 32 bytes from `crypto/rand`. [ASSUMED — standard practice; confirm in discuss if SHA-256 vs HMAC-with-server-key is preferred]

**Revocation (`POST /api/v1/auth/revoke`, D-08/AUTH-03):** add jti → `revoked:jti:{jti}` in Redis with TTL = remaining token life; mark `revoked_at` in PG (durable, survives Redis flush). Refresh path checks Redis first (fast reject), PG as source of truth.

### Pattern 4: argon2id Hashing (D-04, D-26)
**What:** Memory-hard password hashing with an encoded PHC string.
```go
// Source: golang.org/x/crypto/argon2 + OWASP params [VERIFIED: OWASP]
// OWASP minimum (2024/2025 cheat sheet): m=19456 KiB (19 MiB), t=2, p=1
const (
    argonMemKiB  = 19456 // 19 MiB
    argonTime    = 2     // iterations
    argonThreads = 1     // parallelism
    argonSaltLen = 16    // bytes
    argonKeyLen  = 32    // bytes
)
salt := make([]byte, argonSaltLen); _, _ = rand.Read(salt)
hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemKiB, argonThreads, argonKeyLen)
// Encode as PHC: $argon2id$v=19$m=19456,t=2,p=1$<b64salt>$<b64hash>
// Verify: re-derive with the params parsed from the stored string; subtle.ConstantTimeCompare.
```
Password policy (≥12 chars + basic complexity) enforced at the boundary via `go-playground/validator` BEFORE hashing (D-26). [VERIFIED: OWASP; params are the documented minimum — discretion to raise per D-79 area]

### Pattern 5: Synchronous Append-Only Audit (D-16, D-17, AUDIT-01/02)
```sql
CREATE TABLE audit_events (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL,
    actor_id      uuid,                      -- nullable: failed login may have no known actor
    action        text NOT NULL,            -- 'login'|'refresh'|'revoke'|'login_failed'
    resource_type text,
    resource_id   uuid,
    verdict       text NOT NULL,            -- 'ALLOW'|'DENY'
    reason        text,
    request_id    text NOT NULL,
    ip            inet,
    created_at    timestamptz NOT NULL DEFAULT now()
);
-- Append-only for the runtime role: NO update/delete.
GRANT INSERT, SELECT ON audit_events TO app_user;
REVOKE UPDATE, DELETE ON audit_events FROM app_user;
-- (RLS optional here; audit is queried tenant-scoped too — apply same FORCE policy.)
```
```go
// AuditEvent is a struct with an explicit column set. It STRUCTURALLY cannot
// hold a raw token — there is no token field. Log jti only, never the token.
type AuditEvent struct {
    TenantID, ActorID, Action, ResourceType, ResourceID string
    Verdict, Reason, RequestID, IP string
}
// Write synchronously inside the request path (D-16); ordered + guaranteed.
```
**No-leak guarantee:** the struct has no `token`/`password`/`secret` field; the failed-login path audits `reason="invalid_credentials"` (generic) and never the submitted password. Test greps the table for `eyJ` (JWT prefix) → must be zero rows.

### Anti-Patterns to Avoid (THE landmines — planner must encode tests for each)
- **Bare `SET` (not `SET LOCAL`/`set_config(...,true)`) for tenant context:** session-scoped, bleeds across pooled connections → silent cross-tenant leak under concurrency. The wrapper in Pattern 1 is the only sanctioned path.
- **Running the app as the table owner / a `BYPASSRLS` / superuser role:** RLS silently skipped. App MUST connect as non-owner `app_user`; `FORCE ROW LEVEL SECURITY` on every tenant table closes even the owner case.
- **`jwt.Parse`/`ParseWithClaims` without `WithValidMethods(["EdDSA"])`:** enables `alg=none` (200/500 instead of 401) and alg-confusion. Never derive alg from the header.
- **Logging `req.Header` / the `Authorization` value / the raw token anywhere:** audit log becomes a token store. Structured `AuditEvent` only; `jti` not token.
- **(Out of scope, note only):** default-allow PDP is a Phase 2 concern — Phase 1 issues `roles[]` and defines RBAC tables but performs NO authorization evaluation.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Password hashing | custom PBKDF/SHA loop | `x/crypto/argon2.IDKey` + PHC encoding | memory-hard, side-channel-aware; rolling your own is a CVE generator |
| JWT sign/verify + alg enforcement | manual base64/HMAC | golang-jwt v5 `WithValidMethods` | alg-confusion is the #1 JWT bug class |
| JWKS JSON shape | hand-written JWK map | jwx v2 `jwk.FromRaw`/`NewSet` | correct `kty=OKP`, `crv=Ed25519`, `x` encoding for Ed25519 is easy to get wrong |
| Tenant context per request | inline `SET` strings | `RunInTenantTx` + `set_config(...,true)` | pool-bleed is invisible until prod concurrency |
| Migrations runner | shell scripts / manual SQL | goose v3 `NewProvider` + embed.FS | versioning, transaction wrapping, ordering, status |
| SQL → Go mapping | reflection/ORM | sqlc generated `Queries` | tenant_id in every signature = compile-time safety |
| Config + secret validation | `os.Getenv` scattered | viper `AutomaticEnv` + boot validation | fail-fast on missing DSN/key (D-18) |
| UUIDv7 | timestamp+rand hack | `uuid.NewV7()` | spec-correct ordering + entropy |

**Key insight:** In an IAM service, every hand-rolled crypto/tenant primitive is a latent security incident. The locked stack exists precisely to make the secure path the default path — the planner's job is to ensure tasks USE these primitives, never reimplement them.

## Runtime State Inventory

> Greenfield project — no existing runtime state. This is the first phase of a new codebase; nothing is stored, registered, or built yet. (Section retained for completeness; no migration of existing state applies.)

| Category | Items Found | Action Required |
|----------|-------------|------------------|
| Stored data | None — greenfield | none |
| Live service config | None — greenfield | none |
| OS-registered state | None — greenfield | none |
| Secrets/env vars | None yet; this phase DEFINES them (`APP_DATABASE_URL`, `APP_MIGRATIONS_DATABASE_URL`, `APP_REDIS_URL`, `APP_SIGNING_KEY_PATH`/`APP_SIGNING_KEY_PEM`, `APP_SIGNING_KID`) | create `.env.example` with safe dev defaults (D-32) |
| Build artifacts | None yet | none |

## Common Pitfalls

### Pitfall 1: goose needs `database/sql`, runtime uses pgxpool
**What goes wrong:** `goose.NewProvider(dialect, db, fsys)` requires a `*sql.DB`, but the app's runtime data layer is `*pgxpool.Pool`. Wiring goose to the pool fails to compile.
**Why it happens:** two different DB handles for two different concerns (migrations as owner vs queries as app_user).
**How to avoid:** at boot, open a **separate** `*sql.DB` via `pgx/v5/stdlib` using the **`migrations_user` DSN** (`APP_MIGRATIONS_DATABASE_URL`), run `provider.Up(ctx)`, then close it. Open the `pgxpool.Pool` with the **`app_user` DSN** (`APP_DATABASE_URL`) for all runtime queries. Two roles, two DSNs, two handles — this is the mechanism that enforces the owner/non-owner split (D-13/D-14).
**Warning signs:** single DSN in `.env`; pgxpool passed to goose.

### Pitfall 2: `CREATE ROLE` inside a goose transactional migration
**What goes wrong:** role creation + some `ALTER` statements don't compose well inside the default transaction-wrapped migration, and roles are cluster-global (not per-DB).
**How to avoid:** create `app_user` / `migrations_user` either in a docker-entrypoint init SQL (`deploy/` mounted to `/docker-entrypoint-initdb.d/`) or a `-- +goose NO TRANSACTION` migration. Keep `GRANT`/`POLICY`/`FORCE` statements in normal numbered migrations.
**Warning signs:** migration 00001 fails with "CREATE ROLE cannot run inside a transaction block."

### Pitfall 3: `current_setting('app.tenant_id')` errors when unset
**What goes wrong:** if a query runs outside `RunInTenantTx`, `current_setting('app.tenant_id')` raises `unrecognized configuration parameter` and the request 500s (or worse, a developer adds a default that disables isolation).
**How to avoid:** use `current_setting('app.tenant_id', true)` (missing_ok) in the policy to return NULL when unset, and write the policy as `USING (tenant_id = current_setting('app.tenant_id', true)::uuid)` — an unset GUC yields NULL, the comparison is NULL → **zero rows** (fail-closed). Never default the GUC to a real tenant.
**Warning signs:** any query path that doesn't go through the wrapper; a `coalesce(current_setting(...), '<some-uuid>')`.

### Pitfall 4: jwx version drift to v4
**What goes wrong:** `go get github.com/lestrrat-go/jwx/v4` (or an editor auto-import) pulls v4, which requires `GOEXPERIMENT=jsonv2` and breaks `go build`.
**How to avoid:** pin v2.1.6; add a CI check / golangci or a `go mod` review step; import path is `.../jwx/v2/jwk`, `.../jwx/v2/jwa`.
**Warning signs:** build error mentioning `jsonv2` or `GOEXPERIMENT`.

### Pitfall 5: refresh-token reuse window
**What goes wrong:** rotating without marking the old token consumed atomically allows a race where a stolen token and the legitimate client both refresh.
**How to avoid:** do the consume+insert inside one `RunInTenantTx` transaction; the `consumed_at` check + update is the serialization point. Reuse of a consumed jti triggers family revoke.

## Code Examples

### Boot sequence (cmd/auth/main.go)
```go
// Source: composed from goose v3 + pgx v5 verified APIs
cfg := config.MustLoad()                 // viper; fail-fast on missing secrets (D-18)
log := logging.New(cfg.LogLevel)

// 1. migrations as owner (separate database/sql handle)
sqlDB, _ := stdlib.OpenDB(*mustParse(cfg.MigrationsDSN))
prov, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS) // embed.FS
if err != nil { log.Fatal().Err(err).Msg("goose provider") }
if _, err := prov.Up(ctx); err != nil { log.Fatal().Err(err).Msg("migrate") }
_ = prov.Close(); _ = sqlDB.Close()

// 2. runtime pool as app_user (with connect+ping retry/backoff, D-30)
pool := db.MustConnect(ctx, cfg.AppDSN)  // pgxpool, max~10/min~2
rdb := redisx.MustConnect(ctx, cfg.RedisURL)

// 3. signer + JWKS
signer := jwtx.LoadSigner(cfg)           // ed25519 from keys/ or env, kid
// 4. routes
r := chi.NewRouter()
r.Use(logging.RequestID, logging.Inject(log))
r.Get("/.well-known/jwks.json", handler.JWKS(signer))
r.Get("/healthz", handler.Healthz); r.Get("/readyz", handler.Readyz(pool, rdb))
r.Route("/api/v1/auth", func(r chi.Router) {
    r.Post("/login", h.Login); r.Post("/refresh", h.Refresh); r.Post("/revoke", h.Revoke)
})
```

### Error envelope (D-19)
```go
type APIError struct {
    Error     string `json:"error"`     // machine code
    Message   string `json:"message"`   // generic for auth ("invalid credentials")
    RequestID string `json:"request_id"`
}
// 401 = unauthenticated; 403 = authorized-but-denied. Login NEVER reveals
// whether tenant/email existed (no enumeration).
```

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| RS256 JWT | EdDSA/Ed25519 | mainstream since ~2022 | 64-byte sigs, faster verify, simpler keys (D-11) |
| bcrypt | argon2id | OWASP top recommendation | memory-hard, GPU-resistant (D-04) |
| `database/sql` + manual scan | pgx v5 + sqlc | pgx v5 era | type-safe, tenant_id in signatures |
| Long-lived tokens | 15-min access + rotated refresh + jti blocklist | OAuth BCP | bounded staleness, revocable (D-07/08) |
| ORM tenant filter | RLS `FORCE` + `SET LOCAL` | RLS hardening guidance | DB-enforced isolation safety net |
| goose `Up(db, dir)` global funcs | `goose.NewProvider(...)` instance API | goose v3.5+ | embeddable at boot, no globals [VERIFIED] |
| jwx `jwk.New` | `jwk.FromRaw` (v2) | jwx v2 | (v2.x→ later renamed `jwk.Import`; FromRaw correct for 2.1.6) |

**Deprecated/outdated:** `dgrijalva/jwt-go` (archived, CVEs → golang-jwt v5); `gorilla/mux` (archived → chi); jwx v4 for this build (needs GOEXPERIMENT).

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | Refresh secret hashed with SHA-256 (not HMAC-with-server-key or argon2id) | Pattern 3 | LOW — both secure for high-entropy secrets; HMAC adds pepper. Confirm preference. |
| A2 | `uuid.NewV7()` exists in pinned `google/uuid` | Supporting stack | LOW — verify at install; fallback `gofrs/uuid` |
| A3 | Opaque refresh token (random 32B) rather than a JWT-shaped refresh | Pattern 3 | LOW — opaque is simpler/safer; CONTEXT says "refresh token" without shape |
| A4 | Roles + migrations roles created via docker init SQL or NO TRANSACTION migration | Pitfall 2 | MEDIUM — affects migration ordering; planner must place role creation correctly |
| A5 | argon2id at OWASP minimum (m=19MiB,t=2,p=1); discretion to raise | Pattern 4 | LOW — D-79 explicitly leaves params to discretion |
| A6 | `set_config('app.tenant_id', $1, true)` used instead of literal `SET LOCAL` for parameterization | Pattern 1 | LOW — semantically equivalent, transaction-local; widely used |

**These are the only `[ASSUMED]` items.** Everything else is verified against pkg.go.dev / OWASP or cited from locked CONTEXT/CLAUDE/PITFALLS.

## Open Questions

1. **Refresh token shape (opaque vs JWT) and hash method (SHA-256 vs HMAC pepper)**
   - What we know: stored hashed in PG, jti tracked, family rotation (D-09).
   - What's unclear: exact wire format + hash primitive (A1, A3).
   - Recommendation: opaque 32-byte random, store SHA-256; revisit if discuss-phase prefers HMAC pepper.

2. **Where role creation (`app_user`/`migrations_user`) lives**
   - What we know: two roles required (D-13).
   - What's unclear: docker init SQL vs first migration (A4).
   - Recommendation: docker-entrypoint init SQL for role creation (cluster-global, idempotent-ish); GRANT/POLICY/FORCE in numbered goose migrations owned by `migrations_user`.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| Docker daemon | docker-compose + testcontainers-go | ✗ (not verified in this env) | — | none — required for `make test` and `make up` |
| Go 1.24+ | build | ✗ (not verified) | — | none |
| sqlc CLI | data-layer codegen (`make`) | ✗ (not verified) | — | commit generated `internal/auth/db` so build doesn't need it |
| IDL/codegen contract toolchain | service contracts (not used — hand-written JSON DTOs) | ✗ | — | N/A — JSON DTOs + chi routers (D-24) |

**Missing dependencies with no fallback:** Docker + Go toolchain must be present on the dev/CI machine for the guarantee tests (testcontainers spins real PG+Redis). The planner should add an early task to verify `docker info` and `go version` before integration tests run. *(Probes not run here — greenfield env has no project toolchain installed yet; planner/executor must verify on the target machine.)*

## Validation Architecture

> Nyquist validation is ENABLED (`workflow.nyquist_validation: true`). Integration tests run against real Postgres + Redis via testcontainers-go (D-22). The three guarantee tests are first-class deliverables.

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Go `testing` + `testify` (`require`) + `testcontainers-go` v0.43.0 (`modules/postgres`, `modules/redis`) |
| Config file | none — Go discovers `*_test.go`; `TestMain` starts/stops containers once per package |
| Quick run command | `go test ./internal/... -short -run Unit` (unit only, no containers) |
| Full suite command | `make test` → `go test ./... -count=1` (spins containers) |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| AUTH-01 | login → EdDSA JWT(15m) + refresh; JWKS returns matching pub key | integration | `go test ./internal/auth/... -run TestLoginIssuesEdDSA` | ❌ Wave 0 |
| AUTH-02 | refresh issues new access without re-login | integration | `go test ./internal/auth/... -run TestRefreshRotation` | ❌ Wave 0 |
| AUTH-03 | revoke → jti rejected on subsequent refresh (Redis blocklist) | integration | `go test ./internal/auth/... -run TestRevokeBlocksRefresh` | ❌ Wave 0 |
| AUTH-04 | `alg=none` (and `HS256`) token → 401, not 500/200 | unit+integration | `go test ./internal/platform/jwt/... -run TestAlgNoneRejected` | ❌ Wave 0 |
| AUTH-05 | access token carries `tenant_id`+`roles[]` only, no permissions | unit | `go test ./internal/platform/jwt/... -run TestClaimShape` | ❌ Wave 0 |
| TEN-01 | create tenant + seed first admin | integration | `go test ./internal/auth/... -run TestCreateTenantSeedsAdmin` | ❌ Wave 0 |
| TEN-02/03 | tenant-scoped reads; RLS active | integration | `go test ./internal/platform/db/... -run TestRLSScoped` | ❌ Wave 0 |
| TEN-04 | cross-tenant IDOR denied (RLS, no WHERE) | integration | `go test ./internal/platform/db/... -run TestCrossTenantDenied` | ❌ Wave 0 |
| AUDIT-01 | every auth event → audit row with required fields | integration | `go test ./internal/auth/... -run TestAuditOnEachEvent` | ❌ Wave 0 |
| AUDIT-02 | append-only (no UPDATE/DELETE for app_user); no token in rows | integration | `go test ./internal/platform/audit/... -run TestAuditAppendOnly` | ❌ Wave 0 |

### The Three Guarantee Tests (must be meaningful, non-trivially-passing)

1. **`alg=none` rejection (AUTH-04)** — *seam:* the shared `jwt.Verify` function. *Assert:* (a) a hand-crafted token with header `{"alg":"none"}` and no signature returns an error mapped to **401** (not 500, not nil error); (b) a token signed HS256 using the Ed25519 **public** key bytes as the HMAC secret is also rejected. *Non-trivial check:* the test must also prove a **legitimately signed EdDSA token passes** through the same function — otherwise a verifier that rejects everything would pass falsely. Build the malicious tokens manually (base64url header.payload + empty/forged sig) so the test doesn't depend on the library refusing to *create* them.

2. **RLS cross-tenant denial / IDOR (TEN-04)** — *seam:* `RunInTenantTx` + a raw `SELECT` with **no `WHERE tenant_id`**. *Setup:* seed tenant A (`acme`) and tenant B (`globex`), insert a user in each. *Assert:* inside `RunInTenantTx(ctx, pool, tenantA, ...)`, a bare `SELECT count(*) FROM users` (or `SELECT * FROM users WHERE id = <B's user id>`) returns **only A's rows / zero B rows**, connecting as **`app_user`**. *Non-trivial check:* the same query run with tenant B's context must return B's row (proves RLS filters by context, not by always returning empty); and a control query run as `migrations_user` WITHOUT `FORCE` would return both — assert `FORCE` is present. The query must omit the explicit tenant filter so the test proves **RLS itself** is the guard, not application code.

3. **Append-only audit (AUDIT-02)** — *seam:* a connection as `app_user` against `audit_events`. *Assert:* (a) `INSERT` succeeds; (b) `UPDATE audit_events SET ...` and `DELETE FROM audit_events` both fail with a **permission-denied** error (`42501`); (c) after exercising login/refresh/revoke/failed-login, `SELECT ... WHERE <any column> LIKE 'eyJ%'` returns **zero rows** (no JWT leaked) and no column contains the submitted password. *Non-trivial check:* the INSERT must succeed (proves the grant isn't simply "deny all"), and at least one real audit row must exist before the leak-grep (proves the grep ran against data).

### Sampling Rate
- **Per task commit:** `go test ./<touched-package>/... -count=1` (+ `-short` for fast unit subset)
- **Per wave merge:** `make test` (full suite incl. containers)
- **Phase gate:** full suite green + the three guarantee tests explicitly green before `/gsd-verify-work`

### Wave 0 Gaps
- [ ] `internal/platform/jwt/verify_test.go` — AUTH-04, AUTH-05 (alg allowlist + claim shape)
- [ ] `internal/platform/db/rls_test.go` — TEN-02/03/04 (RLS scoping + cross-tenant denial) + shared `testdb` container helper
- [ ] `internal/platform/audit/audit_test.go` — AUDIT-01/02 (append-only + no-leak)
- [ ] `internal/auth/auth_integration_test.go` — AUTH-01/02/03, TEN-01 (login/refresh/revoke round-trips)
- [ ] `internal/testsupport/containers.go` — shared `TestMain` helpers: `StartPostgres()` (applies migrations + creates `app_user`), `StartRedis()`, connection accessors for both roles
- [ ] Framework install: `go get` testcontainers modules (listed above) — none present yet (greenfield)

## Security Domain

> `security_enforcement: true`, ASVS level 1. This phase IS the security substrate.

### Applicable ASVS Categories
| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2 Authentication | yes | argon2id (D-04); generic login errors (no enumeration, D-19); brute-force lockout (D-06) |
| V3 Session Management | yes | short access TTL (15m); rotate-on-use refresh + jti blocklist revocation (D-07/08/09); status re-check at refresh (D-25) |
| V4 Access Control | yes (foundation) | RLS `FORCE` + `SET LOCAL` tenant isolation (D-13); per-tenant uniqueness (D-05); UUIDv7 anti-IDOR (D-15). (Authorization *evaluation* is Phase 2.) |
| V5 Input Validation | yes | `go-playground/validator` at boundary; password policy ≥12 (D-26) |
| V6 Cryptography | yes | EdDSA via golang-jwt (no hand-rolled); argon2id via x/crypto; `crypto/rand` for salts + refresh secrets; alg allowlist (AUTH-04) |
| V7 Errors & Logging | yes | structured zerolog + synchronous append-only audit; no secrets/tokens in logs or audit (AUDIT-02) |

### Known Threat Patterns for Go IAM + Postgres + JWT
| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Cross-tenant data read (IDOR) | Information Disclosure | RLS `FORCE` + `SET LOCAL`; non-owner `app_user`; UUIDv7 PKs |
| JWT alg=none / alg confusion | Spoofing/Tampering | `WithValidMethods(["EdDSA"])`; keyFunc returns pub key only |
| Refresh token theft/replay | Spoofing | rotate-on-use + reuse detection → family revoke; jti blocklist |
| Credential stuffing / brute force | Spoofing | per-`(tenant,email)` Redis counter + temporary lockout; audit failures |
| Token/secret leakage via logs | Information Disclosure | structured AuditEvent (no token field); jti only; grep-`eyJ` test |
| Audit tampering | Repudiation | append-only grants (REVOKE UPDATE/DELETE from app_user) |
| Pool tenant-context bleed | Information Disclosure | `SET LOCAL`/`set_config(...,true)` inside per-request tx (never bare `SET`) |
| SQL injection | Tampering | sqlc parameterized queries; no string-built SQL (tenant id via `set_config` param) |
| User/tenant enumeration | Information Disclosure | generic "invalid credentials" + uniform timing on login (D-19) |

## Sources

### Primary (HIGH confidence)
- [golang-jwt/jwt v5 pkg.go.dev](https://pkg.go.dev/github.com/golang-jwt/jwt/v5) — EdDSA sign, ParseWithClaims, WithValidMethods/WithExpirationRequired/WithAudience/WithIssuer, manual `kid` header, RegisteredClaims (verified v5.3.x)
- [lestrrat-go/jwx v2 jwk pkg.go.dev](https://pkg.go.dev/github.com/lestrrat-go/jwx/v2/jwk) — `jwk.FromRaw`, `Set`(KeyIDKey/AlgorithmKey), `jwk.NewSet`+`AddKey`, `jwk.NewCache`+`Register`+`Get` (verified v2.1.6)
- [pressly/goose v3 pkg.go.dev](https://pkg.go.dev/github.com/pressly/goose/v3) — `NewProvider(dialect, *sql.DB, fs.FS)`, `DialectPostgres`, `provider.Up(ctx)`, goose annotations, NO TRANSACTION (verified v3.27.1)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) — argon2id m=19456,t=2,p=1 minimum

### Secondary (MEDIUM confidence)
- `.claude/CLAUDE.md` — locked stack table, data-access pattern, token-signing, what-NOT-to-use
- `.planning/research/{SUMMARY,ARCHITECTURE,PITFALLS,STACK}.md` — versions, layered build order, the 15 pitfalls (1,2,3,14,15 are Phase 1)

### Tertiary (LOW confidence)
- pgx v5 / sqlc `DBTX` + `WithTx` pattern — cited from CLAUDE.md + pgx pkg.go.dev; tx-wrapper composition is standard idiom

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH — locked + versions verified against pkg.go.dev this session
- Architecture (RLS wrapper, JWT, JWKS, refresh, audit): HIGH — APIs verified; mechanics cross-checked against PITFALLS
- Pitfalls: HIGH — derived from project PITFALLS.md + confirmed library behaviors
- argon2id params: HIGH — OWASP cheat sheet direct

**Research date:** 2026-06-26
**Valid until:** 2026-07-26 (stable libs; re-verify jwx v2 vs v4 and goose API if revisited later)
