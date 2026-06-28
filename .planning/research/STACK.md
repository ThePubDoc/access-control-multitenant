# Technology Stack

**Project:** Multi-Tenant Access Control / IAM System
**Researched:** 2026-06-26
**Confidence:** MEDIUM (versions verified from pkg.go.dev and GitHub releases; architectural recommendations cross-checked against community sources)

## Recommended Stack

### Core Technologies

| Technology | Version | Purpose | Why Recommended |
|------------|---------|---------|-----------------|
| Go | 1.24+ | Primary language | Matches author strength; excellent `net/http` primitives; fast compilation; strong concurrency model for concurrent authz decisions |
| `github.com/go-chi/chi/v5` | v5.3.0 | REST/JSON router (edge + internal service-to-service) | 100% `net/http` compatible; zero external deps in core; composable middleware chain; better than Gin/Echo for gateway and internal-service code you control layer-by-layer; single router stack for both edge and S2S transport |
| `github.com/jackc/pgx/v5` | v5.10.0 | PostgreSQL driver | Fastest Go Postgres driver; higher perf than `database/sql`; `pgxpool` for connection pooling; `CollectRows`/`RowToStructByName` for type-safe mapping; full control over SQL = explicit `tenant_id` scoping in every query |
| `github.com/sqlc-dev/sqlc` (tool) | v1.31.1 | Type-safe SQL code generation | Generates Go structs + functions from `.sql` files; compile-time SQL validation; eliminates reflection-based ORM; single best choice for testable, auditable multi-tenant data access layer |
| `github.com/redis/go-redis/v9` | v9.21.0 | Token + decision cache | Official Redis Go client; RESP3; OpenTelemetry built-in; atomic `SET/GET/DEL` with TTL for refresh token blocklist and short-TTL authz decision cache |
| `github.com/pressly/goose/v3` | v3.27.1 | Schema migrations | SQL + Go migrations; `embed.FS` support for bundling migrations in binary; transaction-wrapped; `NewProvider` API for programmatic use at service boot |
| `github.com/golang-jwt/jwt/v5` | v5.3.1 | JWT sign + verify (user tokens) | Standard Go JWT library; EdDSA (Ed25519) and RS256 support; `RegisteredClaims`; `WithValidMethods()` prevents alg-substitution attacks; use for user-facing access/refresh tokens |
| `github.com/lestrrat-go/jwx/v2` | v2.1.6 | JWKS + key management | Full JOSE stack (JWK/JWS/JWE/JWT); auto-refresh JWKS cache; use alongside golang-jwt for exposing a `/.well-known/jwks.json` endpoint and parsing keys from JWK sets in service token validation |
| `github.com/spf13/viper` | v1.21.0 | Configuration | 12-factor config; reads env vars, YAML, TOML; `SetEnvPrefix` + `AutomaticEnv` + `SetEnvKeyReplacer` for `APP_DATABASE_URL` → `database.url` mapping |
| `github.com/rs/zerolog` | latest | Structured logging | Zero-allocation JSON logging; `zerolog.Ctx(ctx)` propagates logger through request context; structured fields for `tenant_id`, `user_id`, `request_id` in every log line |
| `github.com/go-playground/validator/v10` | v10.30.3 | Request validation | Tag-based struct validation; thread-safe singleton; use `WithRequiredStructEnabled()` for future v11 compatibility |

### Supporting Libraries

| Library | Version | Purpose | When to Use |
|---------|---------|---------|-------------|
| `net/http` middleware (stdlib + chi) | (stdlib) | HTTP middleware utilities | Auth, logging, recovery, selector middleware for HTTP servers — use plain `net/http` handlers / chi middleware on all internal services |
| `github.com/jackc/pgx/v5/pgxpool` | (included in pgx) | Connection pooling | Always use pgxpool (not pgx.Connect) in services; configures max connections, health checks |
| `go.opentelemetry.io/otel` | v1.39.0 | Distributed tracing | Traces and metrics stable as of v1.39; add `otelhttp` middleware on servers and clients; optional for PoC but wire the span context from the start so audit logs carry trace IDs |
| `go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp` | v0.x | HTTP OTel instrumentation | Wrap HTTP server/client with tracing; spans carry `tenant_id` as attribute |
| `github.com/stretchr/testify` | v1.x | Test assertions + mocks | `assert`/`require` for unit tests; `mock.Mock` for interface doubles; `suite.Suite` for setup/teardown — standard across entire Go ecosystem |
| `github.com/testcontainers/testcontainers-go` | v0.43.0 | Integration test containers | `modules/postgres` + `modules/redis` spin up real containers in tests; no stubs for data layer; use `TestMain` to start/stop once per test binary |
| `github.com/testcontainers/testcontainers-go/modules/postgres` | v0.43.0 | Postgres container | Real Postgres for migration + data layer integration tests |
| `github.com/testcontainers/testcontainers-go/modules/redis` | v0.43.0 | Redis container | Real Redis for token cache integration tests |

### Development / Build Tools

| Tool | Purpose | Notes |
|------|---------|-------|
| `goose` CLI | Migration management in development | `goose -dir ./migrations postgres $DSN up/down/status` |
| `sqlc` CLI | SQL → Go code generation | Run after editing `.sql` query files; output goes to `internal/<service>/db/` |
| `golangci-lint` | Multi-linter | Run in CI; catches common issues: shadow vars, unhandled errors, ineffectual assign |
| Docker + docker-compose | Local multi-service orchestration | `depends_on: condition: service_healthy` with `pg_isready` / `redis-cli ping` healthchecks; connection retry in each service's boot sequence |

API contracts are hand-written JSON request/response DTOs paired with chi routers — no IDL/codegen toolchain. HTTP DTOs live alongside each service's handler package; cross-service clients are thin typed JSON-over-HTTP wrappers.

## Service-to-Service Auth: Signed Service JWTs (not mTLS in PoC)

**Decision: Signed short-lived service JWTs, issued by the Auth/IAM service.**

Use mTLS (SPIFFE/SPIRE) for production. For the PoC, mTLS requires a running SPIRE agent/server and certificate rotation infrastructure that is disproportionate to demonstrate the S2S auth _pattern_. Instead:

1. Each service identity (e.g. `svc:expense-management`) gets a pre-shared RSA/EdDSA key pair at startup (from env/config).
2. The calling service signs a short-lived JWT (`iat`, `exp` = 60 s, `iss` = service name, `aud` = target service name, `sub` = service identity).
3. The receiving service validates: signature (via JWKS), `aud` matches itself, `exp` not expired.
4. The gateway attaches a `X-Service-Token` header to forwarded HTTP calls.

This demonstrates the S2S pattern cleanly while staying within docker-compose scope. Document SPIFFE/SPIRE as the production upgrade path in the design doc.

## Data Access Pattern for Multi-Tenancy

**Use pgx v5 + sqlc together. Do not use GORM.**

- sqlc generates `Queries` struct with methods like `GetUserByID(ctx, tenantID, userID)` — every generated method signature forces tenant scoping at the type level.
- pgxpool is the runtime; pass `*pgxpool.Pool` as the `db.DBTX` interface implementation.
- For PostgreSQL RLS as defense-in-depth: `SET LOCAL app.current_tenant = $1` in transaction-wrapped repository methods (use `pgx.BeginTx`); RLS policies on all tenant-scoped tables check `current_setting('app.current_tenant')`.
- Migration: goose applies schema at service boot via embedded `embed.FS` migrations directory.

GORM is excluded because it hides SQL behind magic scopes, making it easy to accidentally omit tenant filters, and its interface-based query builder is harder to test at isolation boundaries.

## Token Signing Algorithm

**Use EdDSA (Ed25519) for access tokens.**

- Smaller signatures (64 bytes) than RSA-2048 (256 bytes).
- Faster verification than RSA; comparable to ES256 but simpler key management.
- golang-jwt v5 supports `jwt.SigningMethodEdDSA` with `ed25519.PrivateKey` / `ed25519.PublicKey`.
- Expose Ed25519 public key as JWK via `/.well-known/jwks.json` using lestrrat-go/jwx v2.
- RS256 is the alternative if you need compatibility with existing JWKS-consuming infra (JWKS validators that don't support OKP key type); acceptable trade-off is documented.

## Audit Logging Approach

Write audit records synchronously into a dedicated `audit_events` Postgres table as part of the same transaction as the decision, or as a separate write immediately after (no message broker needed in PoC). Schema:

```
audit_events(id uuid, tenant_id uuid, actor_id uuid, actor_type text,
             resource_type text, resource_id uuid, action text,
             verdict text, policy_version text, metadata jsonb,
             created_at timestamptz)
```

Use zerolog to emit the same event as a structured log line for observability pipelines. In production: replace with a Kafka/Kinesis outbox pattern to prevent audit log writes from blocking the main request path.

## Installation

```bash
# Go runtime
go get github.com/go-chi/chi/v5@latest
go get github.com/jackc/pgx/v5@latest
go get github.com/redis/go-redis/v9@latest
go get github.com/pressly/goose/v3@latest
go get github.com/golang-jwt/jwt/v5@latest
go get github.com/lestrrat-go/jwx/v2@latest
go get github.com/spf13/viper@latest
go get github.com/rs/zerolog@latest
go get github.com/go-playground/validator/v10@latest
go get go.opentelemetry.io/otel@latest
go get go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp@latest

# Testing
go get github.com/stretchr/testify@latest
go get github.com/testcontainers/testcontainers-go@latest
go get github.com/testcontainers/testcontainers-go/modules/postgres@latest
go get github.com/testcontainers/testcontainers-go/modules/redis@latest

# Dev tools (install globally)
go install github.com/pressly/goose/v3/cmd/goose@latest
go install github.com/sqlc-dev/sqlc/cmd/sqlc@latest
go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
```

## Alternatives Considered

| Category | Recommended | Alternative | Why Not |
|----------|-------------|-------------|---------|
| Service-to-service transport | REST/JSON over HTTP (chi + net/http) | Binary RPC frameworks | One transport for edge and internal calls keeps the stack small; plain JSON-over-HTTP is trivially inspectable (curl, logs, audit), needs no IDL/codegen toolchain, and reuses the same chi middleware (auth, tenant context, logging) on both edge and S2S hops — the right call for a PoC where every authz decision must be transparent |
| HTTP router | chi v5 | Gin (v1), Echo (v4) | Gin and Echo add middleware wiring conventions that work against chi's composability; chi is more idiomatic net/http; for a gateway and internal services you fully control, chi's simplicity wins |
| ORM / data access | pgx v5 + sqlc | GORM v2 | GORM hides SQL; magic scopes can silently drop tenant filter; harder to unit test repository layer; type safety is weaker |
| JWT library | golang-jwt v5 | jose2go, lestrrat-go/jwx v2 for JWT signing | golang-jwt is purpose-built for sign/verify; jwx v2 is heavier; use jwx v2 _only_ for JWKS operations |
| JWKS / JWK | lestrrat-go/jwx v2 | lestrrat-go/jwx v4 | v4 requires `GOEXPERIMENT=jsonv2` (Go 1.26 experiment) — build constraint breaks standard `go build`; v2 is stable and complete |
| Logging | zerolog | log/slog (stdlib), zap | slog is fine for a simple PoC; zerolog has zero allocations and integrates cleanly with context propagation; zap is equally fast but more verbose config; zerolog's `zerolog.Ctx()` pattern is cleaner for request-scoped logging |
| Config | viper | envconfig (kelseyhightower), cleanenv | viper handles YAML + env in one API which is useful for docker-compose local config; envconfig is simpler but env-only |
| Migrations | goose v3 | golang-migrate | golang-migrate is more popular but goose has native Go function migrations and embed.FS support out of the box; goose v3 `NewProvider` integrates cleanly into service boot sequence |
| S2S auth (PoC) | Signed service JWTs | mTLS + SPIFFE/SPIRE | SPIRE requires sidecar agents, a server, and certificate issuance infrastructure — too much plumbing for a docker-compose PoC; JWT approach proves the pattern with the same security properties demonstrably |
| S2S auth (prod) | SPIFFE/SPIRE + mTLS | Service mesh (Istio, Linkerd) | Document SPIFFE as production upgrade; service mesh is a deployment platform decision outside scope |

## What NOT to Use

| Avoid | Why | Use Instead |
|-------|-----|-------------|
| GORM | Hides SQL from tenant scoping; easy to accidentally omit `tenant_id` filter; reflection-based type system weakens repository interface testability | pgx v5 + sqlc |
| lestrrat-go/jwx v4 | Requires `GOEXPERIMENT=jsonv2` build flag (Go 1.26 experiment) — breaks `go build` without it; not suitable for a standard PoC | lestrrat-go/jwx v2 |
| `dgrijalva/jwt-go` | Abandoned; archived GitHub repo; CVE history; v5 of golang-jwt is the official successor | `github.com/golang-jwt/jwt/v5` |
| gorilla/mux | Effectively unmaintained (archived); replaced by chi in the ecosystem | `github.com/go-chi/chi/v5` |
| `net/http` ServeMux alone for gateway | Lacks middleware composition primitives needed for authz, logging, rate limiting at gateway layer | chi v5 (wraps net/http) |
| `database/sql` as primary pgx interface | Loses pgx-specific features: LISTEN/NOTIFY, batch queries, pgx type system, `pgx.CollectRows` | `pgxpool.Pool` directly via pgx v5 interface |
| Redis 5.x / go-redis v8 | go-redis v9 import path changed to `github.com/redis/go-redis/v9`; v8 module is stale | `github.com/redis/go-redis/v9` |
| Cobra + manual config wiring | Unnecessary complexity for microservices that read config once at startup | viper with `AutomaticEnv()` |
| IDL/codegen contract toolchains | A small fixed set of internal endpoints does not justify a code-generation pipeline; hand-written JSON DTOs stay readable, diffable, and dependency-free | hand-written JSON DTOs + chi routers |

## Version Compatibility

| Package | Compatible With | Notes |
|---------|-----------------|-------|
| `pgx/v5` v5.10.0 | Go 1.25+, PostgreSQL 14+ | pgx v5 dropped older Go/Postgres compat; verify Go version in go.mod matches |
| `testcontainers-go` v0.43.0 | Docker 20.10+, Go 1.22+ | Requires Docker daemon on host or in CI; not compatible with `DOCKER_HOST` pointing to remote socket without config |
| `go-chi/chi/v5` v5.3.0 | Go 1.20+ | 100% `net/http` compatible; no transitive deps in core; tracks current Go releases |
| `go-redis/v9` v9.21.0 | Redis 6+, Go 1.24+ | RESP3 requires Redis 6+; RESP2 fallback available; `go.mod` requires Go 1.24 |
| `lestrrat-go/jwx/v2` v2.1.6 | Go 1.20+ | Do NOT upgrade to v4 without Go 1.26 experiment support in your build system |
| `otel` v1.39.0 | Go 1.24+ | v1.38 was last to support Go 1.23; pin Go 1.24+ in go.mod |
| `golang-jwt/jwt/v5` v5.3.1 | Go 1.21+ | Minimum Go 1.21 per v5.3.0 release notes |

## Sources

- [pgx v5 pkg.go.dev](https://pkg.go.dev/github.com/jackc/pgx/v5) — current version v5.10.0, feature set, MEDIUM confidence (webfetch)
- [golang-jwt v5 pkg.go.dev](https://pkg.go.dev/github.com/golang-jwt/jwt/v5) — current version v5.3.1, signing methods, MEDIUM confidence (webfetch)
- [go-redis v9 pkg.go.dev](https://pkg.go.dev/github.com/redis/go-redis/v9) — current version v9.21.0, API patterns, MEDIUM confidence (webfetch)
- [lestrrat-go/jwx v2 pkg.go.dev](https://pkg.go.dev/github.com/lestrrat-go/jwx/v2) — v2.1.6 stable; v4 requires GOEXPERIMENT, MEDIUM confidence (webfetch)
- [lestrrat-go/jwx v4 pkg.go.dev](https://pkg.go.dev/github.com/lestrrat-go/jwx/v4) — v4.0.2 requires GOEXPERIMENT=jsonv2; confirmed unsuitable for PoC, MEDIUM confidence (webfetch)
- [goose v3 pkg.go.dev](https://pkg.go.dev/github.com/pressly/goose/v3) — current version v3.27.1, MEDIUM confidence (webfetch)
- [sqlc releases](https://github.com/sqlc-dev/sqlc/releases) — v1.31.1, LOW confidence (websearch)
- [chi releases](https://github.com/go-chi/chi/releases) — v5.3.0, LOW confidence (websearch)
- [viper pkg.go.dev](https://pkg.go.dev/github.com/spf13/viper) — v1.21.0, MEDIUM confidence (webfetch)
- [testcontainers-go pkg.go.dev](https://pkg.go.dev/github.com/testcontainers/testcontainers-go) — v0.43.0, MEDIUM confidence (webfetch)
- [opentelemetry-go releases](https://github.com/open-telemetry/opentelemetry-go/releases) — v1.39.0, LOW confidence (websearch)
- [chi releases](https://github.com/go-chi/chi/releases) — v5.3.0 confirmed active, LOW confidence (websearch)
- [Multi-tenancy Postgres Go patterns](https://www.glukhov.org/post/2025/11/multitenant-database-patterns/) — RLS + pgx patterns, LOW confidence (websearch)
- [S2S JWT auth for microservices](https://microservices.io/post/architecture/2025/07/22/microservices-authn-authz-part-3-jwt-authorization.html) — JWT audience binding, LOW confidence (websearch)

---
*Stack research for: Multi-Tenant Access Control / IAM System (Go + REST/JSON over HTTP + PostgreSQL + Redis)*
*Researched: 2026-06-26*
