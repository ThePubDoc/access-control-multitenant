# Phase 3: API Gateway + S2S Security - Research

**Researched:** 2026-06-27
**Domain:** Go API gateway (chi REST edge → internal HTTP), audience-bound service JWTs (EdDSA token exchange / OBO), HTTP middleware auth
**Confidence:** HIGH

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions
- **D-01:** Gateway = chi REST edge holding hand-written HTTP clients to domain services; translates edge REST ↔ internal HTTP per route. Domain services (Phase 4) are HTTP/JSON. The PDP is called by the services' embedded PEP, NOT by the gateway.
- **D-02:** Single front door — the gateway fronts ALL `/api/v1/*`. Public passthrough (no JWT): `/api/v1/auth/{login,refresh,revoke}`, `/.well-known/jwks.json`, `/healthz` (reverse-proxied to the REST auth service). Everything else requires a valid JWT.
- **D-03:** Backend addresses from `APP_` env (`APP_AUTH_SVC_URL`, `APP_USER_SVC_ADDR`, `APP_EXPENSE_SVC_ADDR`, …) → docker-compose service names. Service discovery / mesh documented as the prod path.
- **D-04:** Token exchange — the gateway validates the user access token, then mints a NEW short-lived service JWT bound to the target service (`aud`=that service). The original user token never travels internally.
- **D-05:** The service JWT embeds OBO user context: `iss`=gateway, `aud`=target-service, `exp`(~60s), `sub`=user_id, `tenant_id`, `roles[]`, and an `act`/obo marker = gateway.
- **D-06:** The downstream service obtains `tenant_id` ONLY from the validated service-JWT claims (middleware → ctx) → `RunInTenantTx`. A raw/plaintext tenant header (e.g. `X-Tenant-Id`) is NEVER trusted (S2S-02). Missing/invalid token → reject.
- **D-07:** Dedicated service-signing Ed25519 key, distinct `kid` from the user-token key. The gateway is the sole minter in Phase 3; the public key is exposed via JWKS.
- **D-08:** ~60s TTL, audience-bound, `iss`=gateway; no jti blocklist (short TTL + audience binding is the replay mitigation).
- **D-09:** The receiving service's inbound HTTP middleware validates signature (EdDSA allowlist) + `iss`=gateway + `exp` + `aud`==self; wrong/missing/expired `aud` → `401 Unauthorized` (SC-3). Verification key fetched from the service JWKS via the jwx auto-refresh cache.
- **D-10:** Static declarative route→required-role map; the gateway checks JWT `roles[]` membership (simple membership — no hierarchy, no PDP call) → zero PDP latency (SC-4). e.g. `/api/v1/admin/*` → `tenant_admin`.
- **D-11:** Cross-tenant guard — tenant-addressable routes carry a tenant id in the path (`/api/v1/tenants/{tid}/...`); compare `{tid}` to the JWT's `tenant_id` → 403 on mismatch BEFORE proxying (SC-2). Non-tenant-addressed routes are implicitly JWT-tenant-scoped.
- **D-12:** Posture = authenticated-by-default (any post-public route requires a valid JWT); a role is required only where the map specifies.
- **D-13:** Gateway validates the user JWT via JWKS fetched from the auth service (jwx auto-refresh) + the existing `jwt.Verify` (EdDSA allowlist, `iss`, `aud`=platform-api). Public-route allowlist per D-02. D-19 401 envelope on missing/expired/invalid. Middleware order: `request-id → auth → coarse-RBAC → tenant-guard → proxy`.
- **D-14:** The gateway is stateless (no DB) — structured zerolog for edge denials (tenant_id, user_id, route, verdict, request_id); the authoritative AUDIT-01 rows stay at the PDP + auth. `request_id` correlates edge logs to downstream audit rows.
- **D-15:** HTTP middleware chains — gateway OUTBOUND: inject the minted service JWT (`Authorization: Bearer`) + request-id (`X-Request-Id`) header + bounded deadline. Service INBOUND: recovery → logging → service-JWT validation (→ ctx claims). Edge rate limiting DEFERRED.
- **D-16:** Testing — a test-only stub HTTP service recording received headers/validated claims. Guarantee tests: tenant_id propagation round-trip (SC-1), cross-tenant → 403 (SC-2), wrong-aud → 401 (SC-3), coarse-RBAC route role check (SC-4). testcontainers for JWKS/Redis where needed.

### Claude's Discretion
- Exact route→role map entries; service-JWT claim field names; gateway HTTP client pool/keepalive + proxy timeout tuning; JWKS cache refresh interval; stub-service internals.

### Deferred Ideas (OUT OF SCOPE)
- Edge rate limiting (per-tenant/IP token bucket) — prod hardening.
- Domain→domain S2S (services calling each other) — Phase 4+; Phase 3's minter is the gateway only.
- mTLS / SPIFFE/SPIRE — production S2S upgrade path (design-doc only).
- Gateway-side DB audit — chose stateless edge + structured logs + downstream audit (D-14).
- Real domain services + full docker-compose demo — Phase 4. No real domain-service business logic; the stub HTTP server suffices.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| DOM-01 | API gateway terminates REST, validates tokens, applies coarse authz at the edge, and routes to HTTP services | chi edge (existing `cmd/auth/router.go` pattern) + JWT validation middleware (existing `jwt.Verify`) + static route→role map (mirror `pap` gate) + hand-written HTTP clients (mirror `internal/authz/client.go`). §Gateway Service, §Coarse RBAC + Tenant Guard. |
| S2S-01 | Internal HTTP calls authenticated with short-lived, audience-bound signed service tokens | Token exchange: extend `jwt.Signer` with a SECOND Ed25519 key (distinct kid), mint ~60s `aud`-bound OBO tokens, expose both keys in JWKS. §Token Exchange / Service-JWT Mint, §Receiving Middleware. |
| S2S-02 | User context propagates across hops (on-behalf-of) WITHOUT trusting forwarded plaintext identity headers | tenant_id/sub/roles travel only inside the signed service-JWT claims; downstream reads from validated claims in ctx (never a raw header) → `RunInTenantTx`. §Receiving Middleware, Pitfall: Forged identity header. |
</phase_requirements>

## Summary

Phase 3 introduces `cmd/gateway`: a chi REST edge that validates the inbound user JWT against the auth service's JWKS, enforces coarse route-level RBAC from claims, guards path-embedded tenant ids, then performs a **token exchange** — minting a fresh ~60s audience-bound EdDSA service JWT that carries the user's on-behalf-of context (sub, tenant_id, roles, act=gateway) — and forwards it over internal HTTP to a downstream service. The receiving service validates that service JWT in inbound HTTP middleware (signature EdDSA allowlist + `iss`=gateway + `exp` + `aud`==self) and reads tenant_id from the **validated claims**, never a plaintext header. This phase is almost entirely crypto + routing + middleware wiring; it leans heavily on existing, working code: `internal/platform/jwt` (EdDSA signer/verifier, JWKS), the `cmd/pdp` chi middleware chain pattern, `internal/authz/client.go` (http.Client + bounded deadline), `cmd/auth/router.go` (chi + middleware), and the `internal/auth/handler/errors.go` D-19 envelope.

Almost no new third-party dependency is required — every library this phase needs (`go-chi/chi/v5`, `golang-jwt/jwt/v5`, `lestrrat-go/jwx/v2`, `net/http` (stdlib), `rs/zerolog`, `spf13/viper`, `stretchr/testify`, `testcontainers-go`) is already in `go.mod` and in active use. The one API surface that needed confirmation against the pinned versions — jwx v2's auto-refreshing `jwk.Cache`/`NewCachedSet` — was verified directly in the module cache.

**Primary recommendation:** Build `cmd/gateway` and an `internal/gateway` package by mirroring three existing patterns verbatim: (1) the chi middleware chain + D-19 envelope from `cmd/auth/router.go`; (2) the chi middleware chain from `cmd/pdp/router.go` for the receiving-service inbound middleware (this lives in the stub for Phase 3, and is the contract every Phase-4 service implements); (3) the fail-closed bounded-deadline HTTP client from `internal/authz/client.go` for the gateway's outbound clients. Add ONE new platform capability: a dedicated service-token signer/verifier in `internal/platform/jwt` (distinct kid) plus a jwx auto-refresh JWKS verifier helper. The user token NEVER travels internally (D-04).

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| User-JWT validation (signature/iss/aud/exp) | API Gateway (edge PEP) | Each domain service (Phase 4, defense-in-depth) | The gateway is the single REST choke point (D-02); it validates the user token once at the edge. Phase 3's downstream trust comes from the minted *service* token, not the user token. |
| Coarse route-level RBAC (roles[] membership) | API Gateway | — | Answerable from claims alone; D-10/SC-4 forbids a PDP call here. Zero-latency claim check. |
| Path-tenant vs JWT-tenant guard | API Gateway | DB RLS (Phase 1, defense-in-depth) | IDOR/cross-tenant addressing must be rejected *before* any service is reached (D-11/SC-2). RLS remains the last-line safety net downstream. |
| Token exchange / OBO service-JWT mint | API Gateway (sole minter, D-07) | — | The gateway is the only Phase-3 minter; centralizes the user→service trust hop. |
| Service-JWT validation (sig/iss/aud/exp → ctx claims) | Receiving service inbound HTTP middleware | — | S2S identity is enforced at the receiver (D-09/SC-3). In Phase 3 this lives in the test stub; in Phase 4 every service implements it. |
| tenant_id → `RunInTenantTx` | Downstream service (from validated claims) | DB RLS | tenant_id is read from the validated service-JWT claims only, never a header (D-06/S2S-02). |
| Fine-grained authz (resource-level) | Domain service PEP → PDP (Phase 4) | — | Explicitly NOT at the gateway (out of scope; gateway never calls the PDP). |
| Edge structured logging of denials | API Gateway (zerolog, stateless) | PDP/auth (durable audit rows) | D-14: stateless edge logs correlate via request_id to the durable audit rows written by PDP/auth. |

## Standard Stack

> Every library below is **already present in `go.mod` and in active use** in Phases 1–2. No new dependency is introduced by this phase. Versions are read from the committed `go.mod` `[VERIFIED: go.mod]`.

### Core
| Library | Version | Purpose | Why Standard |
|---------|---------|---------|--------------|
| `github.com/go-chi/chi/v5` | v5.3.0 | Gateway REST edge router + middleware chain | Already the auth-service router (`cmd/auth/router.go`); 100% net/http, composable middleware ordering matches D-13. `[VERIFIED: go.mod]` |
| `github.com/golang-jwt/jwt/v5` | v5.3.1 | Mint + verify the service JWT (EdDSA) | Existing `jwt.Signer`/`jwt.Verify` use it; `WithValidMethods(["EdDSA"])` closes alg-confusion. `[VERIFIED: go.mod]` |
| `github.com/lestrrat-go/jwx/v2` | v2.1.6 | Auto-refreshing JWKS cache for user-key + service-key verification | `jwk.NewCache(ctx)` + `cache.Register(url)` + `jwk.NewCachedSet(cache, url)` returns a refreshing `jwk.Set`. NEVER v4 (needs `GOEXPERIMENT=jsonv2`). `[VERIFIED: module cache lestrrat-go/jwx/v2@v2.1.6/jwk/cache.go]` |
| `net/http` (stdlib) | Go 1.25 | Gateway outbound HTTP clients + receiving inbound handlers | `&http.Client{}` (lazy — no connection until first request), `req.Header.Set("Authorization", …)`, `r.Header.Get`, write `401 Unauthorized`. `[VERIFIED: stdlib]` |
| `github.com/go-chi/chi/v5` | v5.3.0 | Chained middleware (recovery, logging, auth) on the receiving server | Already the `cmd/pdp` middleware chain; request-id/logging/recovery/auth compose as `func(http.Handler) http.Handler`. `[VERIFIED: go.mod]` |

### Supporting
| Library | Version | Purpose | When to Use |
|---------|---------|---------|-------------|
| `github.com/rs/zerolog` | v1.35.1 | Stateless edge denial logging (D-14) | Reuse `internal/platform/logging` (`RequestID`, `Inject`, `FromContext`) for request_id correlation. `[VERIFIED: go.mod]` |
| `github.com/spf13/viper` | v1.21.0 | `APP_` backend-target config (D-03) | Extend `internal/platform/config` with `APP_*_ADDR`/`APP_*_URL` + the service-key fields + JWKS URL. `[VERIFIED: go.mod]` |
| `github.com/google/uuid` | v1.6.0 | jti / request-id generation | Already used by signer + logging. `[VERIFIED: go.mod]` |
| `net/http/httputil` | stdlib (go 1.25) | Reverse proxy for the public REST auth passthrough (D-02) | `httputil.NewSingleHostReverseProxy` / `ReverseProxy{Rewrite:…}` for `/api/v1/auth/*`, `/.well-known/jwks.json`, `/healthz` to the auth service. `[CITED: pkg.go.dev/net/http/httputil]` |
| `github.com/stretchr/testify` | v1.11.1 | Guarantee-test assertions/mocks | `require`/`assert`; the stub HTTP service records claims for SC-1. `[VERIFIED: go.mod]` |
| `github.com/testcontainers/testcontainers-go` + `/modules/redis` | v0.43.0 | Only if a test genuinely needs Redis (mostly NOT this phase) | This phase is crypto + routing; JWKS is served in-process in tests. See §Validation Architecture. `[VERIFIED: go.mod]` |

### Alternatives Considered
| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| chi reverse-proxy of public auth routes (D-02) | re-wrap auth via a hand-written internal client too | Auth is already a REST service; reverse-proxying its REST endpoints is simpler than re-wrapping login/refresh/revoke. D-02 says reverse-proxy — follow it. |
| jwx auto-refresh `jwk.Cache` | Manually fetch + parse JWKS on a ticker | The cache is in the existing dependency and battle-tested; hand-rolling refresh re-introduces the "key re-loaded per request" perf trap (PITFALLS). |
| Separate `Signer` for the service key | Reuse the user signer | D-07 mandates a DISTINCT key + kid to separate trust domains. A leaked service key must not let an attacker mint user tokens, and vice-versa. |
| Hand-written chi auth middleware | A heavier middleware framework | A plain `func(http.Handler) http.Handler` mirroring the existing `cmd/pdp` chain is a clean fit for "extract+validate service JWT → put claims on ctx"; no extra dependency. Planner's discretion. |

**Installation:**
```bash
# No new modules. chi + net/http + jwx are all already in go.mod.
go mod tidy   # only if a new import is pulled in (none expected)
```

**Version verification:** All packages confirmed present in the committed `go.mod` (the project already builds Phases 1–2 against them). The one version-sensitive API was verified directly against the pinned version in `$GOMODCACHE`:
- jwx v2.1.6: `jwk.NewCache`, `(*Cache).Register`, `jwk.NewCachedSet`, `WithRefreshInterval`/`WithMinRefreshInterval` `[VERIFIED: module cache]`
- net/http: `http.Client`, `http.Request.Header`, `http.Error` for the 401 path — standard library, stable.

## Package Legitimacy Audit

> All packages this phase uses are already vendored in `go.mod` and exercised by the existing Phase 1–2 build, so registry legitimacy is established by the working build. No new package is introduced. No `[SLOP]` or `[SUS]` packages.

| Package | Registry | Age | Downloads | Source Repo | Verdict | Disposition |
|---------|----------|-----|-----------|-------------|---------|-------------|
| github.com/go-chi/chi/v5 | Go modules | mature | very high | github.com/go-chi/chi | OK | Already in use |
| github.com/golang-jwt/jwt/v5 | Go modules | mature | very high | github.com/golang-jwt/jwt | OK | Already in use |
| github.com/lestrrat-go/jwx/v2 | Go modules | mature | high | github.com/lestrrat-go/jwx | OK | Already in use (v2 ONLY; v4 forbidden) |
| net/http | stdlib | mature | universal | golang.org/x (stdlib) | OK | Already in use |

**Packages removed due to [SLOP] verdict:** none
**Packages flagged as suspicious [SUS]:** none

## Architecture Patterns

### System Architecture Diagram

```
                  ┌─────────────────────────────────────────────────────────────┐
 External client  │                        cmd/gateway (chi REST edge)            │
  REST + Bearer ──┼──► request-id mw ──► [public allowlist?]                      │
   <user JWT>     │        │                   │ yes (D-02)                       │
                  │        │                   └──► httputil.ReverseProxy ─────────┼──► auth svc (REST)
                  │        │                          /api/v1/auth/{login,refresh, │     /.well-known/jwks.json
                  │        │                          revoke}, /.well-known/jwks,  │     /healthz
                  │        │                          /healthz                     │
                  │        ▼ no  (authenticated-by-default, D-12)                  │
                  │   auth mw (D-13): jwk.CachedSet(auth JWKS) → ed25519 pub       │
                  │        │           → jwt.Verify(iss, aud=platform-api, EdDSA)  │
                  │        │           fail → D-19 401 envelope                    │
                  │        ▼  claims{sub,tenant_id,roles[]} on ctx                 │
                  │   coarse-RBAC mw (D-10): route→required-role map →             │
                  │        │   roles[] membership; miss → D-19 403 (SC-4)          │
                  │        ▼                                                       │
                  │   tenant-guard mw (D-11): path {tid} == claims.tenant_id?      │
                  │        │   mismatch → D-19 403 BEFORE proxy (SC-2)             │
                  │        ▼                                                       │
                  │   route handler: edge-REST→internal-HTTP translation (D-01)    │
                  │        │                                                       │
                  │        ▼  TOKEN EXCHANGE (D-04/05): serviceSigner.MintOBO(     │
                  │           aud=<target>, sub, tenant_id, roles, act=gateway,    │
                  │           exp=~60s)  ── user JWT discarded, NOT forwarded ──    │
                  │        ▼                                                       │
                  │   outbound HTTP request decorator (D-15):                      │
                  │     req.Header.Set("Authorization","Bearer "+svcJWT)           │
                  │     req.Header.Set("X-Request-Id", rid)                        │
                  │     + WithTimeout(bounded deadline)                            │
                  └────────┬──────────────────────────────────────────────────────┘
                           │ HTTP  (Authorization: Bearer <service JWT, aud=target>)
                           ▼
       ┌───────────────────────────────────────────────────────────────────────┐
       │  receiving service (Phase 4) / TEST STUB (Phase 3, D-16)               │
       │  inbound chain (D-15): recovery → logging → svc-JWT validate           │
       │    validate: Authorization header → bearer → jwk.CachedSet(service JWKS)│
       │      → jwt.Verify EdDSA allowlist + iss=gateway + exp + aud==SELF       │
       │      wrong/missing aud → 401 Unauthorized (SC-3)                        │
       │      ok → put {sub, tenant_id, roles} on ctx                            │
       │  handler: tenant_id := claimsFromCtx().TenantID  (NEVER a raw header)   │
       │           → RunInTenantTx(tenant_id)  (S2S-02 / D-06 / SC-1)            │
       │  [stub records: received tenant_id, aud, sub, roles, whether user-JWT  │
       │   was present — asserts NO user-JWT re-parse]                          │
       └───────────────────────────────────────────────────────────────────────┘
                           ▲
   auth svc JWKS  ─────────┘  (gateway publishes the SERVICE public key too:
   /.well-known/jwks.json     two JWK entries, distinct kid — D-07; receiving
                              middleware fetches the service key via jwx cache)
```

### Recommended Project Structure
```
cmd/
└── gateway/
    ├── main.go          # boot: config → logging → service signer load → jwk caches → http clients → chi router → http.Server (mirror cmd/auth/main.go)
    └── router.go        # chi wiring + middleware order + reverse-proxy + route→HTTP handlers (mirror cmd/auth/router.go)
internal/
├── gateway/
│   ├── middleware/
│   │   ├── auth.go        # user-JWT validation mw (jwk.CachedSet + jwt.Verify); claims → ctx
│   │   ├── rbac.go        # static route→role map + roles[] membership (D-10)
│   │   ├── tenantguard.go # path {tid} vs claims.tenant_id (D-11)
│   │   └── claims_ctx.go  # ctx helpers: put/get *jwt.Claims at the edge
│   ├── routemap.go        # declarative {method, path-prefix, required-role} table (D-10) + tenant-addressable route table (D-11)
│   ├── proxy.go           # httputil reverse proxy for public auth/jwks/health passthrough (D-02)
│   ├── httpclients.go     # hand-written per-backend *http.Client (bounded deadline) (D-01) — mirror internal/authz/client.go
│   └── exchange.go        # outbound request decorator: mint OBO svc-JWT per target + set Authorization: Bearer header (D-04/05/15)
├── platform/jwt/
│   ├── service_signer.go  # NEW: dedicated service-key Signer; MintService(aud, sub, tenant, roles) EdDSA ~60s (D-05/07/08)
│   ├── service_claims.go  # NEW: ServiceClaims shape {iss=gateway, aud, exp, sub, tenant_id, roles, act}
│   ├── service_verify.go  # NEW: VerifyService(raw, pub, iss=gateway, audSelf) — reuses EdDSA allowlist (D-09)
│   └── jwkscache.go        # NEW: jwx auto-refresh helper: cache.Register(url) → key-by-kid → ed25519.PublicKey
└── gatewaytest/  (or test files alongside)
    ├── echo_dto.go        # hand-written EchoRequest/EchoResponse JSON DTOs for the stub's POST /v1/echo
    └── stub_server.go     # test-only HTTP stub recording received claims/headers (D-16)
```

### Pattern 1: jwx v2 auto-refresh JWKS → ed25519 public key (D-13/D-09)
**What:** A long-lived `jwk.Cache` registered for a JWKS URL; `NewCachedSet` returns a `jwk.Set` that refreshes in the background. Look up the key by `kid` from the token header, then `Raw(&pub)` into an `ed25519.PublicKey` to feed the existing `jwt.Verify`.
**When to use:** Both the gateway's user-token verifier (auth JWKS) and the receiving middleware's service-token verifier (service JWKS).
```go
// Source: lestrrat-go/jwx/v2@v2.1.6/jwk/cache.go (VERIFIED in module cache)
import (
    "crypto/ed25519"
    "github.com/lestrrat-go/jwx/v2/jwk"
)

// at boot (ctx lives for process lifetime)
cache := jwk.NewCache(ctx)
_ = cache.Register(jwksURL, jwk.WithMinRefreshInterval(15*time.Minute)) // honors Cache-Control max-age
keyset := jwk.NewCachedSet(cache, jwksURL) // jwk.Set that auto-refreshes

// per request: pick the key the token header names, convert to ed25519
func pubForKID(kid string) (ed25519.PublicKey, error) {
    key, ok := keyset.LookupKeyID(kid)
    if !ok { return nil, fmt.Errorf("kid %q not in JWKS", kid) }
    var pub ed25519.PublicKey
    if err := key.Raw(&pub); err != nil { return nil, err }
    return pub, nil
}
// then reuse existing jwt.Verify(raw, pub, issuer, audience)
```
NOTE: `jwt.Verify`'s keyFunc currently takes a fixed `ed25519.PublicKey`. The gateway needs to select the key by the token's `kid` header (two keys now exist in the service JWKS — D-07). Plan a small wrapper that reads `token.Header["kid"]`, resolves it via the cached set, and passes the resolved key — WITHOUT ever deriving the algorithm from the header (keep `WithValidMethods(["EdDSA"])`). See Pitfall: alg confusion.

### Pattern 2: Token exchange — mint OBO service JWT (D-04/05/07/08)
**What:** A second `Signer` over a DISTINCT Ed25519 key/kid mints a ~60s token whose `aud` is the specific target service and whose claims carry the user's OBO context.
**When to use:** In the gateway route handler / outbound request decorator, once per hop, per target.
```go
// Source: mirrors internal/platform/jwt/signer.go SignAccess (CITED: internal/platform/jwt/signer.go)
type ServiceClaims struct {
    gojwt.RegisteredClaims          // iss=gateway, aud=<target>, sub=user_id, exp~60s, iat, jti
    TenantID string   `json:"tenant_id"`
    Roles    []string `json:"roles"`
    Act      string   `json:"act"`   // "gateway" — OBO actor marker (D-05)
}
const serviceTTL = 60 * time.Second
func (s *ServiceSigner) MintService(aud, sub, tenantID string, roles []string) (string, error) {
    now := time.Now()
    claims := ServiceClaims{
        RegisteredClaims: gojwt.RegisteredClaims{
            Issuer: "gateway", Subject: sub,
            Audience: gojwt.ClaimStrings{aud},
            ID: uuid.NewString(),
            IssuedAt: gojwt.NewNumericDate(now),
            ExpiresAt: gojwt.NewNumericDate(now.Add(serviceTTL)),
        },
        TenantID: tenantID, Roles: roles, Act: "gateway",
    }
    tok := gojwt.NewWithClaims(jwt.SigningMethod, claims) // EdDSA
    tok.Header["kid"] = s.km.KID                          // SERVICE kid (distinct from user kid)
    return tok.SignedString(s.km.Private)
}
```

### Pattern 3: Outbound Authorization header + bounded deadline (D-15)
**What:** The gateway attaches the minted service JWT and request-id to the outgoing HTTP request and bounds the call.
```go
// Source: net/http (stdlib) + internal/authz/client.go deadline pattern
ctx, cancel := context.WithTimeout(ctx, outboundDeadline) // ~750ms band, mirror internal/authz
defer cancel()
req, _ := http.NewRequestWithContext(ctx, http.MethodPost, target+"/v1/echo", body)
req.Header.Set("Authorization", "Bearer "+svcJWT)
req.Header.Set("X-Request-Id", reqID)
resp, err := backendClient.Do(req)
```

### Pattern 4: Receiving inbound middleware → ctx claims → RunInTenantTx (D-09/D-06/SC-3)
**What:** A chi middleware (last in the chain after recovery+logging, mirroring `cmd/pdp`) extracts the bearer service JWT from the `Authorization` header, verifies sig+iss+exp+aud==self, and rejects with `401 Unauthorized` on any failure. On success it puts the validated claims on the ctx; the handler reads tenant_id from ctx ONLY.
```go
// Source: mirrors cmd/pdp/router.go middleware chain + http.Request.Header
func serviceAuthMiddleware(verify func(raw string) (*jwt.ServiceClaims, error), selfAud string) func(http.Handler) http.Handler {
    return func(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            raw := bearerFromHeader(r.Header.Get("Authorization")) // strip "Bearer "
            if raw == "" { http.Error(w, "missing service token", http.StatusUnauthorized); return }
            claims, err := verify(raw) // EdDSA allowlist + iss=gateway + exp + aud==selfAud
            if err != nil { http.Error(w, "invalid service token", http.StatusUnauthorized); return }
            ctx := withServiceClaims(r.Context(), claims) // tenant_id/sub/roles now on ctx
            next.ServeHTTP(w, r.WithContext(ctx))
        })
    }
}
// handler: tenantID := serviceClaimsFromCtx(r.Context()).TenantID  // NEVER r.Header.Get("X-Tenant-Id")
//          db.RunInTenantTx(r.Context(), pool, tenantID, fn)
```

### Anti-Patterns to Avoid
- **Forwarding the user JWT internally.** D-04: the user token is validated then discarded; only the minted service token travels. Forwarding it re-creates the cross-service-replay surface the token exchange exists to remove.
- **Reading tenant_id from an HTTP header.** S2S-02/D-06: tenant_id comes ONLY from the validated service-JWT claims. An `X-Tenant-Id` style header is forgeable by any internal caller.
- **Gateway calling the PDP.** SC-4/D-10: coarse RBAC is a claim-membership check; a PDP call adds latency this success criterion explicitly forbids.
- **Deriving the verification algorithm from the token header.** Always pass `WithValidMethods(["EdDSA"])`; select the *key* by kid but never the *alg* by header (PITFALLS 3).
- **Reusing the user signing key for service tokens.** D-07 requires a distinct key + kid (separate trust domains).
- **Stateful gateway / DB writes at the edge.** D-14: the gateway is stateless; durable audit stays at PDP/auth, correlated by request_id.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| JWKS fetch + periodic refresh + key-by-kid lookup | A ticker + http.Get + json.Unmarshal loop | `jwk.NewCache` + `jwk.NewCachedSet` (jwx v2) | Handles Cache-Control, min-refresh, concurrency, OKP parsing; hand-rolling re-introduces the per-request key-reload perf trap and races. |
| JWT mint/verify + alg allowlist | Manual base64 + ed25519.Sign/Verify | extend `internal/platform/jwt` (golang-jwt v5, `WithValidMethods`) | Existing, tested, alg-confusion-safe. A hand-rolled verifier is exactly how alg=none/confusion bugs ship. |
| HTTP bearer-token auth middleware | Bespoke per-handler token checks | a chi middleware mirroring `cmd/pdp` | Centralizes auth so no handler can forget it (PITFALLS 10). |
| Public-route passthrough proxy | Manual http.Client round-trip + header copy | `net/http/httputil.ReverseProxy` | Streaming, header/trailer handling, hop-by-hop stripping handled correctly. |
| Per-call request-id propagation | Re-invent | reuse `internal/platform/logging.RequestID` (HTTP) + the `X-Request-Id` header (internal HTTP, as `cmd/pdp` already does) | request_id is the D-14 correlation key; the pattern already exists on both sides. |

**Key insight:** This phase is ~90% composition of existing, tested platform code. The genuinely new logic is small and security-critical: a second signer (distinct kid), the OBO claim shape, and the receiving validation that maps failures to `401 Unauthorized`. Keep that surface tiny and mirror the existing verify/middleware code exactly.

## Runtime State Inventory

> Phase 3 is greenfield code (a new `cmd/gateway` + new `internal/platform/jwt` files + a test stub) plus a new service-signing key. It is NOT a rename/refactor/migration. The only "runtime state" concerns are configuration and key material, captured here for completeness.

| Category | Items Found | Action Required |
|----------|-------------|------------------|
| Stored data | None — gateway is stateless (D-14); no DB/Redis writes. | None. |
| Live service config | New `APP_*` env keys: backend targets (`APP_AUTH_SVC_URL`, `APP_USER_SVC_ADDR`, `APP_EXPENSE_SVC_ADDR`), gateway HTTP addr, auth-JWKS URL, service-key path/PEM + `APP_SERVICE_SIGNING_KID`, gateway issuer. Must be added to `internal/platform/config` + docker-compose gateway service (Phase 4 wires compose). | Config-code edit; document env. |
| OS-registered state | None. | None. |
| Secrets/env vars | NEW dedicated service-signing Ed25519 key (distinct kid, D-07). A dev key file (like `keys/ed25519_dev.pem`) is needed for local/compose + tests can generate an ephemeral keypair in-process. | Generate a second dev key; wire `APP_SERVICE_SIGNING_KEY_PATH`/`_PEM` + `_KID`. |
| Build artifacts | A new binary `cmd/gateway`; the test stub is a hand-written HTTP server + JSON DTOs (no codegen). | `go build ./cmd/gateway`. |

**Nothing found in category:** Stored data and OS-registered state — None (verified by reading `cmd/auth`, `cmd/pdp`, the existing config and docker-compose; the gateway holds no datastore).

## Common Pitfalls

### Pitfall 1: Forged plaintext identity header trusted downstream (S2S-02)
**What goes wrong:** Downstream reads `tenant_id`/`user_id` from an HTTP header the gateway "set", so any internal caller can spoof a tenant.
**Why it happens:** Avoiding re-validation feels like a simplification; "the gateway already checked it."
**How to avoid:** tenant_id/sub/roles travel ONLY inside the signed service-JWT claims; the receiving middleware validates the token and puts claims on ctx; the handler reads tenant_id from ctx exclusively (D-06). Never `r.Header.Get("X-Tenant-Id")`.
**Warning signs:** Any header lookup for tenant/user identity in a handler; a test that sets `X-Tenant-Id` and gets data back.

### Pitfall 2: Missing/incorrect `aud` validation (SC-3)
**What goes wrong:** A service token minted for service A is accepted by service B → cross-service replay.
**Why it happens:** `aud` validation is opt-in; devs check sig+exp and stop.
**How to avoid:** The receiving middleware pins `aud`==its own identifier (pass `WithAudience(selfAud)` to verify, or check `claims.Audience` contains selfAud). Wrong/missing/expired aud → `401 Unauthorized`. Test BOTH a correct-aud token (passes) AND a mis-aud'd token (rejected) directly against the middleware.
**Warning signs:** Verify call omits audience; only a happy-path test exists.

### Pitfall 3: Alg confusion on the service token
**What goes wrong:** Token header declares `alg=none`/`HS256`; a keyFunc that trusts the header verifies a forgery.
**Why it happens:** Selecting key/alg from the token header.
**How to avoid:** Reuse the existing `allowedMethods = ["EdDSA"]` + `WithValidMethods` from `jwt.Verify`. When adding kid-based key selection, read ONLY `kid` from the header (to pick the public key), never `alg`.
**Warning signs:** New verify code that doesn't pass `WithValidMethods`; a keyFunc branching on `token.Method`.

### Pitfall 4: Unauthenticated inbound HTTP (PITFALLS 10)
**What goes wrong:** The receiving server has no auth middleware; any caller reaching the port executes requests.
**Why it happens:** "Internal network is trusted."
**How to avoid:** Every receiving server registers the service-JWT middleware in its chain (D-15). In Phase 3 the test stub MUST register it so SC-3 is meaningful. A request with no Authorization header → `401 Unauthorized`.
**Warning signs:** Stub server built without the auth middleware; a no-token request succeeds.

### Pitfall 5: Cross-tenant path addressing reaching a service (SC-2)
**What goes wrong:** `/api/v1/tenants/{B}/...` with tenant-A's JWT is proxied, relying on downstream RLS only.
**Why it happens:** Treating RLS as the sole guard; the edge "just routes."
**How to avoid:** The tenant-guard middleware compares the path `{tid}` to `claims.tenant_id` and returns 403 BEFORE proxying (D-11). RLS stays as defense-in-depth, not the primary check.
**Warning signs:** No middleware comparing path tenant to claim; the 403 test passes only because the downstream returns empty rows.

### Pitfall 6: Token TTL exceeds practical clock skew handling / >60s
**What goes wrong:** A 60s token with no skew allowance fails on minor clock drift, OR a too-long TTL widens replay window.
**Why it happens:** golang-jwt's default leeway is 0.
**How to avoid:** Keep ~60s TTL (D-08). Consider a small `jwt.WithLeeway` (e.g. a few seconds) on the receiving verify to absorb skew without meaningfully widening replay. Document the choice.
**Warning signs:** Flaky SC-1/SC-3 tests under load; exp-just-passed failures.

## Code Examples

### Reverse-proxy the public auth/jwks/health passthrough (D-02)
```go
// Source: net/http/httputil (CITED: pkg.go.dev/net/http/httputil)
authURL, _ := url.Parse(cfg.AuthSvcURL) // APP_AUTH_SVC_URL e.g. http://auth:8080
proxy := httputil.NewSingleHostReverseProxy(authURL)
// public allowlist — mounted BEFORE the auth middleware so no JWT is required (D-02/D-12)
r.Handle("/api/v1/auth/login",   proxy)
r.Handle("/api/v1/auth/refresh", proxy)
r.Handle("/api/v1/auth/revoke",  proxy)
r.Handle("/.well-known/jwks.json", proxy) // auth service's USER jwks
r.Get("/healthz", liveness)               // gateway-local liveness
```

### Coarse RBAC route map + membership (D-10/SC-4)
```go
// declarative table — Claude's discretion on exact entries
type routeRule struct{ Method, PathPrefix, RequiredRole string }
var routeRules = []routeRule{
    {"", "/api/v1/admin/", "tenant_admin"}, // any method under /admin requires tenant_admin
    // tenant-addressable + non-admin routes need only a valid JWT (D-12) — no entry = authenticated-only
}
func coarseRBAC(next http.Handler) http.Handler { /* find matching rule; if rule && !hasRole(claims.Roles, rule.RequiredRole) → D-19 403 */ }
```

### Middleware order (D-13) — mirror cmd/auth/router.go
```go
r := chi.NewRouter()
r.Use(logging.RequestID)        // request-id (D-14 correlation)
r.Use(logging.Inject(log))
// public routes mounted here (no auth) ...
r.Group(func(pr chi.Router) {   // protected subtree (authenticated-by-default, D-12)
    pr.Use(authMiddleware)      // user-JWT validate via jwk cache (D-13) → claims on ctx
    pr.Use(coarseRBAC)          // route→role (D-10)
    pr.Use(tenantGuard)         // path tid vs claim (D-11)
    pr.Mount("/api/v1", gatewayHandlers) // edge-REST→internal-HTTP translation + token exchange
})
```

### Service JWKS with TWO keys (user kid + service kid, D-07)
```go
// The gateway exposes its SERVICE public key via a JWKS so receiving services verify it.
// Build a jwk.Set and AddKey twice if co-locating, or expose the service key on the
// gateway's own /.well-known/jwks.json (distinct kid). Mirror keys.go JWKSet().
set := jwk.NewSet()
_ = set.AddKey(serviceJWK) // kid = APP_SERVICE_SIGNING_KID (distinct from user kid)
```

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| Forward user JWT + `x-forwarded-user-token` header for OBO (early project research, ARCHITECTURE.md) | Token exchange: mint a fresh aud-bound service JWT carrying OBO claims; user token never travels (D-04) | Locked in Phase 3 CONTEXT | Stronger: a leaked internal token can't replay to another service; no forgeable identity header. |
| Single signing key for all tokens | Distinct service-signing key + kid (D-07) | Phase 3 | Separates user-token and service-token trust domains. |
| Re-wrapping internal calls in a binary RPC framework | One JSON-over-HTTP stack for edge + internal (`*http.Client`, used in `internal/authz/client.go`) | design choice (D-01) | Same chi middleware + observability on every hop; trivially inspectable. |

**Deprecated/outdated:**
- `lestrrat-go/jwx/v4` — requires `GOEXPERIMENT=jsonv2`; project pins v2. Never import v4.
- No binary RPC transport — internal calls are plain JSON over HTTP via `*http.Client`.

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | The gateway exposes the SERVICE public key via JWKS at its own (or a shared) `/.well-known/jwks.json`; the receiving middleware fetches it via jwx cache (D-09 says "service JWKS"). The exact URL/host is Claude's discretion. | Token Exchange / Receiving Middleware | If the service JWKS isn't reachable by the receiver in tests, SC-3 must use an in-process key/JWKS instead (recommended for Phase 3 — see Validation Architecture). Low risk: tests serve JWKS in-process. |
| A2 | A short `jwt.WithLeeway` (a few seconds) is acceptable on the receiving service-token verify to absorb clock skew on a ~60s token. | Pitfall 6 | If graders/spec forbid any leeway, drop it; SC tests may need tighter timing control. Low risk. |
| A3 | Reverse-proxying the auth REST endpoints (D-02) targets the auth service over HTTP via `APP_AUTH_SVC_URL`; `/healthz` is gateway-local liveness (not proxied) while `/api/v1/auth/*` + user JWKS are proxied. | Reverse-proxy example | CONTEXT says `/healthz` is "reverse-proxied to the REST auth service" — if a single shared health is required, proxy it too. Low risk: trivial routing choice. |

**If this table is empty:** N/A — three low-risk assumptions noted; all are Claude's-discretion routing/timing details, not security invariants.

## Open Questions (RESOLVED)

1. **Service JWKS hosting location (gateway-own vs shared endpoint).**
   - What we know: D-07/D-09 require the service public key in *a* JWKS the receiver can fetch via jwx auto-refresh; the gateway is the sole minter.
   - What's unclear: whether the service key is added as a second entry on the gateway's own `/.well-known/jwks.json` or a dedicated path/host.
   - Recommendation: Expose it on the gateway's own JWKS as a second JWK with the distinct service `kid` (one endpoint, two keys). For Phase-3 tests, serve the service JWKS in-process (httptest) so no live gateway is needed.
   - **RESOLVED (planning):** Gateway's own `/.well-known/jwks.json` carries TWO JWKs (user-token key + service key, distinct kids) — adopted in plan 03-04 Task 1; in-process httptest JWKS for the guarantee tests.

2. **Stub DTO shape for the test HTTP server.**
   - What we know: D-16 needs a test-only HTTP server that records received headers/validated claims.
   - What's unclear: whether to reuse a domain DTO or hand-write a tiny dedicated one.
   - Recommendation: A 1-route stub (`POST /v1/echo`) with hand-written `EchoRequest`/`EchoResponse` JSON DTOs keeps the stub's recorded-fields explicit. Planner's discretion (D-16 lists stub internals as discretion).
   - **RESOLVED (planning):** A dedicated test-only stub HTTP server with a hand-written echo DTO (records the validated claims it received) — adopted in plan 03-03 Task 1.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| Go toolchain | Build `cmd/gateway`, run tests | ✓ | go 1.25.7 (go.mod) | — |
| Docker | testcontainers (only if a test needs Redis/Postgres — mostly NOT this phase) | ✓ (used by existing integration tests) | — | Tests that don't need containers serve JWKS in-process. |
| chi v5 + net/http | Receiving stub server + gateway router (hand-written JSON DTOs — no codegen) | ✓ | go.mod | already present |
| Live auth service / PDP | NOT needed for Phase-3 unit/guarantee tests (crypto + routing; JWKS in-process) | n/a | — | In-process key material + httptest JWKS. |

**Missing dependencies with no fallback:** none.
**Missing dependencies with fallback:** none — the stub is a hand-written HTTP server + JSON DTOs, no codegen toolchain needed.

## Validation Architecture

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Go standard `testing` + `stretchr/testify` (require/assert) — matches the whole repo |
| Config file | none (Go convention) |
| Quick run command | `go test ./internal/gateway/... ./internal/platform/jwt/... -run <Name> -race` |
| Full suite command | `go test ./... -race` |

### Phase Requirements → Test Map
| Req / SC | Behavior | Test Type | Automated Command | File Exists? |
|----------|----------|-----------|-------------------|-------------|
| SC-1 (DOM-01/S2S-02) | Valid JWT + correct tenant → routed to stub HTTP; stub asserts it received `tenant_id` from the VALIDATED service JWT claims (and that NO user JWT was forwarded/parsed) | integration (in-process gateway+stub) | `go test ./internal/gateway -run TestTenantPropagationRoundTrip -race` | ❌ Wave 0 |
| SC-2 (DOM-01) | JWT tenant A targeting `/api/v1/tenants/{B}/...` → 403 at gateway BEFORE any internal HTTP call (stub records zero calls) | unit/integration | `go test ./internal/gateway -run TestCrossTenantPath403 -race` | ❌ Wave 0 |
| SC-3 (S2S-01) | Inbound HTTP with wrong `aud` → `401 Unauthorized`; correct `aud` → OK. Test the middleware directly with both a mis-aud'd AND a correct token; also a no-token request → 401 | unit (middleware) | `go test ./internal/gateway -run TestServiceAuthMiddlewareAudience -race` | ❌ Wave 0 |
| SC-4 (DOM-01) | Coarse RBAC: a request to a role-gated route with the required role passes; missing role → 403; and NO PDP call is made (no PDP dependency wired into the gateway) | unit (middleware) | `go test ./internal/gateway -run TestCoarseRBACRouteRole -race` | ❌ Wave 0 |
| D-13 | Missing/expired/invalid user JWT on a protected route → D-19 401 envelope (not 500) | unit (middleware) | `go test ./internal/gateway -run TestUserJWTInvalid401 -race` | ❌ Wave 0 |
| S2S-01 (extra) | Token-exchange round-trip: `MintService(aud,…)` then `VerifyService(raw, pub, iss=gateway, aud=self)` succeeds; alg=none/HS256 forgery rejected (reuse the EdDSA-allowlist guarantee) | unit (jwt) | `go test ./internal/platform/jwt -run TestServiceTokenMintVerify -race` | ❌ Wave 0 |

### Sampling Rate
- **Per task commit:** `go test ./internal/gateway/... ./internal/platform/jwt/... -race`
- **Per wave merge:** `go test ./... -race`
- **Phase gate:** Full suite green before `/gsd-verify-work`.

### Wave 0 Gaps
- [ ] `internal/gateway/middleware/auth_test.go` — user-JWT validation (D-13, SC-prereq, 401 envelope)
- [ ] `internal/gateway/middleware/rbac_test.go` — coarse RBAC (SC-4)
- [ ] `internal/gateway/middleware/tenantguard_test.go` — cross-tenant 403 (SC-2)
- [ ] `internal/gateway/exchange_test.go` / middleware test — service-auth middleware aud validation (SC-3)
- [ ] `internal/gateway/roundtrip_test.go` — tenant propagation via stub (SC-1)
- [ ] `internal/platform/jwt/service_signer_test.go` — mint/verify + alg-confusion rejection (S2S-01)
- [ ] Test stub HTTP server (`stub_server.go`) recording received claims/headers (D-16)
- [ ] In-process JWKS server helper (httptest serving the user + service JWK sets) so tests need no live services or containers

*(Test seams: inject a `Verifier` interface into the auth middleware and the receiving middleware — mirror `pap.Verifier` — so tests substitute an in-process keypair without standing up auth/JWKS over the network. The stub HTTP server is the SC-1 oracle: it records the validated tenant_id/sub/roles and that no user JWT was present.)*

## Security Domain

> `security_enforcement: true`, ASVS level 1 (config.json). This phase is authentication + access-control + cryptography heavy — security is central, not incidental.

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2 Authentication | yes | User JWT validated at edge (EdDSA allowlist, iss, aud=platform-api) via jwx-cached JWKS; service JWT validated at receiver. golang-jwt v5 `WithValidMethods`. |
| V3 Session Management | partial | Stateless tokens; ~60s service-token TTL bounds replay (D-08); no jti blocklist for service tokens (short TTL + aud binding is the mitigation — documented tradeoff). |
| V4 Access Control | yes | Coarse RBAC route→role membership (D-10); path-tenant vs claim-tenant guard (D-11) → 403 before proxy; authenticated-by-default (D-12). |
| V5 Input Validation | yes | Bearer header parsing (reuse `bearerToken`), path tenant id parse, JSON body limits (reuse `MaxBytesReader` from pap). |
| V6 Cryptography | yes | EdDSA/Ed25519 only; distinct service-signing key + kid (D-07); never hand-roll — reuse `internal/platform/jwt`. |
| V7 Error/Logging | yes | D-19 envelope (401/403) reused; stateless zerolog edge denials with request_id (D-14); no token/secret in logs. |
| V13 API/Web Service | yes | HTTP auth middleware on every receiving server (no unauthenticated internal request); aud-bound S2S tokens. |

### Known Threat Patterns for {Go gateway + HTTP S2S}

| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Forged `X-Tenant-Id`/plaintext identity header trusted downstream | Spoofing / Elevation | tenant_id only from validated service-JWT claims (D-06/S2S-02); never an HTTP header. |
| Missing `aud` validation → cross-service token replay | Spoofing | Receiver pins `aud`==self; wrong/missing → `401 Unauthorized` (SC-3). |
| JWT alg=none / alg-confusion on the service token | Tampering | `WithValidMethods(["EdDSA"])`; key selected by kid, alg never from header. |
| Unauthenticated internal HTTP call | Spoofing / Elevation | Service-auth middleware on every receiving server (incl. the test stub). |
| Cross-tenant path addressing (IDOR) | Elevation / Info disclosure | Path-tenant vs claim-tenant guard → 403 before proxy (SC-2); RLS as defense-in-depth. |
| Long-lived/replayable service token | Repudiation / Spoofing | ~60s TTL + aud binding (D-08). |
| User token leaking into the internal mesh | Info disclosure / Spoofing | Token exchange: user token validated then discarded; never forwarded (D-04). |
| Panic/stack leak from an HTTP handler | Info disclosure | recovery middleware first in the receiving chain → 500, no stack (mirror `cmd/pdp`). |

## Sources

### Primary (HIGH confidence)
- Existing codebase (read this session): `internal/platform/jwt/{signer,verify,claims,keys,jwks}.go`, `cmd/pdp/{main,server,router}.go`, `internal/authz/{client,pep}.go`, `internal/authz/dto/authz.go`, `cmd/auth/{main,router}.go`, `internal/auth/handler/{errors,jwks}.go`, `internal/auth/pap/handlers.go`, `internal/platform/{config,logging}`, `internal/testsupport/containers.go`, `go.mod`, `deploy/docker-compose.yml` — the patterns this phase mirrors.
- Module cache `[VERIFIED]`: `lestrrat-go/jwx/v2@v2.1.6/jwk/cache.go` (`NewCache`, `Register`, `NewCachedSet`, `WithRefreshInterval`, `WithMinRefreshInterval`, `CachedSet.LookupKeyID`); `net/http` standard library (`Client`, `Request.Header`, `Error`).

### Secondary (MEDIUM confidence)
- `.planning/research/{SUMMARY,ARCHITECTURE,PITFALLS}.md` — gateway-as-edge-PEP, token strategy, forged-header / missing-aud / unauthenticated-HTTP / confused-deputy pitfalls.
- `.claude/CLAUDE.md` — pinned stack + "what NOT to use" (jwx v4, GORM).

### Tertiary (LOW confidence)
- `net/http/httputil` reverse-proxy usage — standard library, behavior assumed from stdlib docs `[CITED: pkg.go.dev/net/http/httputil]`.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH — every library already in `go.mod` and in use; two version-sensitive APIs verified in the module cache.
- Architecture: HIGH — patterns are direct mirrors of existing, working Phase 1–2 code; decisions are locked in CONTEXT.
- Pitfalls: HIGH — drawn from project PITFALLS.md and cross-checked against the locked decisions; all map to a guarantee test.

**Research date:** 2026-06-27
**Valid until:** 2026-07-27 (stable; pinned deps, internal patterns)
