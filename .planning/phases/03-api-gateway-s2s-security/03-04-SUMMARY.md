---
phase: 03-api-gateway-s2s-security
plan: 04
subsystem: api
tags: [gateway, reverse-proxy, jwks, docker-compose, stateless, boot]
requires:
  - phase: 03-api-gateway-s2s-security/01
    provides: "jwt.GatewayJWKS, LoadServiceSigner, NewJWKSCache, config.MustLoadGateway"
  - phase: 03-api-gateway-s2s-security/03
    provides: "RouterDeps protected handler + HTTP clients + token-exchange"
provides:
  - "internal/gateway/proxy.go — NewAuthReverseProxy (path-preserving httputil proxy to auth REST)"
  - "internal/gateway/jwks_handler.go — gateway-served merged two-key JWKS at /.well-known/jwks.json"
  - "cmd/gateway/main.go — stateless boot (no DB/Redis, lazy HTTP clients, graceful shutdown)"
  - "gateway service in deploy/docker-compose.yml (port 8081, no DB/Redis env)"
affects: [phase-4-domain]
tech-stack:
  added: []
  patterns: ["single front door (gateway serves merged JWKS; reverse-proxies auth REST)", "stateless edge boot"]
key-files:
  created: [internal/gateway/{proxy,jwks_handler}.go, cmd/gateway/{jwks_test,main_test}.go]
  modified: [cmd/gateway/{main,router,router_test}.go, deploy/docker-compose.yml]
key-decisions:
  - "Path-collision resolved (D-07): gateway serves its OWN merged two-key JWKS at /.well-known/jwks.json; reverse-proxies ONLY /api/v1/auth/* to the auth service"
  - "RouterDeps gained PublicProxy (auth REST) + PublicJWKS (merged set) — two distinct public handlers"
  - "cmd/gateway opens NO pgxpool/redis/PDP client (stateless, D-14); HTTP clients lazy (dead backend ≠ boot failure)"
  - "compose gateway: port 8081, SERVICE=gateway, depends_on auth+pdp healthy, service+user key paths, NO DB/Redis env"
requirements-completed: [DOM-01, S2S-01]
coverage:
  - id: D1
    description: "GET /.well-known/jwks.json returns a merged set of exactly 2 keys with distinct kids (user dev-ed25519-1 + service dev-ed25519-svc-1)"
    requirement: "S2S-01"
    verification: [{kind: unit, ref: "cmd/gateway/jwks_test.go#TestMergedJWKSTwoKeys", status: pass}]
    human_judgment: false
  - id: D2
    description: "single front door: /healthz 200, JWKS reachable no-token, auth-proxy reachable no-token, protected route no-token → 401; gateway opens no DB/Redis (stateless)"
    requirement: "DOM-01"
    verification: [{kind: unit, ref: "cmd/gateway/{router_test,main_test}.go (TestRouter + statelessness)", status: pass}]
    human_judgment: false
  - id: D3
    description: "gateway service present in docker-compose and config validates"
    requirement: "DOM-01"
    verification: [{kind: manual_procedural, ref: "docker compose config | grep SERVICE: gateway (verified)", status: pass}]
    human_judgment: false
---

## Accomplishments

Gateway assembled into a single stateless front door. It serves its OWN merged two-key JWKS (user + service kids) at `/.well-known/jwks.json` and reverse-proxies only `/api/v1/auth/*` to the auth service; the stateless boot opens no DB/Redis/PDP client and uses lazy `*http.Client` backends (a dead backend doesn't fail boot). A `gateway` service joins docker-compose (port 8081, no DB/Redis env). `TestMergedJWKSTwoKeys` + `TestRouter` + statelessness tests green.

All 3 Phase-3 requirements covered; full `go test ./...` (serial) green across all 3 phases incl. the 7 Phase-3 named tests; no regression. (A transient testcontainers Docker-socket timeout appears only under high parallelism — passes serial; infra contention, not code.)
