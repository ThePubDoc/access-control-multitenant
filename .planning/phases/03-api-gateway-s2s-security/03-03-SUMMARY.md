---
phase: 03-api-gateway-s2s-security
plan: 03
subsystem: api
tags: [http, middleware, token-exchange, obo, s2s, audience]
requires:
  - phase: 03-api-gateway-s2s-security/01
    provides: "ServiceSigner.MintService/VerifyService, KIDResolver, ServiceClaims"
  - phase: 03-api-gateway-s2s-security/02
    provides: "RouterDeps, ClaimsFromContext, edge middleware chain"
provides:
  - "internal/gateway/exchange.go — outbound token-exchange (mint aud-bound svc JWT, inject Authorization: Bearer; user token NEVER forwarded)"
  - "internal/gateway/serviceauth.go — receiving HTTP middleware (sig+iss+aud==self+exp → 401 Unauthorized) + ServiceClaimsFromContext"
  - "internal/gatewaytest echo DTO + stub server (SC-1 oracle) + in-process JWKS helper"
  - "gateway.NewProtectedHandler (edge-REST→internal-HTTP translator) wired into RouterDeps.ProtectedHandler"
affects: [03-04, phase-4-domain]
tech-stack:
  added: []
  patterns: ["token-exchange OBO per HTTP hop", "receiving aud==self middleware (reusable by Phase-4 services)", "in-process stub HTTP + httptest JWKS testing"]
key-files:
  created: [internal/gateway/{exchange,serviceauth,serviceclaims_ctx,httpclients}.go, internal/gatewaytest/{echo_dto,stub_server,jwks_helper}.go]
  modified: [cmd/gateway/{router,main}.go]
key-decisions:
  - "Token exchange: gateway mints a FRESH aud-bound svc JWT per hop; the original user token is NEVER copied into the outgoing request (D-04, grep-confirmed)"
  - "Receiving middleware pins selfAud per server (caller can't supply it); every verify failure → 401 Unauthorized; recovery→500 first in chain"
  - "Downstream tenant_id read ONLY from ServiceClaimsFromContext — never a plaintext X-Tenant-Id header (S2S-02, grep-confirmed)"
  - "Stub is a dedicated test-only HTTP server recording validated claims (SC-1 oracle); MintAndAttach takes claims by value to break the gateway↔middleware import cycle"
requirements-completed: [S2S-01, S2S-02]
coverage:
  - id: D1
    description: "inbound HTTP: correct aud passes; wrong/missing/expired aud + alg=none/HS256 → 401 Unauthorized"
    requirement: "S2S-01"
    verification: [{kind: unit, ref: "internal/gateway/serviceauth_test.go#TestServiceAuthMiddlewareAudience", status: pass}]
    human_judgment: false
  - id: D2
    description: "valid JWT+tenant → stub HTTP received tenant_id FROM the validated service JWT; no user JWT / no plaintext tenant header forwarded"
    requirement: "S2S-02"
    verification: [{kind: integration, ref: "internal/gateway/...#TestTenantPropagationRoundTrip", status: pass}]
    human_judgment: false
---

## Accomplishments

S2S core. Outbound token-exchange mints a fresh aud-bound service JWT per hop (user token never forwarded — grep-confirmed); the receiving middleware validates sig+iss+`aud==self`+exp → `401 Unauthorized` on any failure, and downstream reads tenant_id ONLY from the validated `ServiceClaims` (never a plaintext header). A dedicated stub HTTP service (hand-written echo DTO) is the SC-1 oracle. `TestServiceAuthMiddlewareAudience` (7 cases) + `TestTenantPropagationRoundTrip` green; full suite no regression. The receiving middleware is reusable by Phase-4 domain services.
