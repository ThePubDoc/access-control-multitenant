---
phase: 03-api-gateway-s2s-security
plan: 02
subsystem: api
tags: [gateway, chi, middleware, rbac, tenant-guard, jwks]
requires:
  - phase: 03-api-gateway-s2s-security/01
    provides: "jwt.NewJWKSCache/KIDResolver, jwt.Verify, config.LoadGateway"
  - phase: 01-foundation-auth-iam
    provides: "handler D-19 envelope writers, logging request-id mw, chi router pattern"
provides:
  - "internal/gateway/middleware: Auth (user-JWT via JWKS cache), CoarseRBAC (route→role, no PDP), TenantGuard (path-tenant vs claim → 403)"
  - "gateway.RouteRule + TenantIDFromPath + DefaultRouteRules; claims-in-ctx flow"
  - "cmd/gateway router skeleton (request-id→auth→rbac→tenant-guard→proxy; public routes outside protected group)"
affects: [03-03, 03-04]
tech-stack:
  added: []
  patterns: ["Verifier-interface injection for testable middleware", "static declarative route→role map", "authenticated-by-default edge"]
key-files:
  created: [internal/gateway/routemap.go, internal/gateway/middleware/{claims_ctx,auth,rbac,tenantguard}.go, cmd/gateway/{router,errors,main}.go]
  modified: []
key-decisions:
  - "Coarse RBAC + tenant guard read identity ONLY via ClaimsFromContext (no header trust); absent claims fail-closed 401"
  - "Gateway imports NO PDP client (asserted by TestGatewayImportsNoPDPClient via go list -deps) — SC-4 zero PDP latency"
  - "D-19 envelope REUSED from internal/auth/handler (WriteUnauthorized/WriteForbidden), not redeclared"
  - "RouterDeps{Log, UserVerifier, Rules, TenantPrefixes, PublicProxy, ProtectedHandler} — 03-03 sets ProtectedHandler, 03-04 sets PublicProxy"
requirements-completed: [DOM-01]
coverage:
  - id: D1
    description: "missing/expired/wrong-iss/alg=none user JWT on a protected route → D-19 401 (not 500)"
    requirement: "DOM-01"
    verification: [{kind: unit, ref: "internal/gateway/middleware/auth_test.go#TestUserJWTInvalid401", status: pass}]
    human_judgment: false
  - id: D2
    description: "role-gated route with required role passes; missing role → 403; no PDP client constructed"
    requirement: "DOM-01"
    verification: [{kind: unit, ref: "internal/gateway/middleware/rbac_test.go#TestCoarseRBACRouteRole", status: pass}]
    human_judgment: false
  - id: D3
    description: "JWT tenant A → /api/v1/tenants/{B}/... → 403 before next handler (sentinel uninvoked); matching tenant reaches next"
    requirement: "DOM-01"
    verification: [{kind: unit, ref: "internal/gateway/middleware/tenantguard_test.go#TestCrossTenantPath403", status: pass}]
    human_judgment: false
---

## Accomplishments

Gateway edge middleware. User-JWT validation (JWKS-cache-resolved, D-19 401 on failure) → coarse RBAC from a static route→role map (claims only, **no PDP client** — proven by a `go list -deps` test) → cross-tenant path guard (403 before proxy). Identity flows in ctx via `ClaimsFromContext`, never a header. Router assembles the D-13 chain with public routes outside the protected group. All 4 named tests + full suite green.
