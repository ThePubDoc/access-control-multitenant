---
phase: 03-api-gateway-s2s-security
plan: 01
subsystem: auth
tags: [jwt, eddsa, service-token, jwks, s2s, token-exchange]
requires:
  - phase: 01-foundation-auth-iam
    provides: "jwt.Signer/Verify/keys/jwks (EdDSA allowlist), config viper APP_ loader"
provides:
  - "Dedicated service-signing Ed25519 dev key (distinct kid dev-ed25519-svc-1)"
  - "jwt.ServiceSigner: MintService (aud-bound ~60s OBO token), VerifyService (EdDSA allowlist, aud==self), ServiceClaims"
  - "jwt.GatewayJWKS(userSet, serviceSigner) merged two-key set; jwt.NewJWKSCache + KIDResolver (jwx v2 auto-refresh)"
  - "config.LoadGateway/MustLoadGateway (stateless — no DB/Redis)"
affects: [03-02, 03-03, 03-04, phase-4-domain]
tech-stack:
  added: []
  patterns: ["dedicated service-signing key + distinct kid", "aud-bound OBO service token", "jwx auto-refresh JWKS cache + KIDResolver seam"]
key-files:
  created: [internal/platform/jwt/{service_claims,service_signer,service_verify,jwkscache}.go, keys/ed25519_service_dev.pem]
  modified: [internal/platform/config/config.go, internal/platform/jwt/jwks.go, keys/README.md]
key-decisions:
  - "Service key trust domain separate from user key (distinct kid, separate loader — never LoadKeyMaterial)"
  - "ServiceClaims: iss=gateway, aud=target, exp~60s, sub, tenant_id, roles[], act=gateway; no permissions (mirrors AUTH-05)"
  - "VerifyService uses WithValidMethods([EdDSA]) + WithExpirationRequired + WithAudience(self) + WithIssuer(gateway); keyFunc returns pub only"
  - "LoadGateway is stateless (no DB/Redis env) per D-14"
requirements-completed: [S2S-01]
coverage:
  - id: D1
    description: "MintService(aud)+VerifyService round-trip carries OBO claims; wrong-aud rejected; alg=none/HS256 forgery rejected (EdDSA allowlist)"
    requirement: "S2S-01"
    verification: [{kind: unit, ref: "internal/platform/jwt/service_signer_test.go#TestServiceTokenMintVerify", status: pass}]
    human_judgment: false
---

## Accomplishments

Service-token crypto foundation. A dedicated Ed25519 service-signing key (distinct kid `dev-ed25519-svc-1`) + `ServiceSigner.MintService`/`VerifyService` produce and validate aud-bound ~60s OBO tokens carrying user context. `GatewayJWKS` merges the user + service public keys into a two-key set; `NewJWKSCache`/`KIDResolver` is the jwx v2 auto-refresh seam plans 03-02/03/04 consume. `config.LoadGateway` is stateless. `TestServiceTokenMintVerify` green (round-trip + 5 rejections); full suite no regression.
