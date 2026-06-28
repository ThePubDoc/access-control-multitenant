---
phase: 01-foundation-auth-iam
plan: 02
subsystem: auth
tags: [jwt, eddsa, ed25519, jwks, jwx, golang-jwt]
requires:
  - phase: 01-foundation-auth-iam/01
    provides: "config.Config (signing key/kid/issuer), committed dev Ed25519 keypair, chi router with JWKS 501 placeholder"
provides:
  - "internal/platform/jwt: Signer (SignAccess EdDSA, manual kid), Verify (EdDSA-only allowlist), MapAuthError, JWKS"
  - "Frozen access-token claim shape: iss/aud=platform-api/sub/jti/iat/exp/tenant_id/roles[] — NO permissions"
  - "Live GET /.well-known/jwks.json (JWK Set array, Cache-Control max-age=900)"
affects: [04-login, 05-refresh, phase-3-gateway, phase-4-domain]
tech-stack:
  added: []
  patterns: ["alg allowlist via WithValidMethods", "keyFunc returns public key only (never reads header alg)", "JWK Set as array for rotation"]
key-files:
  created: [internal/platform/jwt/{claims,signer,verify,jwks,verify_test}.go, internal/auth/handler/jwks.go]
  modified: [internal/platform/jwt/keys.go, cmd/auth/router.go, cmd/auth/main.go]
key-decisions:
  - "Verify uses jwt.ParseWithClaims(..., WithValidMethods([]string{\"EdDSA\"}), WithExpirationRequired, WithAudience, WithIssuer)"
  - "MapAuthError maps verification/alg/expiry errors to HTTP 401 (D-19)"
  - "JWKS() returns (jwk.Set, error) — handler maps build failure to 500 (idiomatic over the bare-Set interface signature)"
  - "Refresh-token shape deferred to plan 05 (opaque secret); SignRefresh remains a documented stub"
patterns-established:
  - "Single shared jwt.Verify seam every downstream validator (gateway, domain services) consumes"
requirements-completed: [AUTH-04, AUTH-05]
coverage:
  - id: D1
    description: "alg=none forgery and HS256-with-public-key confusion are rejected with a 401-mapped error, while a legitimately signed EdDSA token passes the SAME Verify (non-trivial)"
    requirement: "AUTH-04"
    verification:
      - kind: unit
        ref: "internal/platform/jwt/verify_test.go#TestAlgNoneRejected"
        status: pass
    human_judgment: false
  - id: D2
    description: "access token carries tenant_id + roles[] only, no permissions claim; aud=platform-api; exp-iat=900s"
    requirement: "AUTH-05"
    verification:
      - kind: unit
        ref: "internal/platform/jwt/verify_test.go#TestClaimShape"
        status: pass
    human_judgment: false
---

## Accomplishments

EdDSA signer/verifier + JWKS endpoint complete. `TestAlgNoneRejected` (alg=none + HS256-confusion rejected → 401, legit EdDSA accepted) and `TestClaimShape` (roles[] only, no permissions, 15-min TTL) green. JWKS confirmed live in the running stack: `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"dev-ed25519-1","use":"sig","alg":"EdDSA",...}]}`. jwx pinned v2.1.6 (no v4 anywhere).
