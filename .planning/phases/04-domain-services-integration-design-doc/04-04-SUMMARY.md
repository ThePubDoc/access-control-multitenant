---
phase: 04-domain-services-integration-design-doc
plan: 04
subsystem: testing
tags: [e2e, testcontainers, guarantee-tests, idor, alg-none, cache-isolation, audit]
requires: [{phase: "04-domain-services-integration-design-doc/02", provides: "user.NewServer"}, {phase: "04-domain-services-integration-design-doc/03", provides: "expense.NewServer"}, {phase: "03-api-gateway-s2s-security", provides: "gateway router + token-exchange + middleware"}]
provides:
  - "test/e2e in-process full-stack harness (auth+pdp+user+expense HTTP + gateway httptest over real PG+Redis, aligned JWKS)"
  - "the 3 mandated guarantee tests (the SC-2 acceptance gate) + functional + audit e2e"
  - "cmd/seed extension: demo expenses + tenant_admin *:* grant; jwt.NewSigner test seam"
affects: [04-05]
tech-stack: {added: [], patterns: ["in-process full-stack e2e over testcontainers", "non-trivial positive controls per guarantee"]}
key-files: {created: [test/e2e/harness.go, test/e2e/harness_support.go, test/e2e/idor_test.go, test/e2e/algnone_test.go, test/e2e/cache_isolation_test.go, test/e2e/expense_abac_test.go, test/e2e/user_authz_test.go, test/e2e/audit_test.go, internal/auth/service/expense_seed.go], modified: [cmd/seed/main.go, internal/auth/service/tenant.go, internal/platform/jwt/signer.go]}
key-decisions:
  - "real chain end-to-end (gateway→token-exchange→service-JWT→middleware→service→PEP→PDP→RLS) over real PG+Redis; only cmd-main adapters reconstructed (package main not importable)"
  - "IDOR tested on BOTH user+expense, via gateway (403 path-guard / 404 RLS) AND direct mis-tenant'd internal HTTP (404 Not Found backstop), with A→A positive control"
  - "alg=none through the gateway → 401 with ZERO downstream calls (request-id absence proof); cache isolation via real PAP version bump (A denied within one cycle, B unaffected)"
requirements-completed: [OPS-02, DOM-02, DOM-03, AUDIT-01, AUDIT-02]
coverage:
  - {id: D1, description: "cross-tenant IDOR denied via any endpoint (both services; gateway + direct internal HTTP), positive control passes", requirement: "OPS-02", verification: [{kind: integration, ref: "test/e2e/idor_test.go#TestCrossTenantIDOR", status: pass}], human_judgment: false}
  - {id: D2, description: "alg=none rejected end-to-end through the gateway → 401, zero downstream", requirement: "OPS-02", verification: [{kind: integration, ref: "test/e2e/algnone_test.go#TestAlgNoneRejected", status: pass}], human_judgment: false}
  - {id: D3, description: "cache isolation: tenant-A role change → no stale ALLOW for tenant B; reflected for A within one cycle", requirement: "OPS-02", verification: [{kind: integration, ref: "test/e2e/cache_isolation_test.go#TestCacheIsolation", status: pass}], human_judgment: false}
  - {id: D4, description: "every authz/action decision audited, request_id-correlated edge→service→PDP; no token/secret leak", requirement: "AUDIT-01", verification: [{kind: integration, ref: "test/e2e/audit_test.go#TestAuditCompleteness + TestAuditNoLeak", status: pass}], human_judgment: false}
---

## Accomplishments
The SC-2 acceptance gate: an in-process full-stack e2e harness (auth+pdp+user+expense HTTP + gateway httptest over real PG+Redis, JWKS aligned) drives the real chain. The 3 mandated guarantee tests pass with non-trivial positive controls — cross-tenant IDOR (both services, gateway + direct internal HTTP), alg=none through the gateway (zero downstream), cache isolation (real PAP version bump). Plus functional + audit e2e (request_id correlated edge→service→PDP after the hardening fix). Seed extended for the demo. Full suite green.
