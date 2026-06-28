---
phase: 02-pdp-pep-library
plan: 01
subsystem: api
tags: [http, json-dto, chi, pdp, pep, rls, sqlc]
requires:
  - phase: 01-foundation-auth-iam
    provides: "RunInTenantTx, config, audit.Writer, jwt.Verify, FORCE-RLS migration pattern, sqlc/testsupport"
provides:
  - "hand-written JSON DTOs (internal/authz/dto) + POST /v1/authz/check contract"
  - "cmd/pdp HTTP server (POST /v1/authz/check) with logging/recovery middleware + GET /healthz"
  - "closed-world engine.Decide(Input{RBACGranted,Policies}) — DENY unless explicit grant"
  - "internal/authz PEP library — fail-closed HTTP client (error/timeout -> DENY)"
  - "migration 00005: policies, policy_conditions, user_attributes (FORCE RLS, NULLIF GUC, GRANT app_user)"
affects: [02-02, 02-03, 02-04, phase-3-gateway, phase-4-domain]
tech-stack:
  added: [chi v5.3.0 (already present), sqlc v1.31.1]
  patterns: ["hand-written JSON DTOs + chi router", "closed-world default-deny engine", "fail-closed PEP", "chi middleware chain"]
key-files:
  created: [internal/authz/dto/authz.go, migrations/00005_pdp_policies.sql, internal/auth/repo/pdp_queries.sql, internal/pdp/engine/engine.go, cmd/pdp/{main,server,router}.go, internal/authz/{client,pep}.go]
  modified: [internal/platform/config/config.go, sqlc.yaml, Makefile]
key-decisions:
  - "hand-written JSON DTOs + chi router; no IDL/codegen contract toolchain (D-04)"
  - "engine.Decide combiner gates ALLOW behind RBACGranted; 02-02 supplies RBACGranted, 02-03 supplies Policies"
  - "PEP deadline 750ms; any PDP error/5xx/timeout -> Decision{allowed:false, reason:pdp_unavailable} (D-18)"
  - "config.LoadPDP/MustLoadPDP loads DB+Redis+PDP without a signing key (PDP issues no tokens)"
  - "GetEffectivePermissions recursive CTE w/ CYCLE guard written here (wired in 02-02)"
requirements-completed: [ABAC-02, ABAC-03]
coverage:
  - id: D1
    description: "unconfigured resource / no-role user -> DENY (closed-world); a configured rbacGranted=true path -> ALLOW (non-trivial)"
    requirement: "ABAC-02"
    verification: [{kind: integration, ref: "internal/pdp/engine/engine_test.go#TestDefaultDeny", status: pass}]
    human_judgment: false
  - id: D2
    description: "PDP unreachable/timeout -> PEP returns DENY (fail-closed), bounded deadline, no panic"
    requirement: "ABAC-03"
    verification: [{kind: integration, ref: "internal/authz/pep_test.go#TestPEPFailClosed", status: pass}]
    human_judgment: false
---

## Accomplishments

PDP foundation slice. Hand-written JSON DTOs in `internal/authz/dto` define the `POST /v1/authz/check` contract, migration 00005 adds the ABAC tables under FORCE RLS + NULLIF GUC. The engine is closed-world (DENY unless explicit grant) and the PEP fails closed on any PDP error. `TestDefaultDeny` + `TestPEPFailClosed` green against real infra. The recursive-CTE effective-permissions query was authored here (with a CYCLE guard) ready for 02-02 to wire.
