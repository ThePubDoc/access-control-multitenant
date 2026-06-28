# Phase 2: PDP + PEP Library - Discussion Log

> Audit trail only. Decisions captured in 02-CONTEXT.md.

**Date:** 2026-06-27
**Phase:** 2-pdp-pep-library
**Areas discussed (12 across 3 rounds):** ABAC rule storage schema, subject-attribute storage, attribute sourcing, operator set, RBAC+ABAC combining, decision response shape, cache invalidation mechanism, version granularity, cache policy/TTL, PDP deployment, cache location, PDP HTTP auth boundary, role-hierarchy resolution, PAP location, permission naming, authz-decision audit + tests, HTTP/DTO tooling, PEP failure behavior, version-bump mechanism, demo seed policies.

---

## Round 1 — ABAC schema
- Rule storage: **Typed condition rows** (policies + policy_conditions) ✓ — over JSONB / pure EAV (D-10)
- Subject attrs: **user_attributes table** ✓ — over typed columns on users (D-11)
- Attr sourcing: **resource/env in request; subject server-resolved** ✓ — over caller-supplies-all (anti-spoof, D-07)

## Round 1 — Eval + combining
- Operators: **fixed typed enum** (eq/neq/lt/lte/gt/gte/in/contains) ✓ — over minimal / CEL (D-12)
- Combining: **RBAC-gate → ABAC, deny-overrides, default-deny** ✓ — over unified policy set (D-06)
- Decision: **{allowed, reason, matched_policy}** ✓ — over bare boolean (D-05)

## Round 1 — Cache invalidation
- Mechanism: **versioned keys + version bump** ✓ — over TTL+DEL/SCAN / pub-sub (D-14)
- Granularity: **composite tenant + user version** ✓ — over per-tenant only (D-14)
- Cache policy: **ALLOW + DENY, ~30s TTL** ✓ — over ALLOW-only (D-15)

## Round 1 — PDP + PEP shape
- Deployment: **separate cmd/pdp HTTP service** ✓ — over in-process library (D-01)
- Cache location: **PDP-side Redis** ✓ — over PEP-side (D-02)
- PDP auth: **defer S2S to Phase 3** ✓ — over build-now (D-03)

## Round 2
- Role hierarchy: **recursive CTE + cycle guard** ✓ — over in-Go walk / closure table (D-09)
- PAP: **REST on auth/IAM service** ✓ — over PDP-side admin endpoints (D-17)
- Permission naming: **structured resource_type:action + wildcard** ✓ — over free-form (D-08)
- Audit + tests: **PDP audits every decision + guarantee tests** ✓ — over denials-only (D-19, D-20)

## Round 3
- Service contract tooling: **hand-written JSON DTOs + chi routers** ✓ — over IDL/codegen (D-04)
- PEP failure: **fail-closed + bounded timeout** ✓ — over fail-open (D-18)
- Version bump: **shared Redis version counters** ✓ — over a PDP invalidate endpoint (D-16)
- Demo seed: **seed expense ABAC policy + roles + attrs** ✓ — over minimal/tests-only (D-21)

## Claude's Discretion
- HTTP client deadline value, API versioning specifics, cache-hit audit semantics, policy priority/ordering, CTE depth cap, wildcard precedence, cmd/pdp + internal/authz package layout.

## Deferred Ideas
- S2S service-JWT auth + on-behalf-of (Phase 3), gateway edge PEP (Phase 3), domain services calling PDP (Phase 4), in-process PEP LRU (Phase 3), pub/sub invalidation (v1.x), CEL, async audit (Phase 4), org hierarchy depth.
