# Phase 4: Domain Services + Integration + Design Doc - Discussion Log

> Audit trail only. Decisions captured in 04-CONTEXT.md.

**Date:** 2026-06-27
**Phase:** 4-domain-services-integration-design-doc
**Areas discussed (16 across 2 rounds):** service granularity, expense data model, ownership split, expense ABAC resource sourcing, user-CRUD enforcement layer, escalation guard, e2e strategy, e2e harness location, IDOR breadth, compose seed, design-doc structure, diagram format, org hierarchy, gateway route wiring, service audit coverage, README flows, edge-REST→internal-HTTP mapping.

---

## Round 1 — Domain service shape + data model
- Granularity: **two separate HTTP services cmd/user + cmd/expense** ✓ — over one combined (D-01)
- Expense model: **full row + status enum (00006)** ✓ — over minimal/bool (D-02)
- Ownership: **User-Mgmt owns user lifecycle + role assignment; auth keeps PAP definitions** ✓ — over duplicate assignment (D-03)

## Round 1 — Authz enforcement
- Expense ABAC: **resource attrs from the persisted row, server-side** ✓ — over client-supplied (D-04)
- User CRUD: **service-level PEP→PDP per action** ✓ — over gateway-coarse-only (D-05)
- Escalation guard: **hold/outrank + no self-modification** ✓ — over permission-gated-only (D-06)

## Round 1 — End-to-end guarantee tests
- Strategy: **in-process full-stack + testcontainers** ✓ — over compose-script (D-07)
- Harness: **dedicated test/e2e package** ✓ — over spread-across-services (D-08)
- IDOR breadth: **both user + expense endpoints** ✓ — over one representative (D-09)

## Round 1 — Ops/docs/diagrams
- Compose seed: **one-shot seed service** ✓ — over manual make seed (D-10)
- Design doc: **single docs/DESIGN.md + README** ✓ — over split docs (D-11)
- Diagrams: **Mermaid embedded in Markdown** ✓ — over external images (D-12)
- Org hierarchy: **design-doc treatment only** ✓ — over build-departments-table (D-13)

## Round 2
- Gateway routes: **real tenant-addressable routes; retire echo stub** ✓ — over keep-echo+minimal (D-14)
- Service audit: **each service audits its decision + mutation, request_id-correlated** ✓ — over PDP-only (D-15)
- README: **full copy-paste demo flows + guarantees** ✓ — over minimal (OPS-03)
- Error mapping: **canonical service-HTTP-status→edge-HTTP + D-19 envelope** ✓ — over passthrough/500 (D-16)

## Claude's Discretion
- DTO field names + endpoint details, edge-REST↔internal-HTTP mapping shapes, List pagination, exact README commands, DESIGN.md prose depth, new-service compose healthcheck specifics.

## Deferred Ideas
- Org-hierarchy table (design-doc only), remaining 5 services / admin UI / multi-region (v2), mTLS/SPIFFE + OPA/Cedar + Zanzibar (design-doc tradeoffs), async audit pipeline (scale note), load/perf testing (reasoning only).
