# Multi-Tenant Access Control System

## What This Is

An enterprise-grade access control system for a multi-tenant, microservices-based SaaS platform. It provides authentication, fine-grained authorization, tenant isolation, and secure service-to-service communication across platform services (User Management, Expense, Payroll, Reporting, Workflow, Notification, Invoice). Built as a take-home assignment: a complete design document plus a runnable vertical-slice codebase that proves the core access-control mechanics.

## Core Value

A request from tenant A can never read or act on tenant B's data, and every authorization decision (coarse role + fine-grained attribute/policy) is enforced consistently across services. If everything else fails, tenant isolation + correct authz must hold.

## Requirements

### Validated

(None yet — ship to validate)

### Active

<!-- v1 scope: vertical-slice PoC + full design doc -->

- [ ] Authentication: tenant-aware login issuing short-lived signed access tokens (JWT) + refresh
- [ ] Authorization: RBAC (roles/permissions) + ABAC (attribute/policy rules) hybrid decision engine
- [ ] Tenant isolation: every entity tenant-scoped; isolation enforced at token, data, and query layers
- [ ] Central authz decision point (PDP) consumable by services (gateway + library/sidecar pattern)
- [ ] Service-to-service security: mTLS or signed service tokens with scoped, audience-bound claims
- [ ] Dynamic role & permission management: roles/permissions/policies mutable at runtime per tenant
- [ ] Runnable vertical slice: API gateway + Auth/IAM service + 2 domain services (User Management, Expense Management) demonstrating cross-service authz
- [ ] Auditability: structured audit log of authn/authz decisions with tenant + actor + resource + verdict
- [ ] Design document: requirements, HLD, authn/authz flows, isolation strategy, AC model, S2S security, APIs, data models, scalability/reliability, security/compliance, operations
- [ ] Diagrams: architecture, sequence/flow (login + cross-service authorized call), schema/ERD
- [ ] API examples + schema definitions

### Out of Scope

- Building all 7 services fully — vertical slice (2 domain services) proves the pattern; rest are designed, not built. (Take-home time box.)
- Production-grade UI / admin console — API-first; admin via API examples only.
- ReBAC/Zanzibar tuple engine and external OPA/Cedar PDP — design doc discusses as alternatives; v1 implements RBAC+ABAC in-house for clarity. (Tradeoff documented.)
- Real secret manager / KMS / HSM integration — env/local secrets in PoC; design covers the production approach.
- Multi-region / sharding implementation — discussed in scalability section, not built.

## Context

- Take-home assignment (PDF: `Take-Home_Assignment.pdf` in project root). Intentionally open-ended; graded on technical depth, product/domain thinking, security awareness, distributed-systems knowledge, and design clarity.
- Target scale (design must address, not necessarily load-test): thousands of tenants, millions of users, high throughput, complex enterprise access patterns.
- Author background: Go / backend / platform engineering — stack chosen to play to strengths.
- Submission expects a GitHub link eventually; git deferred for now, init before push.

## Constraints

- **Tech stack**: Go (services + gateway), REST/JSON over HTTP for service-to-service (chi + net/http), REST at the edge, PostgreSQL (tenant-scoped data), Redis (token/session/decision cache) — idiomatic, high-throughput, matches author strengths.
- **Access model**: RBAC + ABAC hybrid — roles for coarse grain, attribute/policy rules for fine grain; satisfies PDF's "fine-grained" + "dynamic roles".
- **Scope**: Vertical-slice PoC + full design doc — depth over breadth within take-home time.
- **Security**: Tenant isolation and authz correctness are non-negotiable; auditability required.
- **Delivery**: Must be executable (docker-compose up) and clearly documented; assumptions and tradeoffs explicit.
- **Git**: No repo yet — planning + code local until ready to push.

## Key Decisions

| Decision | Rationale | Outcome |
|----------|-----------|---------|
| Go + REST/JSON over HTTP (edge + S2S), Postgres + Redis | Idiomatic for microservices, high throughput, author strength | — Pending |
| Vertical-slice PoC (gateway + Auth + 2 services) over all-7-thin | Prove isolation + cross-service authz with depth in take-home time | — Pending |
| RBAC + ABAC hybrid, implemented in-house | Directly satisfies PDF; clearer to demonstrate than external PDP | — Pending |
| Tenant isolation enforced at token + data + query layers (defense in depth) | Core value; single layer is insufficient for enterprise claim | — Pending |
| Central PDP via gateway + per-service authz library | Consistent decisions, low latency, demonstrable cross-service pattern | — Pending |
| Discuss Zanzibar/OPA/Cedar as alternatives, don't build | Shows breadth/awareness without blowing time budget | — Pending |
| Defer git init | User preference; init before GitHub submission | — Pending |

## Evolution

This document evolves at phase transitions and milestone boundaries.

**After each phase transition** (via `/gsd-transition`):
1. Requirements invalidated? → Move to Out of Scope with reason
2. Requirements validated? → Move to Validated with phase reference
3. New requirements emerged? → Add to Active
4. Decisions to log? → Add to Key Decisions
5. "What This Is" still accurate? → Update if drifted

**After each milestone** (via `/gsd-complete-milestone`):
1. Full review of all sections
2. Core Value check — still the right priority?
3. Audit Out of Scope — reasons still valid?
4. Update Context with current state

---
*Last updated: 2026-06-26 after initialization*
