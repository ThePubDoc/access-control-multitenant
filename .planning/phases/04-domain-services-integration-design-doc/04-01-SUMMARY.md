---
phase: 04-domain-services-integration-design-doc
plan: 01
subsystem: api
tags: [json-dto, chi, sqlc, migration, gateway, http]
requires: [{phase: "03-api-gateway-s2s-security", provides: "gateway RouterDeps + HTTPClients + token-exchange + receiving middleware"}, {phase: "02-pdp-pep-library", provides: "PEP, internal/authz/dto"}, {phase: "01-foundation-auth-iam", provides: "RunInTenantTx, sqlc, RLS pattern"}]
provides:
  - "internal/user/dto + internal/expense/dto (hand-written JSON DTOs) — ApproveExpenseRequest carries ONLY expense_id (D-04 anti-spoof at the contract)"
  - "migration 00006 expenses (FORCE RLS + NULLIF GUC + GRANT app_user)"
  - "sqlc expense + user-mgmt queries + GetEffectiveRolesForUser escalation CTE"
  - "gateway multi-backend HTTPClients (user+expense) + real /api/v1/tenants/{tid}/users|expenses routes + httpstatus service-status→edge-HTTP mapper (D-16) + LoadUserService/LoadExpenseService"
affects: [04-02, 04-03, 04-04, 04-05]
tech-stack: {added: [], patterns: ["contract-level anti-spoof (no amount/department on Approve)", "canonical service-HTTP-status→edge-HTTP + D-19 envelope"]}
key-files: {created: [internal/user/dto/user.go, internal/expense/dto/expense.go, migrations/00006_expenses.sql, internal/auth/repo/expense_queries.sql, internal/auth/repo/user_queries.sql, internal/gateway/httpstatus.go], modified: [internal/gateway/httpclients.go, internal/gateway/exchange.go, cmd/gateway/router.go, internal/gateway/routemap.go, internal/platform/config/config.go, sqlc.yaml]}
key-decisions:
  - "ApproveExpenseRequest = expense_id only — resource attrs can't be client-supplied (D-04)"
  - "echo demo route retired/repurposed; real tenant-addressable routes wired (D-14)"
  - "service-HTTP-status→edge-HTTP: 403→403, 401→401, 404→404, 400→400, 409→409, else→500 (D-16); downstream message never leaked into the edge envelope"
requirements-completed: [DOM-02, DOM-03]
coverage:
  - {id: D1, description: "domain JSON DTOs + expenses migration + sqlc + gateway seams compile and the gateway routes user/expense", requirement: "DOM-02", verification: [{kind: integration, ref: "go build ./... + full suite green", status: pass}], human_judgment: false}
---

## Accomplishments
Shared contracts for the finale: user + expense JSON DTOs (Approve carries only expense_id — anti-spoof at the contract level), migration 00006 (expenses under FORCE RLS), sqlc queries incl. the escalation-guard CTE, and the gateway multi-backend seams (user/expense clients, real tenant-addressable routes retiring the echo stub, canonical service-status→edge-HTTP mapper). Full suite green, no regression.
