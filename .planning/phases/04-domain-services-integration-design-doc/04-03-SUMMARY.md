---
phase: 04-domain-services-integration-design-doc
plan: 03
subsystem: api
tags: [expense, http, abac, approve, pep, audit]
requires: [{phase: "04-domain-services-integration-design-doc/01", provides: "expense JSON DTOs, expenses table, sqlc expense queries, LoadExpenseService"}, {phase: "04-domain-services-integration-design-doc/02", provides: "domain service template + PermissionChecker seam"}]
provides:
  - "cmd/expense HTTP service + internal/expense.NewServer"
  - "ApproveExpense: loads the row under RLS → builds PEP resource context {department, amount} FROM THE ROW → CheckPermission → status update + audit"
  - "ABAC headline: within-limit+dept-match → ALLOW(200); over-limit / dept-mismatch → DENY(403); both audited with matched_policy"
affects: [04-04, 04-05]
tech-stack: {added: [], patterns: ["resource attrs from the persisted row (anti-spoof, D-04)"]}
key-files: {created: [cmd/expense/main.go, cmd/expense/server.go, internal/expense/server.go, internal/expense/approve.go, internal/expense/approve_test.go, internal/expense/server_test.go, internal/expense/abac_integration_test.go], modified: []}
key-decisions:
  - "Approve resource context built ONLY from GetExpenseByID row (the request has no amount/department) — anti-spoof (D-04)"
  - "subject attrs (department, approval_limit) resolved server-side by the PDP (D-07); reason/audit carry no attribute value"
  - "load + CheckPermission + status update in ONE RunInTenantTx; ErrNoRows → 404 Not Found (IDOR backstop)"
requirements-completed: [DOM-03, AUDIT-01, AUDIT-02]
coverage:
  - {id: D1, description: "dept=sales amount=500 → ALLOW/approved; amount=5000 → DENY (over limit); dept=eng → DENY (mismatch); matched_policy audited, no attr-value leak", requirement: "DOM-03", verification: [{kind: integration, ref: "internal/expense/abac_integration_test.go#TestExpenseApproveABAC", status: pass}], human_judgment: false}
  - {id: D2, description: "the PEP context amount/department equals the persisted row values (not the request)", requirement: "DOM-03", verification: [{kind: integration, ref: "internal/expense/abac_integration_test.go#TestApproveResourceAttrFromRow", status: pass}], human_judgment: false}
---

## Accomplishments
Expense HTTP service — the ABAC headline. ApproveExpense loads the row under RLS and builds the PEP resource context (department, amount) from the ROW (the request carries only expense_id), so a caller can't understate the amount. within-limit+dept-match → ALLOW(approved); over-limit / dept-mismatch → DENY(403); both audited with matched_policy, no attribute-value leak. ABAC + anti-spoof tests + full suite green.
