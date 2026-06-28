-- Expense query source (D-02/D-04). Generated into internal/auth/db (package db).
-- Every query runs through a pgx.Tx bound by RunInTenantTx, which has already
-- issued set_config('app.tenant_id', $1, true); RLS scopes every row to the
-- tenant. tenant_id is STILL passed explicitly in each predicate as
-- defense-in-depth atop RLS (the CountUserByID precedent, PITFALLS 13): a query
-- accidentally run outside RunInTenantTx still cannot read another tenant's row,
-- and the IDOR path (another tenant's id) returns zero rows either way.
--
-- All queries are sqlc-parameterized — no string-built SQL (V5/SQLi prohibition).

-- CreateExpense inserts a new expense as 'pending' (D-02). The id (UUIDv7),
-- tenant_id, and created_by are app-supplied; status is fixed to 'pending' here
-- so a caller can never create an already-approved expense. Returns the full row
-- so the service can project it back without a follow-up read.
-- name: CreateExpense :one
INSERT INTO expenses (id, tenant_id, department, amount, status, created_by)
VALUES ($1, $2, $3, $4, 'pending', $5)
RETURNING id, tenant_id, department, amount, status, created_by, created_at;

-- GetExpenseByID loads one expense by (id, tenant_id). The explicit tenant_id
-- predicate is defense-in-depth atop RLS; a foreign-tenant id yields zero rows
-- (pgx.ErrNoRows -> NotFound, which is also the IDOR backstop, PITFALLS 4). The
-- approve flow reads department + amount FROM THIS ROW for the ABAC decision
-- (D-04) — never from the request.
-- name: GetExpenseByID :one
SELECT id, tenant_id, department, amount, status, created_by, created_at
FROM expenses
WHERE id = $1
  AND tenant_id = $2;

-- ListExpenses returns a tenant's expenses newest-first with LIMIT/OFFSET
-- pagination. tenant_id scopes the read; RLS is the backstop.
-- name: ListExpenses :many
SELECT id, tenant_id, department, amount, status, created_by, created_at
FROM expenses
WHERE tenant_id = $1
ORDER BY created_at DESC
LIMIT $2 OFFSET $3;

-- ApproveExpense transitions a pending expense to approved. The status='pending'
-- guard makes the update idempotent and safe: a second approve (or an approve of
-- an already-approved/rejected row) affects zero rows, which the service maps to
-- a no-op / NotFound rather than re-approving. Returns the affected row count so
-- the caller can distinguish "approved" from "already-terminal / not found".
-- name: ApproveExpense :execrows
UPDATE expenses
SET status = 'approved'
WHERE id = $1
  AND tenant_id = $2
  AND status = 'pending';

-- CountExpensesForTenant reports how many expenses already exist in the tenant,
-- letting the demo seed (SeedDemoExpenses) insert its within-limit + over-limit
-- pair only once (idempotent re-run, mirroring CountPoliciesForResourceAction).
-- tenant_id scopes the count; RLS is the backstop.
-- name: CountExpensesForTenant :one
SELECT count(*)
FROM expenses
WHERE tenant_id = $1;
