package service

import (
	"context"
	"fmt"
	"math/big"

	"github.com/jackc/pgx/v5/pgtype"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
)

// Demo expense amounts (D-02/D-04, A1). The within-limit amount sits UNDER the
// seeded approval_limit (1000) so the demo approver's ABAC approve succeeds; the
// over-limit amount sits ABOVE it so the same approver's approve is DENIED. Both
// use the demo department (sales) so the department-match condition holds and the
// amount is the only deciding factor — the headline SC-3 200/403 split + the
// anti-spoof (D-04) fixture in one pair.
const (
	demoExpenseWithinLimitAmount = int64(500)
	demoExpenseOverLimitAmount   = int64(5000)
)

// SeedDemoExpenses provisions the two demo expenses an already-seeded tenant needs
// for the Phase-4 e2e harness and the README/compose demo (D-10), idempotently and
// inside one tenant-scoped transaction:
//
//   - ONE within-limit pending expense (department=sales, amount=500) the demo
//     approver can approve (ABAC ALLOW -> 200);
//   - ONE over-limit pending expense (department=sales, amount=5000) the same
//     approver cannot approve (ABAC DENY -> 403) and which the approve flow sources
//     from the persisted row, defeating the understate-the-amount attack (D-04).
//
// created_by is the demo approver user (approver@<slug>.demo.test) that
// SeedDemoFixtures provisioned — resolved here under the tenant RLS context so the
// expenses are attributable to a real seeded user (the expenses.created_by FK).
//
// Idempotency is count-guarded (mirroring ensureExpenseApprovePolicy): if the
// tenant already has any expense, the seed is a no-op, so a re-run leaves exactly
// the demo pair. tenantID is the existing tenant id (from SeedTenantWithAdmin).
func (s *TenantService) SeedDemoExpenses(ctx context.Context, tenantID string) error {
	tenantPg, err := parseUUIDToPg(tenantID)
	if err != nil {
		return fmt.Errorf("service: seed demo expenses: tenant id: %w", err)
	}
	// Match the approver-email derivation SeedDemoFixtures uses (last 12 chars of
	// the tenant id) so the lookup resolves the same demo user.
	slug := tenantID[len(tenantID)-12:]
	approverEmail := "approver@" + slug + demoApproverEmailDomain

	txErr := platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		// Idempotent: only seed expenses when the tenant has none yet.
		count, err := q.CountExpensesForTenant(ctx, tenantPg)
		if err != nil {
			return fmt.Errorf("count expenses: %w", err)
		}
		if count > 0 {
			return nil // already seeded
		}

		// Resolve the demo approver so the expenses are attributable to a real user
		// (expenses.created_by is a FK to users).
		approver, err := q.GetUserByTenantAndEmail(ctx, gen.GetUserByTenantAndEmailParams{
			TenantID: tenantPg,
			Email:    approverEmail,
		})
		if err != nil {
			return fmt.Errorf("resolve demo approver %q: %w", approverEmail, err)
		}

		if err := createDemoExpense(ctx, q, tenantPg, approver.ID, demoDepartment, demoExpenseWithinLimitAmount); err != nil {
			return err
		}
		return createDemoExpense(ctx, q, tenantPg, approver.ID, demoDepartment, demoExpenseOverLimitAmount)
	})
	if txErr != nil {
		return fmt.Errorf("service: seed demo expenses for tenant %q: %w", tenantID, txErr)
	}
	return nil
}

// createDemoExpense inserts one pending demo expense with an app-side UUIDv7 PK.
func createDemoExpense(ctx context.Context, q *gen.Queries, tenantPg, createdBy pgtype.UUID, department string, amount int64) error {
	id, err := newUUIDv7()
	if err != nil {
		return err
	}
	if _, err := q.CreateExpense(ctx, gen.CreateExpenseParams{
		ID:         toPgUUID(id),
		TenantID:   tenantPg,
		Department: department,
		Amount:     wholeUnits(amount),
		CreatedBy:  createdBy,
	}); err != nil {
		return fmt.Errorf("create demo expense (%s, %d): %w", department, amount, err)
	}
	return nil
}

// wholeUnits builds a whole-unit pgtype.Numeric from an int64 amount, matching the
// expenses.amount scale (A1) and the int64ToNumeric helper in internal/expense.
func wholeUnits(v int64) pgtype.Numeric {
	return pgtype.Numeric{Int: big.NewInt(v), Exp: 0, Valid: true}
}
