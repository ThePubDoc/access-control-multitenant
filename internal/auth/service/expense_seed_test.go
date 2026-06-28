package service_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	authsvc "github.com/thepubdoc/access-control-multitenant/internal/auth/service"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// TestSeedDemoExpensesIdempotent proves the demo-expense seed is count-guarded
// (T-04-SEED-NONIDEMP): a first run plants exactly the within-limit + over-limit
// pair for the tenant, and a SECOND run is a no-op — the tenant still has exactly two
// expenses, with the same two amounts. It runs over real Postgres (the RLS role
// model) so the seed exercises the same RunInTenantTx path as production.
func TestSeedDemoExpensesIdempotent(t *testing.T) {
	pg := testsupport.StartPostgres(t)
	svc := authsvc.NewTenantService(pg.AppPool())
	ctx := context.Background()

	// Seed the tenant + its RBAC/ABAC fixtures (the demo approver the expenses are
	// attributed to) before seeding expenses.
	tid, _, _, err := svc.SeedTenantWithAdmin(ctx, "acme", "admin@acme.test", "acme-admin-password")
	require.NoError(t, err)
	require.NoError(t, svc.SeedDemoFixtures(ctx, tid))

	// First run plants the pair.
	require.NoError(t, svc.SeedDemoExpenses(ctx, tid))
	require.ElementsMatch(t, []int64{500, 5000}, expenseAmounts(t, pg, tid),
		"the first seed must plant exactly the within-limit + over-limit demo expenses")

	// Second run is a no-op (idempotent): still exactly the same two expenses.
	require.NoError(t, svc.SeedDemoExpenses(ctx, tid))
	require.ElementsMatch(t, []int64{500, 5000}, expenseAmounts(t, pg, tid),
		"a re-run must leave exactly the demo pair (count-guarded idempotency)")
}

// expenseAmounts reads the amounts of all expenses in the tenant, as the table owner
// under the tenant RLS context (the tables are FORCE RLS).
func expenseAmounts(t *testing.T, pg *testsupport.PostgresEnv, tenantID string) []int64 {
	t.Helper()
	ctx := context.Background()
	conn, err := pg.MigrationsConn(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close(ctx) }()

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenantID)
	require.NoError(t, err)

	rows, err := tx.Query(ctx, "SELECT amount::bigint FROM expenses WHERE tenant_id = $1 ORDER BY amount", tenantID)
	require.NoError(t, err)
	defer rows.Close()

	var amounts []int64
	for rows.Next() {
		var a int64
		require.NoError(t, rows.Scan(&a))
		amounts = append(amounts, a)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, tx.Commit(ctx))
	return amounts
}
