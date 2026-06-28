package db

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
)

// RunInTenantTx is THE single tenant-scoped data-access convention (D-13).
// Every query that touches tenant data runs through it. It:
//
//  1. opens a transaction on the app_user pool;
//  2. issues set_config('app.tenant_id', $1, true) as the FIRST statement —
//     the `true` makes it transaction-LOCAL, so it is rolled back at tx end and
//     can never bleed onto the next request that reuses the pooled connection
//     (Pitfall 1). set_config (not a bare SET) lets us bind the tenant id as a
//     parameter rather than string-interpolating it into SQL;
//  3. runs the caller's function with a *gen.Queries bound to the tx, so every
//     sqlc query inherits the tenant context the RLS policy reads;
//  4. commits, or rolls back on any error.
//
// The RLS policy on each tenant table reads current_setting('app.tenant_id',
// true); if a query ever runs OUTSIDE this wrapper the GUC is unset, the policy
// comparison is NULL, and the query returns zero rows (fail-closed, Pitfall 3).
func RunInTenantTx(ctx context.Context, pool *pgxpool.Pool, tenantID string, fn func(q *gen.Queries) error) (err error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("db: begin tenant tx: %w", err)
	}
	// Rollback is a no-op once Commit has succeeded.
	defer func() {
		if rbErr := tx.Rollback(ctx); rbErr != nil && err == nil && rbErr != pgx.ErrTxClosed {
			err = fmt.Errorf("db: rollback tenant tx: %w", rbErr)
		}
	}()

	if _, err = tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenantID); err != nil {
		return fmt.Errorf("db: set tenant context: %w", err)
	}

	if err = fn(gen.New(tx)); err != nil {
		return err
	}

	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("db: commit tenant tx: %w", err)
	}
	return nil
}
