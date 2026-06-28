package db_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// seededTenants holds the two tenants + their single user each, created by the
// owner so the guarantee tests can then prove RLS isolation as app_user.
type seededTenants struct {
	acmeID       string
	globexID     string
	acmeUserID   string
	globexUserID string
}

// seedTwoTenants creates tenant acme + globex and one user in each, connecting
// as migrations_user (owner). Because the tables are FORCE RLS, even the owner
// is filtered, so each INSERT/verification runs inside the matching tenant's
// set_config('app.tenant_id', ...) context — exactly like RunInTenantTx.
func seedTwoTenants(t *testing.T, env *testsupport.PostgresEnv) seededTenants {
	t.Helper()
	ctx := context.Background()

	conn, err := env.MigrationsConn(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close(ctx) }()

	acmeID := mustUUID(t)
	globexID := mustUUID(t)
	acmeUserID := mustUUID(t)
	globexUserID := mustUUID(t)

	seedTenant(t, ctx, conn, acmeID, "acme", acmeUserID, "admin@acme.test")
	seedTenant(t, ctx, conn, globexID, "globex", globexUserID, "admin@globex.test")

	return seededTenants{
		acmeID:       acmeID,
		globexID:     globexID,
		acmeUserID:   acmeUserID,
		globexUserID: globexUserID,
	}
}

// seedTenant inserts one tenant + one user inside that tenant's RLS context.
func seedTenant(t *testing.T, ctx context.Context, conn *pgx.Conn, tenantID, slug, userID, email string) {
	t.Helper()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenantID)
	require.NoError(t, err)

	q := gen.New(tx)
	_, err = q.CreateTenant(ctx, gen.CreateTenantParams{
		ID:     pgUUID(t, tenantID),
		Slug:   slug,
		Status: "active",
	})
	require.NoError(t, err)

	_, err = q.CreateUser(ctx, gen.CreateUserParams{
		ID:           pgUUID(t, userID),
		TenantID:     pgUUID(t, tenantID),
		Email:        email,
		PasswordHash: "x",
		Status:       "active",
	})
	require.NoError(t, err)

	require.NoError(t, tx.Commit(ctx))
}

// TestCrossTenantDenied is the guarantee #2 test (TEN-04, IDOR): connected as
// app_user inside tenant acme's context, a bare count of users (NO WHERE
// tenant_id) returns only acme's row and a lookup of globex's user id returns
// zero — and the SAME bare count under globex's context returns globex's row,
// proving RLS filters BY CONTEXT and is not merely always-empty.
func TestCrossTenantDenied(t *testing.T) {
	env := testsupport.StartPostgres(t)
	seed := seedTwoTenants(t, env)
	ctx := context.Background()
	pool := env.AppPool()

	// Acme context: bare count returns exactly 1 (acme's user only).
	err := platformdb.RunInTenantTx(ctx, pool, seed.acmeID, func(q *gen.Queries) error {
		count, qErr := q.CountUsers(ctx)
		require.NoError(t, qErr)
		require.Equal(t, int64(1), count, "bare count under acme must return only acme's user")

		// Classic IDOR shape: look up globex's user by primary key alone.
		foreign, qErr := q.CountUserByID(ctx, pgUUID(t, seed.globexUserID))
		require.NoError(t, qErr)
		require.Equal(t, int64(0), foreign, "acme context must NOT see globex's user by id")
		return nil
	})
	require.NoError(t, err)

	// Globex context: the identical bare count returns globex's row, not empty.
	err = platformdb.RunInTenantTx(ctx, pool, seed.globexID, func(q *gen.Queries) error {
		count, qErr := q.CountUsers(ctx)
		require.NoError(t, qErr)
		require.Equal(t, int64(1), count, "bare count under globex must return globex's user")

		own, qErr := q.CountUserByID(ctx, pgUUID(t, seed.globexUserID))
		require.NoError(t, qErr)
		require.Equal(t, int64(1), own, "globex context must see its own user")

		foreign, qErr := q.CountUserByID(ctx, pgUUID(t, seed.acmeUserID))
		require.NoError(t, qErr)
		require.Equal(t, int64(0), foreign, "globex context must NOT see acme's user by id")
		return nil
	})
	require.NoError(t, err)
}

// TestRLSScoped (TEN-02/03) asserts FORCE ROW LEVEL SECURITY is present on the
// tenant tables and that a query path with NO tenant context set returns zero
// rows (fail-closed on unset GUC, Pitfall 3) — not an error.
func TestRLSScoped(t *testing.T) {
	env := testsupport.StartPostgres(t)
	_ = seedTwoTenants(t, env)
	ctx := context.Background()

	// FORCE RLS must be on both tenant tables — this is what closes the owner
	// case so even migrations_user is filtered.
	ownerConn, err := env.MigrationsConn(ctx)
	require.NoError(t, err)
	defer func() { _ = ownerConn.Close(ctx) }()

	for _, table := range []string{"users", "tenants"} {
		var forced bool
		err = ownerConn.QueryRow(ctx,
			"SELECT relforcerowsecurity FROM pg_class WHERE relname = $1", table,
		).Scan(&forced)
		require.NoError(t, err)
		require.True(t, forced, "FORCE ROW LEVEL SECURITY must be set on %q", table)
	}

	// app_user with NO set_config('app.tenant_id', ...) => GUC unset => policy
	// comparison is NULL => zero rows, fail-closed (no error).
	pool := env.AppPool()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()

	var count int64
	err = tx.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&count)
	require.NoError(t, err, "querying without tenant context must NOT error")
	require.Equal(t, int64(0), count, "no tenant context must yield zero rows (fail-closed)")
}

func mustUUID(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	require.NoError(t, err)
	return id.String()
}

func pgUUID(t *testing.T, s string) pgtype.UUID {
	t.Helper()
	var u pgtype.UUID
	require.NoError(t, u.Scan(s))
	return u
}
