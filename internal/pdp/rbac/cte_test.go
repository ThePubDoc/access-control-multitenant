package rbac_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/pdp/rbac"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/store"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// TestRoleHierarchyInheritance is the RBAC-03 / SC-3 guarantee (threat
// T-02-CTECYCLE): a role inherits its parent's permissions via the recursive
// CTE, and that CTE terminates even on a parent_role_id cycle (CYCLE guard).
//
// It exercises the full RBAC slice through the real Store + the real CTE on a
// real Postgres (testsupport.StartPostgres). Fixtures are seeded as the table
// owner (MigrationsConn) inside each tenant's set_config('app.tenant_id', ...)
// context — the tables are FORCE RLS, so even the owner is tenant-scoped, mirroring
// RunInTenantTx — then read back through the app_user pool under RunInTenantTx
// (which Store.EffectivePermissions does internally).
//
// Subtests, all against one container:
//   - inheritance: approver.parent_role_id -> member; expense:read granted to
//     member ONLY; user assigned approver only; the effective set contains
//     expense:read and HasPermission(set,"expense","read") is true.
//   - cycle: roles A<->B point at each other as parent; GetEffectivePermissions
//     returns under a short deadline (does not hang) — CYCLE guard verified.
//   - zero-role: a user with no roles -> empty set -> HasPermission false
//     (closed-world preserved; no ALLOW from an empty set).
//   - wildcards: expense:* grants (expense, approve); *:* grants anything;
//     an unrelated user:* does NOT grant (expense, approve).
func TestRoleHierarchyInheritance(t *testing.T) {
	env := testsupport.StartPostgres(t)
	st := store.New(env.AppPool())
	ctx := context.Background()

	t.Run("approver inherits member's expense:read via parent_role_id", func(t *testing.T) {
		f := seedTenant(t, env)
		memberRole := f.createRole(t, "member", "")
		// approver has NO direct permission; it only inherits from member.
		approverRole := f.createRole(t, "approver", memberRole)
		readPerm := f.createPermission(t, "expense:read")
		f.grantPermission(t, memberRole, readPerm)

		user := f.createUser(t, "approver@"+f.slug+".test")
		f.assignRole(t, user, approverRole)

		set, err := st.EffectivePermissions(ctx, f.tenantID, user)
		require.NoError(t, err)
		require.Contains(t, set, "expense:read",
			"approver must inherit member's expense:read through parent_role_id")
		require.True(t, rbac.HasPermission(set, "expense", "read"),
			"HasPermission must grant the inherited permission")
		// approver has no direct grant, so an unrelated action is still denied.
		require.False(t, rbac.HasPermission(set, "expense", "approve"),
			"only expense:read is granted; expense:approve must not be")
	})

	t.Run("parent_role_id cycle terminates (CYCLE guard)", func(t *testing.T) {
		f := seedTenant(t, env)
		// Two roles each pointing at the other as parent: A -> B -> A. Created
		// with NULL parents first, then the cycle edges are added by UPDATE.
		roleA := f.createRole(t, "cycle_a", "")
		roleB := f.createRole(t, "cycle_b", "")
		f.setParent(t, roleA, roleB)
		f.setParent(t, roleB, roleA)

		perm := f.createPermission(t, "expense:read")
		f.grantPermission(t, roleA, perm)

		user := f.createUser(t, "cycle@"+f.slug+".test")
		f.assignRole(t, user, roleA)

		// Short deadline: if the CYCLE guard failed, the recursive CTE would loop
		// forever and this would hit the deadline instead of returning.
		deadlineCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		set, err := st.EffectivePermissions(deadlineCtx, f.tenantID, user)
		require.NoError(t, err, "cycle fixture must terminate, not error or hang")
		// The user still resolves its grant; the cycle just doesn't loop forever.
		require.True(t, rbac.HasPermission(set, "expense", "read"),
			"the granted permission still resolves despite the cycle")
	})

	t.Run("zero-role user yields empty set (closed-world)", func(t *testing.T) {
		f := seedTenant(t, env)
		user := f.createUser(t, "noroles@"+f.slug+".test")

		set, err := st.EffectivePermissions(ctx, f.tenantID, user)
		require.NoError(t, err)
		require.Empty(t, set, "a user with no roles has no effective permissions")
		require.False(t, rbac.HasPermission(set, "expense", "read"),
			"an empty set must never grant (no ALLOW from emptiness)")
	})

	t.Run("wildcard grants", func(t *testing.T) {
		f := seedTenant(t, env)

		// Role granted expense:* — every action on expense.
		expenseStar := f.createRole(t, "expense_admin", "")
		f.grantPermission(t, expenseStar, f.createPermission(t, "expense:*"))
		expenseAdmin := f.createUser(t, "expadmin@"+f.slug+".test")
		f.assignRole(t, expenseAdmin, expenseStar)

		set, err := st.EffectivePermissions(ctx, f.tenantID, expenseAdmin)
		require.NoError(t, err)
		require.True(t, rbac.HasPermission(set, "expense", "approve"),
			"expense:* must grant any action on expense")
		require.True(t, rbac.HasPermission(set, "expense", "read"),
			"expense:* must grant expense:read too")
		require.False(t, rbac.HasPermission(set, "user", "create"),
			"expense:* must NOT grant a different resource type")

		// Role granted *:* — global admin.
		superStar := f.createRole(t, "super_admin", "")
		f.grantPermission(t, superStar, f.createPermission(t, "*:*"))
		superAdmin := f.createUser(t, "super@"+f.slug+".test")
		f.assignRole(t, superAdmin, superStar)

		superSet, err := st.EffectivePermissions(ctx, f.tenantID, superAdmin)
		require.NoError(t, err)
		require.True(t, rbac.HasPermission(superSet, "expense", "approve"),
			"*:* must grant anything")
		require.True(t, rbac.HasPermission(superSet, "payroll", "delete"),
			"*:* must grant an unrelated resource/action too")

		// Role granted only an UNRELATED wildcard user:* — must not grant expense.
		userStar := f.createRole(t, "user_admin", "")
		f.grantPermission(t, userStar, f.createPermission(t, "user:*"))
		userAdmin := f.createUser(t, "useradmin@"+f.slug+".test")
		f.assignRole(t, userAdmin, userStar)

		userSet, err := st.EffectivePermissions(ctx, f.tenantID, userAdmin)
		require.NoError(t, err)
		require.False(t, rbac.HasPermission(userSet, "expense", "approve"),
			"user:* must NOT grant an expense action (closed-world)")
		require.True(t, rbac.HasPermission(userSet, "user", "create"),
			"user:* must grant a user action")
	})
}

// tenantFixture seeds and mutates RBAC rows for one tenant, owner-side, inside
// that tenant's set_config('app.tenant_id', ...) context (the tables are FORCE
// RLS). A fresh tenant per subtest keeps the cases independent on a shared
// container. The caller reads back through the app_user pool under RunInTenantTx.
type tenantFixture struct {
	t        *testing.T
	env      *testsupport.PostgresEnv
	tenantID string
	slug     string
}

// seedTenant creates one tenant (owner-side) and returns a fixture bound to it.
func seedTenant(t *testing.T, env *testsupport.PostgresEnv) *tenantFixture {
	t.Helper()
	ctx := context.Background()

	tenantID := mustUUID(t)
	// UUIDv7 is time-ordered: its leading hex is shared across ids minted in the
	// same millisecond. Derive the slug from the trailing random segment so each
	// per-subtest tenant slug is unique (tenants.slug is UNIQUE).
	slug := "t" + tenantID[len(tenantID)-12:]

	f := &tenantFixture{t: t, env: env, tenantID: tenantID, slug: slug}
	f.inTx(ctx, func(tx pgx.Tx) {
		_, err := tx.Exec(ctx,
			"INSERT INTO tenants (id, slug, status) VALUES ($1, $2, 'active')",
			tenantID, slug)
		require.NoError(t, err)
	})
	return f
}

// createRole inserts a role (optionally with a parent) and returns its id.
func (f *tenantFixture) createRole(t *testing.T, name, parentID string) string {
	t.Helper()
	ctx := context.Background()
	id := mustUUID(t)
	f.inTx(ctx, func(tx pgx.Tx) {
		var parent any
		if parentID != "" {
			parent = parentID
		}
		_, err := tx.Exec(ctx,
			"INSERT INTO roles (id, tenant_id, name, parent_role_id) VALUES ($1, $2, $3, $4)",
			id, f.tenantID, name, parent)
		require.NoError(t, err)
	})
	return id
}

// setParent points a role at another role as its parent (used to build a cycle).
func (f *tenantFixture) setParent(t *testing.T, roleID, parentID string) {
	t.Helper()
	ctx := context.Background()
	f.inTx(ctx, func(tx pgx.Tx) {
		_, err := tx.Exec(ctx,
			"UPDATE roles SET parent_role_id = $1 WHERE id = $2",
			parentID, roleID)
		require.NoError(t, err)
	})
}

// createPermission inserts a permission named resource_type:action.
func (f *tenantFixture) createPermission(t *testing.T, name string) string {
	t.Helper()
	ctx := context.Background()
	id := mustUUID(t)
	f.inTx(ctx, func(tx pgx.Tx) {
		_, err := tx.Exec(ctx,
			"INSERT INTO permissions (id, tenant_id, name) VALUES ($1, $2, $3)",
			id, f.tenantID, name)
		require.NoError(t, err)
	})
	return id
}

// grantPermission attaches a permission to a role.
func (f *tenantFixture) grantPermission(t *testing.T, roleID, permissionID string) {
	t.Helper()
	ctx := context.Background()
	f.inTx(ctx, func(tx pgx.Tx) {
		_, err := tx.Exec(ctx,
			"INSERT INTO role_permissions (role_id, permission_id, tenant_id) VALUES ($1, $2, $3)",
			roleID, permissionID, f.tenantID)
		require.NoError(t, err)
	})
}

// createUser inserts a user in the tenant and returns its id.
func (f *tenantFixture) createUser(t *testing.T, email string) string {
	t.Helper()
	ctx := context.Background()
	id := mustUUID(t)
	f.inTx(ctx, func(tx pgx.Tx) {
		_, err := tx.Exec(ctx,
			"INSERT INTO users (id, tenant_id, email, password_hash, status) VALUES ($1, $2, $3, 'x', 'active')",
			id, f.tenantID, email)
		require.NoError(t, err)
	})
	return id
}

// assignRole links a user to a role.
func (f *tenantFixture) assignRole(t *testing.T, userID, roleID string) {
	t.Helper()
	ctx := context.Background()
	f.inTx(ctx, func(tx pgx.Tx) {
		_, err := tx.Exec(ctx,
			"INSERT INTO user_roles (user_id, role_id, tenant_id) VALUES ($1, $2, $3)",
			userID, roleID, f.tenantID)
		require.NoError(t, err)
	})
}

// inTx runs fn inside a fresh owner transaction with this tenant's RLS context
// set, then commits. Mirrors RunInTenantTx so FORCE-RLS owner writes succeed.
func (f *tenantFixture) inTx(ctx context.Context, fn func(tx pgx.Tx)) {
	f.t.Helper()
	conn, err := f.env.MigrationsConn(ctx)
	require.NoError(f.t, err)
	defer func() { _ = conn.Close(ctx) }()

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{})
	require.NoError(f.t, err)
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", f.tenantID)
	require.NoError(f.t, err)

	fn(tx)

	require.NoError(f.t, tx.Commit(ctx))
}

// mustUUID returns a fresh UUIDv7 string (matching the app-side PK convention).
func mustUUID(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	require.NoError(t, err)
	return id.String()
}
