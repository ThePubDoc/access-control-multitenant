package pdp_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/pap"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/cache"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/engine"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/store"
	platformredis "github.com/thepubdoc/access-control-multitenant/internal/platform/redis"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// TestRuntimeChangeReflected is the RBAC-01 / SC-2 / ABAC-04 guarantee (threat
// T-02-STALEALLOW, inverted): a runtime grant must be reflected within ONE cache
// cycle, with no sleep. It exercises the exact cache-wrapping path cmd/pdp uses —
// Read (versioned key) -> miss -> Decide -> Write — on a real Postgres + Redis.
//
//  1. A user with NO role granting expense:read is checked: DENY, cached under
//     (vt0, vu0).
//  2. The PAP assigns the granting role to the user and INCRs the user version
//     (D-16) — the same INCR the real handler performs.
//  3. The user is checked again IMMEDIATELY: the decision key now carries vu1, so
//     the vu0 DENY is unreachable -> cache miss -> fresh eval -> ALLOW.
//
// The test asserts the second computed key version increased (the stale entry was
// not read) and that no sleep was needed beyond the request that raced the INCR.
func TestRuntimeChangeReflected(t *testing.T) {
	pgEnv := testsupport.StartPostgres(t)
	rdb := newRuntimeRedis(t)
	ctx := context.Background()

	decider := pdp.NewDecider(store.New(pgEnv.AppPool()))
	c := cache.New(rdb)
	bumper := pap.NewVersionBumper(rdb)

	f := seedRuntimeFixture(t, pgEnv)
	key := cache.Key{
		TenantID:     f.tenantID,
		SubjectID:    f.userID,
		ResourceType: "expense",
		ResourceID:   newRuntimeUUID(t),
		Action:       "read",
	}
	req := pdp.Request{
		TenantID:     key.TenantID,
		SubjectID:    key.SubjectID,
		ResourceType: key.ResourceType,
		Action:       key.Action,
		ResourceID:   key.ResourceID,
	}

	// 1. First check: no grant => DENY, cached under (vt0, vu0).
	first := checkWithCache(ctx, decider, c, key, req)
	require.False(t, first.Allowed, "before the grant the decision must be DENY (reason=%q)", first.Reason)

	keyBefore := platformredis.AuthzDecisionKey(f.tenantID, 0, 0, f.userID, "expense", key.ResourceID, "read")
	_, err := rdb.Get(ctx, keyBefore).Result()
	require.NoError(t, err, "the DENY must be cached under the vu0 key")

	// 2. PAP assigns the granting role + INCRs the user version (D-16).
	assignGrantingRole(t, pgEnv, f)
	require.NoError(t, bumper.BumpUserVersion(ctx, f.tenantID, f.userID))

	// 3. Immediate re-check: vu is now 1, so the vu0 DENY is unreachable -> miss ->
	//    fresh eval -> ALLOW. No sleep.
	second := checkWithCache(ctx, decider, c, key, req)
	require.True(t, second.Allowed, "after the grant + version bump the next check must ALLOW (reason=%q)", second.Reason)

	// The second decision was cached under a HIGHER-version key (vu1), proving the
	// stale vu0 entry was not read.
	keyAfter := platformredis.AuthzDecisionKey(f.tenantID, 0, 1, f.userID, "expense", key.ResourceID, "read")
	require.NotEqual(t, keyBefore, keyAfter, "the computed key version must have increased")
	_, err = rdb.Get(ctx, keyAfter).Result()
	require.NoError(t, err, "the fresh ALLOW must be cached under the bumped vu1 key")
}

// checkWithCache mirrors cmd/pdp's CheckPermission cache path: Read -> on hit
// return cached (no re-eval); on miss Decide + Write. The audit row is omitted
// here (the integration target is the cache+version behavior, not audit volume).
func checkWithCache(ctx context.Context, decider *pdp.Decider, c *cache.Cache, key cache.Key, req pdp.Request) engine.Decision {
	if cached, ok := c.Read(ctx, key); ok {
		return cached
	}
	decision := decider.Decide(ctx, req)
	_ = c.Write(ctx, key, decision)
	return decision
}

// runtimeFixture holds the ids for the runtime-change scenario.
type runtimeFixture struct {
	tenantID string
	userID   string
	roleID   string
	permID   string
}

// seedRuntimeFixture provisions a tenant + user, plus an (initially UNASSIGNED)
// member role granted expense:read. The user has no role at first, so the initial
// decision is DENY. assignGrantingRole later links the role to the user.
func seedRuntimeFixture(t *testing.T, env *testsupport.PostgresEnv) runtimeFixture {
	t.Helper()
	tenantID := newRuntimeUUID(t)
	slug := "t" + tenantID[len(tenantID)-12:]
	userID := newRuntimeUUID(t)
	roleID := newRuntimeUUID(t)
	permID := newRuntimeUUID(t)

	runtimeInTenantTx(t, env, tenantID, func(tx pgx.Tx) {
		runtimeExec(t, tx, "INSERT INTO tenants (id, slug, status) VALUES ($1,$2,'active')", tenantID, slug)
		runtimeExec(t, tx, "INSERT INTO users (id, tenant_id, email, password_hash, status) VALUES ($1,$2,$3,'x','active')",
			userID, tenantID, "u@"+slug+".test")
		// Role + permission exist, but the user is NOT yet assigned the role.
		runtimeExec(t, tx, "INSERT INTO roles (id, tenant_id, name, parent_role_id) VALUES ($1,$2,'member',NULL)",
			roleID, tenantID)
		runtimeExec(t, tx, "INSERT INTO permissions (id, tenant_id, name) VALUES ($1,$2,'expense:read')",
			permID, tenantID)
		runtimeExec(t, tx, "INSERT INTO role_permissions (role_id, permission_id, tenant_id) VALUES ($1,$2,$3)",
			roleID, permID, tenantID)
	})

	return runtimeFixture{tenantID: tenantID, userID: userID, roleID: roleID, permID: permID}
}

// assignGrantingRole links the member role (which grants expense:read) to the
// user — the runtime grant the PAP performs.
func assignGrantingRole(t *testing.T, env *testsupport.PostgresEnv, f runtimeFixture) {
	t.Helper()
	runtimeInTenantTx(t, env, f.tenantID, func(tx pgx.Tx) {
		runtimeExec(t, tx, "INSERT INTO user_roles (user_id, role_id, tenant_id) VALUES ($1,$2,$3)",
			f.userID, f.roleID, f.tenantID)
	})
}

func runtimeInTenantTx(t *testing.T, env *testsupport.PostgresEnv, tenantID string, fn func(tx pgx.Tx)) {
	t.Helper()
	ctx := context.Background()
	conn, err := env.MigrationsConn(ctx)
	require.NoError(t, err)
	defer func() { _ = conn.Close(ctx) }()

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenantID)
	require.NoError(t, err)

	fn(tx)
	require.NoError(t, tx.Commit(ctx))
}

func runtimeExec(t *testing.T, tx pgx.Tx, sql string, args ...any) {
	t.Helper()
	_, err := tx.Exec(context.Background(), sql, args...)
	require.NoError(t, err)
}

func newRuntimeUUID(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	require.NoError(t, err)
	return id.String()
}

func newRuntimeRedis(t *testing.T) *goredis.Client {
	t.Helper()
	env := testsupport.StartRedis(t)
	opt, err := goredis.ParseURL(env.URL())
	require.NoError(t, err)
	rdb := goredis.NewClient(opt)
	t.Cleanup(func() { _ = rdb.Close() })
	require.NoError(t, rdb.Ping(context.Background()).Err())
	return rdb
}
