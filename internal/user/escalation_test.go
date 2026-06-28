package user_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/auth/service"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
	"github.com/thepubdoc/access-control-multitenant/internal/user"
)

// fixed UUIDs for the pure (no-DB) guard table. The exact values do not matter;
// only target==caller vs target!=caller is exercised by the self-mod rule.
const (
	callerID = "00000000-0000-0000-0000-0000000000ca"
	otherID  = "00000000-0000-0000-0000-0000000000b0"
)

// TestEscalationGuard is the D-06 headline defense, proven as a PURE table-driven
// decision (no DB) BEFORE any server code exists. It exhaustively covers the two
// rules — self-modification reject and held-or-outranked rank — across the
// documented tenant_admin > approver > member ordering and a directly-held grant.
//
// The guard is total and side-effect-free: callerRoles is the caller's already-
// resolved effective role set, so the table can assert every rank combination
// without a database.
func TestEscalationGuard(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		caller      string
		target      string
		roleToGrant string
		callerRoles []string
		wantAllowed bool
		wantReason  string
	}{
		{
			name:        "self-modification is rejected even for a held role",
			caller:      callerID,
			target:      callerID, // target == caller
			roleToGrant: service.RoleMember,
			callerRoles: []string{service.RoleTenantAdmin, service.RoleMember},
			wantAllowed: false,
			wantReason:  user.ReasonSelfRoleModification,
		},
		{
			name:        "member granting tenant_admin is blocked (over-rank)",
			caller:      callerID,
			target:      otherID,
			roleToGrant: service.RoleTenantAdmin,
			callerRoles: []string{service.RoleMember},
			wantAllowed: false,
			wantReason:  user.ReasonRoleEscalationBlocked,
		},
		{
			name:        "member granting approver is blocked (over-rank)",
			caller:      callerID,
			target:      otherID,
			roleToGrant: service.RoleApprover,
			callerRoles: []string{service.RoleMember},
			wantAllowed: false,
			wantReason:  user.ReasonRoleEscalationBlocked,
		},
		{
			name:        "tenant_admin granting member is allowed (outranks)",
			caller:      callerID,
			target:      otherID,
			roleToGrant: service.RoleMember,
			callerRoles: []string{service.RoleTenantAdmin},
			wantAllowed: true,
		},
		{
			name:        "tenant_admin granting approver is allowed (outranks)",
			caller:      callerID,
			target:      otherID,
			roleToGrant: service.RoleApprover,
			callerRoles: []string{service.RoleTenantAdmin},
			wantAllowed: true,
		},
		{
			name:        "approver granting member is allowed (strict descendant)",
			caller:      callerID,
			target:      otherID,
			roleToGrant: service.RoleMember,
			callerRoles: []string{service.RoleApprover},
			wantAllowed: true,
		},
		{
			name:        "approver granting tenant_admin is blocked (over-rank)",
			caller:      callerID,
			target:      otherID,
			roleToGrant: service.RoleTenantAdmin,
			callerRoles: []string{service.RoleApprover},
			wantAllowed: false,
			wantReason:  user.ReasonRoleEscalationBlocked,
		},
		{
			name:        "caller granting a role it directly holds is allowed",
			caller:      callerID,
			target:      otherID,
			roleToGrant: service.RoleApprover,
			callerRoles: []string{service.RoleApprover}, // same-rank, directly held
			wantAllowed: true,
		},
		{
			name:        "tenant_admin granting tenant_admin is allowed (directly held)",
			caller:      callerID,
			target:      otherID,
			roleToGrant: service.RoleTenantAdmin,
			callerRoles: []string{service.RoleTenantAdmin},
			wantAllowed: true,
		},
		{
			name:        "caller with no roles can grant nothing",
			caller:      callerID,
			target:      otherID,
			roleToGrant: service.RoleMember,
			callerRoles: nil,
			wantAllowed: false,
			wantReason:  user.ReasonRoleEscalationBlocked,
		},
		{
			name:        "self-modification reject takes precedence over rank",
			caller:      callerID,
			target:      callerID,
			roleToGrant: service.RoleTenantAdmin,
			callerRoles: []string{service.RoleMember}, // would also be over-rank
			wantAllowed: false,
			wantReason:  user.ReasonSelfRoleModification, // self-mod wins
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := user.CheckEscalation(tt.caller, tt.target, tt.roleToGrant, tt.callerRoles)

			require.Equal(t, tt.wantAllowed, got.Allowed, "allow verdict")
			if tt.wantAllowed {
				require.Empty(t, got.Reason, "an allowed grant carries no deny reason")
			} else {
				require.Equal(t, tt.wantReason, got.Reason, "deny reason tag")
			}
		})
	}
}

// TestEscalationGuardOverSeededDB proves the guard composed with the REAL
// effective-role resolution (GetEffectiveRolesForUser recursive CTE) over a real
// Postgres (testsupport.StartPostgres), the exact wiring the AssignRole handler
// uses. It is the integration half of the D-06 guarantee: the role SET the guard
// consumes is sourced from the hierarchy CTE under RunInTenantTx, so an approver
// (whose effective set INCLUDES the inherited member role via parent_role_id) is
// allowed to grant member, while a member is blocked from granting approver.
func TestEscalationGuardOverSeededDB(t *testing.T) {
	env := testsupport.StartPostgres(t)

	f := seedGuardTenant(t, env)
	// Hierarchy: tenant_admin (root) > approver -> member (parent edge).
	adminRole := f.createRole(t, service.RoleTenantAdmin, "")
	memberRole := f.createRole(t, service.RoleMember, "")
	approverRole := f.createRole(t, service.RoleApprover, memberRole)

	adminUser := f.createUser(t, "admin@"+f.slug+".test")
	approverUser := f.createUser(t, "approver@"+f.slug+".test")
	memberUser := f.createUser(t, "member@"+f.slug+".test")
	targetUser := f.createUser(t, "target@"+f.slug+".test")
	f.assignRole(t, adminUser, adminRole)
	f.assignRole(t, approverUser, approverRole)
	f.assignRole(t, memberUser, memberRole)

	tests := []struct {
		name        string
		caller      string
		target      string
		roleToGrant string
		wantAllowed bool
		wantReason  string
	}{
		{
			name:        "tenant_admin grants member -> allowed",
			caller:      adminUser,
			target:      targetUser,
			roleToGrant: service.RoleMember,
			wantAllowed: true,
		},
		{
			name:        "approver grants member (inherited via CTE) -> allowed",
			caller:      approverUser,
			target:      targetUser,
			roleToGrant: service.RoleMember,
			wantAllowed: true,
		},
		{
			name:        "member grants approver -> blocked (over-rank)",
			caller:      memberUser,
			target:      targetUser,
			roleToGrant: service.RoleApprover,
			wantAllowed: false,
			wantReason:  user.ReasonRoleEscalationBlocked,
		},
		{
			name:        "approver grants tenant_admin -> blocked (over-rank)",
			caller:      approverUser,
			target:      targetUser,
			roleToGrant: service.RoleTenantAdmin,
			wantAllowed: false,
			wantReason:  user.ReasonRoleEscalationBlocked,
		},
		{
			name:        "approver modifies own roles -> blocked (self-mod)",
			caller:      approverUser,
			target:      approverUser,
			roleToGrant: service.RoleMember,
			wantAllowed: false,
			wantReason:  user.ReasonSelfRoleModification,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			callerRoles := f.effectiveRoleNames(t, tt.caller)

			got := user.CheckEscalation(tt.caller, tt.target, tt.roleToGrant, callerRoles)

			require.Equal(t, tt.wantAllowed, got.Allowed, "allow verdict")
			if !tt.wantAllowed {
				require.Equal(t, tt.wantReason, got.Reason, "deny reason tag")
			}
		})
	}
}

// guardFixture seeds and reads RBAC rows for one tenant, owner-side, inside that
// tenant's set_config('app.tenant_id', ...) context (the tables are FORCE RLS),
// mirroring the rbac CTE test fixture. effectiveRoleNames reads back through the
// app_user pool under RunInTenantTx — the exact path the handler uses.
type guardFixture struct {
	t        *testing.T
	env      *testsupport.PostgresEnv
	tenantID string
	slug     string
}

func seedGuardTenant(t *testing.T, env *testsupport.PostgresEnv) *guardFixture {
	t.Helper()
	ctx := context.Background()

	tenantID := mustUUIDv7(t)
	slug := "g" + tenantID[len(tenantID)-12:]

	f := &guardFixture{t: t, env: env, tenantID: tenantID, slug: slug}
	f.inTx(ctx, func(tx pgx.Tx) {
		_, err := tx.Exec(ctx,
			"INSERT INTO tenants (id, slug, status) VALUES ($1, $2, 'active')",
			tenantID, slug)
		require.NoError(t, err)
	})
	return f
}

func (f *guardFixture) createRole(t *testing.T, name, parentID string) string {
	t.Helper()
	ctx := context.Background()
	id := mustUUIDv7(t)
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

func (f *guardFixture) createUser(t *testing.T, email string) string {
	t.Helper()
	ctx := context.Background()
	id := mustUUIDv7(t)
	f.inTx(ctx, func(tx pgx.Tx) {
		_, err := tx.Exec(ctx,
			"INSERT INTO users (id, tenant_id, email, password_hash, status) VALUES ($1, $2, $3, 'x', 'active')",
			id, f.tenantID, email)
		require.NoError(t, err)
	})
	return id
}

func (f *guardFixture) assignRole(t *testing.T, userID, roleID string) {
	t.Helper()
	ctx := context.Background()
	f.inTx(ctx, func(tx pgx.Tx) {
		_, err := tx.Exec(ctx,
			"INSERT INTO user_roles (user_id, role_id, tenant_id) VALUES ($1, $2, $3)",
			userID, roleID, f.tenantID)
		require.NoError(t, err)
	})
}

// effectiveRoleNames resolves a user's effective role-name set via the real
// GetEffectiveRolesForUser CTE under RunInTenantTx (the handler's exact path).
func (f *guardFixture) effectiveRoleNames(t *testing.T, userID string) []string {
	t.Helper()
	ctx := context.Background()

	userUUID, err := uuid.Parse(userID)
	require.NoError(t, err)
	tenantUUID, err := uuid.Parse(f.tenantID)
	require.NoError(t, err)

	var names []string
	err = platformdb.RunInTenantTx(ctx, f.env.AppPool(), f.tenantID, func(q *gen.Queries) error {
		rows, qErr := q.GetEffectiveRolesForUser(ctx, gen.GetEffectiveRolesForUserParams{
			UserID:   pgtype.UUID{Bytes: userUUID, Valid: true},
			TenantID: pgtype.UUID{Bytes: tenantUUID, Valid: true},
		})
		if qErr != nil {
			return qErr
		}
		for _, r := range rows {
			names = append(names, r.Name)
		}
		return nil
	})
	require.NoError(t, err)
	return names
}

// inTx runs fn inside a fresh owner transaction with this tenant's RLS context
// set, then commits (mirrors RunInTenantTx so FORCE-RLS owner writes succeed).
func (f *guardFixture) inTx(ctx context.Context, fn func(tx pgx.Tx)) {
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

func mustUUIDv7(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	require.NoError(t, err)
	return id.String()
}
