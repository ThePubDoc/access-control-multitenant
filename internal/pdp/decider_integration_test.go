package pdp_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/pdp"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/store"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// TestABACDepartmentAmount is the ABAC-01 / SC-4 guarantee: the fine-grained
// attribute rule refines an RBAC grant. The seed gives the user the
// expense:approve role permission (RBAC allows) AND an allow-policy whose two
// @-RHS conditions encode the PDF expense rule —
//
//	subject.department eq  @resource.department   (string)
//	resource.amount    lte @subject.approval_limit (number)
//
// — with server-resolved attributes department=sales, approval_limit=1000.
//
//	(a) resource.department=sales, amount=500  -> ALLOW (dept match, within limit)
//	(b) amount=5000                            -> DENY  (role allows, ABAC over-limit)
//	(c) resource.department=eng                -> DENY  (dept mismatch)
//
// Each case asserts the verdict and that the deciding policy id is surfaced on an
// ALLOW while the reason NEVER contains an attribute value (D-19 no-leak). The
// full pipeline runs through the real Store + abac evaluator + engine combiner on
// a real Postgres (testsupport.StartPostgres).
func TestABACDepartmentAmount(t *testing.T) {
	env := testsupport.StartPostgres(t)
	decider := pdp.NewDecider(store.New(env.AppPool()))
	ctx := context.Background()

	f := seedExpenseFixture(t, env)

	t.Run("dept match within limit => ALLOW", func(t *testing.T) {
		dec := decider.Decide(ctx, pdp.Request{
			TenantID:     f.tenantID,
			SubjectID:    f.userID,
			ResourceType: "expense",
			Action:       "approve",
			ResourceID:   newUUID(t),
			Context: map[string]string{
				"resource.department": "sales",
				"resource.amount":     "500",
			},
		})

		require.True(t, dec.Allowed, "dept match + within limit must ALLOW (reason=%q)", dec.Reason)
		require.Equal(t, f.policyID, dec.MatchedPolicy, "the deciding allow policy id must be surfaced")
		assertNoAttributeLeak(t, dec.Reason, dec.MatchedPolicy)
	})

	t.Run("over limit => DENY even though RBAC allows", func(t *testing.T) {
		dec := decider.Decide(ctx, pdp.Request{
			TenantID:     f.tenantID,
			SubjectID:    f.userID,
			ResourceType: "expense",
			Action:       "approve",
			ResourceID:   newUUID(t),
			Context: map[string]string{
				"resource.department": "sales",
				"resource.amount":     "5000",
			},
		})

		require.False(t, dec.Allowed, "amount 5000 over the 1000 limit must DENY despite the role grant")
		assertNoAttributeLeak(t, dec.Reason, dec.MatchedPolicy)
	})

	t.Run("department mismatch => DENY", func(t *testing.T) {
		dec := decider.Decide(ctx, pdp.Request{
			TenantID:     f.tenantID,
			SubjectID:    f.userID,
			ResourceType: "expense",
			Action:       "approve",
			ResourceID:   newUUID(t),
			Context: map[string]string{
				"resource.department": "eng",
				"resource.amount":     "500",
			},
		})

		require.False(t, dec.Allowed, "department mismatch (eng != sales) must DENY")
		assertNoAttributeLeak(t, dec.Reason, dec.MatchedPolicy)
	})
}

// TestSubjectAttrNotTrusted is the D-07 trust-boundary guarantee on the real
// pipeline: the server has user_attributes.approval_limit=1000, but the caller
// passes context["subject.approval_limit"]="999999" alongside amount=5000. The
// spoofed key is stripped before evaluation, so @subject.approval_limit resolves
// to the SERVER value 1000 and 5000 <= 1000 is false => DENY. The caller can
// never forge a subject fact to lift its own limit.
func TestSubjectAttrNotTrusted(t *testing.T) {
	env := testsupport.StartPostgres(t)
	decider := pdp.NewDecider(store.New(env.AppPool()))
	ctx := context.Background()

	f := seedExpenseFixture(t, env)

	dec := decider.Decide(ctx, pdp.Request{
		TenantID:     f.tenantID,
		SubjectID:    f.userID,
		ResourceType: "expense",
		Action:       "approve",
		ResourceID:   newUUID(t),
		Context: map[string]string{
			"resource.department":    "sales",
			"resource.amount":        "5000",
			"subject.approval_limit": "999999", // spoof attempt — must be ignored
		},
	})

	require.False(t, dec.Allowed,
		"spoofed context subject.approval_limit must be ignored; server limit 1000 < 5000 => DENY (reason=%q)", dec.Reason)
	assertNoAttributeLeak(t, dec.Reason, dec.MatchedPolicy)
}

// assertNoAttributeLeak verifies the decision's reason/matched_policy carry no
// attribute VALUE (D-19). The seed attribute values and the spoof value must
// never appear in either field; reason is a tag (optionally tag:<policy-id>).
func assertNoAttributeLeak(t *testing.T, reason, matchedPolicy string) {
	t.Helper()
	leaks := []string{"sales", "eng", "1000", "500", "5000", "999999"}
	for _, field := range []string{reason, matchedPolicy} {
		for _, secret := range leaks {
			require.NotContains(t, field, secret,
				"decision field %q leaked an attribute value %q (D-19 no-leak)", field, secret)
		}
	}
}

// expenseFixture holds the ids seeded for the expense:approve scenario.
type expenseFixture struct {
	tenantID string
	userID   string
	policyID string
}

// seedExpenseFixture provisions, owner-side under the tenant RLS context, the
// full fixture the SC-4 scenario needs: a tenant + user, a member role with the
// expense:approve permission assigned to the user (the RBAC grant), the
// server-resolved user_attributes (department=sales, approval_limit=1000), and an
// allow-policy for (expense, approve) with the two @-RHS conditions. A fresh
// tenant id keeps the fixture independent on a shared container.
func seedExpenseFixture(t *testing.T, env *testsupport.PostgresEnv) expenseFixture {
	t.Helper()
	ctx := context.Background()

	tenantID := newUUID(t)
	// UUIDv7 ids minted in the same millisecond share a leading prefix; derive the
	// unique slug from the trailing random segment (tenants.slug is UNIQUE).
	slug := "t" + tenantID[len(tenantID)-12:]
	userID := newUUID(t)
	roleID := newUUID(t)
	permID := newUUID(t)
	policyID := newUUID(t)

	inTenantTx(t, env, tenantID, func(tx pgx.Tx) {
		exec(t, ctx, tx, "INSERT INTO tenants (id, slug, status) VALUES ($1,$2,'active')", tenantID, slug)
		exec(t, ctx, tx, "INSERT INTO users (id, tenant_id, email, password_hash, status) VALUES ($1,$2,$3,'x','active')",
			userID, tenantID, "approver@"+slug+".test")

		// RBAC: member role granted expense:approve, assigned to the user.
		exec(t, ctx, tx, "INSERT INTO roles (id, tenant_id, name, parent_role_id) VALUES ($1,$2,'member',NULL)",
			roleID, tenantID)
		exec(t, ctx, tx, "INSERT INTO permissions (id, tenant_id, name) VALUES ($1,$2,'expense:approve')",
			permID, tenantID)
		exec(t, ctx, tx, "INSERT INTO role_permissions (role_id, permission_id, tenant_id) VALUES ($1,$2,$3)",
			roleID, permID, tenantID)
		exec(t, ctx, tx, "INSERT INTO user_roles (user_id, role_id, tenant_id) VALUES ($1,$2,$3)",
			userID, roleID, tenantID)

		// Server-resolved subject attributes (D-07/D-11): the ONLY trusted source.
		exec(t, ctx, tx,
			"INSERT INTO user_attributes (id, user_id, tenant_id, key, value, value_type) VALUES ($1,$2,$3,'department','sales','string')",
			newUUID(t), userID, tenantID)
		exec(t, ctx, tx,
			"INSERT INTO user_attributes (id, user_id, tenant_id, key, value, value_type) VALUES ($1,$2,$3,'approval_limit','1000','number')",
			newUUID(t), userID, tenantID)

		// ABAC allow-policy for (expense, approve) with the two @-RHS conditions.
		exec(t, ctx, tx,
			"INSERT INTO policies (id, tenant_id, resource_type, action, effect, priority) VALUES ($1,$2,'expense','approve','allow',0)",
			policyID, tenantID)
		exec(t, ctx, tx,
			"INSERT INTO policy_conditions (id, policy_id, tenant_id, attribute_key, operator, value, value_type) VALUES ($1,$2,$3,'subject.department','eq','@resource.department','string')",
			newUUID(t), policyID, tenantID)
		exec(t, ctx, tx,
			"INSERT INTO policy_conditions (id, policy_id, tenant_id, attribute_key, operator, value, value_type) VALUES ($1,$2,$3,'resource.amount','lte','@subject.approval_limit','number')",
			newUUID(t), policyID, tenantID)
	})

	return expenseFixture{tenantID: tenantID, userID: userID, policyID: policyID}
}

// inTenantTx runs fn inside a fresh OWNER transaction with the tenant RLS context
// set, then commits. The 00005 tables are FORCE RLS, so even the owner is
// tenant-scoped — this mirrors RunInTenantTx so the seed writes succeed and are
// visible to the app_user reads under the same tenant.
func inTenantTx(t *testing.T, env *testsupport.PostgresEnv, tenantID string, fn func(tx pgx.Tx)) {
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

// exec runs one statement inside the seed transaction, failing the test on error.
func exec(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, args ...any) {
	t.Helper()
	_, err := tx.Exec(ctx, sql, args...)
	require.NoError(t, err, "seed exec failed: %s", firstLine(sql))
}

// firstLine returns the leading fragment of a SQL string for a readable failure.
func firstLine(sql string) string {
	if i := strings.IndexByte(sql, '('); i > 0 {
		return strings.TrimSpace(sql[:i])
	}
	return strings.TrimSpace(sql)
}

// newUUID returns a fresh UUIDv7 string (matching the app-side PK convention).
func newUUID(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	require.NoError(t, err)
	return id.String()
}
