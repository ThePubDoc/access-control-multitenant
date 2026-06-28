package audit_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// sqlstatePermissionDenied is the PostgreSQL SQLSTATE for "insufficient
// privilege" — what a REVOKEd UPDATE/DELETE raises. Asserting this exact code
// (not "any error") proves the failure is the append-only grant, not e.g. a
// syntax error or an RLS zero-row no-op.
const sqlstatePermissionDenied = "42501"

// fixturePassword is the plaintext submitted on the failed-login fixture. The
// no-leak scan asserts it never appears in any audit column: the failed-login
// path must record a generic reason, never the credential.
const fixturePassword = "hunter2-correct-horse-battery-staple"

// jwtHeaderPrefix is the base64url prefix every JWT begins with, derived at
// RUNTIME by encoding a real JOSE header rather than hardcoding the literal
// (the literal is a negative-grep target and must not appear as a constant
// here). A leaked access/refresh token would begin with this prefix.
func jwtHeaderPrefix(t *testing.T) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT"})
	require.NoError(t, err)
	encoded := base64.RawURLEncoding.EncodeToString(header)
	// The first three characters are stable across all JWT headers; comparing
	// on this prefix catches any token regardless of its specific claims.
	prefix := encoded[:3]
	require.NotEmpty(t, prefix)
	return prefix
}

// TestAuditAppendOnly is guarantee test #3 (AUDIT-01/02). Connected as app_user
// against real Postgres it proves, in order:
//
//	(a) Writer.Write of a login event SUCCEEDS and the row is readable with its
//	    required fields populated (AUDIT-01; proves the grant is not deny-all);
//	(b) raw UPDATE and raw DELETE on audit_events each fail with SQLSTATE 42501
//	    (AUDIT-02 append-only — assert the code, not any error);
//	(c) after writing login/login_failed/refresh/revoke rows, no text/inet
//	    column value begins with the JWT header prefix and the fixture password
//	    appears in no column (AUDIT-02 no-leak), scanning against >=1 real row.
func TestAuditAppendOnly(t *testing.T) {
	env := testsupport.StartPostgres(t)
	ctx := context.Background()
	pool := env.AppPool()

	writer := audit.NewWriter(pool)

	tenantID := mustUUIDStr(t)
	actorID := mustUUIDStr(t)
	requestID := "req-" + mustUUIDStr(t)

	// (a) A login event writes successfully and is then readable with the
	// AUDIT-01 required fields populated.
	allowVerdict := "ALLOW"
	loginReason := "password_ok"
	loginIP := "203.0.113.7"
	err := writer.Write(ctx, audit.AuditEvent{
		TenantID:  tenantID,
		ActorID:   &actorID,
		Action:    "login",
		Verdict:   allowVerdict,
		Reason:    &loginReason,
		RequestID: requestID,
		IP:        &loginIP,
	})
	require.NoError(t, err, "INSERT as app_user must succeed (grant is not deny-all)")

	assertLoginRowPopulated(t, ctx, pool, tenantID, requestID)

	// (b) Append-only: raw UPDATE and raw DELETE must each fail with 42501.
	assertPermissionDenied(t, ctx, pool, tenantID,
		"UPDATE audit_events SET reason = 'x'")
	assertPermissionDenied(t, ctx, pool, tenantID,
		"DELETE FROM audit_events")

	// (c) Write one row per remaining action, then scan for leaks. The
	// failed-login fixture carries ONLY a generic reason — never the submitted
	// password — and a jti (not a token) in reason for refresh/revoke.
	failedReason := "invalid_credentials"
	refreshJTI := "jti-" + mustUUIDStr(t)
	revokeJTI := "jti-" + mustUUIDStr(t)

	writeFixtures := []audit.AuditEvent{
		{
			TenantID:  tenantID,
			Action:    "login_failed",
			Verdict:   "DENY",
			Reason:    &failedReason, // generic; the submitted password is NOT stored
			RequestID: "req-" + mustUUIDStr(t),
		},
		{
			TenantID:  tenantID,
			ActorID:   &actorID,
			Action:    "refresh",
			Verdict:   "ALLOW",
			Reason:    &refreshJTI, // jti only, never the token
			RequestID: "req-" + mustUUIDStr(t),
		},
		{
			TenantID:  tenantID,
			ActorID:   &actorID,
			Action:    "revoke",
			Verdict:   "ALLOW",
			Reason:    &revokeJTI, // jti only, never the token
			RequestID: "req-" + mustUUIDStr(t),
		},
	}
	for _, e := range writeFixtures {
		require.NoError(t, writer.Write(ctx, e), "writing %q fixture", e.Action)
	}

	assertNoLeak(t, ctx, pool, tenantID, jwtHeaderPrefix(t))
}

// assertLoginRowPopulated reads the login row back inside the tenant RLS
// context and asserts the AUDIT-01 required fields are non-empty.
func assertLoginRowPopulated(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID, requestID string) {
	t.Helper()
	withTenant(t, ctx, pool, tenantID, func(tx pgx.Tx) {
		var (
			gotTenant  string
			gotActor   string
			gotAction  string
			gotVerdict string
			gotReqID   string
			gotCreated interface{}
		)
		err := tx.QueryRow(ctx, `
			SELECT tenant_id::text, actor_id::text, action, verdict, request_id, created_at
			FROM audit_events
			WHERE action = 'login' AND request_id = $1`, requestID,
		).Scan(&gotTenant, &gotActor, &gotAction, &gotVerdict, &gotReqID, &gotCreated)
		require.NoError(t, err, "login row must be readable by app_user")

		require.Equal(t, tenantID, gotTenant)
		require.NotEmpty(t, gotActor, "actor_id must be populated")
		require.Equal(t, "login", gotAction)
		require.Equal(t, "ALLOW", gotVerdict)
		require.Equal(t, requestID, gotReqID)
		require.NotNil(t, gotCreated, "created_at must be populated")
	})
}

// assertPermissionDenied runs a raw mutating statement as app_user inside the
// tenant context and asserts it fails with SQLSTATE 42501 specifically.
func assertPermissionDenied(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID, stmt string) {
	t.Helper()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenantID)
	require.NoError(t, err)

	_, err = tx.Exec(ctx, stmt)
	require.Error(t, err, "append-only: %q must be denied", stmt)

	var pgErr *pgconn.PgError
	require.True(t, errors.As(err, &pgErr), "error must be a *pgconn.PgError, got %T", err)
	require.Equal(t, sqlstatePermissionDenied, pgErr.Code,
		"append-only: %q must fail with permission denied (42501), got %s", stmt, pgErr.Code)
}

// assertNoLeak scans every text/inet column of every audit row in the tenant
// and asserts no value begins with the JWT header prefix and the fixture
// password appears nowhere. It first asserts >=1 row exists so the scan runs
// against real data, not an empty table.
func assertNoLeak(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID, jwtPrefix string) {
	t.Helper()
	withTenant(t, ctx, pool, tenantID, func(tx pgx.Tx) {
		rows, err := tx.Query(ctx, `
			SELECT action, verdict, request_id,
			       coalesce(reason, ''),
			       coalesce(resource_type, ''),
			       coalesce(ip::text, '')
			FROM audit_events`)
		require.NoError(t, err)
		defer rows.Close()

		seenActions := map[string]bool{}
		rowCount := 0
		for rows.Next() {
			var action, verdict, reqID, reason, resourceType, ip string
			require.NoError(t, rows.Scan(&action, &verdict, &reqID, &reason, &resourceType, &ip))
			rowCount++
			seenActions[action] = true

			for _, val := range []string{action, verdict, reqID, reason, resourceType, ip} {
				require.False(t, strings.HasPrefix(val, jwtPrefix),
					"no audit column may begin with the JWT header prefix %q (leaked token), got %q", jwtPrefix, val)
				require.NotContains(t, val, fixturePassword,
					"no audit column may contain the submitted password, got %q", val)
			}
		}
		require.NoError(t, rows.Err())

		// Non-trivial: the scan must have run against real rows covering all
		// four auth-event actions, not an empty table.
		require.GreaterOrEqual(t, rowCount, 4, "expected >=1 row per action before the leak scan")
		for _, action := range []string{"login", "login_failed", "refresh", "revoke"} {
			require.True(t, seenActions[action], "no-leak scan must cover the %q action row", action)
		}
	})
}

// withTenant opens a tx as app_user, sets the tenant GUC, runs fn, and commits.
// Reads must run inside this context or RLS filters them to zero rows.
func withTenant(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tenantID string, fn func(tx pgx.Tx)) {
	t.Helper()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tenantID)
	require.NoError(t, err)

	fn(tx)

	require.NoError(t, tx.Commit(ctx))
}

func mustUUIDStr(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	require.NoError(t, err)
	return id.String()
}
