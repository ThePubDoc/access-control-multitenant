package pap_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	goredis "github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/pap"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	platformjwt "github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	platformredis "github.com/thepubdoc/access-control-multitenant/internal/platform/redis"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// fakeVerifier returns fixed claims (or an error) for any token, so the
// tenant_admin gate is exercised without minting real EdDSA tokens.
type fakeVerifier struct {
	claims *platformjwt.Claims
	err    error
}

func (f *fakeVerifier) Verify(_ string) (*platformjwt.Claims, error) {
	return f.claims, f.err
}

func adminClaims(tenantID string) *platformjwt.Claims {
	c := &platformjwt.Claims{TenantID: tenantID, Roles: []string{"tenant_admin"}}
	c.Subject = uuid.NewString()
	return c
}

func memberClaims(tenantID string) *platformjwt.Claims {
	c := &platformjwt.Claims{TenantID: tenantID, Roles: []string{"member"}}
	c.Subject = uuid.NewString()
	return c
}

// TestPAPTenantAdminGate is the RBAC-01 gate guarantee: PAP endpoints reject a
// missing token (401), an invalid token (401), and a valid NON-tenant_admin token
// (403) via the D-19 envelope — before any mutation runs. No DB is needed: the
// gate short-circuits, so a nil pool is safe here.
func TestPAPTenantAdminGate(t *testing.T) {
	const tenantID = "11111111-1111-1111-1111-111111111111"

	tests := []struct {
		name       string
		authHeader string
		verifier   pap.Verifier
		wantStatus int
		wantCode   string
	}{
		{
			name:       "missing bearer token => 401",
			authHeader: "",
			verifier:   &fakeVerifier{claims: adminClaims(tenantID)},
			wantStatus: http.StatusUnauthorized,
			wantCode:   "unauthorized",
		},
		{
			name:       "invalid token => 401",
			authHeader: "Bearer not-a-real-token",
			verifier:   &fakeVerifier{err: context.DeadlineExceeded},
			wantStatus: http.StatusUnauthorized,
			wantCode:   "unauthorized",
		},
		{
			name:       "valid token without tenant_admin => 403",
			authHeader: "Bearer member-token",
			verifier:   &fakeVerifier{claims: memberClaims(tenantID)},
			wantStatus: http.StatusForbidden,
			wantCode:   "forbidden",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// nil pool/redis/audit: the gate rejects before any of them is touched.
			h := pap.NewHandlers(nil, nil, nil, tt.verifier, zerolog.Nop())
			router := chi.NewRouter()
			router.Route("/api/v1/admin", h.Mount)

			body := strings.NewReader(`{"name":"approver"}`)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/roles", body)
			if tt.authHeader != "" {
				req.Header.Set("Authorization", tt.authHeader)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			require.Equal(t, tt.wantStatus, rec.Code, "body=%s", rec.Body.String())
			require.Contains(t, rec.Body.String(), tt.wantCode)
		})
	}
}

// TestPAPCreateRoleBumpsTenantVersion proves a definition change (create role)
// succeeds for a tenant_admin AND INCRs the TENANT version counter (D-16) against
// a real Postgres + Redis. The counter starts absent (version 0); after the
// mutation it reads 1.
func TestPAPCreateRoleBumpsTenantVersion(t *testing.T) {
	pgEnv := testsupport.StartPostgres(t)
	rdb := newRedis(t)
	ctx := context.Background()

	tenantID := seedTenant(t, pgEnv)
	h := pap.NewHandlers(pgEnv.AppPool(), rdb, audit.NewWriter(pgEnv.AppPool()),
		&fakeVerifier{claims: adminClaims(tenantID)}, zerolog.Nop())
	router := chi.NewRouter()
	router.Route("/api/v1/admin", h.Mount)

	// Counter absent before the mutation.
	_, err := rdb.Get(ctx, platformredis.TenantVersionKey(tenantID)).Result()
	require.ErrorIs(t, err, goredis.Nil, "tenant version must be absent before any mutation")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/roles", strings.NewReader(`{"name":"approver"}`))
	req.Header.Set("Authorization", "Bearer admin-token")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusCreated, rec.Code, "body=%s", rec.Body.String())

	// Tenant version INCR'd to 1.
	v, err := rdb.Get(ctx, platformredis.TenantVersionKey(tenantID)).Int64()
	require.NoError(t, err)
	require.Equal(t, int64(1), v, "create role must bump the tenant version")
}

// TestPAPAssignUserRoleBumpsUserVersion proves an assignment change (assign role
// to user) bumps the USER version counter (D-16), not the tenant version — the
// per-user invalidation TestRuntimeChangeReflected relies on.
func TestPAPAssignUserRoleBumpsUserVersion(t *testing.T) {
	pgEnv := testsupport.StartPostgres(t)
	rdb := newRedis(t)
	ctx := context.Background()

	tenantID := seedTenant(t, pgEnv)
	userID := newUUID(t)
	roleID := newUUID(t)
	seedUserAndRole(t, pgEnv, tenantID, userID, roleID)

	h := pap.NewHandlers(pgEnv.AppPool(), rdb, audit.NewWriter(pgEnv.AppPool()),
		&fakeVerifier{claims: adminClaims(tenantID)}, zerolog.Nop())
	router := chi.NewRouter()
	router.Route("/api/v1/admin", h.Mount)

	body := strings.NewReader(`{"role_id":"` + roleID + `"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users/"+userID+"/roles", body)
	req.Header.Set("Authorization", "Bearer admin-token")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusNoContent, rec.Code, "body=%s", rec.Body.String())

	// User version INCR'd to 1; tenant version untouched.
	uv, err := rdb.Get(ctx, platformredis.UserVersionKey(tenantID, userID)).Int64()
	require.NoError(t, err)
	require.Equal(t, int64(1), uv, "assign role must bump the user version")

	_, err = rdb.Get(ctx, platformredis.TenantVersionKey(tenantID)).Result()
	require.ErrorIs(t, err, goredis.Nil, "an assignment must NOT bump the tenant version")
}

// --- fixtures -------------------------------------------------------------

// seedTenant inserts a tenant (owner-side, under the tenant RLS context) and
// returns its id.
func seedTenant(t *testing.T, env *testsupport.PostgresEnv) string {
	t.Helper()
	tenantID := newUUID(t)
	slug := "t" + tenantID[len(tenantID)-12:]
	inTenantTx(t, env, tenantID, func(tx pgx.Tx) {
		exec(t, tx, "INSERT INTO tenants (id, slug, status) VALUES ($1,$2,'active')", tenantID, slug)
	})
	return tenantID
}

// seedUserAndRole inserts a user and a role for the assignment test.
func seedUserAndRole(t *testing.T, env *testsupport.PostgresEnv, tenantID, userID, roleID string) {
	t.Helper()
	slug := "t" + tenantID[len(tenantID)-12:]
	inTenantTx(t, env, tenantID, func(tx pgx.Tx) {
		exec(t, tx, "INSERT INTO users (id, tenant_id, email, password_hash, status) VALUES ($1,$2,$3,'x','active')",
			userID, tenantID, "u@"+slug+".test")
		exec(t, tx, "INSERT INTO roles (id, tenant_id, name, parent_role_id) VALUES ($1,$2,'approver',NULL)",
			roleID, tenantID)
	})
}

// inTenantTx runs fn inside a fresh OWNER transaction with the tenant RLS context
// set. The 00005 tables are FORCE RLS, so even the owner is tenant-scoped.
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

func exec(t *testing.T, tx pgx.Tx, sql string, args ...any) {
	t.Helper()
	_, err := tx.Exec(context.Background(), sql, args...)
	require.NoError(t, err)
}

func newUUID(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	require.NoError(t, err)
	return id.String()
}

func newRedis(t *testing.T) *goredis.Client {
	t.Helper()
	env := testsupport.StartRedis(t)
	opt, err := goredis.ParseURL(env.URL())
	require.NoError(t, err)
	rdb := goredis.NewClient(opt)
	t.Cleanup(func() { _ = rdb.Close() })
	require.NoError(t, rdb.Ping(context.Background()).Err())
	return rdb
}
