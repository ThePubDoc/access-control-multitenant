package auth_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	authsvc "github.com/thepubdoc/access-control-multitenant/internal/auth/service"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
	pjwt "github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	platformredis "github.com/thepubdoc/access-control-multitenant/internal/platform/redis"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// refreshHarness bundles the login + refresh + revoke + tenant services and
// their backing clients for the token-lifecycle tests. It wires the services
// exactly as cmd/auth/router.go does in production: the same app_user pool, the
// same EdDSA signer from the committed dev key, the same jti blocklist, and the
// same synchronous audit writer.
type refreshHarness struct {
	env       *testsupport.PostgresEnv
	rdb       *goredis.Client
	blocklist *platformredis.Blocklist
	signer    *pjwt.Signer
	tenant    *authsvc.TenantService
	login     *authsvc.LoginService
	refresh   *authsvc.RefreshService
	revoke    *authsvc.RevokeService
	pubKey    []byte
}

// newRefreshHarness starts real Postgres + Redis and wires the full token
// lifecycle (login -> refresh -> revoke) against them.
func newRefreshHarness(t *testing.T) *refreshHarness {
	t.Helper()
	pg := testsupport.StartPostgres(t)
	rd := testsupport.StartRedis(t)

	ctx := context.Background()
	opt, err := goredis.ParseURL(rd.URL())
	require.NoError(t, err)
	client := goredis.NewClient(opt)
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.Ping(ctx).Err())

	cfg := config.Config{
		SigningKeyPath: filepath.Join("..", "..", "keys", "ed25519_dev.pem"),
		SigningKID:     testKID,
		AuthIssuer:     testIssuer,
	}
	signer, err := pjwt.LoadSigner(cfg)
	require.NoError(t, err)
	km, err := pjwt.LoadKeyFromPath(cfg.SigningKeyPath, cfg.SigningKID)
	require.NoError(t, err)

	pool := pg.AppPool()
	auditWriter := audit.NewWriter(pool)
	blocklist := platformredis.NewBlocklist(client)

	return &refreshHarness{
		env:       pg,
		rdb:       client,
		blocklist: blocklist,
		signer:    signer,
		tenant:    authsvc.NewTenantService(pool),
		login:     authsvc.NewLoginService(pool, client, auditWriter, signer),
		refresh:   authsvc.NewRefreshService(pool, signer, blocklist, auditWriter),
		revoke:    authsvc.NewRevokeService(pool, blocklist, auditWriter),
		pubKey:    km.Public,
	}
}

// loginAcme seeds acme and logs the admin in, returning the issued tokens + ids.
func (h *refreshHarness) loginAcme(t *testing.T) (tenantID, userID string, tokens authsvc.Tokens) {
	t.Helper()
	ctx := context.Background()
	tid, uid, err := h.tenant.CreateTenantWithAdmin(ctx, "acme", adminEmail, adminPassword)
	require.NoError(t, err)

	tok, err := h.login.Login(ctx, "acme", adminEmail, adminPassword, "203.0.113.7", "req-login")
	require.NoError(t, err)
	require.NotEmpty(t, tok.RefreshToken)
	return tid, uid, tok
}

// jtiOf extracts the jti segment of an opaque <tenant>.<jti>.<secret> refresh
// token (the middle segment). Used to assert blocklist + revoked_at state.
func jtiOf(t *testing.T, refreshToken string) string {
	t.Helper()
	parts := strings.SplitN(refreshToken, ".", 3)
	require.Len(t, parts, 3, "refresh token must be <tenant>.<jti>.<secret>")
	return parts[1]
}

// TestRefreshRotation proves AUTH-02: a valid unconsumed refresh token yields a
// NEW access token (verifiable) AND a NEW refresh token; the old jti is consumed
// and blocklisted, and the new refresh token then works once.
func TestRefreshRotation(t *testing.T) {
	h := newRefreshHarness(t)
	tenantID, userID, tokens := h.loginAcme(t)
	ctx := context.Background()

	oldJTI := jtiOf(t, tokens.RefreshToken)

	access2, refresh2, err := h.refresh.Refresh(ctx, tokens.RefreshToken, "203.0.113.7", "req-refresh-1")
	require.NoError(t, err)
	require.NotEmpty(t, access2)
	require.NotEmpty(t, refresh2)
	require.NotEqual(t, tokens.RefreshToken, refresh2, "rotation must issue a NEW refresh token")

	// The new access token is a valid EdDSA token carrying the same principal.
	claims, err := pjwt.Verify(access2, h.pubKey, testIssuer, testAudience)
	require.NoError(t, err)
	require.Equal(t, userID, claims.Subject)
	require.Equal(t, tenantID, claims.TenantID)
	require.Equal(t, []string{authsvc.RoleTenantAdmin}, claims.Roles)

	// The old jti is now blocklisted (fast-reject layer).
	blocked, err := h.blocklist.IsBlocklisted(ctx, oldJTI)
	require.NoError(t, err)
	require.True(t, blocked, "old jti must be blocklisted after rotation")

	// The new refresh token works once.
	access3, refresh3, err := h.refresh.Refresh(ctx, refresh2, "203.0.113.7", "req-refresh-2")
	require.NoError(t, err)
	require.NotEmpty(t, access3)
	require.NotEmpty(t, refresh3)
	require.NotEqual(t, refresh2, refresh3)

	// A refresh ALLOW audit row was written for each rotation.
	require.GreaterOrEqual(t, h.countAudit(t, tenantID, "refresh", "ALLOW"), 2)
}

// TestRefreshReuseRevokesFamily proves D-08: replaying an already-consumed
// refresh token is treated as theft — the whole rotation family is revoked, all
// family jti are blocklisted, the attempt is audited DENY reason=reuse_detected,
// and the rotated (currently-valid) token is also rejected afterward.
func TestRefreshReuseRevokesFamily(t *testing.T) {
	h := newRefreshHarness(t)
	tenantID, _, tokens := h.loginAcme(t)
	ctx := context.Background()

	// First rotation consumes token #1 and issues token #2 (same family).
	_, refresh2, err := h.refresh.Refresh(ctx, tokens.RefreshToken, "203.0.113.7", "req-r1")
	require.NoError(t, err)

	jti2 := jtiOf(t, refresh2)

	// Replay the CONSUMED token #1 — the theft signal.
	_, _, err = h.refresh.Refresh(ctx, tokens.RefreshToken, "203.0.113.7", "req-replay")
	require.ErrorIs(t, err, authsvc.ErrInvalidRefresh, "replay of a consumed token must be denied")

	// The whole family is revoked: even the previously-valid token #2 is now
	// rejected and its jti is blocklisted.
	blocked2, err := h.blocklist.IsBlocklisted(ctx, jti2)
	require.NoError(t, err)
	require.True(t, blocked2, "all family jti must be blocklisted on reuse")

	_, _, err = h.refresh.Refresh(ctx, refresh2, "203.0.113.7", "req-after-revoke")
	require.ErrorIs(t, err, authsvc.ErrInvalidRefresh, "the rotated token must be rejected after family revoke")

	// A DENY refresh audit row with reason=reuse_detected was written.
	require.GreaterOrEqual(t, h.countAuditReason(t, tenantID, "refresh", "DENY", "reuse_detected"), 1)

	// Postgres revoked_at is set on the family (durable record, survives Redis flush).
	require.GreaterOrEqual(t, h.countRevokedRefresh(t, tenantID), 1)
}

// TestRefreshDeniedForSuspended proves D-25: a suspended tenant (or user) cannot
// refresh even with a valid, unconsumed token (status re-checked at refresh).
func TestRefreshDeniedForSuspended(t *testing.T) {
	h := newRefreshHarness(t)
	tenantID, _, tokens := h.loginAcme(t)
	ctx := context.Background()

	// Suspend the tenant after login but before refresh.
	h.setTenantStatus(t, tenantID, "suspended")

	_, _, err := h.refresh.Refresh(ctx, tokens.RefreshToken, "203.0.113.7", "req-suspended")
	require.ErrorIs(t, err, authsvc.ErrInvalidRefresh,
		"a suspended tenant must be denied refresh despite a valid token (D-25)")
}

// TestRevokeBlocksRefresh proves AUTH-03: after Revoke(token), the jti is
// blocklisted in Redis AND revoked_at is set in Postgres, and a subsequent
// Refresh presenting that token returns ErrInvalidRefresh. A revoke audit row is
// written.
func TestRevokeBlocksRefresh(t *testing.T) {
	h := newRefreshHarness(t)
	tenantID, _, tokens := h.loginAcme(t)
	ctx := context.Background()

	jti := jtiOf(t, tokens.RefreshToken)

	require.NoError(t, h.revoke.Revoke(ctx, tokens.RefreshToken, "203.0.113.7", "req-revoke"))

	// Redis blocklist (fast).
	blocked, err := h.blocklist.IsBlocklisted(ctx, jti)
	require.NoError(t, err)
	require.True(t, blocked, "revoked jti must be blocklisted in Redis")

	// Postgres revoked_at (durable).
	require.GreaterOrEqual(t, h.countRevokedRefresh(t, tenantID), 1, "revoked_at must be set in Postgres")

	// A subsequent refresh with the revoked token is rejected.
	_, _, err = h.refresh.Refresh(ctx, tokens.RefreshToken, "203.0.113.7", "req-after-revoke")
	require.ErrorIs(t, err, authsvc.ErrInvalidRefresh, "refresh after revoke must be rejected (AUTH-03)")

	// A revoke ALLOW audit row was written.
	require.GreaterOrEqual(t, h.countAudit(t, tenantID, "revoke", "ALLOW"), 1)
}

// TestSeedIdempotent proves D-10: running the seed twice leaves exactly two
// tenants (acme, globex), one admin each, and base roles tenant_admin + member —
// no duplicates, no error on the second run.
func TestSeedIdempotent(t *testing.T) {
	h := newRefreshHarness(t)
	ctx := context.Background()

	type want struct {
		slug  string
		email string
	}
	tenants := []want{
		{slug: "acme", email: "admin@acme.test"},
		{slug: "globex", email: "admin@globex.test"},
	}

	// First run: every tenant is created.
	firstIDs := map[string]string{}
	for _, tn := range tenants {
		tid, _, created, err := h.tenant.SeedTenantWithAdmin(ctx, tn.slug, tn.email, "seed-admin-password")
		require.NoError(t, err)
		require.True(t, created, "first seed run creates %s", tn.slug)
		firstIDs[tn.slug] = tid
	}

	// Second run: no-op, same ids, created=false, no error.
	for _, tn := range tenants {
		tid, _, created, err := h.tenant.SeedTenantWithAdmin(ctx, tn.slug, tn.email, "seed-admin-password")
		require.NoError(t, err, "re-running the seed must not error")
		require.False(t, created, "second seed run is a no-op for %s", tn.slug)
		require.Equal(t, firstIDs[tn.slug], tid, "tenant id stable across runs for %s", tn.slug)
	}

	// Exactly two tenants exist, no duplicates.
	require.Equal(t, 2, h.countTenants(t), "exactly two tenants after two seed runs")

	// Each tenant has exactly one admin user and the two base roles.
	for _, tn := range tenants {
		tenantID := firstIDs[tn.slug]
		require.Equal(t, 1, h.countUsers(t, tenantID), "one admin per tenant %s", tn.slug)
		require.True(t, h.roleExists(t, tenantID, authsvc.RoleTenantAdmin), "tenant_admin role for %s", tn.slug)
		require.True(t, h.roleExists(t, tenantID, authsvc.RoleMember), "member role for %s", tn.slug)
	}
}

// --- helpers (use the owner connection inside the tenant RLS context) --------

// countAuditReason counts audit rows matching action + verdict + reason.
func (h *refreshHarness) countAuditReason(t *testing.T, tenantID, action, verdict, reason string) int {
	t.Helper()
	conn := h.ownerConn(t, tenantID)
	defer func() { _ = conn.Close(context.Background()) }()

	var n int
	err := conn.QueryRow(context.Background(),
		"SELECT count(*) FROM audit_events WHERE action = $1 AND verdict = $2 AND reason = $3",
		action, verdict, reason,
	).Scan(&n)
	require.NoError(t, err)
	return n
}

// countRevokedRefresh counts refresh_tokens rows with revoked_at set.
func (h *refreshHarness) countRevokedRefresh(t *testing.T, tenantID string) int {
	t.Helper()
	conn := h.ownerConn(t, tenantID)
	defer func() { _ = conn.Close(context.Background()) }()

	var n int
	err := conn.QueryRow(context.Background(),
		"SELECT count(*) FROM refresh_tokens WHERE revoked_at IS NOT NULL",
	).Scan(&n)
	require.NoError(t, err)
	return n
}

// countAudit counts audit rows for a tenant matching action + verdict.
func (h *refreshHarness) countAudit(t *testing.T, tenantID, action, verdict string) int {
	t.Helper()
	conn := h.ownerConn(t, tenantID)
	defer func() { _ = conn.Close(context.Background()) }()

	var n int
	err := conn.QueryRow(context.Background(),
		"SELECT count(*) FROM audit_events WHERE action = $1 AND verdict = $2",
		action, verdict,
	).Scan(&n)
	require.NoError(t, err)
	return n
}

// setTenantStatus updates a tenant's status via the owner connection inside the
// tenant's RLS context (FORCE RLS filters the owner too, so set_config is set).
func (h *refreshHarness) setTenantStatus(t *testing.T, tenantID, status string) {
	t.Helper()
	conn := h.ownerConn(t, tenantID)
	defer func() { _ = conn.Close(context.Background()) }()

	_, err := conn.Exec(context.Background(),
		"UPDATE tenants SET status = $1 WHERE id = $2", status, tenantID)
	require.NoError(t, err)
}

// countTenants counts all tenant rows (a superuser-free count via the owner with
// no tenant context would be filtered by RLS; the tenant_slug_lookup permissive
// policy on tenants allows the owner to SELECT for routing, so this returns the
// true tenant count).
func (h *refreshHarness) countTenants(t *testing.T) int {
	t.Helper()
	conn, err := h.env.MigrationsConn(context.Background())
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.Background()) }()

	var n int
	err = conn.QueryRow(context.Background(), "SELECT count(*) FROM tenants WHERE deleted_at IS NULL").Scan(&n)
	require.NoError(t, err)
	return n
}

// countUsers counts the users in a tenant (inside its RLS context).
func (h *refreshHarness) countUsers(t *testing.T, tenantID string) int {
	t.Helper()
	conn := h.ownerConn(t, tenantID)
	defer func() { _ = conn.Close(context.Background()) }()

	var n int
	err := conn.QueryRow(context.Background(), "SELECT count(*) FROM users WHERE deleted_at IS NULL").Scan(&n)
	require.NoError(t, err)
	return n
}

// roleExists reports whether a named role exists in a tenant (inside its RLS context).
func (h *refreshHarness) roleExists(t *testing.T, tenantID, name string) bool {
	t.Helper()
	conn := h.ownerConn(t, tenantID)
	defer func() { _ = conn.Close(context.Background()) }()

	var n int
	err := conn.QueryRow(context.Background(), "SELECT count(*) FROM roles WHERE name = $1", name).Scan(&n)
	require.NoError(t, err)
	return n > 0
}

// ownerConn opens a fresh migrations_user connection and sets the tenant RLS
// context for the whole connection (set_config is_local=false). Safe because the
// connection is owned by the test, used briefly, then closed — no pool to bleed
// onto. FORCE RLS filters the owner too, so the GUC must be set for the owner to
// see the tenant's rows.
func (h *refreshHarness) ownerConn(t *testing.T, tenantID string) *pgx.Conn {
	t.Helper()
	conn, err := h.env.MigrationsConn(context.Background())
	require.NoError(t, err)
	_, err = conn.Exec(context.Background(), "SELECT set_config('app.tenant_id', $1, false)", tenantID)
	require.NoError(t, err)
	return conn
}
