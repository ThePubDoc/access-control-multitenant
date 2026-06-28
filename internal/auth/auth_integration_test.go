package auth_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	authsvc "github.com/thepubdoc/access-control-multitenant/internal/auth/service"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	pjwt "github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

const (
	testKID          = "dev-ed25519-1"
	testIssuer       = "auth-service"
	testAudience     = "platform-api"
	adminEmail       = "admin@acme.test"
	adminPassword    = "correct-horse-battery-staple" // >= 12 chars (D-26)
	accessTTLSeconds = 900                            // 15 min (D-07)
)

// harness bundles the wired services + their backing clients for one test.
type harness struct {
	env    *testsupport.PostgresEnv
	rdb    *goredis.Client
	signer *pjwt.Signer
	tenant *authsvc.TenantService
	login  *authsvc.LoginService
	pubKey []byte
}

// newHarness starts real Postgres + Redis, builds the EdDSA signer from the
// committed dev key, and wires the tenant + login services exactly as the
// router does in production.
func newHarness(t *testing.T) *harness {
	t.Helper()
	pg := testsupport.StartPostgres(t)
	rd := testsupport.StartRedis(t)

	ctx := context.Background()
	rdb, err := goredis.ParseURL(rd.URL())
	require.NoError(t, err)
	client := goredis.NewClient(rdb)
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
	return &harness{
		env:    pg,
		rdb:    client,
		signer: signer,
		tenant: authsvc.NewTenantService(pool),
		login:  authsvc.NewLoginService(pool, client, audit.NewWriter(pool), signer),
		pubKey: km.Public,
	}
}

// seedAcme creates the acme tenant + its admin and returns the ids.
func (h *harness) seedAcme(t *testing.T) (tenantID, userID string) {
	t.Helper()
	tid, uid, err := h.tenant.CreateTenantWithAdmin(context.Background(), "acme", adminEmail, adminPassword)
	require.NoError(t, err)
	require.NotEmpty(t, tid)
	require.NotEmpty(t, uid)
	return tid, uid
}

// TestCreateTenantSeedsAdmin proves TEN-01: creating a tenant seeds its first
// admin with a tenant_admin role, and the admin is then loadable inside the
// tenant's RLS context.
func TestCreateTenantSeedsAdmin(t *testing.T) {
	h := newHarness(t)
	tenantID, userID := h.seedAcme(t)
	ctx := context.Background()

	tenantPg := pgUUID(t, tenantID)

	// The seeded admin is loadable via the RLS-scoped GetUserByTenantAndEmail.
	var loaded gen.User
	err := platformdb.RunInTenantTx(ctx, h.env.AppPool(), tenantID, func(q *gen.Queries) error {
		u, qErr := q.GetUserByTenantAndEmail(ctx, gen.GetUserByTenantAndEmailParams{
			TenantID: tenantPg,
			Email:    adminEmail,
		})
		if qErr != nil {
			return qErr
		}
		loaded = u
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, userID, pgUUIDStr(loaded.ID))
	require.Equal(t, "active", loaded.Status)
	require.NotEqual(t, adminPassword, loaded.PasswordHash, "password must be stored hashed, never plaintext")
	require.Contains(t, loaded.PasswordHash, "$argon2id$", "hash must be argon2id PHC")

	// The admin carries the tenant_admin role (from real user_roles rows).
	var roles []string
	err = platformdb.RunInTenantTx(ctx, h.env.AppPool(), tenantID, func(q *gen.Queries) error {
		got, qErr := q.GetUserRoleNames(ctx, gen.GetUserRoleNamesParams{
			UserID:   loaded.ID,
			TenantID: tenantPg,
		})
		roles = got
		return qErr
	})
	require.NoError(t, err)
	require.Equal(t, []string{authsvc.RoleTenantAdmin}, roles)

	// The base member role exists too (seeded but not assigned to the admin).
	err = platformdb.RunInTenantTx(ctx, h.env.AppPool(), tenantID, func(q *gen.Queries) error {
		_, qErr := q.GetRoleByName(ctx, gen.GetRoleByNameParams{TenantID: tenantPg, Name: authsvc.RoleMember})
		return qErr
	})
	require.NoError(t, err, "member base role must be seeded")
}

// TestLoginIssuesEdDSA proves AUTH-01: a valid login returns a 200-equivalent
// success with an EdDSA access token that jwt.Verify accepts, whose claims carry
// tenant_id + roles=["tenant_admin"] (real role data) and NO permissions, plus a
// non-empty refresh token; the access TTL is exactly 900s.
func TestLoginIssuesEdDSA(t *testing.T) {
	h := newHarness(t)
	tenantID, userID := h.seedAcme(t)
	ctx := context.Background()

	tokens, err := h.login.Login(ctx, "acme", adminEmail, adminPassword, "203.0.113.7", "req-login-1")
	require.NoError(t, err)
	require.NotEmpty(t, tokens.AccessToken)
	require.NotEmpty(t, tokens.RefreshToken, "Phase 1 returns a placeholder refresh token")

	// jwt.Verify (the alg-allowlist seam) accepts the EdDSA token.
	claims, err := pjwt.Verify(tokens.AccessToken, h.pubKey, testIssuer, testAudience)
	require.NoError(t, err)
	require.NotNil(t, claims)

	require.Equal(t, userID, claims.Subject)
	require.Equal(t, tenantID, claims.TenantID)
	require.Equal(t, []string{authsvc.RoleTenantAdmin}, claims.Roles, "roles[] from real role rows")

	// TTL is exactly 900s (D-07).
	require.NotNil(t, claims.IssuedAt)
	require.NotNil(t, claims.ExpiresAt)
	require.Equal(t, int64(accessTTLSeconds), claims.ExpiresAt.Unix()-claims.IssuedAt.Unix())

	// A successful login wrote a `login` ALLOW audit row, and it does NOT contain
	// the password.
	require.Equal(t, 1, h.countAudit(t, tenantID, "login", "ALLOW"))
	require.Zero(t, h.countAuditContaining(t, tenantID, adminPassword), "audit must never contain the password")
}

// TestLoginGenericForAllFailures proves the enumeration guarantee (D-19):
// unknown-tenant, unknown-email, and wrong-password all return the IDENTICAL
// generic ErrInvalidCredentials — the caller cannot distinguish which factor
// failed. Each known-tenant failure also writes a login_failed audit row that
// never contains the password.
func TestLoginGenericForAllFailures(t *testing.T) {
	h := newHarness(t)
	tenantID, _ := h.seedAcme(t)
	ctx := context.Background()

	cases := []struct {
		name  string
		slug  string
		email string
		pass  string
		reqID string
		known bool // whether the tenant is known (=> audit row expected)
	}{
		{name: "unknown tenant", slug: "no-such-tenant", email: adminEmail, pass: adminPassword, reqID: "r-unk-tenant", known: false},
		{name: "unknown email", slug: "acme", email: "ghost@acme.test", pass: adminPassword, reqID: "r-unk-email", known: true},
		{name: "wrong password", slug: "acme", email: adminEmail, pass: "wrong-but-long-enough", reqID: "r-wrong-pw", known: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := h.login.Login(ctx, tc.slug, tc.email, tc.pass, "203.0.113.7", tc.reqID)
			require.ErrorIs(t, err, authsvc.ErrInvalidCredentials,
				"every failure mode returns the identical generic error (no enumeration)")
		})
	}

	// Known-tenant failures (unknown-email + wrong-password) each wrote a
	// login_failed DENY row; none contain the password.
	require.GreaterOrEqual(t, h.countAudit(t, tenantID, "login_failed", "DENY"), 2)
	require.Zero(t, h.countAuditContaining(t, tenantID, adminPassword), "audit must never contain the password")
	require.Zero(t, h.countAuditContaining(t, tenantID, "wrong-but-long-enough"), "audit must never contain a submitted password")
}

// TestLoginLockout proves D-06: repeated failures for the same (tenant,email)
// trip a lockout so that even the CORRECT password is then rejected within the
// lockout window.
func TestLoginLockout(t *testing.T) {
	h := newHarness(t)
	_, _ = h.seedAcme(t)
	ctx := context.Background()

	// Drive enough failures to cross the threshold (5).
	for i := 0; i < 5; i++ {
		_, err := h.login.Login(ctx, "acme", adminEmail, "definitely-wrong-pw", "203.0.113.7", "r-lock")
		require.ErrorIs(t, err, authsvc.ErrInvalidCredentials)
	}

	// Now the CORRECT password is rejected: the account is locked out.
	_, err := h.login.Login(ctx, "acme", adminEmail, adminPassword, "203.0.113.7", "r-lock-correct")
	require.ErrorIs(t, err, authsvc.ErrInvalidCredentials,
		"correct password must be rejected while locked out (D-06)")
}

// TestLoginSuspendedTenantDenied proves D-25: a suspended tenant is denied login
// even with the correct password.
func TestLoginSuspendedTenantDenied(t *testing.T) {
	h := newHarness(t)
	tenantID, _ := h.seedAcme(t)
	ctx := context.Background()

	// Sanity: correct creds work while active.
	_, err := h.login.Login(ctx, "acme", adminEmail, adminPassword, "203.0.113.7", "r-active")
	require.NoError(t, err)

	// Suspend the tenant (owner connection inside the tenant's RLS context).
	h.setTenantStatus(t, tenantID, "suspended")

	_, err = h.login.Login(ctx, "acme", adminEmail, adminPassword, "203.0.113.7", "r-suspended")
	require.ErrorIs(t, err, authsvc.ErrInvalidCredentials,
		"suspended tenant must be denied despite correct password (D-25)")
}

// --- helpers -------------------------------------------------------------

// countAudit counts audit rows for a tenant matching action + verdict.
func (h *harness) countAudit(t *testing.T, tenantID, action, verdict string) int {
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

// countAuditContaining counts audit rows whose full row text contains needle.
// Used to prove no submitted password ever lands in any audit column.
func (h *harness) countAuditContaining(t *testing.T, tenantID, needle string) int {
	t.Helper()
	conn := h.ownerConn(t, tenantID)
	defer func() { _ = conn.Close(context.Background()) }()

	var n int
	err := conn.QueryRow(context.Background(),
		"SELECT count(*) FROM audit_events WHERE audit_events::text LIKE '%' || $1 || '%'",
		needle,
	).Scan(&n)
	require.NoError(t, err)
	return n
}

// setTenantStatus updates a tenant's status via the owner connection inside the
// tenant's RLS context (FORCE RLS filters the owner too, so set_config is set).
func (h *harness) setTenantStatus(t *testing.T, tenantID, status string) {
	t.Helper()
	conn := h.ownerConn(t, tenantID)
	defer func() { _ = conn.Close(context.Background()) }()

	_, err := conn.Exec(context.Background(),
		"UPDATE tenants SET status = $1 WHERE id = $2", status, tenantID)
	require.NoError(t, err)
}

// ownerConn opens a fresh, dedicated migrations_user connection and sets the
// tenant RLS context for the WHOLE connection (set_config is_local=false). It is
// safe to use session scope here because this connection is owned by the test,
// used for one statement, then closed — there is no pool to bleed onto. FORCE
// RLS filters the owner too, so the GUC must be set for the owner to see the
// tenant's rows.
func (h *harness) ownerConn(t *testing.T, tenantID string) *pgx.Conn {
	t.Helper()
	conn, err := h.env.MigrationsConn(context.Background())
	require.NoError(t, err)
	_, err = conn.Exec(context.Background(), "SELECT set_config('app.tenant_id', $1, false)", tenantID)
	require.NoError(t, err)
	return conn
}

// pgUUID parses a UUID string into a pgtype.UUID for query params.
func pgUUID(t *testing.T, s string) pgtype.UUID {
	t.Helper()
	var u pgtype.UUID
	require.NoError(t, u.Scan(s))
	return u
}

// pgUUIDStr renders a pgtype.UUID as its canonical string form.
func pgUUIDStr(u pgtype.UUID) string {
	return uuid.UUID(u.Bytes).String()
}
