package expense_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/authz"
	"github.com/thepubdoc/access-control-multitenant/internal/expense"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/cache"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/store"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/apierr"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// deciderPEP is a real PermissionChecker backed by the in-process PDP Decider over
// the same app_user pool, wrapped in the versioned Redis decision cache exactly as
// cmd/pdp does (Read -> miss -> Decide -> Write). It exercises the genuine RBAC +
// ABAC closed-world pipeline against real Postgres and real Redis — no PDP server
// needed — so the expense ApproveExpense flow drives the actual seeded policy. It
// also records the last request Context it received, so a test can prove the
// resource.amount/department reaching the PDP came from the persisted ROW.
type deciderPEP struct {
	decider *pdp.Decider
	cache   *cache.Cache

	mu          sync.Mutex
	lastContext map[string]string
}

func newDeciderPEP(pool *pgxpool.Pool, rdb *goredis.Client) *deciderPEP {
	return &deciderPEP{
		decider: pdp.NewDecider(store.New(pool)),
		cache:   cache.New(rdb),
	}
}

func (p *deciderPEP) CheckPermission(ctx context.Context, req authz.Request) authz.Decision {
	p.mu.Lock()
	// Copy so a later mutation by the caller cannot change what we recorded.
	cp := make(map[string]string, len(req.Context))
	for k, v := range req.Context {
		cp[k] = v
	}
	p.lastContext = cp
	p.mu.Unlock()

	key := cache.Key{
		TenantID:     req.TenantID,
		SubjectID:    req.SubjectID,
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		Action:       req.Action,
	}
	dec, ok := p.cache.Read(ctx, key)
	if !ok {
		dec = p.decider.Decide(ctx, pdp.Request{
			TenantID:     req.TenantID,
			SubjectID:    req.SubjectID,
			ResourceType: req.ResourceType,
			Action:       req.Action,
			ResourceID:   req.ResourceID,
			Context:      req.Context,
		})
		_ = p.cache.Write(ctx, key, dec)
	}
	return authz.Decision{Allowed: dec.Allowed, Reason: dec.Reason, MatchedPolicy: dec.MatchedPolicy}
}

func (p *deciderPEP) LastContext() map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastContext
}

// TestExpenseApproveABAC is the SC-3 / DOM-03 demo through the REAL expense
// service business methods: the acting service identity is injected on ctx exactly
// as the production HTTP service-auth middleware would (via
// gateway.ContextWithServiceClaims, the exported symmetric setter for receiving-
// service unit/integration tests), the handler sources identity from the claims,
// loads the persisted row under RLS, feeds the ROW's department + amount into the
// real PDP, and the seeded ABAC policy decides. A demo user dept=sales
// approval_limit=1000 gets:
//
//	dept=sales amount=500  -> approve ALLOW  (status -> approved)
//	dept=sales amount=5000 -> approve DENY   (over limit -> apierr.Denied 403)
//	dept=eng   amount=100  -> approve DENY   (department mismatch -> apierr.Denied 403)
//
// It asserts the expense service's own audit rows carry the verdict + matched_policy
// and NEVER leak an attribute value (AUDIT-02).
func TestExpenseApproveABAC(t *testing.T) {
	h := newApproveHarness(t)

	t.Run("dept match within limit => ALLOW (status approved)", func(t *testing.T) {
		id := h.createExpense(t, "sales", 500)

		err := h.srv.ApproveExpense(h.callCtx(), id)
		require.NoError(t, err, "within-limit + dept-match must ALLOW")

		require.Equal(t, "approved", h.expenseStatus(t, id), "an ALLOWed approve must set status=approved")

		rec := h.lastAudit(t, "expense:approve", id)
		require.Equal(t, "ALLOW", rec.verdict)
		require.Contains(t, rec.reason, "matched_policy=", "an ALLOW approve audit must carry matched_policy")
		assertNoAttrLeak(t, rec.reason)
	})

	t.Run("over limit => DENY (403) even though RBAC allows", func(t *testing.T) {
		id := h.createExpense(t, "sales", 5000)

		err := h.srv.ApproveExpense(h.callCtx(), id)
		requireDenied(t, err,
			"amount 5000 over the 1000 limit must DENY -> apierr.Denied (403)")

		require.Equal(t, "pending", h.expenseStatus(t, id), "a DENYed approve must NOT change status")

		rec := h.lastAudit(t, "expense:approve", id)
		require.Equal(t, "DENY", rec.verdict)
		assertNoAttrLeak(t, rec.reason)
	})

	t.Run("department mismatch => DENY", func(t *testing.T) {
		id := h.createExpense(t, "eng", 100)

		err := h.srv.ApproveExpense(h.callCtx(), id)
		requireDenied(t, err,
			"department eng != sales must DENY -> apierr.Denied (403)")

		require.Equal(t, "pending", h.expenseStatus(t, id))

		rec := h.lastAudit(t, "expense:approve", id)
		require.Equal(t, "DENY", rec.verdict)
		assertNoAttrLeak(t, rec.reason)
	})
}

// TestApproveResourceAttrFromRow is the D-04 anti-spoof proof on the real flow: the
// approve call carries ONLY the id (the approve route has no amount/department
// field, so there is structurally nothing to spoof), yet the decision must use the
// PERSISTED ROW's amount. We persist an over-limit row (amount=5000) and approve
// it; the request cannot understate the amount, so the ROW's 5000 reaches the PDP
// and the decision is DENY. The test asserts the exact resource.amount /
// resource.department the PDP saw equals the ROW values — proving the context was
// built from the row, never the request.
func TestApproveResourceAttrFromRow(t *testing.T) {
	h := newApproveHarness(t)

	id := h.createExpense(t, "sales", 5000)

	err := h.srv.ApproveExpense(h.callCtx(), id)
	requireDenied(t, err,
		"the ROW amount (5000) must reach the PDP and exceed the 1000 limit -> DENY")

	got := h.pep.LastContext()
	require.Equal(t, "5000", got["resource.amount"],
		"resource.amount fed to the PDP must be the PERSISTED ROW amount, not a request field")
	require.Equal(t, "sales", got["resource.department"],
		"resource.department fed to the PDP must be the PERSISTED ROW department")
	// Exactly the two row-sourced resource attrs — no spoofable subject.* key.
	require.Len(t, got, 2)
}

// --- harness ---------------------------------------------------------------

// approveHarness wires a real expense.Server directly over a real PDP-backed PEP
// over real PG+Redis. Identity is injected on ctx via the exported
// gateway.ContextWithServiceClaims setter (the receiving-service test analogue of
// the production service-auth middleware), so the handler reads the acting tenant +
// subject + roles from the SAME accessor (gateway.ServiceClaimsFromContext) it uses
// in production — the transport changed, the identity flow did not.
type approveHarness struct {
	env      *testsupport.PostgresEnv
	srv      *expense.Server
	pep      *deciderPEP
	tenantID string
	userID   string
	policyID string
}

func newApproveHarness(t *testing.T) *approveHarness {
	t.Helper()
	env := testsupport.StartPostgres(t)
	rdb := newTestRedis(t)

	f := seedApproveFixture(t, env)

	pep := newDeciderPEP(env.AppPool(), rdb)
	srv := expense.NewServer(env.AppPool(), pep, audit.NewWriter(env.AppPool()), zerolog.Nop())

	return &approveHarness{
		env: env, srv: srv, pep: pep,
		tenantID: f.tenantID, userID: f.userID, policyID: f.policyID,
	}
}

// callCtx returns a context carrying the validated service claims for the demo
// approver, exactly as the production HTTP service-auth middleware would leave the
// ctx after verifying a real aud=expense-svc token. The acting tenant + subject +
// roles are the SOLE identity source the handler reads (S2S-02/D-06); injecting
// them here exercises the handler "GIVEN a validated identity" without standing up
// the middleware or minting a token.
func (h *approveHarness) callCtx() context.Context {
	claims := &jwt.ServiceClaims{
		RegisteredClaims: gojwt.RegisteredClaims{Subject: h.userID},
		TenantID:         h.tenantID,
		Roles:            []string{"approver"},
	}
	return gateway.ContextWithServiceClaims(context.Background(), claims)
}

// createExpense calls the real CreateExpense business method and returns the new id.
func (h *approveHarness) createExpense(t *testing.T, department string, amount int64) string {
	t.Helper()
	view, err := h.srv.CreateExpense(h.callCtx(), expense.CreateExpenseInput{
		Department: department, Amount: amount,
	})
	require.NoError(t, err)
	require.Equal(t, "pending", view.Status)
	return view.ID
}

// expenseStatus reads an expense's status directly (owner conn, tenant RLS context).
func (h *approveHarness) expenseStatus(t *testing.T, id string) string {
	t.Helper()
	var statusVal string
	queryInTenant(t, h.env, h.tenantID, func(tx pgx.Tx) {
		require.NoError(t, tx.QueryRow(context.Background(),
			"SELECT status FROM expenses WHERE id = $1", id).Scan(&statusVal))
	})
	return statusVal
}

// auditRow is the projection of one audit_events row the SC-3 oracle asserts on.
type auditRow struct {
	verdict string
	reason  string
}

// lastAudit reads the most recent audit row for (action, resource_id) in the
// tenant. The expense service writes its own audit rows (AUDIT-01); these are the
// SC-3 verdict + matched_policy oracle.
func (h *approveHarness) lastAudit(t *testing.T, action, resourceID string) auditRow {
	t.Helper()
	var row auditRow
	queryInTenant(t, h.env, h.tenantID, func(tx pgx.Tx) {
		err := tx.QueryRow(context.Background(),
			`SELECT verdict, COALESCE(reason, '') FROM audit_events
			 WHERE action = $1 AND resource_id = $2
			 ORDER BY created_at DESC, id DESC LIMIT 1`,
			action, resourceID).Scan(&row.verdict, &row.reason)
		require.NoError(t, err, "an audit row for %s/%s must exist", action, resourceID)
	})
	return row
}

// requireDenied asserts err is the typed 403 permission_denied apierr that a DENY
// produces. The gateway maps this 403 onward unchanged.
func requireDenied(t *testing.T, err error, msg string) {
	t.Helper()
	var apiErr *apierr.Error
	require.ErrorAs(t, err, &apiErr, msg)
	require.Equal(t, http.StatusForbidden, apiErr.Status, msg)
	require.Equal(t, "permission_denied", apiErr.Tag, msg)
}

// assertNoAttrLeak verifies an audit reason carries no attribute VALUE (AUDIT-02 /
// T-04-AUDITLEAK): the seed amounts/departments must never appear. matched_policy
// (a UUID) is permitted.
func assertNoAttrLeak(t *testing.T, reason string) {
	t.Helper()
	for _, secret := range []string{"sales", "eng", "1000", "500", "5000", "100"} {
		require.NotContains(t, stripMatchedPolicy(reason), secret,
			"audit reason %q leaked an attribute value %q (AUDIT-02)", reason, secret)
	}
}

// stripMatchedPolicy removes the matched_policy=<uuid> fragment before the leak
// scan, since a policy UUID may incidentally contain a digit sequence; the policy
// id is non-secret and explicitly allowed in the reason.
func stripMatchedPolicy(reason string) string {
	idx := strings.Index(reason, "matched_policy=")
	if idx < 0 {
		return reason
	}
	return reason[:idx]
}

// expenseFixture holds the ids seeded for the approve scenario.
type expenseFixture struct {
	tenantID string
	userID   string
	policyID string
}

// seedApproveFixture provisions, owner-side under the tenant RLS context, the full
// fixture: a tenant + the demo approver user, a role granting expense:approve (the
// RBAC gate), the server-resolved subject attributes (department=sales,
// approval_limit=1000), and the allow-policy for (expense, approve) with the two
// @-RHS conditions. Mirrors the PDP decider_integration_test seed so the same
// genuine policy decides.
func seedApproveFixture(t *testing.T, env *testsupport.PostgresEnv) expenseFixture {
	t.Helper()
	ctx := context.Background()

	tenantID := newTestUUID(t)
	slug := "t" + tenantID[len(tenantID)-12:]
	userID := newTestUUID(t)
	roleID := newTestUUID(t)
	permID := newTestUUID(t)
	policyID := newTestUUID(t)

	mutateInTenant(t, env, tenantID, func(tx pgx.Tx) {
		execTx(t, ctx, tx, "INSERT INTO tenants (id, slug, status) VALUES ($1,$2,'active')", tenantID, slug)
		execTx(t, ctx, tx, "INSERT INTO users (id, tenant_id, email, password_hash, status) VALUES ($1,$2,$3,'x','active')",
			userID, tenantID, "approver@"+slug+".test")

		execTx(t, ctx, tx, "INSERT INTO roles (id, tenant_id, name, parent_role_id) VALUES ($1,$2,'approver',NULL)",
			roleID, tenantID)
		// The role is granted expense:approve (ABAC-constrained), plus expense:create
		// and expense:list (pure RBAC, unconstrained) so the approver can create the
		// rows it then approves. Only approve is gated by the seeded ABAC policy.
		for _, perm := range []struct {
			id, name string
		}{
			{permID, "expense:approve"},
			{newTestUUID(t), "expense:create"},
			{newTestUUID(t), "expense:list"},
		} {
			execTx(t, ctx, tx, "INSERT INTO permissions (id, tenant_id, name) VALUES ($1,$2,$3)",
				perm.id, tenantID, perm.name)
			execTx(t, ctx, tx, "INSERT INTO role_permissions (role_id, permission_id, tenant_id) VALUES ($1,$2,$3)",
				roleID, perm.id, tenantID)
		}
		execTx(t, ctx, tx, "INSERT INTO user_roles (user_id, role_id, tenant_id) VALUES ($1,$2,$3)",
			userID, roleID, tenantID)

		// Server-resolved subject attributes (D-07/D-11): the ONLY trusted subject source.
		execTx(t, ctx, tx,
			"INSERT INTO user_attributes (id, user_id, tenant_id, key, value, value_type) VALUES ($1,$2,$3,'department','sales','string')",
			newTestUUID(t), userID, tenantID)
		execTx(t, ctx, tx,
			"INSERT INTO user_attributes (id, user_id, tenant_id, key, value, value_type) VALUES ($1,$2,$3,'approval_limit','1000','number')",
			newTestUUID(t), userID, tenantID)

		// ABAC allow-policy for (expense, approve) with the two @-RHS conditions.
		execTx(t, ctx, tx,
			"INSERT INTO policies (id, tenant_id, resource_type, action, effect, priority) VALUES ($1,$2,'expense','approve','allow',0)",
			policyID, tenantID)
		execTx(t, ctx, tx,
			"INSERT INTO policy_conditions (id, policy_id, tenant_id, attribute_key, operator, value, value_type) VALUES ($1,$2,$3,'subject.department','eq','@resource.department','string')",
			newTestUUID(t), policyID, tenantID)
		execTx(t, ctx, tx,
			"INSERT INTO policy_conditions (id, policy_id, tenant_id, attribute_key, operator, value, value_type) VALUES ($1,$2,$3,'resource.amount','lte','@subject.approval_limit','number')",
			newTestUUID(t), policyID, tenantID)
	})

	return expenseFixture{tenantID: tenantID, userID: userID, policyID: policyID}
}

// mutateInTenant runs fn inside a fresh OWNER write-transaction with the tenant RLS
// context set, then commits. The tables are FORCE RLS, so even the owner is
// tenant-scoped — this mirrors RunInTenantTx so the seed writes are visible to the
// app_user reads under the same tenant.
func mutateInTenant(t *testing.T, env *testsupport.PostgresEnv, tenantID string, fn func(tx pgx.Tx)) {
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

// queryInTenant runs fn inside a fresh OWNER read-transaction with the tenant RLS
// context set (for assertions on expenses / audit_events under RLS), then commits.
func queryInTenant(t *testing.T, env *testsupport.PostgresEnv, tenantID string, fn func(tx pgx.Tx)) {
	t.Helper()
	mutateInTenant(t, env, tenantID, fn)
}

// execTx runs one statement inside the seed transaction, failing the test on error.
func execTx(t *testing.T, ctx context.Context, tx pgx.Tx, sql string, args ...any) {
	t.Helper()
	_, err := tx.Exec(ctx, sql, args...)
	require.NoError(t, err, "seed exec failed: %s", firstLineOf(sql))
}

// firstLineOf returns the leading fragment of a SQL string for a readable failure.
func firstLineOf(sql string) string {
	if i := strings.IndexByte(sql, '('); i > 0 {
		return strings.TrimSpace(sql[:i])
	}
	return strings.TrimSpace(sql)
}

// newTestUUID returns a fresh UUIDv7 string (the app-side PK convention).
func newTestUUID(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	require.NoError(t, err)
	return id.String()
}

// newTestRedis starts a Redis container and returns a connected, pinged client
// (registered for cleanup). It backs the versioned decision cache the deciderPEP
// wraps, so the ABAC test exercises real PG (Decider reads) and real Redis (cache),
// exactly as cmd/pdp does.
func newTestRedis(t *testing.T) *goredis.Client {
	t.Helper()
	env := testsupport.StartRedis(t)
	opt, err := goredis.ParseURL(env.URL())
	require.NoError(t, err)
	rdb := goredis.NewClient(opt)
	t.Cleanup(func() { _ = rdb.Close() })
	require.NoError(t, rdb.Ping(context.Background()).Err())
	return rdb
}
