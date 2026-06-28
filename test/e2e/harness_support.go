package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	authsvc "github.com/thepubdoc/access-control-multitenant/internal/auth/service"
	"github.com/thepubdoc/access-control-multitenant/internal/authz"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/cache"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/engine"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/store"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
	"github.com/thepubdoc/access-control-multitenant/internal/testsupport"
)

// --- in-process PDP HTTP handler (faithful mirror of cmd/pdp) ---------------------

// pdpHTTPHandler is the in-process PDP the harness serves over httptest (the cmd/pdp
// adapter lives in package main and cannot be imported). It reproduces
// cmd/pdp/server.go's handleCheck EXACTLY: cache Read first (a hit returns the
// cached decision with no re-eval and no second audit row), a miss runs the genuine
// closed-world Decider over real PG, audits the decision, then caches it (ALLOW and
// DENY). It is the real RBAC+ABAC pipeline + the versioned Redis cache the
// cache-isolation guarantee depends on — not a stub. The request_id is read from the
// ctx where the logging.RequestID middleware placed it from the inbound X-Request-Id
// header, exactly as the real PDP reads it for its audit row.
type pdpHTTPHandler struct {
	decider *pdp.Decider
	cache   *cache.Cache
	audit   *audit.Writer
}

// newPDPRouter builds the PDP chi router mirroring cmd/pdp/main.go newRouter:
// request-id + logging injector outermost, an unauthenticated /healthz (the
// PEP->PDP hop is unauthenticated by design, D-03 — there is NO service-auth on this
// router), and POST /v1/authz/check running the decision pipeline. Recovery is
// omitted only to keep test-log noise down; the decision pipeline itself is real.
func newPDPRouter(pool *pgxpool.Pool, rdb *goredis.Client) http.Handler {
	h := &pdpHTTPHandler{
		decider: pdp.NewDecider(store.New(pool)),
		cache:   cache.New(rdb),
		audit:   audit.NewWriter(pool),
	}
	r := chi.NewRouter()
	r.Use(logging.RequestID)
	r.Use(logging.Inject(zerolog.Nop()))
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	r.Post("/v1/authz/check", h.handleCheck)
	return r
}

// handleCheck mirrors cmd/pdp/server.go: decode the shared wire body, versioned
// cache GET -> on miss Decide + audit + cache SET. A cache hit is returned without a
// fresh audit row (the audit covers the evaluating path only, matching the real
// PDP's D-19 volume discretion); a Redis hiccup degrades to a miss inside
// Cache.Read/Write and never flips the verdict. A DENY is a 200 with allowed:false;
// only a malformed body is a 4xx.
func (h *pdpHTTPHandler) handleCheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	var req authz.CheckRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxCheckBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request","message":"invalid request"}`))
		return
	}

	key := cache.Key{
		TenantID:     req.TenantID,
		SubjectID:    req.SubjectID,
		ResourceType: req.ResourceType,
		ResourceID:   req.ResourceID,
		Action:       req.Action,
	}
	if cached, ok := h.cache.Read(ctx, key); ok {
		writeDecision(w, cached)
		return
	}

	decision := h.decider.Decide(ctx, pdp.Request{
		TenantID:     req.TenantID,
		SubjectID:    req.SubjectID,
		ResourceType: req.ResourceType,
		Action:       req.Action,
		ResourceID:   req.ResourceID,
		Context:      req.Context,
	})
	h.auditDecision(ctx, req, decision)
	_ = h.cache.Write(ctx, key, decision)
	writeDecision(w, decision)
}

// maxCheckBodyBytes caps the decoded /v1/authz/check body (1 MiB), matching
// cmd/pdp/server.go.
const maxCheckBodyBytes = 1 << 20

// auditDecision writes one append-only PDP decision row (D-19/AUDIT-01), action
// "<resource_type>:<action>", carrying the verdict + non-secret reason + the inbound
// request_id (read off the ctx where logging.RequestID placed it from the
// X-Request-Id header) so the edge request, the PDP decision, and the service action
// share one correlation id.
func (h *pdpHTTPHandler) auditDecision(ctx context.Context, req authz.CheckRequest, d engine.Decision) {
	verdict := "DENY"
	if d.Allowed {
		verdict = "ALLOW"
	}
	event := audit.AuditEvent{
		TenantID:     req.TenantID,
		ActorID:      optionalStr(req.SubjectID),
		Action:       req.ResourceType + ":" + req.Action,
		ResourceType: optionalStr(req.ResourceType),
		ResourceID:   optionalStr(req.ResourceID),
		Verdict:      verdict,
		Reason:       optionalStr(d.Reason),
		RequestID:    logging.RequestIDFromContext(ctx),
	}
	// A failed audit write must not change the decision; the harness PDP logs nothing
	// (zerolog.Nop equivalent) — the write error is intentionally swallowed here as in
	// cmd/pdp, where it is logged. Audit completeness is asserted by the tests reading
	// the rows, which surfaces any drop.
	_ = h.audit.Write(ctx, event)
}

// writeDecision encodes the verdict as a 200 with the shared CheckResponse shape for
// BOTH allow and deny, mirroring cmd/pdp/server.go writeDecision.
func writeDecision(w http.ResponseWriter, decision engine.Decision) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(authz.CheckResponse{
		Allowed:       decision.Allowed,
		Reason:        decision.Reason,
		MatchedPolicy: decision.MatchedPolicy,
	})
}

// --- Stack helpers ---------------------------------------------------------------

// newRedisClient starts a Redis container and returns a connected, pinged client.
func newRedisClient(t *testing.T) *goredis.Client {
	t.Helper()
	env := testsupport.StartRedis(t)
	opt, err := goredis.ParseURL(env.URL())
	require.NoError(t, err)
	rdb := goredis.NewClient(opt)
	t.Cleanup(func() { _ = rdb.Close() })
	require.NoError(t, rdb.Ping(context.Background()).Err())
	return rdb
}

// seedTenant seeds one demo tenant + its RBAC/ABAC fixtures + demo expenses via the
// production TenantService (idempotent) and resolves the ids the guarantee tests
// drive: the admin id and the demo approver id/email. The approver email matches the
// SeedDemoFixtures derivation (approver@<last-12-of-tenant-id>.demo.test).
func (s *Stack) seedTenant(t *testing.T, slug, adminEmail, adminPass string) Tenant {
	t.Helper()
	ctx := context.Background()
	svc := authsvc.NewTenantService(s.env.AppPool())

	tid, adminID, _, err := svc.SeedTenantWithAdmin(ctx, slug, adminEmail, adminPass)
	require.NoError(t, err)
	require.NoError(t, svc.SeedDemoFixtures(ctx, tid))
	require.NoError(t, svc.SeedDemoExpenses(ctx, tid))

	approverEmail := "approver@" + tid[len(tid)-12:] + ".demo.test"
	approverID := s.resolveUserID(t, tid, approverEmail)

	return Tenant{
		ID:            tid,
		Slug:          slug,
		AdminEmail:    adminEmail,
		AdminPass:     adminPass,
		AdminID:       adminID,
		ApproverID:    approverID,
		ApproverEmail: approverEmail,
		// The demo approver is seeded with the package-wide dev password (see
		// service.SeedDemoFixtures / ensureUser).
		ApproverPass: demoApproverSeedPassword,
	}
}

// demoApproverSeedPassword is the dev-only password service.ensureUser hashes for
// the seeded demo approver, so a test can log in AS the approver through the gateway
// to drive an authorized approve. It mirrors service.demoApproverPassword (unexported
// there); kept in sync deliberately.
const demoApproverSeedPassword = "approver-demo-password" //nolint:gosec // dev-only seed credential mirror

// resolveUserID reads a user id by (tenant, email) under the tenant RLS context
// using the owner connection (the seed wrote it; this is the test oracle).
func (s *Stack) resolveUserID(t *testing.T, tenantID, email string) string {
	t.Helper()
	var id string
	s.queryInTenant(t, tenantID, func(tx pgx.Tx) {
		err := tx.QueryRow(context.Background(),
			"SELECT id FROM users WHERE tenant_id = $1 AND email = $2", tenantID, email).Scan(&id)
		require.NoError(t, err, "demo user %q must exist in tenant %s", email, tenantID)
	})
	return id
}

// login drives POST /api/v1/auth/login through the GATEWAY (reverse-proxied to the
// auth server) and returns the access token. It is the positive-control path every
// guarantee test reuses: a real login yields a real EdDSA token the gateway then
// validates on subsequent protected calls.
func (s *Stack) login(t *testing.T, slug, email, password string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"tenant_slug": slug, "email": email, "password": password,
	})
	require.NoError(t, err)

	resp, err := s.httpClient.Post(s.GatewayURL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode, "login must succeed for seeded credentials")

	var out struct {
		AccessToken string `json:"access_token"` //nolint:gosec // decoded token field, not a hardcoded secret
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	require.NotEmpty(t, out.AccessToken)
	return out.AccessToken
}

// httpResp is the decoded result of a gateway request: status + raw body + the
// parsed D-19 envelope error tag (empty on success).
type httpResp struct {
	Status    int
	Body      []byte
	ErrorTag  string
	RequestID string
}

// do issues an HTTP request through the gateway with the given bearer token (empty
// = no Authorization header) and returns the decoded response. body may be nil.
func (s *Stack) do(t *testing.T, method, path, token string, body any) httpResp {
	t.Helper()
	return s.doWithRequestID(t, method, path, token, "", body)
}

// doWithRequestID is do with a caller-controlled X-Request-ID. The gateway reuses an
// inbound X-Request-ID (logging.RequestID), so a non-empty reqID becomes the edge
// request id that propagates through the token exchange into the domain-service
// audit row — the deterministic correlation oracle for TestAuditCompleteness.
func (s *Stack) doWithRequestID(t *testing.T, method, path, token, reqID string, body any) httpResp {
	t.Helper()
	return s.requestTo(t, s.GatewayURL+path, method, token, reqID, body)
}

// directBackend issues a DIRECT HTTP request to a domain service (UserSvcURL /
// ExpenseSvcURL), BYPASSING the gateway, carrying a caller-supplied bearer service
// token. It is the IDOR backstop seam: a test mints a mis-tenant'd aud-bound service
// token by hand and presents it straight to the service so the RLS row-scoping (not
// the gateway tenant-guard) is proven to be the backstop. baseURL is the service
// base URL; path is the service's own contract route (e.g. "/v1/users/{id}").
func (s *Stack) directBackend(t *testing.T, baseURL, method, path, token string, body any) httpResp {
	t.Helper()
	return s.requestTo(t, baseURL+path, method, token, "", body)
}

// requestTo is the shared request issuer behind do/doWithRequestID/directBackend: it
// marshals body (when non-nil), sets the bearer token and X-Request-ID headers as
// supplied, executes against the absolute url, and decodes the response into httpResp
// (best-effort D-19 envelope parse for the error tag + request id).
func (s *Stack) requestTo(t *testing.T, url, method, token, reqID string, body any) httpResp {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, reader)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if reqID != "" {
		req.Header.Set("X-Request-ID", reqID)
	}

	resp, err := s.httpClient.Do(req) //nolint:gosec // target is the harness's own httptest URL, not user input
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	out := httpResp{Status: resp.StatusCode, Body: raw, RequestID: resp.Header.Get("X-Request-ID")}
	// Best-effort envelope parse (errors carry {error,message,request_id}); the body
	// request_id, when present, must equal the header one.
	var env struct {
		Error     string `json:"error"`
		RequestID string `json:"request_id"`
	}
	if json.Unmarshal(raw, &env) == nil {
		out.ErrorTag = env.Error
		if env.RequestID != "" {
			out.RequestID = env.RequestID
		}
	}
	return out
}

// doRawWithRequestID issues an HTTP request through the gateway with a RAW
// Authorization header value (the alg=none test sends a hand-crafted token verbatim)
// and a caller-controlled X-Request-ID, so a test can prove (or disprove) the request
// reached a downstream service by looking for an audit row carrying the same id.
func (s *Stack) doRawWithRequestID(t *testing.T, method, path, authHeader, reqID string) httpResp {
	t.Helper()
	req, err := http.NewRequest(method, s.GatewayURL+path, nil)
	require.NoError(t, err)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	if reqID != "" {
		req.Header.Set("X-Request-ID", reqID)
	}
	resp, err := s.httpClient.Do(req) //nolint:gosec // target is the harness's own httptest gateway URL, not user input
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return httpResp{Status: resp.StatusCode, Body: raw, RequestID: resp.Header.Get("X-Request-ID")}
}

// anyAuditWithRequestID reports whether any audit row in the tenant carries the given
// request id. A rejected-at-the-edge request produces NO downstream audit row (the
// gateway is stateless; every downstream RPC audits), so this is the "zero hops"
// oracle for TestAlgNoneRejected.
func (s *Stack) anyAuditWithRequestID(t *testing.T, tenantID, reqID string) bool {
	t.Helper()
	for _, r := range s.auditRows(t, tenantID) {
		if r.RequestID == reqID {
			return true
		}
	}
	return false
}

// callPAP issues a PAP admin request DIRECTLY against the in-process auth handler
// (the gateway does not front the PAP). It returns the response recorder so the
// caller can assert the status. The PAP mutation is genuine — it runs RunInTenantTx
// and INCRs the real Redis version counter (the cache-isolation reflection seam).
func (s *Stack) callPAP(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.AuthHandler.ServeHTTP(rec, req)
	return rec
}

// --- audit + DB read oracles (owner conn under the tenant RLS context) -----------

// auditRow is the projection of one audit_events row the tests assert on.
type auditRow struct {
	Action     string
	Verdict    string
	Reason     string
	ResourceID string
	RequestID  string
}

// auditRows returns every audit row for the tenant (newest first), read as the
// table owner under the tenant RLS context. The expense/user/PDP services write
// these synchronously; this is the AUDIT-01/02 oracle.
func (s *Stack) auditRows(t *testing.T, tenantID string) []auditRow {
	t.Helper()
	var rows []auditRow
	s.queryInTenant(t, tenantID, func(tx pgx.Tx) {
		r, err := tx.Query(context.Background(),
			`SELECT action, verdict, COALESCE(reason,''), COALESCE(resource_id::text,''), COALESCE(request_id,'')
			   FROM audit_events ORDER BY created_at DESC, id DESC`)
		require.NoError(t, err)
		defer r.Close()
		for r.Next() {
			var a auditRow
			require.NoError(t, r.Scan(&a.Action, &a.Verdict, &a.Reason, &a.ResourceID, &a.RequestID))
			rows = append(rows, a)
		}
		require.NoError(t, r.Err())
	})
	return rows
}

// lastAuditFor returns the most recent audit row matching (action, resourceID) in
// the tenant, and ok=false if none exists.
func (s *Stack) lastAuditFor(t *testing.T, tenantID, action, resourceID string) (auditRow, bool) {
	t.Helper()
	for _, r := range s.auditRows(t, tenantID) {
		if r.Action == action && r.ResourceID == resourceID {
			return r, true
		}
	}
	return auditRow{}, false
}

// auditRowsFor returns every audit row matching (action, resourceID) in the tenant.
// An approve produces TWO rows for the same (action, resourceID): the PDP decision
// row and the domain service's action row — distinguishable by request_id.
func (s *Stack) auditRowsFor(t *testing.T, tenantID, action, resourceID string) []auditRow {
	t.Helper()
	var out []auditRow
	for _, r := range s.auditRows(t, tenantID) {
		if r.Action == action && r.ResourceID == resourceID {
			out = append(out, r)
		}
	}
	return out
}

// expenseStatus reads an expense's status directly (owner conn under the tenant RLS
// context), for asserting an ALLOWed approve flipped pending -> approved.
func (s *Stack) expenseStatus(t *testing.T, tenantID, id string) string {
	t.Helper()
	var st string
	s.queryInTenant(t, tenantID, func(tx pgx.Tx) {
		require.NoError(t, tx.QueryRow(context.Background(),
			"SELECT status FROM expenses WHERE id = $1", id).Scan(&st))
	})
	return st
}

// expenseIDByAmount returns the id of one demo expense in the tenant matching the
// requested over/within-limit amount, read under the tenant RLS context. The seed
// creates exactly one of each (department=sales, amount 500 and 5000).
func (s *Stack) expenseIDByAmount(t *testing.T, tenantID string, amount int64) string {
	t.Helper()
	var id string
	s.queryInTenant(t, tenantID, func(tx pgx.Tx) {
		require.NoError(t, tx.QueryRow(context.Background(),
			"SELECT id FROM expenses WHERE amount = $1 ORDER BY created_at LIMIT 1", amount).Scan(&id))
	})
	return id
}

// queryInTenant runs fn inside a fresh OWNER transaction with the tenant RLS context
// set (set_config('app.tenant_id', ...)), then commits. The tables are FORCE RLS, so
// even the owner is tenant-scoped — this mirrors RunInTenantTx so the seed/service
// writes are visible to these owner reads under the same tenant (the expense ABAC
// integration test precedent).
func (s *Stack) queryInTenant(t *testing.T, tenantID string, fn func(tx pgx.Tx)) {
	t.Helper()
	ctx := context.Background()
	conn, err := s.env.MigrationsConn(ctx)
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

// roleID resolves a role id by name in the tenant (owner conn, RLS context) — used
// by the cache-isolation/user-authz tests to drive a PAP AssignUserRole with a real
// role id.
func (s *Stack) roleID(t *testing.T, tenantID, name string) string {
	t.Helper()
	var id string
	s.queryInTenant(t, tenantID, func(tx pgx.Tx) {
		require.NoError(t, tx.QueryRow(context.Background(),
			"SELECT id FROM roles WHERE tenant_id = $1 AND name = $2", tenantID, name).Scan(&id))
	})
	return id
}

// optionalStr maps an empty string to nil (SQL NULL) and a value to a pointer
// (mirrors the audit-writer convention).
func optionalStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
