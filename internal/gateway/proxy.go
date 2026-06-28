package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/handler"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// NewAuthReverseProxy builds the public-passthrough reverse proxy that fronts the
// REST auth service (D-02/D-03). authSvcURL is the auth-service base URL
// (APP_AUTH_SVC_URL, e.g. "http://auth:8080"); the returned proxy forwards the
// gateway's public auth endpoints — /api/v1/auth/{login,refresh,revoke} — straight
// through to it.
//
// It uses httputil.NewSingleHostReverseProxy, whose director PRESERVES the inbound
// request path (it only rewrites scheme+host), so /api/v1/auth/login maps to
// http://auth:8080/api/v1/auth/login unchanged — the gateway does not own the auth
// REST contract, it only forwards it. These routes are mounted OUTSIDE the
// authenticated subtree (D-12): logging in must not itself require a token.
//
// The gateway does NOT reverse-proxy /.well-known/jwks.json: per D-07 the gateway
// publishes its OWN merged two-key set (user + service public keys) there via
// JWKSHandler, since the gateway is the publisher of the service-token key. Only
// the auth REST endpoints are proxied here, which resolves the JWKS path collision
// in favour of the gateway-served merged set.
//
// An empty or unparseable authSvcURL is a configuration error and is returned to
// the caller (fail-fast at boot, D-18).
func NewAuthReverseProxy(authSvcURL string) (*httputil.ReverseProxy, error) {
	if authSvcURL == "" {
		return nil, fmt.Errorf("gateway: empty auth-service URL (set APP_AUTH_SVC_URL)")
	}
	u, err := url.Parse(authSvcURL)
	if err != nil {
		return nil, fmt.Errorf("gateway: parse auth-service URL %q: %w", authSvcURL, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("gateway: auth-service URL %q must include scheme and host", authSvcURL)
	}
	return httputil.NewSingleHostReverseProxy(u), nil
}

// Backend HTTP paths the gateway calls. These are the receiving services' OWN
// contract routes (internal/user/router.go, internal/expense/router.go); the
// gateway's PUBLIC edge paths (/api/v1/tenants/{tid}/users …) are translated INTO
// these here. The path shapes are fixed by the backend contract and live in one
// place so a route move is a single-line change (DRY).
const (
	pathUsers    = "/v1/users"
	pathExpenses = "/v1/expenses"
)

// NewProtectedHandler builds the authenticated /api/v1 subtree handler: the
// REST→HTTP translation that runs the token exchange and calls the downstream
// backend over HTTP (D-01/D-04). It is mounted behind the full edge chain
// (auth → coarse-RBAC → tenant-guard), so by the time it runs the user JWT is
// validated, the role is checked, and the path tenant matches the claim — the
// handler only translates and propagates.
//
// Phase 4 wires the real tenant-addressable routes (D-14): the User Management
// routes (minting aud=user-svc) and the Expense routes (minting aud=expense-svc).
// Each handler reads identity ONLY from the validated user claims and the {tid} the
// tenant-guard already pinned to the claim; it NEVER reads tenant_id from the
// request body. The public edge route shapes and the per-route audiences are
// fixed by D-14.
func NewProtectedHandler(deps ProtectedHandlerDeps) http.Handler {
	userAud := deps.UserSvcAudience
	if userAud == "" {
		userAud = DefaultUserSvcAudience
	}
	expenseAud := deps.ExpenseSvcAudience
	if expenseAud == "" {
		expenseAud = DefaultExpenseSvcAudience
	}
	h := &protectedHandler{
		clients:    deps.Clients,
		signer:     deps.Signer,
		claims:     deps.Claims,
		userAud:    userAud,
		expenseAud: expenseAud,
	}

	mux := http.NewServeMux()
	// User Management routes (aud=user-svc). The tenant-guard middleware has
	// already ensured {tid} == the caller's claim tenant, so the handlers need not
	// re-check it; the {uid} is the target sub-resource.
	mux.HandleFunc("POST /api/v1/tenants/{tid}/users", h.createUser)
	mux.HandleFunc("GET /api/v1/tenants/{tid}/users", h.listUsers)
	mux.HandleFunc("GET /api/v1/tenants/{tid}/users/{uid}", h.getUser)
	mux.HandleFunc("DELETE /api/v1/tenants/{tid}/users/{uid}", h.deactivateUser)
	mux.HandleFunc("POST /api/v1/tenants/{tid}/users/{uid}/roles", h.assignRole)

	// Expense routes (aud=expense-svc).
	mux.HandleFunc("POST /api/v1/tenants/{tid}/expenses", h.createExpense)
	mux.HandleFunc("GET /api/v1/tenants/{tid}/expenses", h.listExpenses)
	mux.HandleFunc("POST /api/v1/tenants/{tid}/expenses/{eid}/approve", h.approveExpense)

	return mux
}

// protectedHandler is the REST→HTTP translator for the protected subtree. It holds
// the per-backend HTTP clients, the OBO minter, the claims reader, and the two
// per-backend audiences.
type protectedHandler struct {
	clients    *BackendClients
	signer     ServiceMinter
	claims     ClaimsReader
	userAud    string
	expenseAud string
}

// mintFor resolves the validated user claims and runs the token exchange for the
// given target audience. It centralises the "claims present? then mint" fail-
// closed sequence every handler shares (DRY). On a wiring fault (absent claims or a
// mint failure) it writes a generic 500 — no detail leaked — and returns ok=false
// so the handler returns immediately. The caller MUST defer ex.cancel when ok is
// true.
func (h *protectedHandler) mintFor(
	w http.ResponseWriter,
	r *http.Request,
	targetAud string,
) (*exchange, bool) {
	claims, ok := h.claims(r.Context())
	if !ok {
		// The auth middleware fronts this subtree, so absent claims is an internal
		// wiring fault, not an open path — fail closed with 500, no detail leaked.
		handler.WriteInternal(w, r)
		return nil, false
	}
	ex, err := exchangeFor(r.Context(), h.signer, targetAud, claims)
	if err != nil {
		handler.WriteInternal(w, r)
		return nil, false
	}
	return ex, true
}

// --- User Management handlers (aud=user-svc) ---

// createUserBody is the REST request shape for POST .../users. It carries ONLY
// the new user's attributes — never a tenant_id or actor field (identity comes
// from the validated claims, D-01).
type createUserBody struct {
	Email  string `json:"email"`
	Status string `json:"status"`
}

func (h *protectedHandler) createUser(w http.ResponseWriter, r *http.Request) {
	var body createUserBody
	if !decodeBody(w, r, &body) {
		return
	}
	ex, ok := h.mintFor(w, r, h.userAud)
	if !ok {
		return
	}
	defer ex.cancel()

	reqBody, err := jsonBody(map[string]any{"email": body.Email, "status": body.Status})
	if err != nil {
		handler.WriteInternal(w, r)
		return
	}
	resp, err := h.clients.User.Do(ex.ctx, http.MethodPost, pathUsers, ex.token, ex.reqID, reqBody)
	var out userJSON
	if !h.decodeSuccess(w, r, resp, err, &out) {
		return
	}
	writeJSON(w, r, http.StatusCreated, out)
}

func (h *protectedHandler) listUsers(w http.ResponseWriter, r *http.Request) {
	ex, ok := h.mintFor(w, r, h.userAud)
	if !ok {
		return
	}
	defer ex.cancel()

	resp, err := h.clients.User.Do(ex.ctx, http.MethodGet, pathUsers+pagination(r), ex.token, ex.reqID, nil)
	var out usersList
	if !h.decodeSuccess(w, r, resp, err, &out) {
		return
	}
	// Re-project into the gateway's controlled list shape so no unexpected backend
	// field leaks through.
	users := make([]userJSON, 0, len(out.Users))
	users = append(users, out.Users...)
	writeJSON(w, r, http.StatusOK, map[string]any{"users": users})
}

func (h *protectedHandler) getUser(w http.ResponseWriter, r *http.Request) {
	ex, ok := h.mintFor(w, r, h.userAud)
	if !ok {
		return
	}
	defer ex.cancel()

	resp, err := h.clients.User.Do(ex.ctx, http.MethodGet, pathUsers+"/"+r.PathValue("uid"), ex.token, ex.reqID, nil)
	var out userJSON
	if !h.decodeSuccess(w, r, resp, err, &out) {
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

func (h *protectedHandler) deactivateUser(w http.ResponseWriter, r *http.Request) {
	ex, ok := h.mintFor(w, r, h.userAud)
	if !ok {
		return
	}
	defer ex.cancel()

	resp, err := h.clients.User.Do(ex.ctx, http.MethodDelete, pathUsers+"/"+r.PathValue("uid"), ex.token, ex.reqID, nil)
	var out deactivatedResult
	if !h.decodeSuccess(w, r, resp, err, &out) {
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"deactivated": out.Deactivated})
}

// assignRoleBody is the REST request shape for POST .../users/{uid}/roles. It
// carries ONLY the role to grant; the target user is the {uid} path segment and
// the acting caller is the validated claim subject (the escalation guard, D-06,
// runs server-side in the User Management service).
type assignRoleBody struct {
	RoleName string `json:"role_name"`
}

func (h *protectedHandler) assignRole(w http.ResponseWriter, r *http.Request) {
	var body assignRoleBody
	if !decodeBody(w, r, &body) {
		return
	}
	ex, ok := h.mintFor(w, r, h.userAud)
	if !ok {
		return
	}
	defer ex.cancel()

	reqBody, err := jsonBody(map[string]any{"role_name": body.RoleName})
	if err != nil {
		handler.WriteInternal(w, r)
		return
	}
	path := pathUsers + "/" + r.PathValue("uid") + "/roles"
	resp, err := h.clients.User.Do(ex.ctx, http.MethodPost, path, ex.token, ex.reqID, reqBody)
	var out assignedResult
	if !h.decodeSuccess(w, r, resp, err, &out) {
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"assigned": out.Assigned})
}

// --- Expense handlers (aud=expense-svc) ---

// createExpenseBody is the REST request shape for POST .../expenses. It carries
// the department + amount only (D-02) — never a tenant_id, created_by, or status.
type createExpenseBody struct {
	Department string `json:"department"`
	Amount     int64  `json:"amount"`
}

func (h *protectedHandler) createExpense(w http.ResponseWriter, r *http.Request) {
	var body createExpenseBody
	if !decodeBody(w, r, &body) {
		return
	}
	ex, ok := h.mintFor(w, r, h.expenseAud)
	if !ok {
		return
	}
	defer ex.cancel()

	reqBody, err := jsonBody(map[string]any{"department": body.Department, "amount": body.Amount})
	if err != nil {
		handler.WriteInternal(w, r)
		return
	}
	resp, err := h.clients.Expense.Do(ex.ctx, http.MethodPost, pathExpenses, ex.token, ex.reqID, reqBody)
	var out expenseJSON
	if !h.decodeSuccess(w, r, resp, err, &out) {
		return
	}
	writeJSON(w, r, http.StatusCreated, out)
}

func (h *protectedHandler) listExpenses(w http.ResponseWriter, r *http.Request) {
	ex, ok := h.mintFor(w, r, h.expenseAud)
	if !ok {
		return
	}
	defer ex.cancel()

	resp, err := h.clients.Expense.Do(ex.ctx, http.MethodGet, pathExpenses+pagination(r), ex.token, ex.reqID, nil)
	var out expensesList
	if !h.decodeSuccess(w, r, resp, err, &out) {
		return
	}
	expenses := make([]expenseJSON, 0, len(out.Expenses))
	expenses = append(expenses, out.Expenses...)
	writeJSON(w, r, http.StatusOK, map[string]any{"expenses": expenses})
}

// approveExpense carries NO request body: per D-04 the approve handler sources the
// amount/department from the persisted row server-side, so the gateway sends only
// the {eid} from the path. A body, if any, is ignored — the contract guarantees no
// client-supplied resource attributes reach the decision.
func (h *protectedHandler) approveExpense(w http.ResponseWriter, r *http.Request) {
	ex, ok := h.mintFor(w, r, h.expenseAud)
	if !ok {
		return
	}
	defer ex.cancel()

	path := pathExpenses + "/" + r.PathValue("eid") + "/approve"
	resp, err := h.clients.Expense.Do(ex.ctx, http.MethodPost, path, ex.token, ex.reqID, nil)
	var out approvedResult
	if !h.decodeSuccess(w, r, resp, err, &out) {
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"approved": out.Approved})
}

// --- REST↔HTTP translation helpers ---

// decodeSuccess is the single funnel for a backend HTTP response (D-16). It owns
// the three outcomes every handler shares (DRY):
//
//	transport error / nil resp -> WriteBackendError(0, err) (a fail-closed 500;
//	                              the real error is logged server-side, never sent).
//	non-2xx status             -> WriteBackendError(status, nil): the backend
//	                              status is RE-MAPPED to the D-19 envelope; the
//	                              backend body is NEVER copied (T-04-STATUSLEAK).
//	2xx status                 -> decode the backend JSON into dst (a CONTROLLED
//	                              gateway struct) so NO unexpected backend field is
//	                              forwarded, and return true.
//
// CRITICAL (no-backend-body-forwarding): on a 2xx the body is decoded into the
// caller's controlled struct and the handler re-encodes ONLY that struct; on a
// non-2xx the body is discarded and a generic envelope is synthesised. The raw
// backend body is never written to the client verbatim in either path.
//
// It always closes resp.Body. It returns false when it has already written a
// response (so the handler returns immediately) and true when dst was populated
// from a 2xx body.
func (h *protectedHandler) decodeSuccess(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	transportErr error,
	dst any,
) bool {
	if transportErr != nil || resp == nil {
		// A transport error (dial/timeout/ctx cancel) or a nil response is a
		// fail-closed 500. The real error is logged inside WriteBackendError; the
		// caller sees only the generic envelope.
		WriteBackendError(w, r, 0, transportErr)
		return false
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		// Non-2xx: re-map the status to the D-19 envelope. The backend body is
		// NEVER trusted or forwarded — drain a bounded amount only to allow the
		// connection to be reused, then discard it.
		_, _ = io.CopyN(io.Discard, resp.Body, maxRequestBody)
		WriteBackendError(w, r, resp.StatusCode, nil)
		return false
	}

	// 2xx: decode into the controlled struct. A malformed backend body is a 500
	// (fail closed) — the gateway never forwards a body it could not validate.
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRequestBody)).Decode(dst); err != nil {
		WriteBackendError(w, r, 0, err)
		return false
	}
	return true
}

// jsonBody marshals v into a bytes.Reader suitable for Backend.Do. It is the single
// place a request body is built so the Content-Type/size discipline is uniform.
func jsonBody(v any) (io.Reader, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(b), nil
}

// userJSON / expenseJSON are the explicit REST projections the gateway returns AND
// the controlled structs it decodes the backend response into. Decoding the backend
// body into these (rather than a free-form map) drops any field the backend emits
// that is not part of the gateway's contract, so no backend-internal field can ever
// leak into the response body.
type userJSON struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
}

type expenseJSON struct {
	ID         string `json:"id"`
	Department string `json:"department"`
	Amount     int64  `json:"amount"`
	Status     string `json:"status"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  string `json:"created_at"`
}

// usersList / expensesList are the controlled list shapes decoded from the backend
// list responses ({"users":[…]} / {"expenses":[…]}). Decoding into these — and
// re-encoding the inner slices — guarantees the gateway forwards only the contract
// fields, never an unexpected backend list field.
type usersList struct {
	Users []userJSON `json:"users"`
}

type expensesList struct {
	Expenses []expenseJSON `json:"expenses"`
}

// deactivatedResult / assignedResult / approvedResult are the controlled scalar
// result shapes decoded from the backend ({"deactivated":bool} etc.). The gateway
// re-emits the boolean under its own key so a backend that adds fields cannot pass
// them through.
type deactivatedResult struct {
	Deactivated bool `json:"deactivated"`
}

type assignedResult struct {
	Assigned bool `json:"assigned"`
}

type approvedResult struct {
	Approved bool `json:"approved"`
}

// decodeBody reads and JSON-decodes the request body into dst with UNKNOWN-FIELD
// REJECTION (V5 input validation, the PAP decode precedent): a body with an
// unexpected key — e.g. an attempt to smuggle a tenant_id or amount into a route
// that must not accept it — is a 400, not silently ignored. The body is size-
// capped (maxRequestBody) and must contain exactly one JSON value. On any decode
// failure it writes a 400 envelope and returns false so the handler returns.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxRequestBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		handler.WriteBadRequest(w, r, "invalid request body")
		return false
	}
	// Reject trailing data after the first JSON value (e.g. two objects).
	if dec.More() {
		handler.WriteBadRequest(w, r, "request body must contain a single JSON object")
		return false
	}
	return true
}

// pagination reads optional limit/offset query params and renders them as the
// backend query string (e.g. "?limit=10&offset=20"). Non-numeric or negative values
// clamp to 0 (the backend's "server default" sentinel), so a malformed query never
// errors the request — the downstream service applies its own bounds. A 0 value is
// omitted, so an empty/malformed query forwards as no query string at all.
func pagination(r *http.Request) string {
	limit := parseNonNegInt32(r.URL.Query().Get("limit"))
	offset := parseNonNegInt32(r.URL.Query().Get("offset"))
	if limit == 0 && offset == 0 {
		return ""
	}
	q := "?"
	if limit > 0 {
		q += "limit=" + strconv.FormatInt(int64(limit), 10)
	}
	if offset > 0 {
		if len(q) > 1 {
			q += "&"
		}
		q += "offset=" + strconv.FormatInt(int64(offset), 10)
	}
	return q
}

// parseNonNegInt32 parses a base-10 int32 >= 0, returning 0 for empty, malformed,
// or negative input.
func parseNonNegInt32(s string) int32 {
	if s == "" {
		return 0
	}
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil || n < 0 {
		return 0
	}
	return int32(n)
}

// writeJSON writes v as a JSON response with the given status. An encode failure
// is logged server-side; the status/header are already committed by then, so
// there is nothing further to surface to the caller.
func writeJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log := logging.FromContext(r.Context())
		log.Warn().Err(err).Msg("gateway: encode response body")
	}
}
