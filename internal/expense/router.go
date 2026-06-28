package expense

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/apierr"
)

// maxRequestBody caps the bytes an expense-route handler reads from a request body
// before decoding (1 MiB), matching the gateway edge. A body larger than this is
// rejected before it is fully buffered into memory.
const maxRequestBody = 1 << 20 // 1 MiB

// contentTypeJSON is the response Content-Type every successful handler sets.
const contentTypeJSON = "application/json"

// expensesListResponse is the envelope the list route returns. The contract shape
// is {"expenses":[...]} — a named field rather than a bare array so the response
// can grow (e.g. pagination metadata) without breaking clients.
type expensesListResponse struct {
	Expenses []ExpenseView `json:"expenses"`
}

// approvedResponse is the body the approve route returns on success.
type approvedResponse struct {
	Approved bool `json:"approved"`
}

// Mount wires the Expense Management REST routes onto r (the contract surface,
// D-02):
//
//	POST /v1/expenses                 create an expense  -> 201 {id,department,amount,status,created_by,created_at}
//	GET  /v1/expenses?limit&offset    list a page         -> 200 {expenses:[...]}
//	POST /v1/expenses/{id}/approve    approve (NO body)   -> 200 {approved:true}
//
// Mount registers ONLY the routing + JSON wire handling. The authoritative
// fine-grained PEP check, the tenant-scoped transaction, the ROW-SOURCED approve
// resource context (D-04), and the audit writes all live in the business methods
// on *Server (server.go) — the router never re-implements any authorization, and
// it never reads an amount/department for approve (the approve route has no body).
// Coarse per-route RBAC is enforced upstream at the gateway edge; this service
// performs the fine-grained check inside each business method, so no RBAC logic
// appears here.
//
// The caller mounts Mount under a group already wrapped by
// gateway.ServiceAuthMiddleware, so by the time any handler below runs the
// validated service claims are on the request context and the business method
// reads identity via gateway.ServiceClaimsFromContext ONLY.
func (s *Server) Mount(r chi.Router) {
	r.Post("/v1/expenses", s.handleCreate)
	r.Get("/v1/expenses", s.handleList)
	r.Post("/v1/expenses/{id}/approve", s.handleApprove)
}

// handleCreate decodes the create body and delegates to CreateExpense, writing 201
// on success. The body carries ONLY department + amount; a smuggled tenant_id /
// created_by / status field is rejected by DisallowUnknownFields as a 400.
func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	var in CreateExpenseInput
	if !decodeBody(w, r, &in) {
		return
	}
	view, err := s.CreateExpense(r.Context(), in)
	if err != nil {
		apierr.Write(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

// handleList reads the optional limit/offset query params (the business method
// clamps them) and delegates to ListExpenses, writing 200 on success.
func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	limit, offset := pageParams(r)
	views, err := s.ListExpenses(r.Context(), limit, offset)
	if err != nil {
		apierr.Write(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, expensesListResponse{Expenses: views})
}

// handleApprove reads the {id} path param and delegates to ApproveExpense, writing
// 200 {approved:true} on success. The approve route has NO body — none is read —
// because the ABAC attributes (department, amount) are sourced from the persisted
// row, never the request (D-04, T-04-ATTRSPOOF). A foreign-tenant id is a 404
// (IDOR backstop), an over-limit/dept-mismatch denial is a 403, and a non-pending
// expense is a 409, all mapped inside the business method.
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	if err := s.ApproveExpense(r.Context(), chi.URLParam(r, "id")); err != nil {
		apierr.Write(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, approvedResponse{Approved: true})
}

// decodeBody reads and JSON-decodes the request body into dst with UNKNOWN-FIELD
// REJECTION (the PAP / gateway decode precedent): a body carrying an unexpected key
// — e.g. an attempt to smuggle a tenant_id, created_by, or status into a route that
// must not accept it — is a 400, not silently ignored. The body is size-capped
// (maxRequestBody) and must contain exactly one JSON value (trailing tokens are a
// 400). On any decode failure it writes the generic 400 apierr.Invalid envelope and
// returns false so the handler returns. The generic message never echoes the
// offending value (T-04-STATUSLEAK).
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxRequestBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		apierr.Write(w, r, apierr.Invalid("invalid request body"))
		return false
	}
	// Reject trailing data after the first JSON value (e.g. two objects).
	if dec.More() {
		apierr.Write(w, r, apierr.Invalid("request body must contain a single JSON object"))
		return false
	}
	return true
}

// pageParams reads optional limit/offset query params as non-negative int32. A
// missing, malformed, or negative value yields 0, the "server default" sentinel
// the business method's clampPage interprets — so a malformed query never errors
// the request, it just falls back to the default page.
func pageParams(r *http.Request) (limit, offset int32) {
	return parseNonNegInt32(r.URL.Query().Get("limit")), parseNonNegInt32(r.URL.Query().Get("offset"))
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

// writeJSON writes v as a JSON response with the given status, mirroring the
// gateway's writeJSON idiom: set Content-Type, write the status, then encode. An
// encode failure is unrecoverable at this point (the status/header are already
// committed), so it is intentionally not surfaced to the caller; there is no
// secret detail to leak in an ExpenseView/envelope body.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", contentTypeJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
