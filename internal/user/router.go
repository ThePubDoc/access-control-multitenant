package user

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/apierr"
)

// maxRequestBody caps the bytes a user-route handler reads from a request body
// before decoding (1 MiB), matching the gateway edge. A body larger than this is
// rejected before it is fully buffered into memory.
const maxRequestBody = 1 << 20 // 1 MiB

// contentTypeJSON is the response Content-Type every successful handler sets.
const contentTypeJSON = "application/json"

// usersListResponse is the envelope the list route returns. The contract shape is
// {"users":[...]} — a named field rather than a bare array so the response can grow
// (e.g. pagination metadata) without breaking clients.
type usersListResponse struct {
	Users []UserView `json:"users"`
}

// deactivatedResponse is the body the deactivate route returns on success.
type deactivatedResponse struct {
	Deactivated bool `json:"deactivated"`
}

// assignedResponse is the body the assign-role route returns on success.
type assignedResponse struct {
	Assigned bool `json:"assigned"`
}

// Mount wires the User Management REST routes onto r (the contract surface, D-03):
//
//	POST   /v1/users              create a user           -> 201 {id,email,status,created_at}
//	GET    /v1/users?limit&offset list a page of users    -> 200 {users:[...]}
//	GET    /v1/users/{id}         read one user           -> 200 {id,...}
//	DELETE /v1/users/{id}         deactivate (soft-delete) -> 200 {deactivated:true}
//	POST   /v1/users/{id}/roles   assign a role           -> 200 {assigned:true}
//
// Mount registers ONLY the routing + JSON wire handling. The authoritative
// fine-grained PEP check, the tenant-scoped transaction, the escalation guard, and
// the audit writes all live in the business methods on *Server (server.go) — the
// router never re-implements any authorization. Coarse per-route RBAC is enforced
// upstream at the gateway edge; this service performs the fine-grained check
// inside each business method, so no RBAC logic appears here.
//
// The caller mounts Mount under a group already wrapped by
// gateway.ServiceAuthMiddleware, so by the time any handler below runs the
// validated service claims are on the request context and the business method
// reads identity via gateway.ServiceClaimsFromContext ONLY.
func (s *Server) Mount(r chi.Router) {
	r.Post("/v1/users", s.handleCreate)
	r.Get("/v1/users", s.handleList)
	r.Get("/v1/users/{id}", s.handleGet)
	r.Delete("/v1/users/{id}", s.handleDeactivate)
	r.Post("/v1/users/{id}/roles", s.handleAssignRole)
}

// handleCreate decodes the create body and delegates to CreateUser, writing 201 on
// success. The body carries ONLY the new user's attributes; a smuggled tenant_id /
// actor / created_by field is rejected by DisallowUnknownFields as a 400.
func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	var in CreateUserInput
	if !decodeBody(w, r, &in) {
		return
	}
	view, err := s.CreateUser(r.Context(), in)
	if err != nil {
		apierr.Write(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

// handleList reads the optional limit/offset query params (the business method
// clamps them) and delegates to ListUsers, writing 200 on success.
func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	limit, offset := pageParams(r)
	views, err := s.ListUsers(r.Context(), limit, offset)
	if err != nil {
		apierr.Write(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, usersListResponse{Users: views})
}

// handleGet reads the {id} path param and delegates to GetUser, writing 200 on
// success. A foreign-tenant id resolves to a 404 inside the business method (IDOR
// backstop) — the router does not distinguish absent from cross-tenant.
func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	view, err := s.GetUser(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		apierr.Write(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// handleDeactivate reads the {id} path param and delegates to DeactivateUser,
// writing 200 {deactivated:true} on success.
func (s *Server) handleDeactivate(w http.ResponseWriter, r *http.Request) {
	if err := s.DeactivateUser(r.Context(), chi.URLParam(r, "id")); err != nil {
		apierr.Write(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, deactivatedResponse{Deactivated: true})
}

// handleAssignRole reads the {id} path param (the target user) plus the role_name
// body and delegates to AssignRole, writing 200 {assigned:true} on success. The
// escalation guard inside AssignRole maps a denied grant to a 403.
func (s *Server) handleAssignRole(w http.ResponseWriter, r *http.Request) {
	var in AssignRoleInput
	if !decodeBody(w, r, &in) {
		return
	}
	if err := s.AssignRole(r.Context(), chi.URLParam(r, "id"), in); err != nil {
		apierr.Write(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, assignedResponse{Assigned: true})
}

// decodeBody reads and JSON-decodes the request body into dst with UNKNOWN-FIELD
// REJECTION (the PAP / gateway decode precedent): a body carrying an unexpected key
// — e.g. an attempt to smuggle a tenant_id, actor, or created_by into a route that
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
// secret detail to leak in a UserView/envelope body.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", contentTypeJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
