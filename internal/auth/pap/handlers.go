package pap

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/auth/handler"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	platformjwt "github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// roleTenantAdmin is the role a caller MUST hold (in the token's roles[] claim)
// to reach any PAP endpoint (D-17). It mirrors service.RoleTenantAdmin; kept as
// a local const so the gate carries no import cycle to the auth service package.
const roleTenantAdmin = "tenant_admin"

// maxBodyBytes caps PAP request bodies. Admin payloads are tiny; anything larger
// is rejected before it is read into memory.
const maxBodyBytes = 8 << 10 // 8 KiB

// Audit action tags for PAP mutations (non-secret, D-19). Verdict is always
// ALLOW (the gate already authorized the caller); Reason is a non-secret summary.
const (
	actionRoleCreate     = "role.create"
	actionPermCreate     = "permission.create"
	actionRolePermAssign = "role.permission.assign"
	actionUserRoleAssign = "user.role.assign"
	actionPolicyCreate   = "policy.create"
	actionUserAttrUpsert = "user.attribute.upsert"
)

// Verifier validates a raw bearer token and returns its typed claims. The
// concrete implementation wraps jwt.Verify (EdDSA allowlist + issuer/audience
// pin); a test substitutes a fake to exercise the tenant_admin gate without
// minting real tokens (DIP, ISP — one method).
type Verifier interface {
	Verify(raw string) (*platformjwt.Claims, error)
}

// jwtVerifier is the production Verifier: it pins the auth service's own public
// key, issuer, and audience so a PAP call is authenticated with the same tokens
// login mints.
type jwtVerifier struct {
	signer *platformjwt.Signer
}

// NewJWTVerifier builds a Verifier from the auth service's signer.
func NewJWTVerifier(signer *platformjwt.Signer) Verifier {
	return &jwtVerifier{signer: signer}
}

// Verify validates the token against the EdDSA allowlist, the signer's public
// key, the signer's issuer, and the platform audience.
func (v *jwtVerifier) Verify(raw string) (*platformjwt.Claims, error) {
	return platformjwt.Verify(raw, v.signer.PublicKey(), v.signer.Issuer(), platformjwt.Audience)
}

// Handlers is the PAP REST surface (D-17). It holds the runtime app_user pool
// (writes via RunInTenantTx, RLS-scoped), the version bumper (INCRs the shared
// Redis counters the PDP reads), the synchronous audit writer, the token
// verifier, and a logger. One Handlers is built at boot and shared.
type Handlers struct {
	pool     *pgxpool.Pool
	versions *VersionBumper
	audit    *audit.Writer
	verifier Verifier
	log      zerolog.Logger
}

// NewHandlers wires the PAP handlers from the runtime dependencies.
func NewHandlers(pool *pgxpool.Pool, rdb *goredis.Client, auditWriter *audit.Writer, verifier Verifier, log zerolog.Logger) *Handlers {
	return &Handlers{
		pool:     pool,
		versions: NewVersionBumper(rdb),
		audit:    auditWriter,
		verifier: verifier,
		log:      log.With().Str("component", "pap").Logger(),
	}
}

// Mount registers the PAP routes on the given chi router (already scoped under
// /api/v1/admin by the caller). Definition changes (role/permission/policy)
// bump the tenant version; assignment/attribute changes bump the user version.
func (h *Handlers) Mount(r chi.Router) {
	r.Post("/roles", h.CreateRole)
	r.Post("/permissions", h.CreatePermission)
	r.Post("/roles/{roleID}/permissions", h.AssignPermissionToRole)
	r.Post("/users/{userID}/roles", h.AssignUserRole)
	r.Post("/policies", h.CreatePolicy)
	r.Put("/users/{userID}/attributes", h.UpsertUserAttribute)
}

// authorize is the single gate every handler runs first: it validates the bearer
// token and requires the tenant_admin role. It returns the validated claims on
// success; on failure it has already written the 401/403 envelope and returns
// ok=false so the handler returns immediately. A missing/invalid token is 401; a
// valid token lacking tenant_admin is 403 (threat T-02-PAPESCALATION).
func (h *Handlers) authorize(w http.ResponseWriter, r *http.Request) (*platformjwt.Claims, bool) {
	raw, ok := bearerToken(r)
	if !ok {
		handler.WriteUnauthorized(w, r, "missing or malformed bearer token")
		return nil, false
	}
	claims, err := h.verifier.Verify(raw)
	if err != nil {
		handler.WriteUnauthorized(w, r, "invalid bearer token")
		return nil, false
	}
	if !hasRole(claims.Roles, roleTenantAdmin) {
		handler.WriteForbidden(w, r, "tenant_admin role required")
		return nil, false
	}
	return claims, true
}

// CreateRole handles POST /roles. It creates a role (optional parent_role_id for
// a hierarchy edge) under the caller's tenant and bumps the tenant version.
func (h *Handlers) CreateRole(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.authorize(w, r)
	if !ok {
		return
	}
	var body createRoleRequest
	if !decode(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		handler.WriteBadRequest(w, r, "name is required")
		return
	}

	roleID := mustUUID()
	parent, parentOK, perr := optionalUUIDParam(body.ParentRoleID)
	if perr != nil {
		handler.WriteBadRequest(w, r, "parent_role_id must be a valid uuid")
		return
	}

	err := h.inTenantTx(r.Context(), claims.TenantID, func(q *gen.Queries) error {
		_, qErr := q.CreateRole(r.Context(), gen.CreateRoleParams{
			ID:           toPg(roleID),
			TenantID:     pgFromString(claims.TenantID),
			Name:         body.Name,
			ParentRoleID: parentParam(parent, parentOK),
		})
		return qErr
	})
	if !h.finishMutation(w, r, err, actionRoleCreate, claims.TenantID, claims.Subject, false, "") {
		return
	}
	writeCreated(w, idResponse{ID: roleID.String()})
}

// CreatePermission handles POST /permissions (D-08 resource_type:action name).
// It is a definition change, so it bumps the tenant version.
func (h *Handlers) CreatePermission(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.authorize(w, r)
	if !ok {
		return
	}
	var body createPermissionRequest
	if !decode(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		handler.WriteBadRequest(w, r, "name is required (resource_type:action)")
		return
	}

	permID := mustUUID()
	err := h.inTenantTx(r.Context(), claims.TenantID, func(q *gen.Queries) error {
		_, qErr := q.CreatePermission(r.Context(), gen.CreatePermissionParams{
			ID:       toPg(permID),
			TenantID: pgFromString(claims.TenantID),
			Name:     body.Name,
		})
		return qErr
	})
	if !h.finishMutation(w, r, err, actionPermCreate, claims.TenantID, claims.Subject, false, "") {
		return
	}
	writeCreated(w, idResponse{ID: permID.String()})
}

// AssignPermissionToRole handles POST /roles/{roleID}/permissions. Attaching a
// permission to a role changes a role DEFINITION, so it bumps the tenant version.
func (h *Handlers) AssignPermissionToRole(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.authorize(w, r)
	if !ok {
		return
	}
	roleID, ok := pathUUID(w, r, "roleID")
	if !ok {
		return
	}
	var body assignPermissionRequest
	if !decode(w, r, &body) {
		return
	}
	permID, perr := uuid.Parse(strings.TrimSpace(body.PermissionID))
	if perr != nil {
		handler.WriteBadRequest(w, r, "permission_id must be a valid uuid")
		return
	}

	err := h.inTenantTx(r.Context(), claims.TenantID, func(q *gen.Queries) error {
		return q.AssignPermissionToRole(r.Context(), gen.AssignPermissionToRoleParams{
			RoleID:       toPg(roleID),
			PermissionID: toPg(permID),
			TenantID:     pgFromString(claims.TenantID),
		})
	})
	if !h.finishMutation(w, r, err, actionRolePermAssign, claims.TenantID, claims.Subject, false, "") {
		return
	}
	writeNoContent(w)
}

// AssignUserRole handles POST /users/{userID}/roles. Assigning a role to a user
// is a per-user ASSIGNMENT change, so it bumps THAT user's version (D-16) — the
// invalidation that makes TestRuntimeChangeReflected pass within one cache cycle.
func (h *Handlers) AssignUserRole(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.authorize(w, r)
	if !ok {
		return
	}
	userID, ok := pathUUID(w, r, "userID")
	if !ok {
		return
	}
	var body assignRoleRequest
	if !decode(w, r, &body) {
		return
	}
	roleID, rerr := uuid.Parse(strings.TrimSpace(body.RoleID))
	if rerr != nil {
		handler.WriteBadRequest(w, r, "role_id must be a valid uuid")
		return
	}

	err := h.inTenantTx(r.Context(), claims.TenantID, func(q *gen.Queries) error {
		return q.AssignUserRole(r.Context(), gen.AssignUserRoleParams{
			UserID:   toPg(userID),
			RoleID:   toPg(roleID),
			TenantID: pgFromString(claims.TenantID),
		})
	})
	if !h.finishMutation(w, r, err, actionUserRoleAssign, claims.TenantID, claims.Subject, true, userID.String()) {
		return
	}
	writeNoContent(w)
}

// CreatePolicy handles POST /policies (an ABAC head + its AND'd conditions). It
// is a definition change, so it bumps the tenant version. The whole policy + its
// conditions are written in ONE tenant transaction so a partial policy can never
// be observed.
func (h *Handlers) CreatePolicy(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.authorize(w, r)
	if !ok {
		return
	}
	var body createPolicyRequest
	if !decode(w, r, &body) {
		return
	}
	if msg, valid := body.validate(); !valid {
		handler.WriteBadRequest(w, r, msg)
		return
	}

	policyID := mustUUID()
	err := h.inTenantTx(r.Context(), claims.TenantID, func(q *gen.Queries) error {
		if _, qErr := q.CreatePolicy(r.Context(), gen.CreatePolicyParams{
			ID:           toPg(policyID),
			TenantID:     pgFromString(claims.TenantID),
			ResourceType: body.ResourceType,
			Action:       body.Action,
			Effect:       body.Effect,
			Priority:     body.Priority,
		}); qErr != nil {
			return qErr
		}
		for _, cond := range body.Conditions {
			if qErr := q.CreatePolicyCondition(r.Context(), gen.CreatePolicyConditionParams{
				ID:           toPg(mustUUID()),
				PolicyID:     toPg(policyID),
				TenantID:     pgFromString(claims.TenantID),
				AttributeKey: cond.AttributeKey,
				Operator:     cond.Operator,
				Value:        cond.Value,
				ValueType:    cond.ValueType,
			}); qErr != nil {
				return qErr
			}
		}
		return nil
	})
	if !h.finishMutation(w, r, err, actionPolicyCreate, claims.TenantID, claims.Subject, false, "") {
		return
	}
	writeCreated(w, idResponse{ID: policyID.String()})
}

// UpsertUserAttribute handles PUT /users/{userID}/attributes. A subject-attribute
// change is per-user, so it bumps that user's version. Subject attributes are the
// server-resolved trust boundary (D-07); the PAP is how an admin sets them.
func (h *Handlers) UpsertUserAttribute(w http.ResponseWriter, r *http.Request) {
	claims, ok := h.authorize(w, r)
	if !ok {
		return
	}
	userID, ok := pathUUID(w, r, "userID")
	if !ok {
		return
	}
	var body upsertAttributeRequest
	if !decode(w, r, &body) {
		return
	}
	if msg, valid := body.validate(); !valid {
		handler.WriteBadRequest(w, r, msg)
		return
	}

	err := h.inTenantTx(r.Context(), claims.TenantID, func(q *gen.Queries) error {
		return q.UpsertUserAttribute(r.Context(), gen.UpsertUserAttributeParams{
			ID:        toPg(mustUUID()),
			UserID:    toPg(userID),
			TenantID:  pgFromString(claims.TenantID),
			Key:       body.Key,
			Value:     body.Value,
			ValueType: body.ValueType,
		})
	})
	if !h.finishMutation(w, r, err, actionUserAttrUpsert, claims.TenantID, claims.Subject, true, userID.String()) {
		return
	}
	writeNoContent(w)
}

// inTenantTx runs fn inside RunInTenantTx(tenantID) — every PAP write is
// RLS-scoped to the caller's tenant.
func (h *Handlers) inTenantTx(ctx context.Context, tenantID string, fn func(q *gen.Queries) error) error {
	return platformdb.RunInTenantTx(ctx, h.pool, tenantID, fn)
}

// finishMutation is the shared tail of every handler: on a DB error it writes a
// 500 and returns false; on success it bumps the correct version counter
// (tenant vs user) and writes the audit row, then returns true so the handler
// writes its 2xx body. A version-bump or audit failure is logged but does NOT
// fail the request — the durable PG write already succeeded, and a missed INCR
// only costs the short TTL backstop before consistency returns.
func (h *Handlers) finishMutation(
	w http.ResponseWriter, r *http.Request, dbErr error,
	action, tenantID, actorID string, perUser bool, userID string,
) bool {
	if dbErr != nil {
		h.log.Error().Err(dbErr).Str("action", action).Str("tenant_id", tenantID).Msg("pap: mutation failed")
		handler.WriteInternal(w, r)
		return false
	}

	ctx := r.Context()
	var bumpErr error
	if perUser {
		bumpErr = h.versions.BumpUserVersion(ctx, tenantID, userID)
	} else {
		bumpErr = h.versions.BumpTenantVersion(ctx, tenantID)
	}
	if bumpErr != nil {
		h.log.Error().Err(bumpErr).Str("action", action).Str("tenant_id", tenantID).Msg("pap: version bump failed (mutation persisted)")
	}

	h.writeAudit(ctx, action, tenantID, actorID)
	return true
}

// writeAudit records one append-only audit row for a PAP mutation (D-19). The
// Reason is a non-secret tag; no payload value is logged. A write failure is
// logged, never swallowed silently, but does not change the response.
func (h *Handlers) writeAudit(ctx context.Context, action, tenantID, actorID string) {
	actor := actorID
	event := audit.AuditEvent{
		TenantID:  tenantID,
		ActorID:   optional(actor),
		Action:    action,
		Verdict:   "ALLOW",
		Reason:    optional("pap_" + action),
		RequestID: logging.RequestIDFromContext(ctx),
	}
	if err := h.audit.Write(ctx, event); err != nil {
		h.log.Error().Err(err).Str("action", action).Str("tenant_id", tenantID).Msg("pap: audit write failed")
	}
}

// bearerToken extracts the raw token from an `Authorization: Bearer <token>`
// header. It returns ok=false when the header is absent or not a Bearer scheme.
func bearerToken(r *http.Request) (string, bool) {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	tok := strings.TrimSpace(h[len(prefix):])
	if tok == "" {
		return "", false
	}
	return tok, true
}

// hasRole reports whether roles contains want.
func hasRole(roles []string, want string) bool {
	for _, role := range roles {
		if role == want {
			return true
		}
	}
	return false
}

// decode reads and validates the JSON body into v, writing a 400 and returning
// false on a malformed/empty/oversized body or unknown fields.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			handler.WriteBadRequest(w, r, "request body is required")
			return false
		}
		handler.WriteBadRequest(w, r, "malformed request body")
		return false
	}
	return true
}

// pathUUID parses a chi URL param as a UUID, writing a 400 and returning false on
// a malformed value.
func pathUUID(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, name))
	if err != nil {
		handler.WriteBadRequest(w, r, name+" must be a valid uuid")
		return uuid.UUID{}, false
	}
	return id, true
}

// optionalUUIDParam parses an optional uuid string. An empty string is a valid
// "absent" (ok=false, no error); a non-empty malformed string is an error.
func optionalUUIDParam(s string) (uuid.UUID, bool, error) {
	if strings.TrimSpace(s) == "" {
		return uuid.UUID{}, false, nil
	}
	id, err := uuid.Parse(strings.TrimSpace(s))
	if err != nil {
		return uuid.UUID{}, false, err
	}
	return id, true, nil
}

// parentParam maps an optional parent role uuid to a pgtype.UUID (NULL when
// absent — a hierarchy root).
func parentParam(id uuid.UUID, present bool) pgtype.UUID {
	if !present {
		return pgtype.UUID{}
	}
	return toPg(id)
}

// mustUUID mints a UUIDv7 PK (app-side, matching the schema convention). It
// panics only on a catastrophic RNG failure, which the recovery middleware maps
// to 500 — there is no sensible partial result.
func mustUUID() uuid.UUID {
	id, err := uuid.NewV7()
	if err != nil {
		panic("pap: uuid v7: " + err.Error())
	}
	return id
}

// toPg wraps a uuid.UUID as a valid pgtype.UUID query parameter.
func toPg(id uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: id, Valid: true}
}

// pgFromString parses a uuid string (the claims.TenantID) into a pgtype.UUID. A
// malformed tenant id in a verified token is not expected; toPg of the zero uuid
// would fail RLS (zero rows), keeping it fail-closed.
func pgFromString(s string) pgtype.UUID {
	id, err := uuid.Parse(s)
	if err != nil {
		return pgtype.UUID{}
	}
	return toPg(id)
}

// optional maps an empty string to nil (SQL NULL) and a value to a pointer.
func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
