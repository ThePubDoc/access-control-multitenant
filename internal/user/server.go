package user

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/authz"
	"github.com/thepubdoc/access-control-multitenant/internal/gateway"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/apierr"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// resourceTypeUser is the PDP resource_type every user operation checks against
// (D-05).
const resourceTypeUser = "user"

// Action names passed to the PDP per operation (D-05). resource_type:action is the
// permission shape; here the resource_type is constant ("user") and these are the
// actions. They also form the audit Action ("user:<action>").
const (
	actionCreate     = "create"
	actionList       = "list"
	actionRead       = "read"
	actionDeactivate = "deactivate"
	actionAssignRole = "assign_role"
)

// verdictAllow / verdictDeny are the audit verdict literals (AUDIT-01).
const (
	verdictAllow = "ALLOW"
	verdictDeny  = "DENY"
)

// statusActive is the default lifecycle status a created user gets when the
// request omits one.
const statusActive = "active"

// defaultListLimit / maxListLimit clamp the ListUsers page size: a zero/negative
// request limit falls back to the default, and an oversized one is capped so a
// caller cannot ask for an unbounded page.
const (
	defaultListLimit = int32(50)
	maxListLimit     = int32(200)
)

// CreateUserInput carries the plain (non-proto) attributes of a new user. It
// deliberately carries NO tenant_id / actor / status-of-actor field: the acting
// tenant and subject come ONLY from the validated service claims
// (gateway.ServiceClaimsFromContext), never from the request body — the
// confused-deputy guard (D-01). Status is the new user's OWN lifecycle status
// (defaulting to active), not the caller's.
type CreateUserInput struct {
	Email  string `json:"email"`
	Status string `json:"status"`
}

// AssignRoleInput carries the role name to grant. The TARGET user id is a handler
// path param (/v1/users/{id}/roles), not a body field, mirroring the route
// contract; the acting subject is sourced from the claims, never the body.
type AssignRoleInput struct {
	RoleName string `json:"role_name"`
}

// UserView is the wire projection of a user returned to the caller. It carries no
// password hash (the underlying queries never select it) and renders CreatedAt as
// an RFC3339 string for a stable JSON shape.
type UserView struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
}

// PermissionChecker is the fail-closed PEP seam (DIP/ISP): the server depends on
// this one-method interface, not the concrete *authz.Client, so a test can
// substitute a stub PEP without a live PDP. *authz.Client satisfies it.
type PermissionChecker interface {
	CheckPermission(ctx context.Context, req authz.Request) authz.Decision
}

// Server implements the User Management domain logic (D-01/D-03). It is a thin
// adapter: identity comes ONLY from the validated service claims
// (gateway.ServiceClaimsFromContext), every operation consults the PEP fail-closed
// before any data access, all reads/writes run through RunInTenantTx with the
// claim tenant, and both verdicts are audited. AssignRole additionally runs the
// privilege-escalation guard (escalation.go) before the mutation. The HTTP wire
// layer lives in router.go; the
// security mechanics below are the load-bearing controls, and the returned error
// VALUES are apierr.
type Server struct {
	pool  *pgxpool.Pool
	pep   PermissionChecker
	audit *audit.Writer
	log   zerolog.Logger
}

// NewServer builds the User Management server over the app_user pool, the PEP
// (fail-closed PDP client), and the audit writer. The pool, pep, and audit writer
// are constructed by cmd/user's boot and injected here (IoC/DIP).
func NewServer(pool *pgxpool.Pool, pep PermissionChecker, auditWriter *audit.Writer, log zerolog.Logger) *Server {
	return &Server{
		pool:  pool,
		pep:   pep,
		audit: auditWriter,
		log:   log.With().Str("component", "user").Logger(),
	}
}

// CreateUser provisions a new user in the caller's tenant (D-05). The tenant and
// acting subject come from the service claims; the input carries only the new
// user's attributes (no tenant_id/actor field — confused-deputy guard, D-01).
func (s *Server) CreateUser(ctx context.Context, in CreateUserInput) (UserView, error) {
	claims, ok := gateway.ServiceClaimsFromContext(ctx)
	if !ok {
		return UserView{}, errNoServiceClaims()
	}

	// A new user has no id yet; the authz target is the resource type itself.
	if err := s.authorize(ctx, claims, actionCreate, ""); err != nil {
		return UserView{}, err
	}

	newID, err := uuid.NewV7()
	if err != nil {
		return UserView{}, apierr.Internal()
	}
	userStatus := in.Status
	if userStatus == "" {
		userStatus = statusActive
	}

	tenantPg, err := toPgUUID(claims.TenantID)
	if err != nil {
		return UserView{}, apierr.Invalid("invalid tenant")
	}

	var created gen.User
	txErr := platformdb.RunInTenantTx(ctx, s.pool, claims.TenantID, func(q *gen.Queries) error {
		row, qErr := q.CreateUser(ctx, gen.CreateUserParams{
			ID:           pgtype.UUID{Bytes: newID, Valid: true},
			TenantID:     tenantPg,
			Email:        in.Email,
			PasswordHash: "", // invite flow sets credentials later; no secret in this path
			Status:       userStatus,
		})
		if qErr != nil {
			return qErr
		}
		created = row
		return nil
	})
	if txErr != nil {
		return UserView{}, s.failMutation(ctx, claims, actionCreate, newID.String(), txErr)
	}

	s.auditAllow(ctx, claims, actionCreate, pgUUIDString(created.ID))
	return toUserView(created.ID, created.Email, created.Status, created.CreatedAt), nil
}

// ListUsers returns a page of users in the caller's tenant (D-05).
func (s *Server) ListUsers(ctx context.Context, limit, offset int32) ([]UserView, error) {
	claims, ok := gateway.ServiceClaimsFromContext(ctx)
	if !ok {
		return nil, errNoServiceClaims()
	}

	// A list is not scoped to a single resource id; the target is the type.
	if err := s.authorize(ctx, claims, actionList, ""); err != nil {
		return nil, err
	}

	tenantPg, err := toPgUUID(claims.TenantID)
	if err != nil {
		return nil, apierr.Invalid("invalid tenant")
	}

	limit, offset = clampPage(limit, offset)

	var rows []gen.ListUsersRow
	txErr := platformdb.RunInTenantTx(ctx, s.pool, claims.TenantID, func(q *gen.Queries) error {
		out, qErr := q.ListUsers(ctx, gen.ListUsersParams{TenantID: tenantPg, Limit: limit, Offset: offset})
		if qErr != nil {
			return qErr
		}
		rows = out
		return nil
	})
	if txErr != nil {
		return nil, s.failMutation(ctx, claims, actionList, "", txErr)
	}

	s.auditAllow(ctx, claims, actionList, "")
	users := make([]UserView, 0, len(rows))
	for _, r := range rows {
		users = append(users, toUserView(r.ID, r.Email, r.Status, r.CreatedAt))
	}
	return users, nil
}

// GetUser returns a single user by id in the caller's tenant (D-05). A foreign id
// resolves to zero rows under RLS -> NotFound (the IDOR backstop, D-09).
func (s *Server) GetUser(ctx context.Context, targetID string) (UserView, error) {
	claims, ok := gateway.ServiceClaimsFromContext(ctx)
	if !ok {
		return UserView{}, errNoServiceClaims()
	}

	if err := s.authorize(ctx, claims, actionRead, targetID); err != nil {
		return UserView{}, err
	}

	tenantPg, err := toPgUUID(claims.TenantID)
	if err != nil {
		return UserView{}, apierr.Invalid("invalid tenant")
	}
	targetPg, err := toPgUUID(targetID)
	if err != nil {
		return UserView{}, apierr.Invalid("invalid user id")
	}

	var row gen.GetUserByIDRow
	txErr := platformdb.RunInTenantTx(ctx, s.pool, claims.TenantID, func(q *gen.Queries) error {
		out, qErr := q.GetUserByID(ctx, gen.GetUserByIDParams{ID: targetPg, TenantID: tenantPg})
		if qErr != nil {
			return qErr
		}
		row = out
		return nil
	})
	if txErr != nil {
		return UserView{}, s.failMutation(ctx, claims, actionRead, targetID, txErr)
	}

	s.auditAllow(ctx, claims, actionRead, targetID)
	return toUserView(row.ID, row.Email, row.Status, row.CreatedAt), nil
}

// DeactivateUser suspends (soft-deletes) a user in the caller's tenant (D-05). A
// foreign or already-gone id affects zero rows -> NotFound.
func (s *Server) DeactivateUser(ctx context.Context, targetID string) error {
	claims, ok := gateway.ServiceClaimsFromContext(ctx)
	if !ok {
		return errNoServiceClaims()
	}

	if err := s.authorize(ctx, claims, actionDeactivate, targetID); err != nil {
		return err
	}

	tenantPg, err := toPgUUID(claims.TenantID)
	if err != nil {
		return apierr.Invalid("invalid tenant")
	}
	targetPg, err := toPgUUID(targetID)
	if err != nil {
		return apierr.Invalid("invalid user id")
	}

	var affected int64
	txErr := platformdb.RunInTenantTx(ctx, s.pool, claims.TenantID, func(q *gen.Queries) error {
		n, qErr := q.DeactivateUser(ctx, gen.DeactivateUserParams{ID: targetPg, TenantID: tenantPg})
		if qErr != nil {
			return qErr
		}
		affected = n
		return nil
	})
	if txErr != nil {
		return s.failMutation(ctx, claims, actionDeactivate, targetID, txErr)
	}
	if affected == 0 {
		// No live user matched (foreign id or already suspended): NotFound, audited
		// as a DENY with a non-secret reason.
		s.auditDeny(ctx, claims, actionDeactivate, targetID, "not_found")
		return apierr.NotFound("user not found")
	}

	s.auditAllow(ctx, claims, actionDeactivate, targetID)
	return nil
}

// AssignRole grants a role to a target user, gated by the privilege-escalation
// guard (D-06). Flow: PEP check (defense-in-depth) -> resolve the CALLER's
// effective role set under RunInTenantTx -> run the pure guard (self-mod reject +
// held-or-outranked) -> on allow, resolve the role and assign it; all inside one
// tenant transaction. Both the guard denial and the standard PEP denial are
// audited with a non-secret reason. The escalation guard and fail-closed PEP
// branches below are the load-bearing controls, and the error VALUES are apierr.
func (s *Server) AssignRole(ctx context.Context, targetID string, in AssignRoleInput) error {
	claims, ok := gateway.ServiceClaimsFromContext(ctx)
	if !ok {
		return errNoServiceClaims()
	}

	roleName := in.RoleName

	// Step 1: the standard fine-grained PEP check (D-06 step 3, defense-in-depth).
	if err := s.authorize(ctx, claims, actionAssignRole, targetID); err != nil {
		return err
	}

	tenantPg, err := toPgUUID(claims.TenantID)
	if err != nil {
		return apierr.Invalid("invalid tenant")
	}
	callerPg, err := toPgUUID(claims.Subject)
	if err != nil {
		return apierr.Invalid("invalid subject")
	}
	targetPg, err := toPgUUID(targetID)
	if err != nil {
		return apierr.Invalid("invalid user id")
	}

	// Step 2 + 3: resolve the caller's effective role set, run the guard, and (on
	// allow) resolve + assign the role — all in one tenant-scoped transaction so the
	// rank decision and the grant see a consistent role graph under RLS.
	var guard GuardDecision
	txErr := platformdb.RunInTenantTx(ctx, s.pool, claims.TenantID, func(q *gen.Queries) error {
		callerRoleRows, qErr := q.GetEffectiveRolesForUser(ctx, gen.GetEffectiveRolesForUserParams{
			UserID:   callerPg,
			TenantID: tenantPg,
		})
		if qErr != nil {
			return qErr
		}
		callerRoles := make([]string, 0, len(callerRoleRows))
		for _, r := range callerRoleRows {
			callerRoles = append(callerRoles, r.Name)
		}

		guard = CheckEscalation(claims.Subject, targetID, roleName, callerRoles)
		if !guard.Allowed {
			// Stop before resolving/assigning the role. The denial is audited and
			// mapped outside the tx (errGuardDenied carries the non-secret reason).
			return errGuardDenied{reason: guard.Reason}
		}

		role, roleErr := q.GetRoleByName(ctx, gen.GetRoleByNameParams{TenantID: tenantPg, Name: roleName})
		if roleErr != nil {
			return roleErr
		}
		return q.AssignUserRole(ctx, gen.AssignUserRoleParams{
			UserID:   targetPg,
			RoleID:   role.ID,
			TenantID: tenantPg,
		})
	})
	if txErr != nil {
		var denied errGuardDenied
		if errors.As(txErr, &denied) {
			s.auditDeny(ctx, claims, actionAssignRole, targetID, denied.reason)
			return apierr.Denied()
		}
		return s.failMutation(ctx, claims, actionAssignRole, targetID, txErr)
	}

	s.auditAllow(ctx, claims, actionAssignRole, targetID)
	return nil
}

// authorize runs the per-operation PEP check fail-closed (D-05): anything but an
// explicit ALLOW returns apierr.Denied() and writes an audit DENY row with the
// PDP's non-secret reason. On ALLOW it returns nil and the caller proceeds.
func (s *Server) authorize(ctx context.Context, claims *jwt.ServiceClaims, action, targetID string) error {
	dec := s.pep.CheckPermission(ctx, authz.Request{
		TenantID:     claims.TenantID,
		SubjectID:    claims.Subject,
		ResourceType: resourceTypeUser,
		ResourceID:   targetID,
		Action:       action,
	})
	if !dec.Allowed {
		s.auditDeny(ctx, claims, action, targetID, dec.Reason)
		return apierr.Denied()
	}
	return nil
}

// failMutation maps a data-access error to an apierr and audits the failure.
// pgx.ErrNoRows -> NotFound (the IDOR / missing-resource path, D-09); any other
// error -> Internal with a generic message (no DB detail leaked). The audit row
// records a DENY with a non-secret reason tag.
func (s *Server) failMutation(ctx context.Context, claims *jwt.ServiceClaims, action, targetID string, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		s.auditDeny(ctx, claims, action, targetID, "not_found")
		return apierr.NotFound("user not found")
	}
	s.log.Error().Err(err).
		Str("tenant_id", claims.TenantID).
		Str("action", action).
		Msg("user: data access failed")
	s.auditDeny(ctx, claims, action, targetID, "internal_error")
	return apierr.Internal()
}

// auditAllow / auditDeny write exactly one append-only audit row for the action
// (AUDIT-01). Action is "user:<action>"; Reason is a NON-secret tag only — never a
// token, password, or attribute value (AUDIT-02). A write failure is logged but
// never changes the response (dropping a row silently is the anti-pattern).
func (s *Server) auditAllow(ctx context.Context, claims *jwt.ServiceClaims, action, targetID string) {
	s.writeAudit(ctx, claims, action, targetID, verdictAllow, "")
}

func (s *Server) auditDeny(ctx context.Context, claims *jwt.ServiceClaims, action, targetID, reason string) {
	s.writeAudit(ctx, claims, action, targetID, verdictDeny, reason)
}

func (s *Server) writeAudit(ctx context.Context, claims *jwt.ServiceClaims, action, targetID, verdict, reason string) {
	event := audit.AuditEvent{
		TenantID:     claims.TenantID,
		ActorID:      optionalString(claims.Subject),
		Action:       resourceTypeUser + ":" + action,
		ResourceType: optionalString(resourceTypeUser),
		ResourceID:   optionalString(targetID),
		Verdict:      verdict,
		Reason:       optionalString(reason),
		RequestID:    logging.RequestIDFromContext(ctx),
	}
	if err := s.audit.Write(ctx, event); err != nil {
		s.log.Error().Err(err).
			Str("tenant_id", claims.TenantID).
			Str("action", event.Action).
			Msg("user: audit write failed")
	}
}

// errGuardDenied is the sentinel the AssignRole transaction returns when the
// escalation guard denies, so the grant is aborted (rolled back) and the caller
// maps it to apierr.Denied() + an audited non-secret reason outside the tx.
type errGuardDenied struct{ reason string }

func (e errGuardDenied) Error() string { return "escalation guard denied: " + e.reason }

// errNoServiceClaims is the fail-closed error when the service-auth middleware did
// not place claims on ctx (a misconfiguration). The handler MUST NOT fall back to
// any request header for identity (S2S-02/D-06) — it fails closed. It maps to a
// 401 unauthorized.
func errNoServiceClaims() error {
	return apierr.Unauthorized()
}

// clampPage normalizes the requested page: a non-positive limit falls back to the
// default and an oversized one is capped; a negative offset is floored at zero.
func clampPage(limit, offset int32) (int32, int32) {
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// toUserView maps the DB projection columns to the UserView. No password hash is
// ever in this projection (the queries omit it).
func toUserView(id pgtype.UUID, email, userStatus string, createdAt pgtype.Timestamptz) UserView {
	created := ""
	if createdAt.Valid {
		created = createdAt.Time.UTC().Format(time.RFC3339)
	}
	return UserView{
		ID:        pgUUIDString(id),
		Email:     email,
		Status:    userStatus,
		CreatedAt: created,
	}
}

// toPgUUID parses a UUID string into pgtype.UUID for a query parameter.
func toPgUUID(s string) (pgtype.UUID, error) {
	parsed, err := uuid.Parse(s)
	if err != nil {
		return pgtype.UUID{}, err
	}
	return pgtype.UUID{Bytes: parsed, Valid: true}, nil
}

// pgUUIDString renders a pgtype.UUID as its canonical string, or "" if unset.
func pgUUIDString(id pgtype.UUID) string {
	if !id.Valid {
		return ""
	}
	return uuid.UUID(id.Bytes).String()
}

// optionalString maps an empty string to nil (SQL NULL) and a value to a pointer
// (mirrors the audit-writer / pdp convention).
func optionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
