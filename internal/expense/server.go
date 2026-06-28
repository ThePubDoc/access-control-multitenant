// Package expense is the Phase 4 Expense Management domain service (D-01/D-02). It
// is a thin JSON-over-HTTP adapter over the chain built in Phases 1-3: identity
// comes ONLY from the validated service-JWT claims (gateway.ServiceClaimsFromContext),
// every operation consults the fail-closed PEP before any data access, all
// reads/writes run through RunInTenantTx with the claim tenant under RLS, and every
// action is audited with a non-secret reason + matched_policy.
//
// The headline is ApproveExpense (D-04, threat T-04-ATTRSPOOF): it loads the
// persisted expense row under RLS and feeds the row's department + amount into the
// PEP context — NEVER the request, which structurally carries no such field (the
// approve route has NO body) — so a caller can never understate the amount to slip
// under an approval limit. The seeded ABAC policy (subject.department eq
// @resource.department AND resource.amount lte @subject.approval_limit) then
// decides, deny-overrides.
//
// The wire layer is plain DTOs in this file with the chi router in router.go, and
// the returned error VALUES are apierr. The row-sourced approve context, the
// fail-closed PEP branch, the audit completeness, and the tenant-scoped
// transaction are the load-bearing security mechanics.
package expense

import (
	"context"
	"errors"
	"math/big"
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

// resourceTypeExpense is the PDP resource_type every expense operation checks
// against (D-05). With the action it forms the "resource_type:action" permission
// shape and the audit Action ("expense:<action>").
const resourceTypeExpense = "expense"

// Action names passed to the PDP per operation (D-05) and used to form the audit
// Action.
const (
	actionCreate  = "create"
	actionList    = "list"
	actionApprove = "approve"
)

// verdictAllow / verdictDeny are the audit verdict literals (AUDIT-01).
const (
	verdictAllow = "ALLOW"
	verdictDeny  = "DENY"
)

// defaultListLimit / maxListLimit clamp the ListExpenses page size: a non-positive
// request limit falls back to the default, and an oversized one is capped so a
// caller cannot request an unbounded page.
const (
	defaultListLimit = int32(50)
	maxListLimit     = int32(200)
)

// reasonNotFound / reasonInternal / reasonInvalidAmount are non-secret audit
// reason tags. They are tags only — never an attribute value (AUDIT-02).
const (
	reasonNotFound      = "not_found"
	reasonInternal      = "internal_error"
	reasonInvalidAmount = "invalid_amount"
)

// CreateExpenseInput carries the plain (non-proto) attributes of a new expense. It
// deliberately carries NO tenant_id / created_by / status: the acting tenant and
// creating subject come ONLY from the validated service claims, and the status is
// always 'pending' server-side — the confused-deputy guard (D-01).
type CreateExpenseInput struct {
	Department string `json:"department"`
	Amount     int64  `json:"amount"`
}

// ExpenseView is the wire projection of an expense returned to the caller. The
// amount is a whole-unit integer (A6/D-02) and CreatedAt is rendered as an RFC3339
// string for a stable JSON shape.
type ExpenseView struct {
	ID         string `json:"id"`
	Department string `json:"department"`
	Amount     int64  `json:"amount"`
	Status     string `json:"status"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  string `json:"created_at"`
}

// PermissionChecker is the fail-closed PEP seam (DIP/ISP): the server depends on
// this one-method interface, not the concrete *authz.Client, so a test can
// substitute a stub or a real in-process PDP-backed checker without standing up a
// PDP. *authz.Client satisfies it.
type PermissionChecker interface {
	CheckPermission(ctx context.Context, req authz.Request) authz.Decision
}

// Server implements the Expense Management domain logic (D-01/D-02). It is a thin
// adapter: identity comes ONLY from the validated service claims, every operation
// consults the PEP fail-closed before any data access, all reads/writes run
// through RunInTenantTx with the claim tenant, and both verdicts are audited.
type Server struct {
	pool  *pgxpool.Pool
	pep   PermissionChecker
	audit *audit.Writer
	log   zerolog.Logger
}

// NewServer builds the Expense Management server over the app_user pool, the PEP
// (fail-closed PDP client), and the audit writer. They are constructed by
// cmd/expense's boot and injected here (IoC/DIP).
func NewServer(pool *pgxpool.Pool, pep PermissionChecker, auditWriter *audit.Writer, log zerolog.Logger) *Server {
	return &Server{
		pool:  pool,
		pep:   pep,
		audit: auditWriter,
		log:   log.With().Str("component", "expense").Logger(),
	}
}

// CreateExpense records a new pending expense in the caller's tenant (D-05). The
// tenant and creating subject come from the service claims; the input carries only
// department + amount (no tenant_id/created_by/status — confused-deputy guard,
// D-01). The expense is always created 'pending' server-side.
func (s *Server) CreateExpense(ctx context.Context, in CreateExpenseInput) (ExpenseView, error) {
	claims, ok := gateway.ServiceClaimsFromContext(ctx)
	if !ok {
		return ExpenseView{}, errNoServiceClaims()
	}

	// A new expense has no id yet; the authz target is the resource type itself.
	if err := s.authorize(ctx, claims, actionCreate, "", nil); err != nil {
		return ExpenseView{}, err
	}

	if in.Amount < 0 {
		s.auditDeny(ctx, claims, actionCreate, "", reasonInvalidAmount)
		return ExpenseView{}, apierr.Invalid("amount must be non-negative")
	}

	newID, err := uuid.NewV7()
	if err != nil {
		return ExpenseView{}, apierr.Internal()
	}
	tenantPg, err := toPgUUID(claims.TenantID)
	if err != nil {
		return ExpenseView{}, apierr.Invalid("invalid tenant")
	}
	creatorPg, err := toPgUUID(claims.Subject)
	if err != nil {
		return ExpenseView{}, apierr.Invalid("invalid subject")
	}

	var created gen.Expense
	txErr := platformdb.RunInTenantTx(ctx, s.pool, claims.TenantID, func(q *gen.Queries) error {
		row, qErr := q.CreateExpense(ctx, gen.CreateExpenseParams{
			ID:         pgtype.UUID{Bytes: newID, Valid: true},
			TenantID:   tenantPg,
			Department: in.Department,
			Amount:     int64ToNumeric(in.Amount),
			CreatedBy:  creatorPg,
		})
		if qErr != nil {
			return qErr
		}
		created = row
		return nil
	})
	if txErr != nil {
		return ExpenseView{}, s.failData(ctx, claims, actionCreate, newID.String(), txErr)
	}

	s.auditAllow(ctx, claims, actionCreate, pgUUIDString(created.ID))
	view, projErr := toExpenseView(created)
	if projErr != nil {
		// The row persisted; only the projection failed (a malformed amount). Surface
		// Internal rather than leak detail; the create itself succeeded and is audited.
		s.log.Error().Err(projErr).Str("tenant_id", claims.TenantID).Msg("expense: project created row")
		return ExpenseView{}, apierr.Internal()
	}
	return view, nil
}

// ListExpenses returns a page of the caller's tenant's expenses, newest first
// (D-05). RLS + the explicit tenant predicate scope the read; a different tenant's
// expenses are never visible.
func (s *Server) ListExpenses(ctx context.Context, limit, offset int32) ([]ExpenseView, error) {
	claims, ok := gateway.ServiceClaimsFromContext(ctx)
	if !ok {
		return nil, errNoServiceClaims()
	}

	// A list is not scoped to a single resource id; the target is the type.
	if err := s.authorize(ctx, claims, actionList, "", nil); err != nil {
		return nil, err
	}

	tenantPg, err := toPgUUID(claims.TenantID)
	if err != nil {
		return nil, apierr.Invalid("invalid tenant")
	}
	limit, offset = clampPage(limit, offset)

	var rows []gen.Expense
	txErr := platformdb.RunInTenantTx(ctx, s.pool, claims.TenantID, func(q *gen.Queries) error {
		out, qErr := q.ListExpenses(ctx, gen.ListExpensesParams{TenantID: tenantPg, Limit: limit, Offset: offset})
		if qErr != nil {
			return qErr
		}
		rows = out
		return nil
	})
	if txErr != nil {
		return nil, s.failData(ctx, claims, actionList, "", txErr)
	}

	expenses := make([]ExpenseView, 0, len(rows))
	for _, r := range rows {
		view, projErr := toExpenseView(r)
		if projErr != nil {
			s.log.Error().Err(projErr).Str("tenant_id", claims.TenantID).Msg("expense: project list row")
			return nil, apierr.Internal()
		}
		expenses = append(expenses, view)
	}

	s.auditAllow(ctx, claims, actionList, "")
	return expenses, nil
}

// ApproveExpense is the phase headline (D-04). In ONE tenant-scoped transaction it:
//
//  1. loads the expense row by id under RLS (a foreign-tenant or missing id yields
//     zero rows -> NotFound, which is ALSO the cross-tenant IDOR backstop, D-09);
//  2. builds the PEP resource context from the LOADED ROW's department + amount —
//     never from the request, which carries only the id (T-04-ATTRSPOOF);
//  3. asks the PEP fail-closed; on anything but an explicit ALLOW it returns
//     apierr.Denied() (403) and audits a DENY with the PDP's non-secret reason +
//     matched_policy;
//  4. on ALLOW, runs the status='pending' -> 'approved' update in the SAME tx and
//     audits an ALLOW with matched_policy.
//
// The two audit rows (ALLOW with matched_policy id, DENY with reason) are the SC-3
// oracle. The reason/matched_policy are non-secret tags/ids — never the amount.
// The row-sourced approve context (step 2) and the fail-closed PEP branch (step 3)
// are the load-bearing security mechanics; failures surface as apierr VALUES.
func (s *Server) ApproveExpense(ctx context.Context, expenseID string) error {
	claims, ok := gateway.ServiceClaimsFromContext(ctx)
	if !ok {
		return errNoServiceClaims()
	}

	tenantPg, err := toPgUUID(claims.TenantID)
	if err != nil {
		return apierr.Invalid("invalid tenant")
	}
	expensePg, err := toPgUUID(expenseID)
	if err != nil {
		return apierr.Invalid("invalid expense id")
	}

	var (
		decision   authz.Decision
		invalidRow bool
		approveErr error
	)
	txErr := platformdb.RunInTenantTx(ctx, s.pool, claims.TenantID, func(q *gen.Queries) error {
		// 1. Load the persisted row under RLS. ErrNoRows is the not-found / IDOR path.
		row, loadErr := q.GetExpenseByID(ctx, gen.GetExpenseByIDParams{ID: expensePg, TenantID: tenantPg})
		if loadErr != nil {
			return loadErr
		}

		// 2. Build the PEP context from the ROW (D-04). A malformed amount fails closed.
		rowContext, ctxErr := buildResourceContext(row)
		if ctxErr != nil {
			invalidRow = true
			return ctxErr
		}

		// 3. Per-operation PEP check, fail-closed; resource attrs are the row-sourced context.
		decision = s.pep.CheckPermission(ctx, authz.Request{
			TenantID:     claims.TenantID,
			SubjectID:    claims.Subject,
			ResourceType: resourceTypeExpense,
			ResourceID:   expenseID,
			Action:       actionApprove,
			Context:      rowContext,
		})
		if !decision.Allowed {
			// Abort the tx (no mutation). The DENY is audited + mapped outside the tx.
			return errDenied
		}

		// 4. ALLOW: transition pending -> approved in the SAME tx.
		rows, updErr := q.ApproveExpense(ctx, gen.ApproveExpenseParams{ID: expensePg, TenantID: tenantPg})
		if updErr != nil {
			return updErr
		}
		if mapErr := mapApproveResult(rows); mapErr != nil {
			approveErr = mapErr
			return mapErr
		}
		return nil
	})

	if txErr != nil {
		switch {
		case errors.Is(txErr, errDenied):
			s.auditDeny(ctx, claims, actionApprove, expenseID, decision.Reason)
			return apierr.Denied()
		case approveErr != nil:
			// The decision ALLOWED but the row was no longer pending (Conflict).
			// Audit the (authorized) attempt with the precondition reason.
			s.auditDeny(ctx, claims, actionApprove, expenseID, "not_pending")
			return approveErr
		case invalidRow:
			s.auditDeny(ctx, claims, actionApprove, expenseID, reasonInvalidAmount)
			return apierr.Internal()
		default:
			return s.failData(ctx, claims, actionApprove, expenseID, txErr)
		}
	}

	// On ALLOW, surface the deciding policy id in the audit row (SC-3 oracle).
	s.auditDecision(ctx, claims, actionApprove, expenseID, verdictAllow, "", decision.MatchedPolicy)
	return nil
}

// authorize runs the per-operation PEP check fail-closed (D-05): anything but an
// explicit ALLOW returns apierr.Denied() and writes an audit DENY row with the
// PDP's non-secret reason + matched_policy. On ALLOW it returns nil and the caller
// proceeds. rowContext is the resource attribute map (row-sourced for approve; nil
// for create/list, which have no per-row attributes).
func (s *Server) authorize(ctx context.Context, claims *jwt.ServiceClaims, action, targetID string, rowContext map[string]string) error {
	dec := s.pep.CheckPermission(ctx, authz.Request{
		TenantID:     claims.TenantID,
		SubjectID:    claims.Subject,
		ResourceType: resourceTypeExpense,
		ResourceID:   targetID,
		Action:       action,
		Context:      rowContext,
	})
	if !dec.Allowed {
		s.auditDecision(ctx, claims, action, targetID, verdictDeny, dec.Reason, dec.MatchedPolicy)
		return apierr.Denied()
	}
	return nil
}

// failData maps a data-access error to an apierr and audits the failure.
// pgx.ErrNoRows -> NotFound (the IDOR / missing-resource path, D-09); any other
// error -> Internal with a generic message (no DB detail leaked). The audit row
// records a DENY with a non-secret reason tag.
func (s *Server) failData(ctx context.Context, claims *jwt.ServiceClaims, action, targetID string, err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		s.auditDeny(ctx, claims, action, targetID, reasonNotFound)
		return apierr.NotFound("expense not found")
	}
	s.log.Error().Err(err).
		Str("tenant_id", claims.TenantID).
		Str("action", action).
		Msg("expense: data access failed")
	s.auditDeny(ctx, claims, action, targetID, reasonInternal)
	return apierr.Internal()
}

// auditAllow / auditDeny write exactly one append-only audit row for the action
// (AUDIT-01). Action is "expense:<action>"; Reason/MatchedPolicy are NON-secret
// tags/ids only — never an amount, department value, or token (AUDIT-02). A write
// failure is logged but never changes the response.
func (s *Server) auditAllow(ctx context.Context, claims *jwt.ServiceClaims, action, targetID string) {
	s.auditDecision(ctx, claims, action, targetID, verdictAllow, "", "")
}

func (s *Server) auditDeny(ctx context.Context, claims *jwt.ServiceClaims, action, targetID, reason string) {
	s.auditDecision(ctx, claims, action, targetID, verdictDeny, reason, "")
}

// auditDecision writes one audit row carrying the verdict, a non-secret reason
// tag, and the matched_policy id (the SC-3 oracle for approve). reason and
// matchedPolicy are combined into the audit Reason column as a non-secret tag; the
// amount/department value is NEVER recorded (AUDIT-02 / T-04-AUDITLEAK).
func (s *Server) auditDecision(ctx context.Context, claims *jwt.ServiceClaims, action, targetID, verdict, reason, matchedPolicy string) {
	event := audit.AuditEvent{
		TenantID:     claims.TenantID,
		ActorID:      optionalString(claims.Subject),
		Action:       resourceTypeExpense + ":" + action,
		ResourceType: optionalString(resourceTypeExpense),
		ResourceID:   optionalString(targetID),
		Verdict:      verdict,
		Reason:       optionalString(auditReason(reason, matchedPolicy)),
		RequestID:    logging.RequestIDFromContext(ctx),
	}
	if err := s.audit.Write(ctx, event); err != nil {
		s.log.Error().Err(err).
			Str("tenant_id", claims.TenantID).
			Str("action", event.Action).
			Msg("expense: audit write failed")
	}
}

// auditReason composes the non-secret audit reason from the PDP reason tag and the
// matched policy id (D-15: the audit row carries matched_policy). Both are
// non-secret; the format keeps them in one column without leaking any attribute
// value. Either may be empty (a bare ALLOW carries neither).
func auditReason(reason, matchedPolicy string) string {
	switch {
	case reason != "" && matchedPolicy != "":
		return reason + ";matched_policy=" + matchedPolicy
	case matchedPolicy != "":
		return "matched_policy=" + matchedPolicy
	default:
		return reason
	}
}

// errDenied is the sentinel the approve transaction returns when the PEP denies,
// so the status update is aborted (rolled back) and the caller maps it to
// apierr.Denied() + an audited DENY outside the tx.
var errDenied = errors.New("expense: pep denied")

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

// toExpenseView maps a persisted expense row to the wire projection. The amount is
// a whole-unit numeric -> int64 (matching the view's int64 amount field). A
// non-representable amount is an error (the row is malformed).
func toExpenseView(row gen.Expense) (ExpenseView, error) {
	amount, err := row.Amount.Int64Value()
	if err != nil {
		return ExpenseView{}, err
	}
	created := ""
	if row.CreatedAt.Valid {
		created = row.CreatedAt.Time.UTC().Format(time.RFC3339)
	}
	return ExpenseView{
		ID:         pgUUIDString(row.ID),
		Department: row.Department,
		Amount:     amount.Int64,
		Status:     row.Status,
		CreatedBy:  pgUUIDString(row.CreatedBy),
		CreatedAt:  created,
	}, nil
}

// int64ToNumeric builds a whole-unit pgtype.Numeric from an int64 amount for the
// CreateExpense insert (expenses.amount is numeric in whole units, A6/D-02).
func int64ToNumeric(v int64) pgtype.Numeric {
	return pgtype.Numeric{Int: big.NewInt(v), Exp: 0, Valid: true}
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
// (mirrors the audit-writer / user-server convention).
func optionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
