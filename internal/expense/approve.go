package expense

import (
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5/pgtype"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/apierr"
)

// errInvalidAmount is the sentinel for an expense row whose amount is NULL or not
// representable as a whole-unit integer. It makes the approve decision fail closed
// (the resource context cannot be built, so no decision is attempted) rather than
// silently dropping the amount constraint.
var errInvalidAmount = errors.New("expense: invalid amount")

// resourceContextDepartmentKey / resourceContextAmountKey are the ABAC context
// keys the seeded expense:approve policy compares against (D-04):
//
//	subject.department eq  @resource.department   (string)
//	resource.amount    lte @subject.approval_limit (number)
//
// The PDP resolves subject.* server-side (D-07); the resource.* keys are the two
// the approve handler must supply — sourced FROM THE PERSISTED ROW.
const (
	resourceContextDepartmentKey = "resource.department"
	resourceContextAmountKey     = "resource.amount"
)

// buildResourceContext constructs the PEP CheckPermission context for an approve
// decision from the LOADED expense ROW, and from nothing else (D-04, threat
// T-04-ATTRSPOOF). Its only input is the persisted row, so the department and
// amount the PDP evaluates can never be supplied — let alone understated — by the
// caller: the approve request carries no such field (Plan 01 contract), and this
// function structurally cannot read a request.
//
// It returns exactly two keys — resource.department and resource.amount — matching
// the seeded policy's @resource.* references. The amount is rendered as the
// whole-unit decimal string the policy's number comparison expects (see
// amountToString). A non-representable amount (e.g. a NULL numeric) is an error so
// the decision fails closed rather than silently dropping a constraint.
func buildResourceContext(row gen.Expense) (map[string]string, error) {
	amount, err := amountToString(row.Amount)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		resourceContextDepartmentKey: row.Department,
		resourceContextAmountKey:     amount,
	}, nil
}

// amountToString renders a whole-unit pgtype.Numeric as the canonical decimal
// string the seeded ABAC policy compares against (the approval_limit "1000" and
// the PDP's strconv.ParseFloat number comparison). expenses.amount is modelled in
// WHOLE units (A6/D-02), so the value is always integral: Int64Value yields the
// exact integer and strconv.FormatInt produces "500" / "5000" — never scientific
// notation ("5e3") or a trailing scale ("500.00"), either of which would break the
// numeric comparison. A non-integral or NULL value returns an error (fail-closed).
func amountToString(amount pgtype.Numeric) (string, error) {
	if !amount.Valid {
		return "", errInvalidAmount
	}
	v, err := amount.Int64Value()
	if err != nil {
		return "", err
	}
	if !v.Valid {
		return "", errInvalidAmount
	}
	return strconv.FormatInt(v.Int64, 10), nil
}

// mapApproveResult maps the ApproveExpense :execrows result to an outcome. The
// UPDATE carries a status='pending' guard, so:
//
//   - 1 row affected -> the pending row transitioned to approved -> success.
//   - 0 rows affected -> the row (already loaded under RLS by GetExpenseByID) is
//     no longer 'pending' (already approved/rejected) -> apierr.Conflict (409
//     conflict). This is distinct from the
//     not-found / IDOR path, which GetExpenseByID handles upstream as
//     apierr.NotFound (D-09); by the time we reach the update the row exists
//     in-tenant, so the only 0-row cause is a non-pending status.
//
// The row-count logic maps directly to the returned error VALUE.
func mapApproveResult(rowsAffected int64) error {
	if rowsAffected == 1 {
		return nil
	}
	return apierr.Conflict("expense is not pending")
}
