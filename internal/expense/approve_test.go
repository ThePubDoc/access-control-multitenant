package expense

import (
	"math/big"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/require"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/apierr"
)

// numeric builds a whole-unit pgtype.Numeric the way the expenses.amount column
// produces one (numeric in whole units, A6/D-02), for the table tests.
func numeric(whole int64) pgtype.Numeric {
	return pgtype.Numeric{Int: big.NewInt(whole), Exp: 0, Valid: true}
}

// TestBuildResourceContext is the D-04 anti-spoof proof at the unit level: the
// PEP resource context is sourced ONLY from the loaded persisted row. There is
// structurally no request input to buildResourceContext — it takes a gen.Expense
// row and returns exactly {"resource.department": <row.dept>, "resource.amount":
// <row.amount as a whole-unit string>}. A caller cannot understate the amount
// because the amount the PDP sees comes from the row, never from the request.
func TestBuildResourceContext(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		row     gen.Expense
		want    map[string]string
		wantErr bool
	}{
		{
			name: "within-limit sales row",
			row:  gen.Expense{Department: "sales", Amount: numeric(500)},
			want: map[string]string{
				"resource.department": "sales",
				"resource.amount":     "500",
			},
		},
		{
			name: "over-limit sales row carries the ROW amount (5000), not a spoofed lower value",
			row:  gen.Expense{Department: "sales", Amount: numeric(5000)},
			want: map[string]string{
				"resource.department": "sales",
				"resource.amount":     "5000",
			},
		},
		{
			name: "engineering department row",
			row:  gen.Expense{Department: "eng", Amount: numeric(100)},
			want: map[string]string{
				"resource.department": "eng",
				"resource.amount":     "100",
			},
		},
		{
			name: "zero amount",
			row:  gen.Expense{Department: "sales", Amount: numeric(0)},
			want: map[string]string{
				"resource.department": "sales",
				"resource.amount":     "0",
			},
		},
		{
			name:    "invalid (NULL) amount fails closed",
			row:     gen.Expense{Department: "sales", Amount: pgtype.Numeric{Valid: false}},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := buildResourceContext(tt.row)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)

			// The context keys are EXACTLY the two row-sourced resource attributes:
			// no subject.* key (those are server-resolved by the PDP, D-07) and no
			// stray request-derived key can appear, because the only input is the row.
			require.Len(t, got, 2)
			_, hasDept := got["resource.department"]
			_, hasAmount := got["resource.amount"]
			require.True(t, hasDept && hasAmount)
		})
	}
}

// TestAmountToString proves the whole-unit numeric is mapped to the exact decimal
// string scale the seeded policy compares against (the approval_limit "1000" and
// the PDP's strconv.ParseFloat number comparison). 500 -> "500", never "5e2" or
// "500.00", so resource.amount lte @subject.approval_limit evaluates correctly.
func TestAmountToString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		amount  pgtype.Numeric
		want    string
		wantErr bool
	}{
		{name: "five hundred", amount: numeric(500), want: "500"},
		{name: "one thousand (the limit)", amount: numeric(1000), want: "1000"},
		{name: "five thousand (over limit)", amount: numeric(5000), want: "5000"},
		{name: "zero", amount: numeric(0), want: "0"},
		{name: "large whole value", amount: numeric(1234567), want: "1234567"},
		{name: "null is an error (fail closed)", amount: pgtype.Numeric{Valid: false}, wantErr: true},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := amountToString(tt.amount)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestMapApproveResult turns the ApproveExpense :execrows result into an outcome:
// 1 row updated -> success (nil error); 0 rows -> a Conflict (already-terminal,
// no longer pending). The status update runs under the status='pending' guard, so
// 0 rows means the row was no longer pending — not a re-approve. The returned
// error VALUE is an *apierr.Error with Status 409 (Conflict).
func TestMapApproveResult(t *testing.T) {
	t.Parallel()

	t.Run("one row affected => approved", func(t *testing.T) {
		t.Parallel()
		err := mapApproveResult(1)
		require.NoError(t, err)
	})

	t.Run("zero rows affected => Conflict (no longer pending)", func(t *testing.T) {
		t.Parallel()
		err := mapApproveResult(0)
		require.Error(t, err)

		var apiErr *apierr.Error
		require.ErrorAs(t, err, &apiErr,
			"a loaded-but-not-updated row must map to a typed *apierr.Error")
		require.Equal(t, http.StatusConflict, apiErr.Status,
			"a loaded-but-not-updated row is no longer pending; 409 Conflict, not a re-approve")
		require.Equal(t, "conflict", apiErr.Tag,
			"the not-pending error must carry the conflict tag")
	})
}
