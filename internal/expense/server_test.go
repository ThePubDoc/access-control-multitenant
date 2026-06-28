package expense_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/authz"
	"github.com/thepubdoc/access-control-multitenant/internal/expense"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/apierr"
)

// recordingPEP is a stub PermissionChecker that records whether it was consulted.
// The no-claims fail-closed path must short-circuit BEFORE the PEP is called, so
// the test asserts called == false there.
type recordingPEP struct {
	called  bool
	allowed bool
}

func (p *recordingPEP) CheckPermission(_ context.Context, _ authz.Request) authz.Decision {
	p.called = true
	return authz.Decision{Allowed: p.allowed}
}

// TestServerFailsClosedWithoutServiceClaims proves the confused-deputy / no-auth
// guard (D-05/S2S-02, threat T-04-CONFUSEDDEPUTY-EXP): a handler invoked WITHOUT
// service claims on the context fails closed with the 401 unauthorized apierr,
// never reaches the PEP, and
// never touches the DB. It runs with nil pool + nil audit writer precisely to
// prove no data access happens on this path — a leak past the claims check would
// nil-panic. This is a pure unit test (no container), runs under -short.
func TestServerFailsClosedWithoutServiceClaims(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		call func(s *expense.Server, ctx context.Context) error
	}{
		{
			name: "CreateExpense",
			call: func(s *expense.Server, ctx context.Context) error {
				_, err := s.CreateExpense(ctx, expense.CreateExpenseInput{Department: "sales", Amount: 500})
				return err
			},
		},
		{
			name: "ListExpenses",
			call: func(s *expense.Server, ctx context.Context) error {
				_, err := s.ListExpenses(ctx, 0, 0)
				return err
			},
		},
		{
			name: "ApproveExpense",
			call: func(s *expense.Server, ctx context.Context) error {
				return s.ApproveExpense(ctx, "11111111-1111-1111-1111-111111111111")
			},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pep := &recordingPEP{allowed: true}
			// nil pool + nil audit writer: any DB/audit access past the claims check
			// would panic, proving the fail-closed path touches neither.
			srv := expense.NewServer(nil, pep, nil, zerolog.Nop())

			err := tt.call(srv, context.Background()) // no service claims on ctx

			var apiErr *apierr.Error
			require.ErrorAs(t, err, &apiErr,
				"a call without service claims must return a typed *apierr.Error")
			require.Equal(t, http.StatusUnauthorized, apiErr.Status,
				"a call without service claims must fail closed with 401 Unauthorized")
			require.Equal(t, "unauthorized", apiErr.Tag,
				"the fail-closed error must carry the unauthorized tag")
			require.False(t, pep.called,
				"the PEP must NOT be consulted before the claims check (fail-closed, no DB/PEP touch)")
		})
	}
}
