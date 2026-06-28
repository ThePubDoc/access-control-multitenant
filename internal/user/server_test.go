package user_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/authz"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/apierr"
	"github.com/thepubdoc/access-control-multitenant/internal/user"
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
// guard (D-05/S2S-02): a handler invoked WITHOUT service claims on the context
// fails closed with the 401 unauthorized apierr, never reaches the PEP, and never
// touches the DB. It
// runs with nil pool + nil audit writer precisely to prove no data access happens
// on this path — a leak past the claims check would nil-panic. This is a pure unit
// test (no container), so it runs under -short.
func TestServerFailsClosedWithoutServiceClaims(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		call func(s *user.Server, ctx context.Context) error
	}{
		{
			name: "CreateUser",
			call: func(s *user.Server, ctx context.Context) error {
				_, err := s.CreateUser(ctx, user.CreateUserInput{Email: "a@b.test"})
				return err
			},
		},
		{
			name: "ListUsers",
			call: func(s *user.Server, ctx context.Context) error {
				_, err := s.ListUsers(ctx, 0, 0)
				return err
			},
		},
		{
			name: "GetUser",
			call: func(s *user.Server, ctx context.Context) error {
				_, err := s.GetUser(ctx, "11111111-1111-1111-1111-111111111111")
				return err
			},
		},
		{
			name: "DeactivateUser",
			call: func(s *user.Server, ctx context.Context) error {
				return s.DeactivateUser(ctx, "11111111-1111-1111-1111-111111111111")
			},
		},
		{
			name: "AssignRole",
			call: func(s *user.Server, ctx context.Context) error {
				return s.AssignRole(ctx, "11111111-1111-1111-1111-111111111111", user.AssignRoleInput{
					RoleName: "member",
				})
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
			srv := user.NewServer(nil, pep, nil, zerolog.Nop())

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
