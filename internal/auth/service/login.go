package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/crypto"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
)

// Brute-force posture (D-06). After lockoutThreshold consecutive failed
// attempts for the same (tenant, email), further attempts are rejected for
// lockoutWindow. The counter itself expires after counterWindow so a slow
// trickle of failures does not accumulate forever.
const (
	lockoutThreshold = 5
	lockoutWindow    = 15 * time.Minute
	counterWindow    = 15 * time.Minute
)

// Audit actions + verdicts emitted by the login flow.
const (
	actionLogin       = "login"
	actionLoginFailed = "login_failed"
	verdictAllow      = "ALLOW"
	verdictDeny       = "DENY"

	// reasonInvalidCredentials is the GENERIC audit/error reason. It is identical
	// for unknown-tenant, unknown-email, and wrong-password so the audit trail —
	// like the API response — never reveals which factor failed (no enumeration,
	// D-19). The submitted password is NEVER recorded.
	reasonInvalidCredentials = "invalid_credentials" //nolint:gosec // audit reason string, not a credential
	reasonLockedOut          = "locked_out"
	reasonTenantSuspended    = "tenant_suspended"
	reasonUserNotActive      = "user_not_active"
)

// ErrInvalidCredentials is the single generic authentication failure returned
// for ANY login rejection that the caller is allowed to observe — unknown
// tenant, unknown email, wrong password, suspended tenant/user, or lockout. The
// handler maps it to a generic 401 with an identical message in every case so
// no tenant/email enumeration is possible (D-19). Distinct internal reasons are
// recorded in the audit log, not surfaced to the client.
var ErrInvalidCredentials = errors.New("invalid credentials")

// LoginService authenticates tenant-scoped credentials and issues tokens. It
// composes the platform primitives: the app_user pool (RLS-scoped user load),
// argon2id verification, the EdDSA signer, the synchronous audit writer, and the
// Redis brute-force counter.
type LoginService struct {
	pool   *pgxpool.Pool
	rdb    *goredis.Client
	audit  *audit.Writer
	signer accessSigner
}

// accessSigner is the minimal signing surface LoginService needs (ISP): just
// access-token issuance. *jwt.Signer satisfies it. Keeping the dependency this
// narrow keeps the service testable and decoupled from the concrete signer.
type accessSigner interface {
	SignAccess(sub, tenantID string, roles []string) (token string, jti string, err error)
}

// NewLoginService wires a LoginService from the runtime dependencies.
func NewLoginService(pool *pgxpool.Pool, rdb *goredis.Client, auditWriter *audit.Writer, signer accessSigner) *LoginService {
	return &LoginService{pool: pool, rdb: rdb, audit: auditWriter, signer: signer}
}

// Tokens is the successful-login result. AccessToken is a 15-minute EdDSA JWT.
// RefreshToken is a placeholder opaque value in Phase 1 — see the note on
// issueRefreshPlaceholder. Plan 05 replaces it with a persisted, rotated
// opaque secret (D-08/D-09).
type Tokens struct {
	AccessToken  string //nolint:gosec // issued token value, not a hardcoded secret
	RefreshToken string //nolint:gosec // issued token value, not a hardcoded secret
}

// Login authenticates (tenantSlug, email, password) and returns tokens on
// success. Every outcome is recorded synchronously in the audit log. On any
// failure it returns ErrInvalidCredentials (generic, no enumeration) and the
// caller maps it to a 401 with an identical message.
//
// Flow:
//  1. resolve the tenant by slug (routing record; precedes tenant context);
//  2. reject early if the (tenant,email) is currently locked out (D-06);
//  3. load the user via the RLS-scoped GetUserByTenantAndEmail (RunInTenantTx);
//  4. deny (and count) if the user is missing, not active, or the tenant is
//     suspended (D-25);
//  5. argon2id-verify the password; on mismatch count + maybe lock + deny;
//  6. on success reset the counter, gather role NAMES from real user_roles
//     rows, sign the access token, issue a refresh placeholder, audit ALLOW.
//
// The password is never written to a log line or an audit row.
func (s *LoginService) Login(ctx context.Context, tenantSlug, email, password, ip, requestID string) (Tokens, error) {
	tenant, err := s.resolveTenant(ctx, tenantSlug)
	if err != nil {
		// Unknown/soft-deleted tenant: no tenant id to scope an audit row to a
		// real tenant, and we must not reveal that the tenant is unknown. Return
		// the generic error without leaking which factor failed.
		if errors.Is(err, errTenantNotFound) {
			return Tokens{}, ErrInvalidCredentials
		}
		return Tokens{}, err
	}
	tenantID := tenant.id

	// (2) Lockout check first (D-06): a locked (tenant,email) is rejected before
	// any password work, and the rejection is audited and counted is skipped.
	locked, err := s.isLockedOut(ctx, tenantID, email)
	if err != nil {
		return Tokens{}, err
	}
	if locked {
		s.auditFailure(ctx, tenantID, nil, ip, requestID, reasonLockedOut)
		return Tokens{}, ErrInvalidCredentials
	}

	// (3) RLS-scoped user load. A cross-tenant user is structurally invisible
	// here (PITFALLS 13): the query runs inside this tenant's set_config context.
	var user gen.User
	loadErr := platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		u, qErr := q.GetUserByTenantAndEmail(ctx, gen.GetUserByTenantAndEmailParams{
			TenantID: tenant.idPg,
			Email:    email,
		})
		if qErr != nil {
			return qErr
		}
		user = u
		return nil
	})

	// (4a) Suspended tenant: deny even with correct credentials (D-25).
	if tenant.status != statusActive {
		s.recordFailure(ctx, tenantID, email, nil, ip, requestID, reasonTenantSuspended)
		return Tokens{}, ErrInvalidCredentials
	}

	// (4b) Unknown email (or any load error treated as a miss): generic deny.
	if loadErr != nil {
		if !errors.Is(loadErr, pgx.ErrNoRows) {
			return Tokens{}, fmt.Errorf("service: load user: %w", loadErr)
		}
		s.recordFailure(ctx, tenantID, email, nil, ip, requestID, reasonInvalidCredentials)
		return Tokens{}, ErrInvalidCredentials
	}

	userID := pgUUIDString(user.ID)

	// (4c) Inactive (suspended/invited) user: deny (D-25). The actor IS known.
	if user.Status != statusActive {
		s.recordFailure(ctx, tenantID, email, &userID, ip, requestID, reasonUserNotActive)
		return Tokens{}, ErrInvalidCredentials
	}

	// (5) argon2id constant-time password verification.
	ok, err := crypto.Verify(user.PasswordHash, password)
	if err != nil {
		return Tokens{}, fmt.Errorf("service: verify password: %w", err)
	}
	if !ok {
		s.recordFailure(ctx, tenantID, email, &userID, ip, requestID, reasonInvalidCredentials)
		return Tokens{}, ErrInvalidCredentials
	}

	// (6) Success. Reset the brute-force counter, then issue tokens.
	if resetErr := s.resetCounter(ctx, tenantID, email); resetErr != nil {
		return Tokens{}, resetErr
	}

	roles, err := s.userRoles(ctx, tenantID, user.ID, tenant.idPg)
	if err != nil {
		return Tokens{}, err
	}

	access, _, err := s.signer.SignAccess(userID, tenantID, roles)
	if err != nil {
		return Tokens{}, fmt.Errorf("service: sign access token: %w", err)
	}

	// Issue a REAL, persisted, hashed refresh token (D-08/D-09): mint the rotation
	// family root and store SHA-256(secret) inside the tenant RLS context. The
	// opaque wire token (the only place the raw secret lives) is returned to the
	// client. This is what makes login -> refresh -> revoke work end-to-end; it
	// replaces the Phase 1 non-persisted placeholder.
	var refresh string
	issueErr := platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		tok, rErr := issueRefresh(ctx, q, tenant.idPg, user.ID, time.Now())
		if rErr != nil {
			return rErr
		}
		refresh = tok
		return nil
	})
	if issueErr != nil {
		return Tokens{}, fmt.Errorf("service: issue refresh token: %w", issueErr)
	}

	s.auditSuccess(ctx, tenantID, userID, ip, requestID)

	return Tokens{AccessToken: access, RefreshToken: refresh}, nil
}

// userRoles returns the role NAMES assigned to the user within the tenant. These
// are the access-token roles[] claim — real rows, never hardcoded, names only
// (AUTH-05). Runs inside the tenant RLS context so a cross-tenant role can never
// surface. A user with no roles yields an empty (non-nil) slice.
func (s *LoginService) userRoles(ctx context.Context, tenantID string, userPg, tenantPg pgtype.UUID) ([]string, error) {
	var names []string
	err := platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		got, qErr := q.GetUserRoleNames(ctx, gen.GetUserRoleNamesParams{
			UserID:   userPg,
			TenantID: tenantPg,
		})
		if qErr != nil {
			return qErr
		}
		names = got
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("service: load user roles: %w", err)
	}
	if names == nil {
		names = []string{}
	}
	return names, nil
}
