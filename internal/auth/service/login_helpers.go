package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	goredis "github.com/redis/go-redis/v9"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	platformredis "github.com/thepubdoc/access-control-multitenant/internal/platform/redis"
)

// errTenantNotFound is the internal sentinel for an unknown or soft-deleted
// tenant slug. Login maps it to the generic ErrInvalidCredentials so the unknown
// tenant is indistinguishable from a wrong password (no enumeration, D-19).
var errTenantNotFound = errors.New("service: tenant not found")

// resolvedTenant is the routing record resolved from a slug, carrying both the
// string id (for RunInTenantTx) and the pgtype.UUID (for query params).
type resolvedTenant struct {
	id     string
	idPg   pgtype.UUID
	status string
}

// resolveTenant looks up the tenant routing record by slug. This runs WITHOUT a
// tenant RLS context (the slug -> id mapping precedes tenant context); the
// tenant_slug_lookup policy (migration 00003) permits the SELECT against the
// app_user pool. Returns errTenantNotFound for an unknown/soft-deleted slug.
func (s *LoginService) resolveTenant(ctx context.Context, slug string) (resolvedTenant, error) {
	q := gen.New(s.pool)
	row, err := q.GetTenantBySlug(ctx, slug)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return resolvedTenant{}, errTenantNotFound
		}
		return resolvedTenant{}, fmt.Errorf("service: resolve tenant: %w", err)
	}
	return resolvedTenant{
		id:     pgUUIDString(row.ID),
		idPg:   row.ID,
		status: row.Status,
	}, nil
}

// isLockedOut reports whether the (tenant,email) pair is currently locked out
// (D-06). The key is built only via the enforced builder (PITFALLS 7).
func (s *LoginService) isLockedOut(ctx context.Context, tenantID, email string) (bool, error) {
	key := platformredis.LockoutKey(tenantID, email)
	n, err := s.rdb.Exists(ctx, key).Result()
	if err != nil {
		return false, fmt.Errorf("service: lockout check: %w", err)
	}
	return n > 0, nil
}

// recordFailure increments the brute-force counter for (tenant,email), sets the
// lockout flag once the threshold is reached (D-06), and writes a login_failed
// audit row. The submitted password is NEVER part of the counter, the lockout
// key, or the audit row. actorID is the known user id when the account exists,
// nil for an unknown account.
func (s *LoginService) recordFailure(ctx context.Context, tenantID, email string, actorID *string, ip, requestID, reason string) {
	if err := s.bumpCounter(ctx, tenantID, email); err != nil {
		// A counter failure must not turn a clean auth-deny into a 500; the deny
		// still stands. Audit still runs below.
		_ = err
	}
	s.auditFailure(ctx, tenantID, actorID, ip, requestID, reason)
}

// bumpCounter increments the failed-attempt counter (creating it with a TTL on
// first use) and arms the lockout when the threshold is crossed.
func (s *LoginService) bumpCounter(ctx context.Context, tenantID, email string) error {
	counterKey := platformredis.BruteForceKey(tenantID, email)
	count, err := s.rdb.Incr(ctx, counterKey).Result()
	if err != nil {
		return fmt.Errorf("service: increment counter: %w", err)
	}
	if count == 1 {
		// First failure in this window: set the counter's TTL.
		if err := s.rdb.Expire(ctx, counterKey, counterWindow).Err(); err != nil {
			return fmt.Errorf("service: set counter ttl: %w", err)
		}
	}
	if count >= lockoutThreshold {
		lockKey := platformredis.LockoutKey(tenantID, email)
		if err := s.rdb.Set(ctx, lockKey, "1", lockoutWindow).Err(); err != nil {
			return fmt.Errorf("service: arm lockout: %w", err)
		}
	}
	return nil
}

// resetCounter clears the brute-force counter and lockout flag after a
// successful login (D-06). Keys are built only via the enforced builders.
func (s *LoginService) resetCounter(ctx context.Context, tenantID, email string) error {
	keys := []string{
		platformredis.BruteForceKey(tenantID, email),
		platformredis.LockoutKey(tenantID, email),
	}
	if err := s.rdb.Del(ctx, keys...).Err(); err != nil && !errors.Is(err, goredis.Nil) {
		return fmt.Errorf("service: reset counter: %w", err)
	}
	return nil
}

// auditSuccess records a login ALLOW row synchronously (AUDIT-01).
func (s *LoginService) auditSuccess(ctx context.Context, tenantID, actorID, ip, requestID string) {
	reason := actionLogin
	_ = s.writeAudit(ctx, audit.AuditEvent{
		TenantID:  tenantID,
		ActorID:   &actorID,
		Action:    actionLogin,
		Verdict:   verdictAllow,
		Reason:    &reason,
		RequestID: requestID,
		IP:        optionalIP(ip),
	})
}

// auditFailure records a login_failed DENY row synchronously (AUDIT-01). The
// reason is a generic, non-secret string — never the submitted password.
func (s *LoginService) auditFailure(ctx context.Context, tenantID string, actorID *string, ip, requestID, reason string) {
	r := reason
	_ = s.writeAudit(ctx, audit.AuditEvent{
		TenantID:  tenantID,
		ActorID:   actorID,
		Action:    actionLoginFailed,
		Verdict:   verdictDeny,
		Reason:    &r,
		RequestID: requestID,
		IP:        optionalIP(ip),
	})
}

// writeAudit delegates to the synchronous audit Writer. The error is swallowed
// at the call sites (a best-effort audit must not convert an auth decision into
// a 500), but writeAudit returns it so future callers can choose to surface it.
func (s *LoginService) writeAudit(ctx context.Context, e audit.AuditEvent) error {
	if s.audit == nil {
		return nil
	}
	return s.audit.Write(ctx, e)
}

// optionalIP maps an empty IP string to nil (SQL NULL) and a value to a pointer.
func optionalIP(ip string) *string {
	if ip == "" {
		return nil
	}
	return &ip
}
