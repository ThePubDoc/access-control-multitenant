package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	platformredis "github.com/thepubdoc/access-control-multitenant/internal/platform/redis"
)

// RevokeService explicitly revokes a refresh token (D-09, AUTH-03). It writes to
// BOTH layers so revocation is durable AND fast:
//   - Postgres refresh_tokens.revoked_at (durable source of truth — survives a
//     Redis flush);
//   - the Redis jti blocklist with TTL = the token's remaining life (fast reject
//     on the very next refresh).
//
// A subsequent Refresh presenting that jti is rejected by the blocklist check
// first, and by revoked_at inside the tenant tx as the backstop.
type RevokeService struct {
	pool      *pgxpool.Pool
	blocklist platformredis.Blocklister
	audit     *audit.Writer
}

// NewRevokeService wires a RevokeService from the runtime dependencies.
func NewRevokeService(pool *pgxpool.Pool, blocklist platformredis.Blocklister, auditWriter *audit.Writer) *RevokeService {
	return &RevokeService{pool: pool, blocklist: blocklist, audit: auditWriter}
}

// Revoke revokes the refresh token presented by the client. The presented token
// is the opaque <tenant_id>.<jti>.<secret> wire string; Revoke parses it to learn
// the routing tenant id and the jti (it does NOT need the secret to revoke — a
// client revoking its OWN token already holds it, and presence of revoked_at +
// the blocklist is enough to deny future refreshes). It then, inside one
// RunInTenantTx for that tenant:
//   - marks revoked_at on the row (durable);
//   - adds the jti to the Redis blocklist with TTL = remaining life (fast);
//   - audits action=revoke ALLOW (jti in reason, never the token, PITFALLS 14).
//
// Revoke is idempotent: revoking an already-revoked or unknown jti still
// blocklists it and audits, returning nil — there is nothing for the caller to
// distinguish, which avoids a revocation oracle.
func (s *RevokeService) Revoke(ctx context.Context, presented, ip, requestID string) error {
	parsed, err := parseRefresh(presented)
	if err != nil {
		// A malformed token cannot identify a row to revoke. Return the generic
		// invalid-refresh error so the handler answers 401, identical to refresh.
		return ErrInvalidRefresh
	}

	tenantID := parsed.tenantID
	jtiStr := parsed.jti.String()
	jtiPg := toPgUUID(parsed.jti)
	tenantPg, parseTenantErr := parseUUIDToPg(tenantID)
	if parseTenantErr != nil {
		return ErrInvalidRefresh
	}

	now := time.Now()
	// Default blocklist TTL is the full refresh lifetime; if we can read the row's
	// real expires_at we use the exact remaining life instead.
	blocklistTTL := refreshTTL

	txErr := platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		row, getErr := q.GetRefreshTokenByJTI(ctx, jtiPg)
		switch {
		case getErr == nil:
			blocklistTTL = remainingLife(row.ExpiresAt.Time, now)
		case errors.Is(getErr, pgx.ErrNoRows):
			// Unknown/RLS-invisible jti: nothing durable to mark, but we still
			// blocklist (below) and audit. No error — revoke is idempotent.
		default:
			return fmt.Errorf("load refresh token for revoke: %w", getErr)
		}

		if _, err := q.RevokeRefreshByJTI(ctx, gen.RevokeRefreshByJTIParams{
			Jti:      jtiPg,
			TenantID: tenantPg,
		}); err != nil {
			return fmt.Errorf("mark refresh revoked: %w", err)
		}
		return nil
	})
	if txErr != nil {
		return fmt.Errorf("service: revoke: %w", txErr)
	}

	// Durable record written (or row absent); now the fast-reject blocklist entry.
	if err := s.blocklist.BlocklistAdd(ctx, jtiStr, blocklistTTL); err != nil {
		return err
	}

	s.auditRevoke(ctx, tenantID, jtiStr, ip, requestID)
	return nil
}

// auditRevoke records a revoke ALLOW row (AUDIT-01 / D-09). The jti goes in
// reason as the non-secret correlation id; the token is never written.
func (s *RevokeService) auditRevoke(ctx context.Context, tenantID, jti, ip, requestID string) {
	reason := jti
	if s.audit == nil {
		return
	}
	_ = s.audit.Write(ctx, audit.AuditEvent{
		TenantID:  tenantID,
		Action:    actionRevoke,
		Verdict:   verdictAllow,
		Reason:    &reason,
		RequestID: requestID,
		IP:        optionalIP(ip),
	})
}
