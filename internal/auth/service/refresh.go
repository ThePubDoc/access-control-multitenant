package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	platformredis "github.com/thepubdoc/access-control-multitenant/internal/platform/redis"
)

// refreshTTL is the refresh-token lifetime (D-07): 7 days. A refresh row's
// expires_at is now()+refreshTTL; the blocklist TTL for a revoked jti is its
// REMAINING life (expires_at - now), so the fast-reject entry self-expires when
// the token would have expired anyway (durable PG record remains for audit).
const refreshTTL = 7 * 24 * time.Hour

// Audit actions + reasons emitted by the refresh/revoke flows.
const (
	actionRefresh = "refresh"
	actionRevoke  = "revoke"

	// reasonReuseDetected marks a refresh DENY caused by replay of a consumed or
	// revoked token — the theft signal that triggers a whole-family revoke (D-08).
	reasonReuseDetected = "reuse_detected"
	// reasonRefreshInvalid is the generic refresh DENY reason (missing/malformed/
	// expired/mismatched token). Like login, it does not reveal which factor failed.
	reasonRefreshInvalid = "refresh_invalid"
)

// ErrInvalidRefresh is the single generic refresh failure the caller may observe
// — missing/malformed/expired/mismatched token, reuse detected, or a
// suspended/deleted user/tenant. The handler maps it to a 401 with an identical
// message so a client cannot distinguish "never existed" from "already used"
// from "suspended" (no enumeration, mirrors ErrInvalidCredentials / D-19).
var ErrInvalidRefresh = errors.New("invalid refresh token") //nolint:gosec // error sentinel, not a credential

// RefreshService rotates refresh tokens (rotate-on-use) and detects reuse
// (replay of a consumed/revoked token => revoke the whole family). It composes
// the app_user pool (RLS-scoped refresh_tokens), the EdDSA access signer, the
// jti blocklist (fast reject), and the synchronous audit writer.
type RefreshService struct {
	pool      *pgxpool.Pool
	signer    accessSigner
	blocklist platformredis.Blocklister
	audit     *audit.Writer
}

// NewRefreshService wires a RefreshService from the runtime dependencies.
func NewRefreshService(pool *pgxpool.Pool, signer accessSigner, blocklist platformredis.Blocklister, auditWriter *audit.Writer) *RefreshService {
	return &RefreshService{pool: pool, signer: signer, blocklist: blocklist, audit: auditWriter}
}

// issueRefresh mints the FIRST refresh token of a new rotation family and
// persists it (hashed) inside the supplied tenant-scoped *gen.Queries. Login
// calls this from inside its own success path so the row is created in the same
// RLS context as the rest of the login transaction would be; it returns the
// opaque wire token to hand to the client. The family_id of the first token is
// its own jti (the family root).
//
// This replaces the Phase 1 placeholder: the returned token is real, persisted,
// hashed, and rotatable — Refresh can consume it and issue the next family member.
func issueRefresh(ctx context.Context, q *gen.Queries, tenantPg, userPg pgtype.UUID, now time.Time) (string, error) {
	minted, err := mintRefresh(pgUUIDString(tenantPg))
	if err != nil {
		return "", err
	}
	jtiPg := toPgUUID(minted.jti)
	if err := q.InsertRefreshToken(ctx, gen.InsertRefreshTokenParams{
		Jti:       jtiPg,
		TenantID:  tenantPg,
		UserID:    userPg,
		FamilyID:  jtiPg, // first token: family root is its own jti
		TokenHash: minted.tokenHash,
		ExpiresAt: pgTimestamp(now.Add(refreshTTL)),
	}); err != nil {
		return "", fmt.Errorf("service: persist refresh token: %w", err)
	}
	return minted.token, nil
}

// Refresh implements rotate-on-use with reuse detection (Pattern 3 / D-08). It
// returns a NEW access token + a NEW refresh token on success, invalidating the
// presented jti. On reuse/theft it revokes the whole family and returns
// ErrInvalidRefresh. The consume(old)+insert(new) happens inside ONE
// RunInTenantTx so the consumed_at update is the serialization point (PITFALLS 5).
//
// Algorithm:
//  1. Parse the presented opaque token into (tenant, jti, SHA-256(secret));
//     malformed => 401.
//  2. Consult the blocklist; a hit marks the token as a known reuse/theft signal
//     (it still enters the tx so the whole family is revoked, not just rejected).
//  3. In one tenant tx: load the row by jti; constant-time-compare the hash; if
//     blocklisted/missing-hash-match/revoked/consumed => reuse: revoke the whole
//     family + audit DENY reason=reuse_detected (committed); expired/RLS-invisible
//     => generic invalid.
//  4. Re-check user + tenant status (D-25); suspended/deleted => 401.
//  5. Consume the old row (the serialization point), insert a new row in the same
//     family, sign a new access token. After commit: blocklist the affected jti
//     and write the audit row.
func (s *RefreshService) Refresh(ctx context.Context, presented, ip, requestID string) (access, refresh string, err error) {
	parsed, parseErr := parseRefresh(presented)
	if parseErr != nil {
		// Malformed token: no tenant context to audit against, just a generic 401.
		return "", "", ErrInvalidRefresh
	}
	// (2) Fast-reject via the Redis blocklist (D-09): a blocklisted jti was already
	// rotated-out or revoked, so presenting it again is a reuse/theft signal. We
	// record the hit and still enter the tenant tx — a blocklisted token MUST also
	// revoke the WHOLE family (D-08), not merely be rejected. The durable PG row
	// state (consumed_at/revoked_at) is the source of truth that drives the
	// family-revoke decision; the blocklist is the fast indicator.
	blocked, blockErr := s.blocklist.IsBlocklisted(ctx, parsed.jti.String())
	if blockErr != nil {
		return "", "", fmt.Errorf("service: refresh blocklist check: %w", blockErr)
	}

	// The wire token carries the owning tenant id as a routing segment so we know
	// which tenant context to enter (refresh_tokens is FORCE-RLS, so a lookup with
	// no tenant context returns zero rows). The tenant id carries no authority: the
	// row read inside the tx re-applies RLS scoped to exactly this tenant id, so a
	// forged tenant id lands in a context where the real jti row is invisible
	// (=> generic 401).
	tenantID := parsed.tenantID

	// res carries the rotation outcome OUT of the transaction. Critical: the
	// reuse/invalid paths must COMMIT their DB side effects (the family revoke),
	// so the tx function returns nil for them and signals the deny via res.denied.
	// Only a genuine infrastructure error returns non-nil (=> rollback). Mapping
	// res.denied to ErrInvalidRefresh happens AFTER the tx commits — otherwise a
	// rollback would silently undo the theft response (the family revoke).
	var res rotateResult
	txErr := platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		var rerr error
		res, rerr = s.rotate(ctx, q, tenantID, parsed, blocked)
		return rerr
	})
	if txErr != nil {
		return "", "", fmt.Errorf("service: refresh: %w", txErr)
	}

	// Side effects that must happen regardless of the committed tx, and the audit
	// row, are emitted here (the audit Writer opens its own tx; the blocklist is
	// Redis). Doing them post-commit guarantees the durable PG state and the
	// fast-reject/audit are consistent.
	s.applyEffects(ctx, res, ip, requestID)

	if res.denied {
		return "", "", ErrInvalidRefresh
	}
	return res.access, res.refresh, nil
}

// rotateResult is the outcome of the in-transaction rotation. On success it
// carries the new tokens + the consumed jti to blocklist; on a deny it carries
// the family jti to blocklist and the audit reason. The DB writes that must
// persist (consume / insert / family revoke) have already happened on the *tx
// when this is returned with a nil error.
type rotateResult struct {
	tenantID    string
	actorID     string
	denied      bool
	reason      string      // audit reason on deny
	access      string      // new access token on success
	refresh     string      // new refresh token on success
	consumedJTI string      // jti to blocklist on success (the rotated-out token)
	familyJTIs  []familyJTI // jti to blocklist on a theft deny (whole family)
	auditAllow  bool
}

// familyJTI is a jti + its remaining life, used to set per-jti blocklist TTLs.
type familyJTI struct {
	jti string
	ttl time.Duration
}

// rotate performs the in-transaction part of Refresh (steps 3-5). It runs with a
// *gen.Queries bound to the tenant tx. It returns a non-nil error ONLY for a
// genuine infrastructure failure (=> the caller rolls back); deny outcomes are
// returned via rotateResult.denied with a nil error so their committed DB writes
// (the family revoke) survive.
func (s *RefreshService) rotate(ctx context.Context, q *gen.Queries, tenantID string, parsed presentedRefresh, blocklisted bool) (rotateResult, error) {
	res := rotateResult{tenantID: tenantID}

	row, err := q.GetRefreshTokenByJTI(ctx, toPgUUID(parsed.jti))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// RLS-invisible or vanished row: a generic invalid token. No actor known.
			res.denied = true
			res.reason = reasonRefreshInvalid
			return res, nil
		}
		return rotateResult{}, fmt.Errorf("load refresh token: %w", err)
	}

	now := time.Now()
	res.actorID = pgUUIDString(row.UserID)

	// (3) Reuse / theft detection. A presented token that is already consumed,
	// already revoked, blocklisted, or whose secret does not match is a theft
	// signal: revoke the WHOLE family (committed below) + blocklist every family
	// jti + audit DENY reason=reuse_detected (D-08). The hash compare is
	// constant-time. An EXPIRED but otherwise-clean token is NOT theft — just an
	// invalid token, no family revoke.
	if blocklisted || row.ConsumedAt.Valid || row.RevokedAt.Valid || !hashesEqual(parsed.secretHash, row.TokenHash) {
		fam, revErr := s.revokeFamily(ctx, q, row, now)
		if revErr != nil {
			return rotateResult{}, revErr
		}
		res.denied = true
		res.reason = reasonReuseDetected
		res.familyJTIs = fam
		return res, nil
	}
	if !row.ExpiresAt.Time.After(now) {
		res.denied = true
		res.reason = reasonRefreshInvalid
		return res, nil
	}

	// (4) Re-check user + tenant status (D-25). A suspended/deleted user or tenant
	// cannot refresh even with a valid, unconsumed token.
	active, statusErr := s.principalActive(ctx, q, row.TenantID, row.UserID)
	if statusErr != nil {
		return rotateResult{}, statusErr
	}
	if !active {
		res.denied = true
		res.reason = reasonRefreshInvalid
		return res, nil
	}

	// (5) Rotate-on-use. Consume the old row FIRST — the WHERE consumed_at IS NULL
	// guard makes this the serialization point: a concurrent replay finds 0 rows
	// affected and is treated as reuse (PITFALLS 5).
	affected, err := q.MarkRefreshConsumed(ctx, gen.MarkRefreshConsumedParams{
		Jti:      row.Jti,
		TenantID: row.TenantID,
	})
	if err != nil {
		return rotateResult{}, fmt.Errorf("consume refresh token: %w", err)
	}
	if affected == 0 {
		// Lost the race to consume: another refresh already used this jti. Treat
		// as reuse and revoke the family.
		fam, revErr := s.revokeFamily(ctx, q, row, now)
		if revErr != nil {
			return rotateResult{}, revErr
		}
		res.denied = true
		res.reason = reasonReuseDetected
		res.familyJTIs = fam
		return res, nil
	}

	// Insert the next family member with a new jti + new secret (same tenant).
	minted, err := mintRefresh(tenantID)
	if err != nil {
		return rotateResult{}, err
	}
	if err := q.InsertRefreshToken(ctx, gen.InsertRefreshTokenParams{
		Jti:       toPgUUID(minted.jti),
		TenantID:  row.TenantID,
		UserID:    row.UserID,
		FamilyID:  row.FamilyID,
		TokenHash: minted.tokenHash,
		ExpiresAt: pgTimestamp(now.Add(refreshTTL)),
	}); err != nil {
		return rotateResult{}, fmt.Errorf("insert rotated refresh token: %w", err)
	}

	// Sign a fresh access token carrying the user's current role names.
	roles, err := s.roleNames(ctx, q, row.UserID, row.TenantID)
	if err != nil {
		return rotateResult{}, err
	}
	access, _, err := s.signer.SignAccess(res.actorID, tenantID, roles)
	if err != nil {
		return rotateResult{}, fmt.Errorf("sign access token on refresh: %w", err)
	}

	res.access = access
	res.refresh = minted.token
	res.consumedJTI = pgUUIDString(row.Jti)
	res.familyJTIs = []familyJTI{{jti: res.consumedJTI, ttl: remainingLife(row.ExpiresAt.Time, now)}}
	res.auditAllow = true
	return res, nil
}

// applyEffects emits the post-commit side effects of a rotation: blocklist the
// affected jti (Redis fast-reject) and write the audit row (its own tx). Doing
// these after the tenant tx commits keeps the durable PG state, the blocklist,
// and the audit trail consistent. Blocklist/audit errors are non-fatal to the
// committed rotation and are deliberately swallowed (best-effort, like login's
// audit), so a Redis blip cannot turn a committed rotation into a 500.
func (s *RefreshService) applyEffects(ctx context.Context, res rotateResult, ip, requestID string) {
	for _, fam := range res.familyJTIs {
		_ = s.blocklist.BlocklistAdd(ctx, fam.jti, fam.ttl)
	}
	switch {
	case res.auditAllow:
		s.auditRefreshAllow(ctx, res.tenantID, res.actorID, ip, requestID)
	case res.denied:
		var actor *string
		if res.actorID != "" {
			actor = &res.actorID
		}
		s.auditRefreshDeny(ctx, res.tenantID, actor, ip, requestID, res.reason)
	}
}

// revokeFamily revokes the entire rotation family of row inside the tenant tx
// (D-08 theft response, durable revoked_at) and returns every family jti with its
// remaining life so the caller can blocklist them after the tx commits. The PG
// revoke is the durable source of truth; the blocklist is the fast-reject layer.
func (s *RefreshService) revokeFamily(ctx context.Context, q *gen.Queries, row gen.RefreshToken, now time.Time) ([]familyJTI, error) {
	jtis, err := q.GetRefreshFamilyJTIs(ctx, gen.GetRefreshFamilyJTIsParams{
		FamilyID: row.FamilyID,
		TenantID: row.TenantID,
	})
	if err != nil {
		return nil, fmt.Errorf("load refresh family: %w", err)
	}
	if err := q.RevokeRefreshFamily(ctx, gen.RevokeRefreshFamilyParams{
		FamilyID: row.FamilyID,
		TenantID: row.TenantID,
	}); err != nil {
		return nil, fmt.Errorf("revoke refresh family: %w", err)
	}
	fam := make([]familyJTI, 0, len(jtis))
	for _, j := range jtis {
		fam = append(fam, familyJTI{jti: pgUUIDString(j.Jti), ttl: remainingLife(j.ExpiresAt.Time, now)})
	}
	return fam, nil
}

// principalActive re-checks that the token's user and its tenant are both active
// (D-25). It reads inside the tenant RLS context. A soft-deleted user is
// invisible to GetUserByTenantAndEmail-style queries, so we read the user by id
// via the count seam plus a direct status read through the tenant resolution.
func (s *RefreshService) principalActive(ctx context.Context, q *gen.Queries, tenantPg, userPg pgtype.UUID) (bool, error) {
	st, err := q.GetUserAndTenantStatus(ctx, gen.GetUserAndTenantStatusParams{
		ID:       userPg,
		TenantID: tenantPg,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Soft-deleted/absent user or tenant => not active.
			return false, nil
		}
		return false, fmt.Errorf("service: refresh status check: %w", err)
	}
	return st.UserStatus == statusActive && st.TenantStatus == statusActive, nil
}

// roleNames returns the user's current role names for the new access token's
// roles[] claim (resolved live, names only — AUTH-05).
func (s *RefreshService) roleNames(ctx context.Context, q *gen.Queries, userPg, tenantPg pgtype.UUID) ([]string, error) {
	names, err := q.GetUserRoleNames(ctx, gen.GetUserRoleNamesParams{UserID: userPg, TenantID: tenantPg})
	if err != nil {
		return nil, fmt.Errorf("service: refresh load roles: %w", err)
	}
	if names == nil {
		names = []string{}
	}
	return names, nil
}

// auditRefreshAllow records a refresh ALLOW row (AUDIT-01). The new token is
// never written — only the request id and actor.
func (s *RefreshService) auditRefreshAllow(ctx context.Context, tenantID, actorID, ip, requestID string) {
	reason := actionRefresh
	_ = s.writeAudit(ctx, audit.AuditEvent{
		TenantID:  tenantID,
		ActorID:   &actorID,
		Action:    actionRefresh,
		Verdict:   verdictAllow,
		Reason:    &reason,
		RequestID: requestID,
		IP:        optionalIP(ip),
	})
}

// auditRefreshDeny records a refresh DENY row with a generic/jti-only reason
// (never the token, PITFALLS 14).
func (s *RefreshService) auditRefreshDeny(ctx context.Context, tenantID string, actorID *string, ip, requestID, reason string) {
	r := reason
	_ = s.writeAudit(ctx, audit.AuditEvent{
		TenantID:  tenantID,
		ActorID:   actorID,
		Action:    actionRefresh,
		Verdict:   verdictDeny,
		Reason:    &r,
		RequestID: requestID,
		IP:        optionalIP(ip),
	})
}

// writeAudit delegates to the synchronous audit Writer if present.
func (s *RefreshService) writeAudit(ctx context.Context, e audit.AuditEvent) error {
	if s.audit == nil {
		return nil
	}
	return s.audit.Write(ctx, e)
}

// remainingLife is the blocklist TTL for a jti: expires_at - now, floored at a
// small positive value so a near-expired token still gets a (brief) blocklist
// entry rather than one with no expiry.
func remainingLife(expiresAt, now time.Time) time.Duration {
	d := expiresAt.Sub(now)
	if d <= 0 {
		return time.Second
	}
	return d
}

// pgTimestamp wraps a time.Time as a valid pgtype.Timestamptz.
func pgTimestamp(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t, Valid: true}
}
