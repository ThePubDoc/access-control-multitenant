package audit

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
)

// Writer persists audit events synchronously (D-16). It holds the app_user pool
// and writes each row inside RunInTenantTx so the insert is scoped by the same
// RLS policy as tenant data. There is no buffered channel and no goroutine —
// the write happens in the request path, returns an error to the caller on
// failure, and is ordered and guaranteed-persisted. The async batched pipeline
// is the Phase 4 upgrade, deliberately out of scope here.
type Writer struct {
	pool *pgxpool.Pool
}

// NewWriter returns a Writer bound to the app_user pool.
func NewWriter(pool *pgxpool.Pool) *Writer {
	return &Writer{pool: pool}
}

// Write records one audit event synchronously. It generates a UUIDv7 id
// application-side (D-15) and runs the generated INSERT inside
// RunInTenantTx(e.TenantID), so the row is written under the correct tenant RLS
// context. The error is returned to the caller; Phase 1 never silently drops an
// audit event (T-03-DROP).
func (w *Writer) Write(ctx context.Context, e AuditEvent) error {
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("audit: generate event id: %w", err)
	}

	tenantID, err := parseUUID(e.TenantID)
	if err != nil {
		return fmt.Errorf("audit: tenant_id: %w", err)
	}

	actorID, err := parseOptionalUUID(e.ActorID)
	if err != nil {
		return fmt.Errorf("audit: actor_id: %w", err)
	}

	resourceID, err := parseOptionalUUID(e.ResourceID)
	if err != nil {
		return fmt.Errorf("audit: resource_id: %w", err)
	}

	ip, err := parseOptionalIP(e.IP)
	if err != nil {
		return fmt.Errorf("audit: ip: %w", err)
	}

	params := gen.InsertAuditEventParams{
		ID:           toPgUUID(id),
		TenantID:     tenantID,
		ActorID:      actorID,
		Action:       e.Action,
		ResourceType: e.ResourceType,
		ResourceID:   resourceID,
		Verdict:      e.Verdict,
		Reason:       e.Reason,
		RequestID:    e.RequestID,
		Ip:           ip,
	}

	if err := platformdb.RunInTenantTx(ctx, w.pool, e.TenantID, func(q *gen.Queries) error {
		return q.InsertAuditEvent(ctx, params)
	}); err != nil {
		return fmt.Errorf("audit: write event: %w", err)
	}
	return nil
}

// parseUUID parses a required UUID string into the pgtype.UUID the generated
// query expects.
func parseUUID(s string) (pgtype.UUID, error) {
	parsed, err := uuid.Parse(s)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("parse uuid %q: %w", s, err)
	}
	return toPgUUID(parsed), nil
}

// parseOptionalUUID maps a nil pointer to a NULL pgtype.UUID and a value to a
// valid one.
func parseOptionalUUID(s *string) (pgtype.UUID, error) {
	if s == nil {
		return pgtype.UUID{}, nil
	}
	return parseUUID(*s)
}

// parseOptionalIP maps a nil pointer to a nil *netip.Addr (SQL NULL) and a value
// to a parsed address.
func parseOptionalIP(s *string) (*netip.Addr, error) {
	if s == nil {
		return nil, nil
	}
	addr, err := netip.ParseAddr(*s)
	if err != nil {
		return nil, fmt.Errorf("parse ip %q: %w", *s, err)
	}
	return &addr, nil
}

// toPgUUID converts a google/uuid value to pgtype.UUID (Valid set).
func toPgUUID(id uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: id, Valid: true}
}
