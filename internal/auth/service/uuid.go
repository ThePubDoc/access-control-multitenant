package service

import (
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// newUUIDv7 generates a time-ordered, non-enumerable UUIDv7 (D-15) for primary
// keys and tenant/user ids.
func newUUIDv7() (uuid.UUID, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.UUID{}, fmt.Errorf("service: generate uuid: %w", err)
	}
	return id, nil
}

// toPgUUID wraps a google/uuid value as a valid pgtype.UUID.
func toPgUUID(id uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: id, Valid: true}
}

// pgUUIDString renders a pgtype.UUID as its canonical string form.
func pgUUIDString(u pgtype.UUID) string {
	return uuid.UUID(u.Bytes).String()
}

// parseUUIDToPg parses a UUID string into a valid pgtype.UUID for query params.
func parseUUIDToPg(s string) (pgtype.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("service: parse uuid %q: %w", s, err)
	}
	return toPgUUID(id), nil
}
