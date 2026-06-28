package service

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
)

// Refresh-token wire format (RESEARCH A1/A3): an OPAQUE token, NOT a JWT. The
// client receives the string
//
//	<tenant_id>.<jti>.<base64url(secret)>
//
// where tenant_id is the owning tenant's UUID, jti is a UUIDv7 (the
// refresh_tokens primary key) and secret is 32 bytes of crypto/rand. The server
// stores only SHA-256(secret) in refresh_tokens.token_hash; the raw secret is
// never persisted (D-09). On refresh the server splits the presented token, uses
// tenant_id to enter the tenant's RLS context (RunInTenantTx), looks the row up
// by jti under that context, recomputes SHA-256 of the presented secret, and
// compares it to the stored hash in constant time.
//
// The tenant_id segment is a ROUTING hint only — it solves the bootstrap problem
// of which tenant context to enter (refresh_tokens is FORCE-RLS, so a lookup
// without a tenant context returns zero rows). It carries no authority: the row
// read inside the tx re-applies RLS scoped to exactly this tenant_id, so a forged
// tenant_id simply lands in a context where the real jti row is invisible
// (=> generic 401). All security rests on the secret segment and its SHA-256
// digest compared inside the correct tenant's RLS context.
//
// Neither tenant_id nor jti is a secret — both are public identifiers (the jti
// appears in the blocklist key and could appear in logs).

const (
	// refreshSecretBytes is the entropy of the opaque refresh secret. 32 bytes of
	// crypto/rand is a high-entropy value, so SHA-256 (not argon2id) is the
	// correct hash here — argon2id exists to slow down low-entropy password
	// guessing, which does not apply to a random 256-bit secret (RESEARCH A1).
	refreshSecretBytes = 32

	// refreshTokenSep separates the jti from the secret in the wire token.
	refreshTokenSep = "."
)

// errMalformedRefresh is returned when a presented refresh token does not parse
// into a valid <jti>.<secret> pair. Callers map it to a generic 401 — a
// malformed token is just an unauthenticated request, never a 500.
var errMalformedRefresh = errors.New("service: malformed refresh token")

// issuedRefresh bundles the parts of a freshly minted refresh token: the opaque
// wire token handed to the client, its jti (the refresh_tokens PK), and the
// SHA-256 hash of the secret (what gets stored).
type issuedRefresh struct {
	token     string // <tenant_id>.<jti>.<base64url(secret)> — handed to the client
	jti       uuid.UUID
	tokenHash []byte // SHA-256(secret) — stored in token_hash, never the secret
}

// mintRefresh generates a new opaque refresh token for the given tenant: a fresh
// UUIDv7 jti, 32 bytes of crypto/rand as the secret, and SHA-256(secret) as the
// stored hash. The tenant id is embedded as the routing segment. The raw secret
// exists only inside the returned wire token; nothing here persists it.
func mintRefresh(tenantID string) (issuedRefresh, error) {
	jti, err := uuid.NewV7()
	if err != nil {
		return issuedRefresh{}, fmt.Errorf("service: generate refresh jti: %w", err)
	}

	secret := make([]byte, refreshSecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return issuedRefresh{}, fmt.Errorf("service: generate refresh secret: %w", err)
	}

	sum := sha256.Sum256(secret)
	token := tenantID + refreshTokenSep + jti.String() + refreshTokenSep + base64.RawURLEncoding.EncodeToString(secret)

	return issuedRefresh{
		token:     token,
		jti:       jti,
		tokenHash: sum[:],
	}, nil
}

// presentedRefresh is a parsed inbound refresh token: the routing tenant id, the
// jti to look the row up by, and the SHA-256 of the presented secret to
// constant-time-compare to the stored token_hash.
type presentedRefresh struct {
	tenantID   string
	jti        uuid.UUID
	secretHash []byte
}

// parseRefresh splits and validates a presented <tenant_id>.<jti>.<secret>
// token. It returns errMalformedRefresh (mapped to a generic 401) for anything
// that is not a valid tenant UUID + jti UUID + base64url secret. It computes
// SHA-256 of the presented secret so the caller never handles the raw secret
// beyond this point.
func parseRefresh(presented string) (presentedRefresh, error) {
	parts := strings.SplitN(presented, refreshTokenSep, 3)
	if len(parts) != 3 {
		return presentedRefresh{}, errMalformedRefresh
	}
	tenantPart, jtiPart, secretPart := parts[0], parts[1], parts[2]
	if tenantPart == "" || jtiPart == "" || secretPart == "" {
		return presentedRefresh{}, errMalformedRefresh
	}

	tenantUUID, err := uuid.Parse(tenantPart)
	if err != nil {
		return presentedRefresh{}, errMalformedRefresh
	}

	jti, err := uuid.Parse(jtiPart)
	if err != nil {
		return presentedRefresh{}, errMalformedRefresh
	}

	secret, err := base64.RawURLEncoding.DecodeString(secretPart)
	if err != nil || len(secret) != refreshSecretBytes {
		return presentedRefresh{}, errMalformedRefresh
	}

	sum := sha256.Sum256(secret)
	return presentedRefresh{tenantID: tenantUUID.String(), jti: jti, secretHash: sum[:]}, nil
}

// hashesEqual reports whether two SHA-256 digests match using a constant-time
// comparison (D-09), so the verification time does not leak how many leading
// bytes of a forged secret were correct.
func hashesEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
