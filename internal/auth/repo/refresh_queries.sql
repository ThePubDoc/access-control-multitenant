-- Refresh-token query source (rotation + reuse detection + revoke). Generated
-- into internal/auth/db (package db). Every query runs through a pgx.Tx bound by
-- RunInTenantTx, which has already issued set_config('app.tenant_id', $1, true);
-- RLS scopes the rows to the tenant. tenant_id is still passed explicitly on
-- writes as defense-in-depth (PITFALLS 13). The raw refresh secret is NEVER a
-- parameter here — only its SHA-256 digest (token_hash bytea).

-- InsertRefreshToken creates a refresh row (login mints the family root; refresh
-- rotation inserts the next row in the same family). token_hash is SHA-256 of
-- the opaque secret, never the secret.
-- name: InsertRefreshToken :exec
INSERT INTO refresh_tokens (
    jti, tenant_id, user_id, family_id, token_hash, expires_at
)
VALUES ($1, $2, $3, $4, $5, $6);

-- GetRefreshTokenByJTI loads a refresh row by its jti. The caller recomputes
-- SHA-256(presented) and constant-time-compares to token_hash, then inspects
-- consumed_at / revoked_at / expires_at to decide rotate vs reuse-detection.
-- name: GetRefreshTokenByJTI :one
SELECT jti, tenant_id, user_id, family_id, token_hash, expires_at, consumed_at, revoked_at, created_at
FROM refresh_tokens
WHERE jti = $1;

-- MarkRefreshConsumed sets consumed_at on the presented row as part of
-- rotate-on-use. The WHERE consumed_at IS NULL guard makes the consume the
-- serialization point (PITFALLS 5): two concurrent refreshes of the same token
-- cannot both succeed — only the first sets consumed_at.
-- name: MarkRefreshConsumed :execrows
UPDATE refresh_tokens
SET consumed_at = now()
WHERE jti = $1
  AND tenant_id = $2
  AND consumed_at IS NULL;

-- RevokeRefreshFamily revokes every row in a rotation family (theft response,
-- D-08) or on explicit revoke of any family member. Idempotent: re-revoking a
-- family is a no-op on already-revoked rows.
-- name: RevokeRefreshFamily :exec
UPDATE refresh_tokens
SET revoked_at = now()
WHERE family_id = $1
  AND tenant_id = $2
  AND revoked_at IS NULL;

-- RevokeRefreshByJTI marks a single refresh row revoked (explicit /revoke of a
-- specific jti). The durable record survives a Redis flush (D-09).
-- name: RevokeRefreshByJTI :execrows
UPDATE refresh_tokens
SET revoked_at = now()
WHERE jti = $1
  AND tenant_id = $2
  AND revoked_at IS NULL;

-- GetRefreshFamilyJTIs returns every jti in a rotation family so the theft
-- response can blocklist them all (D-08). RLS scopes the family to the tenant.
-- name: GetRefreshFamilyJTIs :many
SELECT jti, expires_at
FROM refresh_tokens
WHERE family_id = $1
  AND tenant_id = $2;
