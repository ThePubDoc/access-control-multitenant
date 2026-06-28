-- +goose Up
-- +goose StatementBegin

-- Refresh tokens (tenant-scoped, hashed, rotation family) — D-08/D-09.
--
-- The refresh token issued to a client is an OPAQUE secret (32 bytes of
-- crypto/rand). The raw secret is NEVER stored: only its SHA-256 digest lands in
-- token_hash, and the refresh path recomputes SHA-256(presented) and compares it
-- constant-time. A leaked database therefore cannot be replayed.
--
-- Rotation model (rotate-on-use, D-08): each refresh consumes the presented row
-- (sets consumed_at) and inserts a new row carrying the SAME family_id with a new
-- jti. Presenting an already-consumed (or revoked) row is the theft signal: the
-- whole family_id is revoked (revoked_at set on every row), all its jti are
-- blocklisted, and the attempt is audited DENY reason=reuse_detected.
--
-- UUIDv7 jti is generated application-side (uuid.NewV7, D-15) — no DB default,
-- mirroring 00001/00002/00003.
CREATE TABLE refresh_tokens (
    jti          uuid PRIMARY KEY,           -- the refresh token's jti (UUIDv7)
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    user_id      uuid NOT NULL REFERENCES users (id),
    family_id    uuid NOT NULL,              -- rotation family root (shared across rotations)
    token_hash   bytea NOT NULL,             -- SHA-256 of the opaque secret — never the secret
    expires_at   timestamptz NOT NULL,       -- 7 days (D-07)
    consumed_at  timestamptz,                -- set when rotated (rotate-on-use)
    revoked_at   timestamptz,                -- set on family revoke / explicit revoke
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX refresh_tokens_tenant_id_idx ON refresh_tokens (tenant_id);
CREATE INDEX refresh_tokens_family_id_idx ON refresh_tokens (family_id);

-- Row-Level Security mirrors every tenant table in 00001/00002/00003:
--   ENABLE : policy applies to the non-owner app_user.
--   FORCE  : policy ALSO applies to the table owner (migrations_user), closing
--            the owner bypass (PITFALLS 2).
-- The policy reads current_setting('app.tenant_id', true): an unset GUC yields
-- NULL, the comparison is NULL, and the row is filtered out — fail-closed
-- (PITFALLS 3). All refresh writes/reads run inside RunInTenantTx so the GUC is set.
ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON refresh_tokens
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- app_user is a NON-OWNER. Grant only the runtime DML it needs. UPDATE is
-- required for rotate-on-use (consumed_at) and family/explicit revoke
-- (revoked_at). DELETE is granted for parity with the other tenant tables; the
-- service never deletes refresh rows (they expire / are revoked, leaving an
-- audit trail of the family).
GRANT SELECT, INSERT, UPDATE, DELETE ON refresh_tokens TO app_user;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS refresh_tokens;
-- +goose StatementEnd
