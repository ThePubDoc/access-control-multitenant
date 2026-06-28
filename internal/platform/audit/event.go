// Package audit is the synchronous, append-only audit-write path (D-16). Every
// auth event — login, login_failed, refresh, revoke — records exactly one row
// through Writer.Write, inside the per-request tenant transaction, so the row is
// scoped by the same RLS policy as tenant data.
//
// The design invariant is structural: AuditEvent has NO field that could hold a
// raw token, password, or other secret (PITFALLS 14, T-03-TOKENLEAK). The audit
// log therefore cannot become a token store even by accident — there is nowhere
// to put one. When a write needs to reference a token, the caller records the
// token's jti (a non-secret identifier) in Reason, never the token bytes.
package audit

// AuditEvent is the explicit column set of one audit row (D-17). Field set is
// fixed by design: tenant_id, actor_id, action, resource_type, resource_id,
// verdict, reason, request_id, ip. There is intentionally no Token, Password, or
// Secret field — a raw credential is structurally unstorable here.
//
// Optional columns (a failed login has no actor; some events touch no resource;
// IP may be absent) are *string pointers: nil maps to SQL NULL, a value maps to
// the column. The required columns (TenantID, Action, Verdict, RequestID) are
// plain strings and must be set by the caller.
type AuditEvent struct {
	// TenantID is the tenant the event belongs to (required). The write runs in
	// RunInTenantTx(tenantID) so the row is inserted under this tenant's RLS
	// context.
	TenantID string

	// ActorID is the acting user, when known. nil for events with no identified
	// actor (e.g. a failed login against an unknown account).
	ActorID *string

	// Action is the event kind: "login" | "login_failed" | "refresh" | "revoke"
	// (required).
	Action string

	// ResourceType and ResourceID describe the object acted upon, when relevant.
	ResourceType *string
	ResourceID   *string

	// Verdict is "ALLOW" or "DENY" (required).
	Verdict string

	// Reason is a generic, non-secret explanation ("invalid_credentials") or a
	// token's jti — never the token itself.
	Reason *string

	// RequestID correlates a login -> token -> later decision across rows
	// (required).
	RequestID string

	// IP is the client address, when known. nil maps to SQL NULL.
	IP *string
}
