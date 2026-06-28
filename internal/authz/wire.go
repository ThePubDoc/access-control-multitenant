package authz

// This file is the SINGLE source of truth for the JSON shape on the PEP -> PDP
// authorization hop (POST /v1/authz/check). Both sides import it: the PEP client
// (client.go) marshals a CheckRequest and unmarshals a CheckResponse; the PDP
// server (cmd/pdp) decodes a CheckRequest and encodes a CheckResponse. Keeping
// one definition for both ends means the wire contract cannot drift between
// caller and callee — a field rename is a compile error on both sides, not a
// silent mismatch that fails closed in production.
//
// These structs carry the CheckPermission request / response (D-05) one field at
// a time over JSON-over-HTTP. In particular:
//
//   - The acting tenant_id/subject_id are data the CALLER asserts about the
//     question it is asking — they are NOT a substitute for the validated service
//     JWT identity. The PEP->PDP hop is unauthenticated on the trusted internal
//     network (D-03); the real identity gate sits at the edge/service-auth layer
//     (north-star invariant 1/4).
//   - Context carries CALLER-SUPPLIED resource.* / env.* attributes only. Any
//     subject.* / user.* keys a caller smuggles in are STILL stripped server-side
//     by the Decider (D-07); the wire shape does not and must not change that —
//     trusting caller-asserted subject facts would be a privilege-escalation hole.
//     The server resolves subject attributes itself from the database.

// CheckRequest is the JSON body POSTed to the PDP's /v1/authz/check endpoint. It
// is built from the PEP-side authz.Request (see pep.go). Context is omitempty so
// a no-attribute check sends a compact body; an absent map decodes to nil, which
// the server treats identically to an empty map.
type CheckRequest struct {
	TenantID     string            `json:"tenant_id"`
	SubjectID    string            `json:"subject_id"`
	ResourceType string            `json:"resource_type"`
	ResourceID   string            `json:"resource_id"`
	Action       string            `json:"action"`
	Context      map[string]string `json:"context,omitempty"`
}

// CheckResponse is the JSON body the PDP returns from /v1/authz/check for BOTH an
// allow and a deny — a DENY is a 200 with Allowed=false, never a 4xx (see the
// migration contract). Reason and MatchedPolicy are non-secret tags/ids only,
// never an attribute value (D-19 no-leak): they are safe to place on the wire and
// in the audit row.
type CheckResponse struct {
	Allowed       bool   `json:"allowed"`
	Reason        string `json:"reason"`
	MatchedPolicy string `json:"matched_policy"`
}
