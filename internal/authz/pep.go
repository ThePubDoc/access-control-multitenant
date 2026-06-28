package authz

// ReasonPDPUnavailable is the fail-closed reason: the PEP could not obtain a
// decision from the PDP (error, timeout, non-200, or unparseable body) and denied
// by default (D-18, threat T-02-FAILOPEN).
const ReasonPDPUnavailable = "pdp_unavailable"

// Request is the PEP-side input to an authorization check, mirroring the retired
// proto CheckPermissionRequest (D-05). It is the Go-native type call sites build;
// the client (client.go) marshals it into the wire CheckRequest. Context holds
// CALLER-SUPPLIED resource.* / env.* attributes only; subject.* keys are ignored
// server-side (D-07).
type Request struct {
	TenantID     string
	SubjectID    string
	ResourceType string
	ResourceID   string
	Action       string
	Context      map[string]string
}

// Decision is the PEP-side verdict, mirroring the retired CheckPermissionResponse
// (D-05). Reason and MatchedPolicy are non-secret tags/ids. The client maps the
// wire CheckResponse into this type; on any fault it returns a fail-closed DENY
// with Reason ReasonPDPUnavailable (never an error). See client.go for the call.
type Decision struct {
	Allowed       bool
	Reason        string
	MatchedPolicy string
}
