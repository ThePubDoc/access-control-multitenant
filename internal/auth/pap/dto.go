package pap

import (
	"encoding/json"
	"net/http"
	"strings"
)

// Request/response DTOs for the PAP endpoints. They are deliberately minimal —
// admin payloads are small and the validation is lightweight presence/enum
// checks (the DB CHECK constraints are the authoritative guard on effect,
// operator, and value_type). JSON field names match the REST contract in
// 02-RESEARCH § PAP.

// createRoleRequest is the POST /roles body. ParentRoleID is optional (a
// hierarchy edge); empty means a root role.
type createRoleRequest struct {
	Name         string `json:"name"`
	ParentRoleID string `json:"parent_role_id"`
}

// createPermissionRequest is the POST /permissions body (resource_type:action).
type createPermissionRequest struct {
	Name string `json:"name"`
}

// assignPermissionRequest is the POST /roles/{roleID}/permissions body.
type assignPermissionRequest struct {
	PermissionID string `json:"permission_id"`
}

// assignRoleRequest is the POST /users/{userID}/roles body.
type assignRoleRequest struct {
	RoleID string `json:"role_id"`
}

// createPolicyRequest is the POST /policies body: a policy head plus its AND'd
// typed conditions.
type createPolicyRequest struct {
	ResourceType string               `json:"resource_type"`
	Action       string               `json:"action"`
	Effect       string               `json:"effect"`
	Priority     int32                `json:"priority"`
	Conditions   []policyConditionDTO `json:"conditions"`
}

// policyConditionDTO is one typed condition row (D-10/D-12). Value may be a
// literal or an "@attr" dynamic reference (A2).
type policyConditionDTO struct {
	AttributeKey string `json:"attribute_key"`
	Operator     string `json:"operator"`
	Value        string `json:"value"`
	ValueType    string `json:"value_type"`
}

// validate checks the required fields and the closed enums for effect. Operator
// and value_type are validated by the DB CHECK constraints; an invalid value
// surfaces as a 500 from the failed INSERT, which is acceptable for an admin
// endpoint (no enumeration concern). Returns a message and false when invalid.
func (b createPolicyRequest) validate() (string, bool) {
	if strings.TrimSpace(b.ResourceType) == "" {
		return "resource_type is required", false
	}
	if strings.TrimSpace(b.Action) == "" {
		return "action is required", false
	}
	if b.Effect != "allow" && b.Effect != "deny" {
		return "effect must be 'allow' or 'deny'", false
	}
	for _, c := range b.Conditions {
		if strings.TrimSpace(c.AttributeKey) == "" || strings.TrimSpace(c.Operator) == "" || strings.TrimSpace(c.ValueType) == "" {
			return "each condition requires attribute_key, operator, and value_type", false
		}
	}
	return "", true
}

// upsertAttributeRequest is the PUT /users/{userID}/attributes body.
type upsertAttributeRequest struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	ValueType string `json:"value_type"`
}

// validate checks the required fields and the value_type enum.
func (b upsertAttributeRequest) validate() (string, bool) {
	if strings.TrimSpace(b.Key) == "" {
		return "key is required", false
	}
	switch b.ValueType {
	case "string", "number", "bool":
	default:
		return "value_type must be 'string', 'number', or 'bool'", false
	}
	return "", true
}

// idResponse is the 201 body for a create, returning the new resource id.
type idResponse struct {
	ID string `json:"id"`
}

// writeCreated writes a 201 with the JSON body.
func writeCreated(w http.ResponseWriter, body idResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(body)
}

// writeNoContent writes a 204 for a successful assignment/upsert with no body.
func writeNoContent(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNoContent)
}
