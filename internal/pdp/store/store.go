// Package store is the PDP's tenant-scoped read surface over PostgreSQL. Every
// read runs inside RunInTenantTx (D-13): the transaction issues
// set_config('app.tenant_id', $1, true) before any query, so RLS scopes every
// joined table to the one tenant and an unset GUC yields zero rows (fail-closed,
// Pitfall 3). No PDP read ever runs as a bare query outside this wrapper.
//
// Wave scope (Plan 02-03): the ABAC reads are live alongside the RBAC gate.
// EffectivePermissions wraps the recursive-CTE query GetEffectivePermissions
// (RBAC). ApplicablePolicies loads the policy heads for (resource_type, action)
// and their typed conditions in two tenant-scoped queries, grouping them into the
// shape the abac evaluator consumes. UserAttributes resolves the subject facts
// server-side (D-07) into a "subject."-prefixed map. Every method runs inside
// RunInTenantTx, so RLS scopes all rows to the tenant (an unset GUC yields zero
// rows, fail-closed).
package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/pdp/abac"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
)

// subjectAttrPrefix namespaces server-resolved subject attributes so they line up
// with the abac evaluator's subject namespace (a stored key "department" becomes
// "subject.department"). It must match abac's nsSubject prefix.
const subjectAttrPrefix = "subject."

// Store reads tenant-scoped RBAC/ABAC data for the PDP through the app_user
// pool. It holds no per-request state; the tenant context is established per call
// by RunInTenantTx, so a single Store is safe to share across goroutines.
type Store struct {
	pool *pgxpool.Pool
}

// New builds a Store over the runtime app_user pool (the non-owner pool the PDP
// connects in cmd/pdp; RLS is enforced for it).
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// EffectivePermissions resolves the subject's effective permission names — the
// permissions of every role assigned to the subject plus every ancestor role
// reached via parent_role_id (D-09/RBAC-03) — as "resource_type:action" strings
// (D-08). The recursive CTE carries a CYCLE guard, so a bad parent_role_id edge
// that forms a cycle terminates instead of looping forever (Pitfall 6).
//
// The read runs inside RunInTenantTx(tenantID): user_roles, roles,
// role_permissions and permissions are all RLS-scoped, so a cross-tenant role
// can never surface (threat T-02-CROSSTENANTROLE). A subject with no roles
// yields an empty slice — the engine turns that into the closed-world DENY; this
// method synthesizes no permission of its own.
//
// tenantID and subjectID are UUID strings (the check request fields). A malformed
// id is a caller error returned as such — never silently treated as "match all".
func (s *Store) EffectivePermissions(ctx context.Context, tenantID, subjectID string) ([]string, error) {
	tenantUUID, err := parseUUID(tenantID)
	if err != nil {
		return nil, fmt.Errorf("store: tenant id: %w", err)
	}
	subjectUUID, err := parseUUID(subjectID)
	if err != nil {
		return nil, fmt.Errorf("store: subject id: %w", err)
	}

	var perms []string
	err = platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		got, qErr := q.GetEffectivePermissions(ctx, gen.GetEffectivePermissionsParams{
			UserID:   subjectUUID,
			TenantID: tenantUUID,
		})
		if qErr != nil {
			return fmt.Errorf("store: get effective permissions: %w", qErr)
		}
		perms = got
		return nil
	})
	if err != nil {
		return nil, err
	}
	return perms, nil
}

// ApplicablePolicies returns the ABAC policies that apply to (resourceType,
// action) for the tenant, each with its AND'd typed conditions, ordered highest
// priority first (the order Evaluate honors as "first matched wins"). It runs two
// reads inside ONE RunInTenantTx so both the policy heads and their conditions
// are resolved under the same tenant RLS context: GetPoliciesForResourceAction
// then GetConditionsForPolicies for the matched ids. An empty result is an empty
// slice, not an error (no applicable policy is a valid, common case).
//
// The conditions are grouped per policy into abac.Policy here so the orchestrator
// and the evaluator never touch raw rows. tenantID is the check request field; a
// malformed id is a caller error returned as such, never treated as "match all".
func (s *Store) ApplicablePolicies(ctx context.Context, tenantID, resourceType, action string) ([]abac.Policy, error) {
	tenantUUID, err := parseUUID(tenantID)
	if err != nil {
		return nil, fmt.Errorf("store: tenant id: %w", err)
	}

	var policies []abac.Policy
	err = platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		heads, qErr := q.GetPoliciesForResourceAction(ctx, gen.GetPoliciesForResourceActionParams{
			TenantID:     tenantUUID,
			ResourceType: resourceType,
			Action:       action,
		})
		if qErr != nil {
			return fmt.Errorf("store: get policies: %w", qErr)
		}
		if len(heads) == 0 {
			return nil
		}

		ids := make([]pgtype.UUID, 0, len(heads))
		for _, h := range heads {
			ids = append(ids, h.ID)
		}

		conds, qErr := q.GetConditionsForPolicies(ctx, gen.GetConditionsForPoliciesParams{
			TenantID: tenantUUID,
			Column2:  ids,
		})
		if qErr != nil {
			return fmt.Errorf("store: get policy conditions: %w", qErr)
		}

		policies = groupPolicies(heads, conds)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return policies, nil
}

// UserAttributes resolves the subject's server-side attributes (D-07/D-11) into a
// map keyed "subject.<key>" — the only trusted source of subject facts. It runs
// inside RunInTenantTx (RLS-scoped). A subject with no attributes yields an empty
// (non-nil) map; a caller-supplied subject.* context key is never consulted here.
func (s *Store) UserAttributes(ctx context.Context, tenantID, subjectID string) (map[string]string, error) {
	tenantUUID, err := parseUUID(tenantID)
	if err != nil {
		return nil, fmt.Errorf("store: tenant id: %w", err)
	}
	subjectUUID, err := parseUUID(subjectID)
	if err != nil {
		return nil, fmt.Errorf("store: subject id: %w", err)
	}

	attrs := make(map[string]string)
	err = platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		rows, qErr := q.GetUserAttributes(ctx, gen.GetUserAttributesParams{
			TenantID: tenantUUID,
			UserID:   subjectUUID,
		})
		if qErr != nil {
			return fmt.Errorf("store: get user attributes: %w", qErr)
		}
		for _, row := range rows {
			attrs[subjectAttrPrefix+row.Key] = row.Value
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return attrs, nil
}

// groupPolicies turns the policy heads (ordered priority DESC) and the flat
// condition rows into the abac.Policy slice, preserving head order. Conditions
// are grouped by policy id; a head with no conditions matches vacuously.
func groupPolicies(heads []gen.GetPoliciesForResourceActionRow, conds []gen.GetConditionsForPoliciesRow) []abac.Policy {
	byPolicy := make(map[string][]abac.Condition, len(heads))
	for _, c := range conds {
		id := uuidString(c.PolicyID)
		byPolicy[id] = append(byPolicy[id], abac.Condition{
			AttributeKey: c.AttributeKey,
			Operator:     c.Operator,
			Value:        c.Value,
			ValueType:    c.ValueType,
		})
	}

	policies := make([]abac.Policy, 0, len(heads))
	for _, h := range heads {
		id := uuidString(h.ID)
		policies = append(policies, abac.Policy{
			ID:         id,
			Effect:     abac.Effect(h.Effect),
			Conditions: byPolicy[id],
		})
	}
	return policies
}

// uuidString renders a pgtype.UUID as its canonical string for use as a map key
// and as the policy id surfaced in the decision.
func uuidString(id pgtype.UUID) string {
	return uuid.UUID(id.Bytes).String()
}

// parseUUID converts a UUID string into a valid pgtype.UUID query parameter.
func parseUUID(s string) (pgtype.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("parse uuid %q: %w", s, err)
	}
	return pgtype.UUID{Bytes: id, Valid: true}, nil
}
