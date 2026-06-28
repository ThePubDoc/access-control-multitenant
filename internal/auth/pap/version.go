// Package pap is the Policy Administration Point (RBAC-01, D-17): the
// tenant_admin-gated REST surface on the auth/IAM service for runtime
// role/permission/policy/assignment administration. Every mutation runs inside
// RunInTenantTx (tenant RLS), is audited via audit.Writer, and INCRs the
// appropriate Redis version counter so the PDP's cached decisions invalidate
// within one cache cycle (D-14/D-16). The PDP stays a pure read-only decision
// service; the PAP is the ONLY writer of the version counters.
package pap

import (
	"context"
	"fmt"

	goredis "github.com/redis/go-redis/v9"

	platformredis "github.com/thepubdoc/access-control-multitenant/internal/platform/redis"
)

// VersionBumper INCRs the shared Redis decision-version counters (D-16). It is
// the auth service's half of the SCAN-free invalidation contract: the PDP READS
// these counters into its cache key, the PAP INCRs them on mutation, and there is
// no invalidate RPC between the two services. A definition change bumps the
// tenant counter (invalidating all of a tenant's cached decisions); an assignment
// or attribute change bumps a single user's counter.
//
// The keys are constructed ONLY via the platform redis builders (PITFALLS 7), so
// the PDP and PAP agree on the exact key shape with no inline strings.
type VersionBumper struct {
	rdb *goredis.Client
}

// NewVersionBumper returns a VersionBumper bound to the shared Redis client.
func NewVersionBumper(rdb *goredis.Client) *VersionBumper {
	return &VersionBumper{rdb: rdb}
}

// BumpTenantVersion INCRs authz:ver:t:{tenant}. Call it after a role, permission,
// or policy DEFINITION change: every cached decision for the tenant is logically
// invalidated because the next decision is computed under a higher vt segment.
func (b *VersionBumper) BumpTenantVersion(ctx context.Context, tenantID string) error {
	if err := b.rdb.Incr(ctx, platformredis.TenantVersionKey(tenantID)).Err(); err != nil {
		return fmt.Errorf("pap: bump tenant version %q: %w", tenantID, err)
	}
	return nil
}

// BumpUserVersion INCRs authz:ver:u:{tenant}:{user}. Call it after a user's role
// ASSIGNMENT or attribute change: only that user's cached decisions are
// invalidated (the next decision for the user is computed under a higher vu
// segment).
func (b *VersionBumper) BumpUserVersion(ctx context.Context, tenantID, userID string) error {
	if err := b.rdb.Incr(ctx, platformredis.UserVersionKey(tenantID, userID)).Err(); err != nil {
		return fmt.Errorf("pap: bump user version %q/%q: %w", tenantID, userID, err)
	}
	return nil
}
