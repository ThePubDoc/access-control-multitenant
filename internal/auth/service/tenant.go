// Package service holds the auth domain logic: tenant + admin seeding and the
// login flow. It depends on the platform primitives (db.RunInTenantTx for
// RLS-scoped access, crypto for argon2id, jwt.Signer for EdDSA issuance,
// audit.Writer for the synchronous audit trail, and the Redis client for the
// brute-force counter) through their exported surfaces — never reimplementing
// them.
package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	gen "github.com/thepubdoc/access-control-multitenant/internal/auth/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/crypto"
	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
)

// Base role names seeded for every tenant (D-10, D-31): the coarse-grain roles
// the RBAC model starts from. The admin user is assigned RoleTenantAdmin. The
// demo hierarchy (D-21) adds RoleApprover between admin and member to prove
// RBAC-03 inheritance (approver inherits member's permissions via parent_role_id).
const (
	RoleTenantAdmin = "tenant_admin"
	RoleApprover    = "approver"
	RoleMember      = "member"
)

// Demo permission names (D-21), structured resource_type:action (D-08).
const (
	PermExpenseApprove = "expense:approve"
	PermExpenseRead    = "expense:read"
	PermUserCreate     = "user:create"

	// PermAdminWildcard is the admin "*:*" permission (D-08 wildcard) the demo
	// tenant_admin holds: it RBAC-grants every resource_type:action so the admin can
	// drive the full demo — user CRUD + role assignment, expense create/list — through
	// the gateway. RBAC is a GATE only: the (expense, approve) ABAC allow-policy still
	// applies, so even *:* cannot approve an expense without the matching department/
	// approval_limit subject attributes (which the admin deliberately lacks — only the
	// demo approver can approve). This is what makes the README/compose demo and the
	// e2e user-CRUD + expense-lifecycle flows runnable while keeping the ABAC headline
	// (approver-only, within-limit) intact.
	PermAdminWildcard = "*:*"
)

// Demo approver user + its server-resolved attributes (D-21/D-11). The attribute
// values are whole-number `number` value_type — money is modelled as a plain
// integer amount for the demo, NOT cents (A6 decision documented).
const (
	demoApproverEmailDomain = ".demo.test"
	attrDepartment          = "department"
	attrApprovalLimit       = "approval_limit"
	demoDepartment          = "sales"
	demoApprovalLimit       = "1000"
	// demoApproverPassword is a dev-only seed credential (>= 12 chars, D-26).
	demoApproverPassword = "approver-demo-password" //nolint:gosec // dev-only seed credential, not a hardcoded production secret
)

// statusActive is the active lifecycle status for a seeded tenant/user (D-25).
const statusActive = "active"

// TenantService seeds tenants and their first admin user. It holds the app_user
// pool and runs all writes through RunInTenantTx so each row is created under
// the new tenant's RLS context.
type TenantService struct {
	pool *pgxpool.Pool
}

// NewTenantService returns a TenantService bound to the app_user pool.
func NewTenantService(pool *pgxpool.Pool) *TenantService {
	return &TenantService{pool: pool}
}

// CreateTenantWithAdmin creates a tenant and seeds its first admin user (TEN-01,
// D-10). In one tenant-scoped transaction it: creates the tenant row, hashes the
// admin password with argon2id (crypto.Hash — never bcrypt), creates the admin
// user, ensures the base roles (tenant_admin, member) exist, and assigns
// tenant_admin to the admin. It returns the new tenant and user ids.
//
// All writes run inside RunInTenantTx(tenantID) so they are scoped by the same
// RLS policy as runtime queries; even seeding cannot escape tenant isolation.
func (s *TenantService) CreateTenantWithAdmin(ctx context.Context, slug, adminEmail, adminPassword string) (tenantID, userID string, err error) {
	tenantUUID, err := newUUIDv7()
	if err != nil {
		return "", "", err
	}
	userUUID, err := newUUIDv7()
	if err != nil {
		return "", "", err
	}

	passwordHash, err := crypto.Hash(adminPassword)
	if err != nil {
		return "", "", fmt.Errorf("service: hash admin password: %w", err)
	}

	tenantPg := toPgUUID(tenantUUID)
	userPg := toPgUUID(userUUID)

	txErr := platformdb.RunInTenantTx(ctx, s.pool, tenantUUID.String(), func(q *gen.Queries) error {
		if _, err := q.CreateTenant(ctx, gen.CreateTenantParams{
			ID:     tenantPg,
			Slug:   slug,
			Status: statusActive,
		}); err != nil {
			return fmt.Errorf("create tenant: %w", err)
		}

		if _, err := q.CreateUser(ctx, gen.CreateUserParams{
			ID:           userPg,
			TenantID:     tenantPg,
			Email:        adminEmail,
			PasswordHash: passwordHash,
			Status:       statusActive,
		}); err != nil {
			return fmt.Errorf("create admin user: %w", err)
		}

		adminRoleID, err := ensureRole(ctx, q, tenantPg, RoleTenantAdmin)
		if err != nil {
			return err
		}
		if _, err := ensureRole(ctx, q, tenantPg, RoleMember); err != nil {
			return err
		}

		if err := q.AssignUserRole(ctx, gen.AssignUserRoleParams{
			UserID:   userPg,
			RoleID:   adminRoleID,
			TenantID: tenantPg,
		}); err != nil {
			return fmt.Errorf("assign tenant_admin: %w", err)
		}
		return nil
	})
	if txErr != nil {
		return "", "", fmt.Errorf("service: create tenant with admin: %w", txErr)
	}

	return tenantUUID.String(), userUUID.String(), nil
}

// SeedTenantWithAdmin is the IDEMPOTENT seed entrypoint (D-10): it creates the
// tenant + admin + base roles only if the tenant's slug does not already exist,
// and is a no-op (returning the existing ids, created=false) on a re-run. This is
// what makes `make seed` safe to run repeatedly — running it twice leaves exactly
// one tenant per slug, one admin each, and the base roles, with no duplicates and
// no error.
//
// Existence is decided by the slug routing lookup (GetTenantBySlug), which is
// permitted outside a tenant RLS context by the tenant_slug_lookup policy (00003).
// On a fresh slug it delegates to CreateTenantWithAdmin (the TEN-01 path).
func (s *TenantService) SeedTenantWithAdmin(ctx context.Context, slug, adminEmail, adminPassword string) (tenantID, userID string, created bool, err error) {
	existing, lookupErr := gen.New(s.pool).GetTenantBySlug(ctx, slug)
	if lookupErr == nil {
		// Tenant already seeded: idempotent no-op. The admin user id is resolved
		// inside the tenant's RLS context so a re-run still returns real ids.
		tid := pgUUIDString(existing.ID)
		uid, resolveErr := s.adminUserID(ctx, tid, existing.ID, adminEmail)
		if resolveErr != nil {
			return "", "", false, resolveErr
		}
		return tid, uid, false, nil
	}
	if !errors.Is(lookupErr, pgx.ErrNoRows) {
		return "", "", false, fmt.Errorf("service: seed lookup tenant %q: %w", slug, lookupErr)
	}

	tid, uid, createErr := s.CreateTenantWithAdmin(ctx, slug, adminEmail, adminPassword)
	if createErr != nil {
		return "", "", false, createErr
	}
	return tid, uid, true, nil
}

// adminUserID resolves the existing admin user's id for a seeded tenant (used on
// an idempotent re-run). It reads inside the tenant's RLS context.
func (s *TenantService) adminUserID(ctx context.Context, tenantID string, tenantPg pgtype.UUID, adminEmail string) (string, error) {
	var id string
	err := platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		u, qErr := q.GetUserByTenantAndEmail(ctx, gen.GetUserByTenantAndEmailParams{
			TenantID: tenantPg,
			Email:    adminEmail,
		})
		if qErr != nil {
			return qErr
		}
		id = pgUUIDString(u.ID)
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("service: resolve seeded admin %q: %w", adminEmail, err)
	}
	return id, nil
}

// SeedDemoFixtures provisions the D-21 demo data for an already-seeded tenant,
// idempotently and inside one tenant-scoped transaction. It gives the cache/role
// guarantee tests (TestRoleHierarchyInheritance, TestABACDepartmentAmount,
// TestRuntimeChangeReflected) and the Phase-4 cross-service demo real data:
//
//   - permissions expense:approve, expense:read, user:create;
//   - roles tenant_admin > approver > member, with the approver.parent_role_id ->
//     member hierarchy edge (RBAC-03);
//   - role_permissions: member gets expense:read; approver gets expense:approve;
//   - a demo non-admin user (approver@<slug>.demo.test) assigned the approver
//     role, with user_attributes department=sales, approval_limit=1000;
//   - the expense:approve allow-policy with the two @-RHS conditions
//     (subject.department eq @resource.department; resource.amount lte
//     @subject.approval_limit).
//
// Every step checks existence first (or uses ON CONFLICT), so a second run is a
// no-op. tenantID is the existing tenant id (from SeedTenantWithAdmin).
func (s *TenantService) SeedDemoFixtures(ctx context.Context, tenantID string) error {
	tenantUUID, err := uuid.Parse(tenantID)
	if err != nil {
		return fmt.Errorf("service: seed demo fixtures: tenant id: %w", err)
	}
	tenantPg := toPgUUID(tenantUUID)
	slug := tenantID[len(tenantID)-12:]

	txErr := platformdb.RunInTenantTx(ctx, s.pool, tenantID, func(q *gen.Queries) error {
		// 1. Permissions (idempotent: created only if absent).
		approvePerm, err := ensurePermission(ctx, q, tenantPg, PermExpenseApprove)
		if err != nil {
			return err
		}
		readPerm, err := ensurePermission(ctx, q, tenantPg, PermExpenseRead)
		if err != nil {
			return err
		}
		if _, err := ensurePermission(ctx, q, tenantPg, PermUserCreate); err != nil {
			return err
		}

		// The admin wildcard permission (RBAC gate for every action). Idempotent.
		adminPerm, err := ensurePermission(ctx, q, tenantPg, PermAdminWildcard)
		if err != nil {
			return err
		}

		// 2. Roles + hierarchy edge: approver.parent_role_id -> member (RBAC-03).
		memberRole, err := ensureRole(ctx, q, tenantPg, RoleMember)
		if err != nil {
			return err
		}
		approverRole, err := ensureRole(ctx, q, tenantPg, RoleApprover)
		if err != nil {
			return err
		}
		adminRole, err := ensureRole(ctx, q, tenantPg, RoleTenantAdmin)
		if err != nil {
			return err
		}
		if err := q.SetRoleParent(ctx, gen.SetRoleParentParams{
			TenantID:     tenantPg,
			ID:           approverRole,
			ParentRoleID: memberRole, // approver inherits member's permissions
		}); err != nil {
			return fmt.Errorf("set approver parent: %w", err)
		}

		// 3. role_permissions: member -> expense:read; approver -> expense:approve
		//    (approver also inherits expense:read through the hierarchy edge);
		//    tenant_admin -> *:* (RBAC-grants every action so the admin can run the
		//    full demo; the (expense, approve) ABAC policy still gates approval).
		if err := q.AssignPermissionToRole(ctx, gen.AssignPermissionToRoleParams{
			RoleID: memberRole, PermissionID: readPerm, TenantID: tenantPg,
		}); err != nil {
			return fmt.Errorf("grant expense:read to member: %w", err)
		}
		if err := q.AssignPermissionToRole(ctx, gen.AssignPermissionToRoleParams{
			RoleID: approverRole, PermissionID: approvePerm, TenantID: tenantPg,
		}); err != nil {
			return fmt.Errorf("grant expense:approve to approver: %w", err)
		}
		if err := q.AssignPermissionToRole(ctx, gen.AssignPermissionToRoleParams{
			RoleID: adminRole, PermissionID: adminPerm, TenantID: tenantPg,
		}); err != nil {
			return fmt.Errorf("grant *:* to tenant_admin: %w", err)
		}

		// 4. Demo approver user + attributes (server-resolved, D-07/D-11).
		approverUser, err := ensureUser(ctx, q, tenantPg, "approver@"+slug+demoApproverEmailDomain)
		if err != nil {
			return err
		}
		if err := q.AssignUserRole(ctx, gen.AssignUserRoleParams{
			UserID: approverUser, RoleID: approverRole, TenantID: tenantPg,
		}); err != nil {
			return fmt.Errorf("assign approver role: %w", err)
		}
		if err := upsertAttr(ctx, q, tenantPg, approverUser, attrDepartment, demoDepartment, "string"); err != nil {
			return err
		}
		if err := upsertAttr(ctx, q, tenantPg, approverUser, attrApprovalLimit, demoApprovalLimit, "number"); err != nil {
			return err
		}

		// 5. The expense:approve allow-policy with its two @-RHS conditions (A2).
		return ensureExpenseApprovePolicy(ctx, q, tenantPg)
	})
	if txErr != nil {
		return fmt.Errorf("service: seed demo fixtures for tenant %q: %w", tenantID, txErr)
	}
	return nil
}

// ensurePermission returns the id of the named permission, creating it if absent.
// permissions has no unique-name constraint, so existence is checked first to
// keep the seed idempotent.
func ensurePermission(ctx context.Context, q *gen.Queries, tenantPg pgtype.UUID, name string) (pgtype.UUID, error) {
	existing, err := q.GetPermissionByName(ctx, gen.GetPermissionByNameParams{TenantID: tenantPg, Name: name})
	if err == nil {
		return existing.ID, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return pgtype.UUID{}, fmt.Errorf("lookup permission %q: %w", name, err)
	}
	permUUID, err := newUUIDv7()
	if err != nil {
		return pgtype.UUID{}, err
	}
	created, err := q.CreatePermission(ctx, gen.CreatePermissionParams{
		ID: toPgUUID(permUUID), TenantID: tenantPg, Name: name,
	})
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("create permission %q: %w", name, err)
	}
	return created.ID, nil
}

// ensureUser returns the id of the user with the given email in the tenant,
// creating it (with a dev-only password hash) if absent.
func ensureUser(ctx context.Context, q *gen.Queries, tenantPg pgtype.UUID, email string) (pgtype.UUID, error) {
	existing, err := q.GetUserByTenantAndEmail(ctx, gen.GetUserByTenantAndEmailParams{TenantID: tenantPg, Email: email})
	if err == nil {
		return existing.ID, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return pgtype.UUID{}, fmt.Errorf("lookup user %q: %w", email, err)
	}
	passwordHash, err := crypto.Hash(demoApproverPassword)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("hash demo user password: %w", err)
	}
	userUUID, err := newUUIDv7()
	if err != nil {
		return pgtype.UUID{}, err
	}
	created, err := q.CreateUser(ctx, gen.CreateUserParams{
		ID: toPgUUID(userUUID), TenantID: tenantPg, Email: email, PasswordHash: passwordHash, Status: statusActive,
	})
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("create demo user %q: %w", email, err)
	}
	return created.ID, nil
}

// upsertAttr writes one server-resolved subject attribute (idempotent via the
// query's ON CONFLICT).
func upsertAttr(ctx context.Context, q *gen.Queries, tenantPg, userPg pgtype.UUID, key, value, valueType string) error {
	id, err := newUUIDv7()
	if err != nil {
		return err
	}
	if err := q.UpsertUserAttribute(ctx, gen.UpsertUserAttributeParams{
		ID: toPgUUID(id), UserID: userPg, TenantID: tenantPg, Key: key, Value: value, ValueType: valueType,
	}); err != nil {
		return fmt.Errorf("upsert attribute %q: %w", key, err)
	}
	return nil
}

// ensureExpenseApprovePolicy creates the demo allow-policy and its two @-RHS
// conditions only if no policy yet exists for (expense, approve) — keeping the
// seed idempotent without a unique constraint on policies.
func ensureExpenseApprovePolicy(ctx context.Context, q *gen.Queries, tenantPg pgtype.UUID) error {
	count, err := q.CountPoliciesForResourceAction(ctx, gen.CountPoliciesForResourceActionParams{
		TenantID: tenantPg, ResourceType: "expense", Action: "approve",
	})
	if err != nil {
		return fmt.Errorf("count expense:approve policies: %w", err)
	}
	if count > 0 {
		return nil // already seeded
	}

	policyUUID, err := newUUIDv7()
	if err != nil {
		return err
	}
	policy, err := q.CreatePolicy(ctx, gen.CreatePolicyParams{
		ID: toPgUUID(policyUUID), TenantID: tenantPg,
		ResourceType: "expense", Action: "approve", Effect: "allow", Priority: 0,
	})
	if err != nil {
		return fmt.Errorf("create expense:approve policy: %w", err)
	}

	// Two AND'd conditions encoding the PDF expense rule via @-RHS references (A2).
	conds := []struct {
		key, op, value, valueType string
	}{
		{attributeKey("subject", attrDepartment), "eq", "@resource.department", "string"},
		{attributeKey("resource", "amount"), "lte", "@subject." + attrApprovalLimit, "number"},
	}
	for _, c := range conds {
		condUUID, err := newUUIDv7()
		if err != nil {
			return err
		}
		if err := q.CreatePolicyCondition(ctx, gen.CreatePolicyConditionParams{
			ID: toPgUUID(condUUID), PolicyID: policy.ID, TenantID: tenantPg,
			AttributeKey: c.key, Operator: c.op, Value: c.value, ValueType: c.valueType,
		}); err != nil {
			return fmt.Errorf("create policy condition %q: %w", c.key, err)
		}
	}
	return nil
}

// attributeKey joins a namespace and a key into the stored attribute_key form
// ("subject.department", "resource.amount").
func attributeKey(namespace, key string) string {
	return namespace + "." + key
}

// ensureRole returns the id of the named role in the tenant, creating it (as a
// hierarchy root, parent_role_id NULL) if it does not yet exist. This makes the
// base-role seeding idempotent within the transaction.
func ensureRole(ctx context.Context, q *gen.Queries, tenantPg pgtype.UUID, name string) (pgtype.UUID, error) {
	existing, err := q.GetRoleByName(ctx, gen.GetRoleByNameParams{TenantID: tenantPg, Name: name})
	if err == nil {
		return existing.ID, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return pgtype.UUID{}, fmt.Errorf("lookup role %q: %w", name, err)
	}

	roleUUID, err := newUUIDv7()
	if err != nil {
		return pgtype.UUID{}, err
	}
	created, err := q.CreateRole(ctx, gen.CreateRoleParams{
		ID:       toPgUUID(roleUUID),
		TenantID: tenantPg,
		Name:     name,
		// ParentRoleID left zero-valued (Valid=false) => SQL NULL: a hierarchy root.
	})
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("create role %q: %w", name, err)
	}
	return created.ID, nil
}
