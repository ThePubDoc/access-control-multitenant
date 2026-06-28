// Command seed is the idempotent demo-data entrypoint (D-10, D-32). It populates
// the two demo tenants the Phase 1 demo and the cross-tenant IDOR test rely on:
//
//	acme   + admin@acme.test     (role tenant_admin; base role member also seeded)
//	globex + admin@globex.test   (role tenant_admin; base role member also seeded)
//
// It is SAFE TO RE-RUN (`make seed` twice): each tenant is created only if its
// slug does not already exist, so a second run leaves exactly two tenants, two
// admins, and the base roles with no duplicates and no error.
//
// Boot order mirrors cmd/auth: load config (fail-fast), apply migrations as the
// owner (so a fresh database is seedable without first starting the auth
// service), then connect the runtime app_user pool and seed through the
// RLS-scoped TenantService.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/thepubdoc/access-control-multitenant/internal/auth/service"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/db"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// seedTimeout bounds the whole seed run.
const seedTimeout = 60 * time.Second

// seedTenant is one demo tenant + its admin to seed.
type seedTenant struct {
	slug          string
	adminEmail    string
	adminPassword string
}

// demoTenants is the fixed demo set (D-31): acme + globex, one admin each. The
// passwords satisfy the >= 12-char policy (D-26) and are dev-only.
var demoTenants = []seedTenant{
	{slug: "acme", adminEmail: "admin@acme.test", adminPassword: "acme-admin-password"},       //nolint:gosec // dev-only seed credential, not a hardcoded production secret
	{slug: "globex", adminEmail: "admin@globex.test", adminPassword: "globex-admin-password"}, //nolint:gosec // dev-only seed credential, not a hardcoded production secret
}

func main() {
	if err := run(); err != nil {
		println("seed: fatal:", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg := config.MustLoad()
	log := logging.New(cfg.LogLevel)

	ctx, cancel := context.WithTimeout(context.Background(), seedTimeout)
	defer cancel()

	// Apply migrations as the owner so a fresh DB is seedable on its own (D-14).
	log.Info().Msg("seed: applying migrations as migrations_user")
	if err := db.RunMigrations(ctx, cfg.MigrationsDSN); err != nil {
		return fmt.Errorf("seed: migrate: %w", err)
	}

	// Connect the runtime pool as the non-owner app_user; seeding runs through the
	// same RLS-scoped data layer as production writes.
	pool, err := db.Connect(ctx, cfg.AppDSN, db.PoolConfig{
		MaxConns:        cfg.PoolMaxConns,
		MinConns:        cfg.PoolMinConns,
		ConnectAttempts: cfg.ConnectAttempts,
	})
	if err != nil {
		return fmt.Errorf("seed: connect pool: %w", err)
	}
	defer pool.Close()

	tenantSvc := service.NewTenantService(pool)
	for _, t := range demoTenants {
		tid, uid, created, seedErr := tenantSvc.SeedTenantWithAdmin(ctx, t.slug, t.adminEmail, t.adminPassword)
		if seedErr != nil {
			return fmt.Errorf("seed: tenant %q: %w", t.slug, seedErr)
		}

		// D-21: extend each tenant with the demo RBAC/ABAC fixtures the cache/role
		// guarantee tests and the Phase-4 cross-service demo rely on — permissions,
		// the tenant_admin > approver > member hierarchy, role_permissions, a demo
		// approver user with department + approval_limit attributes, and the
		// expense:approve allow-policy with its two @-RHS conditions. Idempotent.
		if seedErr := tenantSvc.SeedDemoFixtures(ctx, tid); seedErr != nil {
			return fmt.Errorf("seed: demo fixtures for tenant %q: %w", t.slug, seedErr)
		}

		// D-10 / Phase 4: seed a within-limit + an over-limit demo expense per tenant
		// (created by the demo approver) so the e2e harness and the README/compose
		// demo have the ABAC 200/403 and cross-tenant IDOR fixtures. Idempotent
		// (count-guarded), so a re-run leaves exactly the demo pair.
		if seedErr := tenantSvc.SeedDemoExpenses(ctx, tid); seedErr != nil {
			return fmt.Errorf("seed: demo expenses for tenant %q: %w", t.slug, seedErr)
		}

		log.Info().
			Str("slug", t.slug).
			Str("tenant_id", tid).
			Str("admin_user_id", uid).
			Bool("created", created).
			Msg("seed: tenant ready (with demo fixtures + expenses)")
	}

	log.Info().Int("tenants", len(demoTenants)).Msg("seed: done (idempotent)")
	return nil
}
