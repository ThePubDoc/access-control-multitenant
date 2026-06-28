// Package db owns the runtime data layer: the pgxpool runtime connection, the
// goose migration runner, and RunInTenantTx — the single SET LOCAL tenant
// wrapper every tenant-scoped query in the codebase flows through (D-13).
package db

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/thepubdoc/access-control-multitenant/migrations"
)

// RunMigrations applies the embedded goose migrations as migrations_user (the
// table owner). It deliberately opens a SEPARATE database/sql handle via the
// pgx stdlib adapter — goose.NewProvider needs a *sql.DB and must NEVER be
// wired to the runtime pgxpool (Pitfall 1). The owner/non-owner split is the
// mechanism that prevents the table-owner RLS bypass (Pitfall 2): schema is
// applied as the owner here; all runtime queries run as the non-owner app_user.
func RunMigrations(ctx context.Context, migrationsDSN string) error {
	connCfg, err := pgx.ParseConfig(migrationsDSN)
	if err != nil {
		return fmt.Errorf("db: parse migrations dsn: %w", err)
	}
	sqlDB := stdlib.OpenDB(*connCfg)

	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		return fmt.Errorf("db: ping migrations connection: %w", err)
	}

	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS)
	if err != nil {
		_ = sqlDB.Close()
		return fmt.Errorf("db: build goose provider: %w", err)
	}
	// provider.Close closes the supplied *sql.DB, so we close only the provider.
	defer func() { _ = provider.Close() }()

	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("db: apply migrations: %w", err)
	}
	return nil
}
