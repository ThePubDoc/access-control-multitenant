// Package testsupport spins real Postgres + Redis containers for integration
// and guarantee tests (D-22). StartPostgres reproduces the production role
// model: it creates migrations_user (owner) + app_user (non-owner), applies the
// goose migrations as the owner, and exposes role-scoped accessors so a test
// can prove RLS isolation as the runtime role rather than as a superuser.
package testsupport

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	pgmod "github.com/testcontainers/testcontainers-go/modules/postgres"
	redismod "github.com/testcontainers/testcontainers-go/modules/redis"
	"github.com/testcontainers/testcontainers-go/wait"

	platformdb "github.com/thepubdoc/access-control-multitenant/internal/platform/db"
)

const (
	testDB             = "access_control"
	superUser          = "postgres"
	superPassword      = "postgres"
	migrationsUser     = "migrations_user"
	migrationsPassword = "migrations_pw"
	appUser            = "app_user"
	appPassword        = "app_pw"

	postgresImage = "postgres:16-alpine"
	redisImage    = "redis:7-alpine"
)

// roleSetupSQL mirrors deploy/initdb/00-roles.sql but is executed by the test
// harness as the superuser before migrations run. Keep the two in sync.
const roleSetupSQL = `
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'migrations_user') THEN
        CREATE ROLE migrations_user LOGIN PASSWORD 'migrations_pw'
            NOSUPERUSER NOBYPASSRLS NOCREATEDB;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_user') THEN
        CREATE ROLE app_user LOGIN PASSWORD 'app_pw'
            NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END
$$;
GRANT ALL ON SCHEMA public TO migrations_user;
GRANT USAGE ON SCHEMA public TO app_user;
`

// PostgresEnv exposes role-scoped accessors to the running Postgres container.
type PostgresEnv struct {
	appDSN        string
	migrationsDSN string
	appPool       *pgxpool.Pool
}

// AppPool returns a pgxpool connected as the non-owner app_user — the role the
// runtime uses and the one against which RLS isolation must be proven.
func (e *PostgresEnv) AppPool() *pgxpool.Pool { return e.appPool }

// AppDSN is the app_user connection string.
func (e *PostgresEnv) AppDSN() string { return e.appDSN }

// MigrationsDSN is the migrations_user (owner) connection string.
func (e *PostgresEnv) MigrationsDSN() string { return e.migrationsDSN }

// MigrationsConn opens a fresh connection as migrations_user (the table owner),
// used by tests to seed fixtures without going through tenant RLS context.
// The caller must Close the returned connection.
func (e *PostgresEnv) MigrationsConn(ctx context.Context) (*pgx.Conn, error) {
	return pgx.Connect(ctx, e.migrationsDSN)
}

// StartPostgres starts a Postgres container, creates the two roles, applies the
// goose migrations as the owner, and returns role-scoped accessors. All cleanup
// is registered via t.Cleanup. The test is skipped if Docker is unavailable.
func StartPostgres(t testing.TB) *PostgresEnv {
	t.Helper()
	ctx := context.Background()

	ctr, err := pgmod.Run(ctx, postgresImage,
		pgmod.WithDatabase(testDB),
		pgmod.WithUsername(superUser),
		pgmod.WithPassword(superPassword),
		pgmod.BasicWaitStrategies(),
	)
	if err != nil {
		t.Fatalf("testsupport: start postgres: %v", err)
	}
	t.Cleanup(func() {
		_ = ctr.Terminate(context.Background())
	})

	superDSN, err := ctr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("testsupport: postgres connection string: %v", err)
	}

	// Create roles as the superuser (mirrors the docker init SQL).
	superConn, err := pgx.Connect(ctx, superDSN)
	if err != nil {
		t.Fatalf("testsupport: connect superuser: %v", err)
	}
	if _, err := superConn.Exec(ctx, roleSetupSQL); err != nil {
		_ = superConn.Close(ctx)
		t.Fatalf("testsupport: create roles: %v", err)
	}
	_ = superConn.Close(ctx)

	host, port, err := hostPort(superDSN)
	if err != nil {
		t.Fatalf("testsupport: parse host/port: %v", err)
	}
	migrationsDSN := roleDSN(migrationsUser, migrationsPassword, host, port, testDB)
	appDSN := roleDSN(appUser, appPassword, host, port, testDB)

	// Apply migrations as the owner (migrations_user). Tables are owned by it;
	// app_user is a non-owner so RLS (with FORCE) is enforced for the runtime.
	if err := platformdb.RunMigrations(ctx, migrationsDSN); err != nil {
		t.Fatalf("testsupport: run migrations: %v", err)
	}

	appPool, err := platformdb.Connect(ctx, appDSN, platformdb.PoolConfig{ConnectAttempts: 5})
	if err != nil {
		t.Fatalf("testsupport: connect app_user pool: %v", err)
	}
	t.Cleanup(appPool.Close)

	return &PostgresEnv{appDSN: appDSN, migrationsDSN: migrationsDSN, appPool: appPool}
}

// RedisEnv exposes a running Redis container.
type RedisEnv struct {
	url string
}

// URL returns the redis:// connection URL for the container.
func (e *RedisEnv) URL() string { return e.url }

// StartRedis starts a Redis container and registers cleanup.
func StartRedis(t testing.TB) *RedisEnv {
	t.Helper()
	ctx := context.Background()

	ctr, err := redismod.Run(ctx, redisImage)
	if err != nil {
		t.Fatalf("testsupport: start redis: %v", err)
	}
	t.Cleanup(func() {
		_ = ctr.Terminate(context.Background())
	})

	// Belt-and-suspenders readiness wait in addition to the module default.
	if err := wait.ForLog("Ready to accept connections").
		WithStartupTimeout(30*time.Second).
		WaitUntilReady(ctx, ctr); err != nil {
		t.Fatalf("testsupport: redis not ready: %v", err)
	}

	connStr, err := ctr.ConnectionString(ctx)
	if err != nil {
		t.Fatalf("testsupport: redis connection string: %v", err)
	}
	return &RedisEnv{url: connStr}
}

// hostPort extracts the host and port from a postgres connection URL.
func hostPort(dsn string) (string, string, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return "", "", fmt.Errorf("parse dsn: %w", err)
	}
	return u.Hostname(), u.Port(), nil
}

// roleDSN builds a sslmode=disable DSN for the given role against host:port/db.
func roleDSN(user, password, host, port, dbName string) string {
	u := &url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(user, password),
		Host:     fmt.Sprintf("%s:%s", host, port),
		Path:     "/" + dbName,
		RawQuery: "sslmode=disable",
	}
	return u.String()
}
