// Package config loads service configuration from the environment.
//
// All variables are read with the APP_ prefix (e.g. APP_DATABASE_URL maps to
// the AppDSN field). Required secrets are validated at boot: MustLoad fails
// fast (D-18) so the service refuses to start with a missing DSN or signing
// key rather than failing later mid-request.
package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// Default values for non-secret, env-tunable settings.
const (
	defaultLogLevel        = "info"
	defaultHTTPAddr        = ":8080"
	defaultAuthIssuer      = "auth-service"
	defaultPoolMaxConns    = int32(10)
	defaultPoolMinConns    = int32(2)
	defaultConnectAttempts = 10
	defaultGatewayIssuer   = "gateway"

	// Per-backend service audiences the gateway mints OBO tokens for and the
	// domain services pin as their own (A5). Distinct values prevent cross-backend
	// token replay (D-09). These mirror gateway.DefaultUserSvcAudience /
	// gateway.DefaultExpenseSvcAudience; kept here so the config layer has a
	// fallback without importing the gateway package.
	defaultUserSvcAudience    = "user-svc"
	defaultExpenseSvcAudience = "expense-svc"

	// Per-service HTTP listen-address defaults. Every service now listens HTTP
	// (chi) and reads the single HTTPAddr field (env APP_HTTP_ADDR); the default
	// differs per binary so a local run binds the right port without explicit env.
	// The compose topology sets APP_HTTP_ADDR per service explicitly; these are the
	// local-run fallbacks.
	defaultPDPHTTPAddr     = ":9090"
	defaultUserHTTPAddr    = ":9091"
	defaultExpenseHTTPAddr = ":9092"
)

// Config holds all runtime configuration for the auth service.
//
// The two DSNs are intentionally separate: MigrationsDSN connects as the
// table-owner migrations_user (schema/DDL at boot), while AppDSN connects as
// the non-owner app_user (all runtime queries, RLS-enforced). This two-role
// split is the mechanism that prevents the table-owner RLS bypass (PITFALLS 2).
type Config struct {
	// AppDSN is the runtime pool DSN, connecting as app_user (non-owner).
	AppDSN string
	// MigrationsDSN is the boot-time migration DSN, connecting as migrations_user (owner).
	MigrationsDSN string
	// RedisURL is the go-redis connection URL.
	RedisURL string

	// SigningKeyPath points to a PEM-encoded Ed25519 private key on disk.
	SigningKeyPath string
	// SigningKeyPEM, if set, holds the PEM bytes directly (takes precedence over path).
	SigningKeyPEM string
	// SigningKID is the stable key id placed in the JWT header and JWKS.
	SigningKID string
	// AuthIssuer is the JWT `iss` claim value.
	AuthIssuer string

	// --- Gateway service-token (S2S) fields (Phase 3, D-07/D-08/D-13) ---
	// The gateway mints a DEDICATED service token over a key distinct from the
	// user signing key above (separate trust domains, D-07).

	// ServiceSigningKeyPath points to the PEM-encoded Ed25519 service-signing
	// private key on disk (APP_SERVICE_SIGNING_KEY_PATH). Distinct from the user
	// key path; never reuse the user key for service tokens.
	ServiceSigningKeyPath string
	// ServiceSigningKeyPEM, if set, holds the service-key PEM bytes directly
	// (APP_SERVICE_SIGNING_KEY_PEM, takes precedence over the path).
	ServiceSigningKeyPEM string
	// ServiceSigningKID is the stable kid for the service key, placed in the
	// service-token header and the gateway JWKS (APP_SERVICE_SIGNING_KID). It is
	// DISTINCT from SigningKID (the user kid) (D-07).
	ServiceSigningKID string
	// GatewayIssuer is the `iss` claim the gateway stamps on service tokens and
	// that a receiver pins (APP_GATEWAY_ISSUER, default "gateway") (D-05).
	GatewayIssuer string
	// AuthJWKSURL is the JWKS endpoint the gateway fetches the USER verification
	// keys from to validate inbound user tokens (APP_AUTH_JWKS_URL) (D-13).
	AuthJWKSURL string
	// ServiceJWKSURL is the JWKS endpoint a receiver fetches the SERVICE
	// verification key from (APP_SERVICE_JWKS_URL) (D-09).
	ServiceJWKSURL string
	// AuthSvcURL is the REST auth-service base URL the gateway reverse-proxies the
	// public auth/jwks/health routes to (APP_AUTH_SVC_URL) (D-02/D-03).
	AuthSvcURL string
	// UserSvcURL is the HTTP base URL for the User Management service the gateway
	// calls (APP_USER_SVC_URL, e.g. "http://user:9091") (D-03).
	UserSvcURL string
	// ExpenseSvcURL is the HTTP base URL for the Expense service the gateway calls
	// (APP_EXPENSE_SVC_URL, e.g. "http://expense:9092") (D-03).
	ExpenseSvcURL string
	// UserSvcAudience is the aud the gateway binds OBO tokens to when calling the
	// User Management service (APP_USER_SVC_AUDIENCE, default "user-svc") (A5).
	UserSvcAudience string
	// ExpenseSvcAudience is the aud the gateway binds OBO tokens to when calling
	// the Expense service (APP_EXPENSE_SVC_AUDIENCE, default "expense-svc") (A5).
	ExpenseSvcAudience string

	// --- Domain-service (cmd/user, cmd/expense) fields (Phase 4, D-01) ---

	// ServiceAudience is the domain service's OWN audience identifier
	// (APP_SERVICE_AUDIENCE), which its receiving service-auth middleware pins as
	// aud==self (D-09). The gateway must mint with the matching per-backend
	// audience. The domain services VERIFY tokens; they never mint, so they carry
	// NO signing key.
	ServiceAudience string

	// LogLevel is the zerolog level (debug|info|warn|error).
	LogLevel string
	// HTTPAddr is the address the chi HTTP server listens on (env APP_HTTP_ADDR).
	// Every service now listens HTTP and binds this field; the per-binary default
	// differs (auth/gateway :8080, pdp :9090, user :9091, expense :9092).
	HTTPAddr string

	// PDPURL is the HTTP base URL a PEP (internal/authz) uses to reach the PDP
	// (env APP_PDP_URL, e.g. "http://pdp:9090"). Empty unless a PEP caller sets it.
	PDPURL string

	// PoolMaxConns / PoolMinConns tune the pgxpool size (env-tunable, D-30).
	PoolMaxConns int32
	PoolMinConns int32
	// ConnectAttempts is the number of connect+ping retries at boot (D-30).
	ConnectAttempts int
}

// requiredString reads a required value and records the env key if missing.
func requiredString(v *viper.Viper, key, envName string, missing *[]string) string {
	val := strings.TrimSpace(v.GetString(key))
	if val == "" {
		*missing = append(*missing, envName)
	}
	return val
}

// newViper builds the shared APP_-prefixed viper with all defaults applied. Both
// the auth-service loader (Load) and the PDP loader (LoadPDP) use it so the env
// mapping and defaults stay identical across binaries.
func newViper() *viper.Viper {
	v := viper.New()
	v.SetEnvPrefix("APP")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	v.SetDefault("log.level", defaultLogLevel)
	v.SetDefault("http.addr", defaultHTTPAddr)
	v.SetDefault("auth.issuer", defaultAuthIssuer)
	v.SetDefault("db.pool.max.conns", defaultPoolMaxConns)
	v.SetDefault("db.pool.min.conns", defaultPoolMinConns)
	v.SetDefault("db.connect.attempts", defaultConnectAttempts)
	v.SetDefault("gateway.issuer", defaultGatewayIssuer)
	v.SetDefault("user.svc.audience", defaultUserSvcAudience)
	v.SetDefault("expense.svc.audience", defaultExpenseSvcAudience)

	return v
}

// MustLoad reads configuration from the environment and panics if any required
// secret is missing. This is the fail-fast boot contract (D-18): the service
// must not start without a database DSN, a migrations DSN, a Redis URL, and a
// signing key (either path or PEM) plus a key id.
func MustLoad() Config {
	cfg, err := Load()
	if err != nil {
		panic(err)
	}
	return cfg
}

// Load reads configuration from the environment and returns an error if any
// required secret is missing. MustLoad wraps this for the fail-fast boot path;
// Load is exported so tests can assert the validation behaviour without a panic.
func Load() (Config, error) {
	v := newViper()

	var missing []string

	cfg := Config{
		AppDSN:          requiredString(v, "database.url", "APP_DATABASE_URL", &missing),
		MigrationsDSN:   requiredString(v, "migrations.database.url", "APP_MIGRATIONS_DATABASE_URL", &missing),
		RedisURL:        requiredString(v, "redis.url", "APP_REDIS_URL", &missing),
		SigningKeyPath:  strings.TrimSpace(v.GetString("signing.key.path")),
		SigningKeyPEM:   strings.TrimSpace(v.GetString("signing.key.pem")),
		SigningKID:      requiredString(v, "signing.kid", "APP_SIGNING_KID", &missing),
		AuthIssuer:      v.GetString("auth.issuer"),
		LogLevel:        v.GetString("log.level"),
		HTTPAddr:        v.GetString("http.addr"),
		PoolMaxConns:    v.GetInt32("db.pool.max.conns"),
		PoolMinConns:    v.GetInt32("db.pool.min.conns"),
		ConnectAttempts: v.GetInt("db.connect.attempts"),
	}

	// The signing key may come from either a path or inline PEM; require one.
	if cfg.SigningKeyPath == "" && cfg.SigningKeyPEM == "" {
		missing = append(missing, "APP_SIGNING_KEY_PATH or APP_SIGNING_KEY_PEM")
	}

	if len(missing) > 0 {
		return Config{}, fmt.Errorf("config: missing required environment variables: %s", strings.Join(missing, ", "))
	}
	return cfg, nil
}

// MustLoadGateway reads gateway configuration and panics on any missing required
// value. It is the fail-fast boot contract (D-18) for the cmd/gateway binary.
func MustLoadGateway() Config {
	cfg, err := LoadGateway()
	if err != nil {
		panic(err)
	}
	return cfg
}

// LoadGateway reads the configuration the API gateway (cmd/gateway) needs. The
// gateway is a STATELESS edge (D-14): it holds no datastore, so it deliberately
// does NOT require a database DSN or a Redis URL (unlike Load/LoadPDP). The
// AppDSN/MigrationsDSN/RedisURL fields are left zero on the returned Config.
//
// It DOES require, fail-fast: the dedicated service-signing key (path or inline
// PEM) + the distinct service kid (D-07), the auth JWKS URL it validates inbound
// user tokens against (D-13), the auth-service base URL it reverse-proxies public
// routes to (D-02), and its HTTP listen address. The user signing-key material
// (path/PEM + user kid) is also read so the gateway can publish the user key
// alongside the service key in its merged JWKS (D-07); it is required so both
// JWKS entries are always present.
func LoadGateway() (Config, error) {
	v := newViper()

	var missing []string

	cfg := Config{
		// Stateless edge: no DB/Redis required.

		// User signing-key material — needed to publish the user public key in
		// the gateway's merged two-key JWKS (D-07).
		SigningKeyPath: strings.TrimSpace(v.GetString("signing.key.path")),
		SigningKeyPEM:  strings.TrimSpace(v.GetString("signing.key.pem")),
		SigningKID:     requiredString(v, "signing.kid", "APP_SIGNING_KID", &missing),
		AuthIssuer:     v.GetString("auth.issuer"),

		// Dedicated service-signing key (distinct kid, D-07).
		ServiceSigningKeyPath: strings.TrimSpace(v.GetString("service.signing.key.path")),
		ServiceSigningKeyPEM:  strings.TrimSpace(v.GetString("service.signing.key.pem")),
		ServiceSigningKID:     requiredString(v, "service.signing.kid", "APP_SERVICE_SIGNING_KID", &missing),
		GatewayIssuer:         v.GetString("gateway.issuer"),

		// Token validation + routing targets (D-02/D-03/D-09/D-13).
		AuthJWKSURL:    requiredString(v, "auth.jwks.url", "APP_AUTH_JWKS_URL", &missing),
		ServiceJWKSURL: strings.TrimSpace(v.GetString("service.jwks.url")),
		AuthSvcURL:     requiredString(v, "auth.svc.url", "APP_AUTH_SVC_URL", &missing),
		UserSvcURL:     strings.TrimSpace(v.GetString("user.svc.url")),
		ExpenseSvcURL:  strings.TrimSpace(v.GetString("expense.svc.url")),
		// Per-backend audiences (A5). Non-required: the Default* consts (via viper
		// defaults) are the fallback, keeping LoadGateway backward compatible.
		UserSvcAudience:    v.GetString("user.svc.audience"),
		ExpenseSvcAudience: v.GetString("expense.svc.audience"),

		LogLevel: v.GetString("log.level"),
		HTTPAddr: requiredString(v, "http.addr", "APP_HTTP_ADDR", &missing),
	}

	// The user signing key may come from either a path or inline PEM; require one
	// so the user JWK is always publishable in the merged set.
	if cfg.SigningKeyPath == "" && cfg.SigningKeyPEM == "" {
		missing = append(missing, "APP_SIGNING_KEY_PATH or APP_SIGNING_KEY_PEM")
	}
	// The dedicated service signing key likewise must come from a path or PEM.
	if cfg.ServiceSigningKeyPath == "" && cfg.ServiceSigningKeyPEM == "" {
		missing = append(missing, "APP_SERVICE_SIGNING_KEY_PATH or APP_SERVICE_SIGNING_KEY_PEM")
	}

	if len(missing) > 0 {
		return Config{}, fmt.Errorf("config: missing required environment variables: %s", strings.Join(missing, ", "))
	}
	return cfg, nil
}

// MustLoadPDP reads PDP configuration and panics on any missing required value.
// It is the fail-fast boot contract (D-18) for the cmd/pdp binary.
func MustLoadPDP() Config {
	cfg, err := LoadPDP()
	if err != nil {
		panic(err)
	}
	return cfg
}

// LoadPDP reads the configuration the PDP service (cmd/pdp) needs: the runtime
// and migrations DSNs, the Redis URL, the HTTP listen address, and the pool
// tuning. The PDP is a read-only decision service; it issues NO tokens, so it
// deliberately does NOT require a signing key (relaxing the auth-service
// requirement) — keeping cmd/auth's boot contract unchanged. SigningKey* fields
// are left zero on the returned Config. It now listens HTTP (chi) and binds the
// shared HTTPAddr field, defaulted to :9090 for the PDP binary.
func LoadPDP() (Config, error) {
	v := newViper()
	v.SetDefault("http.addr", defaultPDPHTTPAddr)

	var missing []string

	cfg := Config{
		AppDSN:          requiredString(v, "database.url", "APP_DATABASE_URL", &missing),
		MigrationsDSN:   requiredString(v, "migrations.database.url", "APP_MIGRATIONS_DATABASE_URL", &missing),
		RedisURL:        requiredString(v, "redis.url", "APP_REDIS_URL", &missing),
		LogLevel:        v.GetString("log.level"),
		PoolMaxConns:    v.GetInt32("db.pool.max.conns"),
		PoolMinConns:    v.GetInt32("db.pool.min.conns"),
		ConnectAttempts: v.GetInt("db.connect.attempts"),
		HTTPAddr:        v.GetString("http.addr"),
	}

	if len(missing) > 0 {
		return Config{}, fmt.Errorf("config: missing required environment variables: %s", strings.Join(missing, ", "))
	}
	return cfg, nil
}

// MustLoadUserService reads cmd/user configuration and panics on any missing
// required value (the fail-fast boot contract, D-18).
func MustLoadUserService() Config {
	cfg, err := LoadUserService()
	if err != nil {
		panic(err)
	}
	return cfg
}

// LoadUserService reads the configuration the User Management service (cmd/user)
// needs (Phase 4, D-01/D-03). It is the SHARED config seam for the domain
// services so Plans 02 and 03 do not both edit this file — the only difference
// between the two services is the default ServiceAudience, supplied by the env in
// production. Both VERIFY service tokens and never mint, so neither requires a
// signing key.
func LoadUserService() (Config, error) {
	return loadDomainService(defaultUserSvcAudience, defaultUserHTTPAddr)
}

// MustLoadExpenseService reads cmd/expense configuration and panics on any
// missing required value (the fail-fast boot contract, D-18).
func MustLoadExpenseService() Config {
	cfg, err := LoadExpenseService()
	if err != nil {
		panic(err)
	}
	return cfg
}

// LoadExpenseService reads the configuration the Expense service (cmd/expense)
// needs (Phase 4, D-01/D-02). See LoadUserService — same shared seam, different
// default audience.
func LoadExpenseService() (Config, error) {
	return loadDomainService(defaultExpenseSvcAudience, defaultExpenseHTTPAddr)
}

// loadDomainService is the common loader behind LoadUserService /
// LoadExpenseService (DRY). A domain HTTP service requires, fail-fast: both DSNs
// (it migrates as owner at boot and runs as app_user under RLS), the Redis URL
// (audit/cache plumbing shared with the PDP path), the PDP base URL (its PEP
// calls the PDP over HTTP), the service JWKS URL (it verifies the inbound
// aud-bound service token), its HTTP listen address, and its OWN service audience
// (the aud==self pin). It requires NO signing key — the domain services verify,
// never mint.
//
// defaultAud is the per-service fallback audience used when APP_SERVICE_AUDIENCE
// is unset; production sets it explicitly (user-svc / expense-svc).
// defaultHTTPAddr is the per-service HTTP listen-address fallback used when
// APP_HTTP_ADDR is unset (:9091 user / :9092 expense); compose sets it explicitly.
func loadDomainService(defaultAud, defaultHTTPAddr string) (Config, error) {
	v := newViper()
	v.SetDefault("service.audience", defaultAud)
	v.SetDefault("http.addr", defaultHTTPAddr)

	var missing []string

	cfg := Config{
		AppDSN:          requiredString(v, "database.url", "APP_DATABASE_URL", &missing),
		MigrationsDSN:   requiredString(v, "migrations.database.url", "APP_MIGRATIONS_DATABASE_URL", &missing),
		RedisURL:        requiredString(v, "redis.url", "APP_REDIS_URL", &missing),
		PDPURL:          requiredString(v, "pdp.url", "APP_PDP_URL", &missing),
		ServiceJWKSURL:  requiredString(v, "service.jwks.url", "APP_SERVICE_JWKS_URL", &missing),
		HTTPAddr:        v.GetString("http.addr"),
		ServiceAudience: requiredString(v, "service.audience", "APP_SERVICE_AUDIENCE", &missing),
		GatewayIssuer:   v.GetString("gateway.issuer"),
		LogLevel:        v.GetString("log.level"),
		PoolMaxConns:    v.GetInt32("db.pool.max.conns"),
		PoolMinConns:    v.GetInt32("db.pool.min.conns"),
		ConnectAttempts: v.GetInt("db.connect.attempts"),
	}

	if len(missing) > 0 {
		return Config{}, fmt.Errorf("config: missing required environment variables: %s", strings.Join(missing, ", "))
	}
	return cfg, nil
}
