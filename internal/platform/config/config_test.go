package config_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/config"
)

// setRequired sets every required APP_ var to a valid value via t.Setenv, then
// applies overrides. Returning nothing keeps call sites table-driven.
func setRequired(t *testing.T, overrides map[string]string) {
	t.Helper()
	base := map[string]string{ //nolint:gosec // local test fixtures, not real credentials
		"APP_DATABASE_URL":            "postgres://app_user:pw@localhost:5432/db?sslmode=disable",
		"APP_MIGRATIONS_DATABASE_URL": "postgres://migrations_user:pw@localhost:5432/db?sslmode=disable",
		"APP_REDIS_URL":               "redis://localhost:6379/0",
		"APP_SIGNING_KEY_PATH":        "keys/ed25519_dev.pem",
		"APP_SIGNING_KID":             "dev-ed25519-1",
	}
	for k, v := range base {
		t.Setenv(k, v)
	}
	for k, v := range overrides {
		// Empty value means "unset for this case".
		t.Setenv(k, v)
	}
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name        string
		overrides   map[string]string
		wantErr     bool
		errContains string
	}{
		{
			name:      "all required present",
			overrides: nil,
			wantErr:   false,
		},
		{
			name:        "missing database url fails fast",
			overrides:   map[string]string{"APP_DATABASE_URL": ""},
			wantErr:     true,
			errContains: "APP_DATABASE_URL",
		},
		{
			name:        "missing migrations dsn fails fast",
			overrides:   map[string]string{"APP_MIGRATIONS_DATABASE_URL": ""},
			wantErr:     true,
			errContains: "APP_MIGRATIONS_DATABASE_URL",
		},
		{
			name:        "missing redis url fails fast",
			overrides:   map[string]string{"APP_REDIS_URL": ""},
			wantErr:     true,
			errContains: "APP_REDIS_URL",
		},
		{
			name:        "missing signing kid fails fast",
			overrides:   map[string]string{"APP_SIGNING_KID": ""},
			wantErr:     true,
			errContains: "APP_SIGNING_KID",
		},
		{
			name: "missing both key path and pem fails fast",
			overrides: map[string]string{
				"APP_SIGNING_KEY_PATH": "",
				"APP_SIGNING_KEY_PEM":  "",
			},
			wantErr:     true,
			errContains: "APP_SIGNING_KEY",
		},
		{
			name: "inline pem satisfies signing key requirement",
			overrides: map[string]string{
				"APP_SIGNING_KEY_PATH": "",
				"APP_SIGNING_KEY_PEM":  "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----",
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequired(t, tt.overrides)

			cfg, err := config.Load()
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errContains)
				return
			}
			require.NoError(t, err)
			require.NotEmpty(t, cfg.AppDSN)
			require.NotEmpty(t, cfg.MigrationsDSN)
			require.Equal(t, "auth-service", cfg.AuthIssuer)
			require.Equal(t, ":8080", cfg.HTTPAddr)
			require.Equal(t, int32(10), cfg.PoolMaxConns)
		})
	}
}

// setRequiredGateway sets every required gateway APP_ var to a valid value, then
// applies overrides. The gateway is stateless: it deliberately does NOT set
// APP_DATABASE_URL / APP_REDIS_URL, proving LoadGateway does not require them.
func setRequiredGateway(t *testing.T, overrides map[string]string) {
	t.Helper()
	base := map[string]string{ //nolint:gosec // local test fixtures, not real credentials
		"APP_SIGNING_KEY_PATH":         "keys/ed25519_dev.pem",
		"APP_SIGNING_KID":              "dev-ed25519-1",
		"APP_SERVICE_SIGNING_KEY_PATH": "keys/ed25519_service_dev.pem",
		"APP_SERVICE_SIGNING_KID":      "dev-ed25519-svc-1",
		"APP_AUTH_JWKS_URL":            "http://auth:8080/.well-known/jwks.json",
		"APP_AUTH_SVC_URL":             "http://auth:8080",
		"APP_HTTP_ADDR":                ":8081",
	}
	for k, v := range base {
		t.Setenv(k, v)
	}
	for k, v := range overrides {
		t.Setenv(k, v)
	}
}

func TestLoadGateway(t *testing.T) {
	tests := []struct {
		name        string
		overrides   map[string]string
		wantErr     bool
		errContains string
	}{
		{
			name:      "all required present",
			overrides: nil,
			wantErr:   false,
		},
		{
			name:        "missing service signing kid fails fast",
			overrides:   map[string]string{"APP_SERVICE_SIGNING_KID": ""},
			wantErr:     true,
			errContains: "APP_SERVICE_SIGNING_KID",
		},
		{
			name: "missing both service key path and pem fails fast",
			overrides: map[string]string{
				"APP_SERVICE_SIGNING_KEY_PATH": "",
				"APP_SERVICE_SIGNING_KEY_PEM":  "",
			},
			wantErr:     true,
			errContains: "APP_SERVICE_SIGNING_KEY",
		},
		{
			name:        "missing auth jwks url fails fast",
			overrides:   map[string]string{"APP_AUTH_JWKS_URL": ""},
			wantErr:     true,
			errContains: "APP_AUTH_JWKS_URL",
		},
		{
			name:        "missing auth svc url fails fast",
			overrides:   map[string]string{"APP_AUTH_SVC_URL": ""},
			wantErr:     true,
			errContains: "APP_AUTH_SVC_URL",
		},
		{
			name:        "missing user signing kid fails fast",
			overrides:   map[string]string{"APP_SIGNING_KID": ""},
			wantErr:     true,
			errContains: "APP_SIGNING_KID",
		},
		{
			name: "inline service pem satisfies service key requirement",
			overrides: map[string]string{
				"APP_SERVICE_SIGNING_KEY_PATH": "",
				"APP_SERVICE_SIGNING_KEY_PEM":  "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----",
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequiredGateway(t, tt.overrides)

			cfg, err := config.LoadGateway()
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errContains)
				return
			}
			require.NoError(t, err)
			// Stateless edge: no DB/Redis required or set.
			require.Empty(t, cfg.AppDSN)
			require.Empty(t, cfg.RedisURL)
			// Gateway issuer defaults to "gateway" (D-05).
			require.Equal(t, "gateway", cfg.GatewayIssuer)
			require.Equal(t, "dev-ed25519-svc-1", cfg.ServiceSigningKID)
			require.Equal(t, ":8081", cfg.HTTPAddr)
			require.NotEmpty(t, cfg.AuthJWKSURL)
			require.NotEmpty(t, cfg.AuthSvcURL)
		})
	}
}

func TestLoadGatewayDoesNotRequireDBOrRedis(t *testing.T) {
	// All gateway-required vars set; DB and Redis intentionally absent.
	setRequiredGateway(t, nil)
	t.Setenv("APP_DATABASE_URL", "")
	t.Setenv("APP_REDIS_URL", "")

	cfg, err := config.LoadGateway()
	require.NoError(t, err, "stateless gateway must boot without DB/Redis (D-14)")
	require.Empty(t, cfg.AppDSN)
	require.Empty(t, cfg.MigrationsDSN)
	require.Empty(t, cfg.RedisURL)
}

func TestMustLoadGatewayPanicsWhenRequiredMissing(t *testing.T) {
	// Set a subset, leave APP_SERVICE_SIGNING_KID unset.
	t.Setenv("APP_SIGNING_KEY_PATH", "keys/ed25519_dev.pem")
	t.Setenv("APP_SIGNING_KID", "dev-ed25519-1")
	t.Setenv("APP_SERVICE_SIGNING_KEY_PATH", "keys/ed25519_service_dev.pem")
	t.Setenv("APP_AUTH_JWKS_URL", "http://auth:8080/.well-known/jwks.json")
	t.Setenv("APP_AUTH_SVC_URL", "http://auth:8080")
	t.Setenv("APP_HTTP_ADDR", ":8081")
	// APP_SERVICE_SIGNING_KID intentionally unset.

	require.Panics(t, func() {
		_ = config.MustLoadGateway()
	})
}

func TestMustLoadPanicsWhenRequiredMissing(t *testing.T) {
	// Only set a subset, leave APP_DATABASE_URL unset.
	t.Setenv("APP_REDIS_URL", "redis://localhost:6379/0")
	t.Setenv("APP_SIGNING_KID", "dev-ed25519-1")
	t.Setenv("APP_SIGNING_KEY_PATH", "keys/ed25519_dev.pem")
	t.Setenv("APP_MIGRATIONS_DATABASE_URL", "postgres://migrations_user:pw@localhost:5432/db")
	// APP_DATABASE_URL intentionally unset.

	require.Panics(t, func() {
		_ = config.MustLoad()
	})
}

// setRequiredPDP sets every required PDP APP_ var to a valid value, then applies
// overrides. The PDP listens HTTP and issues no tokens: it requires both DSNs and
// Redis, but NO signing key and NO service JWKS.
func setRequiredPDP(t *testing.T, overrides map[string]string) {
	t.Helper()
	base := map[string]string{ //nolint:gosec // local test fixtures, not real credentials
		"APP_DATABASE_URL":            "postgres://app_user:pw@localhost:5432/db?sslmode=disable",
		"APP_MIGRATIONS_DATABASE_URL": "postgres://migrations_user:pw@localhost:5432/db?sslmode=disable",
		"APP_REDIS_URL":               "redis://localhost:6379/0",
	}
	for k, v := range base {
		t.Setenv(k, v)
	}
	for k, v := range overrides {
		t.Setenv(k, v)
	}
}

func TestLoadPDP(t *testing.T) {
	tests := []struct {
		name        string
		overrides   map[string]string
		wantErr     bool
		errContains string
		wantAddr    string
	}{
		{
			name:      "all required present, HTTPAddr defaults to :9090",
			overrides: nil,
			wantErr:   false,
			wantAddr:  ":9090",
		},
		{
			name:      "explicit APP_HTTP_ADDR overrides the default",
			overrides: map[string]string{"APP_HTTP_ADDR": ":19090"},
			wantErr:   false,
			wantAddr:  ":19090",
		},
		{
			name:        "missing database url fails fast",
			overrides:   map[string]string{"APP_DATABASE_URL": ""},
			wantErr:     true,
			errContains: "APP_DATABASE_URL",
		},
		{
			name:        "missing redis url fails fast",
			overrides:   map[string]string{"APP_REDIS_URL": ""},
			wantErr:     true,
			errContains: "APP_REDIS_URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequiredPDP(t, tt.overrides)

			cfg, err := config.LoadPDP()
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errContains)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantAddr, cfg.HTTPAddr)
			// PDP issues no tokens: no signing key is read.
			require.Empty(t, cfg.SigningKID)
		})
	}
}

// setRequiredDomain sets every required domain-service APP_ var to a valid value,
// then applies overrides. Shared by the user + expense loader tests: a domain
// service requires both DSNs, Redis, the PDP base URL, the service JWKS URL, and
// its own audience — but NO signing key (it verifies, never mints).
func setRequiredDomain(t *testing.T, overrides map[string]string) {
	t.Helper()
	base := map[string]string{ //nolint:gosec // local test fixtures, not real credentials
		"APP_DATABASE_URL":            "postgres://app_user:pw@localhost:5432/db?sslmode=disable",
		"APP_MIGRATIONS_DATABASE_URL": "postgres://migrations_user:pw@localhost:5432/db?sslmode=disable",
		"APP_REDIS_URL":               "redis://localhost:6379/0",
		"APP_PDP_URL":                 "http://pdp:9090",
		"APP_SERVICE_JWKS_URL":        "http://gateway:8081/.well-known/jwks.json",
	}
	for k, v := range base {
		t.Setenv(k, v)
	}
	for k, v := range overrides {
		t.Setenv(k, v)
	}
}

func TestLoadUserService(t *testing.T) {
	tests := []struct {
		name        string
		overrides   map[string]string
		wantErr     bool
		errContains string
		wantAddr    string
		wantAud     string
	}{
		{
			name:      "all required present, HTTPAddr defaults to :9091, aud user-svc",
			overrides: nil,
			wantErr:   false,
			wantAddr:  ":9091",
			wantAud:   "user-svc",
		},
		{
			name:      "explicit APP_HTTP_ADDR and APP_SERVICE_AUDIENCE override defaults",
			overrides: map[string]string{"APP_HTTP_ADDR": ":19091", "APP_SERVICE_AUDIENCE": "user-svc-2"},
			wantErr:   false,
			wantAddr:  ":19091",
			wantAud:   "user-svc-2",
		},
		{
			name:        "missing pdp url fails fast",
			overrides:   map[string]string{"APP_PDP_URL": ""},
			wantErr:     true,
			errContains: "APP_PDP_URL",
		},
		{
			name:        "missing service jwks url fails fast",
			overrides:   map[string]string{"APP_SERVICE_JWKS_URL": ""},
			wantErr:     true,
			errContains: "APP_SERVICE_JWKS_URL",
		},
		{
			name:        "missing database url fails fast",
			overrides:   map[string]string{"APP_DATABASE_URL": ""},
			wantErr:     true,
			errContains: "APP_DATABASE_URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequiredDomain(t, tt.overrides)

			cfg, err := config.LoadUserService()
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errContains)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantAddr, cfg.HTTPAddr)
			require.Equal(t, tt.wantAud, cfg.ServiceAudience)
			require.Equal(t, "http://pdp:9090", cfg.PDPURL)
			require.Empty(t, cfg.SigningKID)
		})
	}
}

func TestLoadExpenseService(t *testing.T) {
	tests := []struct {
		name        string
		overrides   map[string]string
		wantErr     bool
		errContains string
		wantAddr    string
		wantAud     string
	}{
		{
			name:      "all required present, HTTPAddr defaults to :9092, aud expense-svc",
			overrides: nil,
			wantErr:   false,
			wantAddr:  ":9092",
			wantAud:   "expense-svc",
		},
		{
			name:      "explicit APP_HTTP_ADDR overrides the default",
			overrides: map[string]string{"APP_HTTP_ADDR": ":19092"},
			wantErr:   false,
			wantAddr:  ":19092",
			wantAud:   "expense-svc",
		},
		{
			name:        "missing pdp url fails fast",
			overrides:   map[string]string{"APP_PDP_URL": ""},
			wantErr:     true,
			errContains: "APP_PDP_URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequiredDomain(t, tt.overrides)

			cfg, err := config.LoadExpenseService()
			if tt.wantErr {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.errContains)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantAddr, cfg.HTTPAddr)
			require.Equal(t, tt.wantAud, cfg.ServiceAudience)
			require.Empty(t, cfg.SigningKID)
		})
	}
}

// TestLoadGatewaySvcURLs proves the gateway reads the renamed backend base-URL
// env keys (APP_USER_SVC_URL / APP_EXPENSE_SVC_URL) into UserSvcURL/ExpenseSvcURL.
func TestLoadGatewaySvcURLs(t *testing.T) {
	setRequiredGateway(t, map[string]string{
		"APP_USER_SVC_URL":    "http://user:9091",
		"APP_EXPENSE_SVC_URL": "http://expense:9092",
	})

	cfg, err := config.LoadGateway()
	require.NoError(t, err)
	require.Equal(t, "http://user:9091", cfg.UserSvcURL)
	require.Equal(t, "http://expense:9092", cfg.ExpenseSvcURL)
}
