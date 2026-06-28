package main

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"

	"github.com/thepubdoc/access-control-multitenant/internal/authz"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/audit"
	"github.com/thepubdoc/access-control-multitenant/internal/user"
)

// userServer aliases *user.Server so the boot wiring (newRouter) reads naturally
// without importing the package name into every signature. It is the domain
// service whose Mount method the protected /v1 group registers.
type userServer = user.Server

// newUserServer builds the UserService implementation (D-01/D-03). It is a thin
// constructor: the HTTP layer stays a plain adapter (router.go) while the
// per-operation PEP enforcement, RunInTenantTx scoping, the escalation guard, and
// the audit writes all live in internal/user. The fail-closed PEP (*authz.Client)
// is injected as the PermissionChecker interface (DIP). main calls srv.Mount to
// wire the routes onto the service-auth-gated /v1 group.
func newUserServer(pool *pgxpool.Pool, pep *authz.Client, auditWriter *audit.Writer, log zerolog.Logger) *userServer {
	return user.NewServer(pool, pep, auditWriter, log)
}
