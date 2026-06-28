package gateway

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/thepubdoc/access-control-multitenant/internal/platform/jwt"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// outboundDeadline bounds every downstream HTTP call the gateway makes (D-15). It
// sits in the same ~750ms band as the PEP's CheckPermission deadline
// (internal/authz/client.go): long enough for a healthy hop, short enough that a
// hung backend fails fast instead of stalling the edge request. It is applied to
// the request ctx in exchangeFor, so the deadline policy lives in exactly one place.
const outboundDeadline = 750 * time.Millisecond

// maxRequestBody caps the bytes the gateway reads from a REST body before
// decoding into the backend request shape (V5 input validation): a hostile or buggy
// client cannot make the edge buffer an unbounded body.
const maxRequestBody = 1 << 20 // 1 MiB

// ServiceMinter mints an audience-bound on-behalf-of service token for a target
// service. It is the outbound seam over jwt.ServiceSigner.MintService, kept as an
// interface so the exchange path depends on the capability, not the concrete
// signer (DIP) — and so a test can assert exactly what was minted.
type ServiceMinter interface {
	MintService(aud, sub, tenantID string, roles []string) (string, error)
}

// exchange is the result of one token exchange (D-04/D-05/D-15): the freshly minted
// service token to put on the backend's Authorization header, the request id to put
// on X-Request-Id (for downstream audit correlation, D-14), the deadline-bounded ctx
// to issue the request with, and the cancel the caller MUST defer to release the
// deadline. It is the single carrier so the handler never reassembles these pieces.
type exchange struct {
	// token is the minted, audience-bound OBO service token. It is the ONLY token
	// that travels to the backend; the inbound user token is never present here
	// (T-03-USERTOKENLEAK).
	token string
	// reqID is the request correlation id, forwarded as X-Request-Id.
	reqID string
	// ctx is the request ctx bounded by outboundDeadline.
	ctx context.Context
	// cancel releases the deadline; the caller MUST defer it.
	cancel context.CancelFunc
}

// exchangeFor performs the token exchange for ONE downstream hop (D-04/D-05/D-15).
// Given the VALIDATED user claims (resolved by the caller from the edge auth
// middleware's ctx), it mints a FRESH ~60s service token bound to target
// (aud=target) carrying the user's OBO context (sub, tenant_id, roles,
// act=gateway), reads the request id, and bounds a child ctx by outboundDeadline.
// It returns these as an *exchange so the handler can attach the token + request id
// as HTTP headers via Backend.Do.
//
// It takes the claims as a value rather than reaching into the middleware ctx
// itself: the claims live under the gateway/middleware package's private key, and
// depending on that package here would form an import cycle (middleware depends on
// this package's route tables). The caller — which already imports middleware —
// resolves the claims and passes them in (DIP).
//
// CRITICAL (T-03-USERTOKENLEAK / D-04): the inbound user token is NEVER read here
// and NEVER copied into the outgoing request. Only the freshly minted service token
// (the returned exchange.token) ever reaches the backend. This is the single place
// claims→mint→deadline happens, so the no-user-token-forwarding property is enforced
// in exactly one location (DRY).
//
// It fails closed: nil claims (a call outside the protected subtree) yield an error
// rather than an unauthenticated outbound call. The returned cancel MUST be deferred
// by the caller to release the deadline.
func exchangeFor(
	ctx context.Context,
	minter ServiceMinter,
	target string,
	claims *jwt.Claims,
) (*exchange, error) {
	if claims == nil {
		return nil, errors.New("gateway: no validated user claims on context")
	}
	if target == "" {
		return nil, errors.New("gateway: empty token-exchange target audience")
	}

	svcJWT, err := minter.MintService(target, claims.Subject, claims.TenantID, claims.Roles)
	if err != nil {
		return nil, fmt.Errorf("gateway: mint service token for %q: %w", target, err)
	}

	boundedCtx, cancel := context.WithTimeout(ctx, outboundDeadline)
	return &exchange{
		token:  svcJWT,
		reqID:  logging.RequestIDFromContext(ctx),
		ctx:    boundedCtx,
		cancel: cancel,
	}, nil
}

// ClaimsReader resolves the validated user claims from the request context. It is
// the seam that lets the protected handler read the claims the edge auth
// middleware bound WITHOUT this package importing gateway/middleware (which would
// cycle): the caller passes middleware.ClaimsFromContext. ok=false means no
// authenticated identity — the handler fails closed.
type ClaimsReader func(ctx context.Context) (*jwt.Claims, bool)

// ProtectedHandlerDeps carries the dependencies of the protected REST→HTTP
// translator (D-01). It is assembled in cmd/gateway and injected into the router
// (RouterDeps.ProtectedHandler); the round-trip test builds it with an in-process
// signer + test-seam backend clients.
type ProtectedHandlerDeps struct {
	// Clients holds the per-backend HTTP clients the handler translates REST calls
	// into.
	Clients *BackendClients

	// Signer mints the outbound OBO service tokens (token exchange). In production
	// it is *jwt.ServiceSigner; tests inject an in-process signer.
	Signer ServiceMinter

	// Claims resolves the validated user claims from ctx (middleware.ClaimsFromContext).
	// Required: a nil reader means the handler can never authenticate a caller.
	Claims ClaimsReader

	// UserSvcAudience is the aud the minted service token is bound to for the User
	// Management backend — the receiving service's own identifier (it pins
	// aud==self). Defaults to DefaultUserSvcAudience when empty.
	UserSvcAudience string

	// ExpenseSvcAudience is the aud the minted service token is bound to for the
	// Expense backend. Defaults to DefaultExpenseSvcAudience when empty. A
	// per-backend audience (distinct from the user audience) means a token minted
	// for one backend cannot be replayed at the other (D-09, A5).
	ExpenseSvcAudience string
}

// DefaultUserSvcAudience and DefaultExpenseSvcAudience are the per-backend
// audience identifiers the gateway binds service tokens to (A5). Each receiving
// service pins aud==its own value; the audiences are DISTINCT so a token minted
// for one backend cannot be replayed at the other (T-03-AUDREPLAY / D-09). Phase 3
// used a single "echo-svc" placeholder; Phase 4 retires echo for the two real
// per-backend audiences.
const (
	DefaultUserSvcAudience    = "user-svc"
	DefaultExpenseSvcAudience = "expense-svc"
)
