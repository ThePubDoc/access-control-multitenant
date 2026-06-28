package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"

	"github.com/go-playground/validator/v10"

	authsvc "github.com/thepubdoc/access-control-multitenant/internal/auth/service"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// maxBodyBytes caps the login request body to a small size — credentials are
// tiny, so anything larger is rejected before it is read into memory.
const maxBodyBytes = 4 << 10 // 4 KiB

// Password policy note (D-26): the >= 12-char NIST-aligned minimum is enforced
// at REGISTER time (where a password is chosen), which is a later surface. LOGIN
// deliberately validates only PRESENCE of the password — rejecting a short
// password here would be an oracle ("too short to be ours"), so a login with any
// password produces the same generic 401 as a wrong password (no enumeration).

// loginRequest is the POST /api/v1/auth/login body. Login validates only that
// the required fields are present (no min-length on the password) so it never
// becomes an enumeration oracle.
type loginRequest struct {
	TenantSlug string `json:"tenant_slug" validate:"required"`
	Email      string `json:"email"       validate:"required,email"`
	Password   string `json:"password"    validate:"required"` //nolint:gosec // inbound credential field by design, not a hardcoded secret
}

// loginResponse is the 200 body on a successful login.
type loginResponse struct {
	AccessToken  string `json:"access_token"`  //nolint:gosec // outbound token field, not a hardcoded secret
	RefreshToken string `json:"refresh_token"` //nolint:gosec // outbound token field, not a hardcoded secret
	TokenType    string `json:"token_type"`
}

// loginAuthenticator is the narrow service surface the handler depends on (DIP):
// it authenticates credentials and returns tokens. *service.LoginService
// satisfies it. Returning ErrInvalidCredentials for any auth failure is the
// generic-error contract the handler maps to a 401.
type loginAuthenticator interface {
	Login(ctx context.Context, tenantSlug, email, password, ip, requestID string) (authsvc.Tokens, error)
}

// LoginHandler serves POST /api/v1/auth/login. It owns request decoding,
// boundary validation, delegation to the LoginService, and the D-19 response
// envelope. It holds a shared validator (thread-safe singleton).
type LoginHandler struct {
	svc      loginAuthenticator
	validate *validator.Validate
}

// NewLoginHandler builds a LoginHandler around the authenticator.
func NewLoginHandler(svc loginAuthenticator) *LoginHandler {
	return &LoginHandler{
		svc:      svc,
		validate: validator.New(validator.WithRequiredStructEnabled()),
	}
}

// ServeHTTP decodes + validates the body, calls the service, and writes the
// envelope. Any authentication failure (service returns ErrInvalidCredentials)
// becomes an identical generic 401 (no enumeration). A genuine internal error
// becomes a 500 without detail. The submitted password is never logged.
func (h *LoginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	log := logging.FromContext(ctx)

	var req loginRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if errors.Is(err, io.EOF) {
			writeBadRequest(w, r, "request body is required")
			return
		}
		writeBadRequest(w, r, "malformed request body")
		return
	}

	if err := h.validate.StructCtx(ctx, req); err != nil {
		// A validation failure reveals only that required fields are missing/
		// malformed — never whether the tenant/email exists. Do not echo the
		// password (it is not part of the validation message anyway).
		writeBadRequest(w, r, "tenant_slug, a valid email, and password are required")
		return
	}

	tokens, err := h.svc.Login(ctx, req.TenantSlug, req.Email, req.Password, clientIP(r), logging.RequestIDFromContext(ctx))
	if err != nil {
		if errors.Is(err, authsvc.ErrInvalidCredentials) {
			// Generic 401. Log WITHOUT the password and without the reason that
			// would distinguish unknown-tenant from wrong-password.
			log.Info().Str("tenant_slug", req.TenantSlug).Msg("login denied")
			writeUnauthorized(w, r)
			return
		}
		log.Error().Err(err).Msg("login internal error")
		writeInternal(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(loginResponse{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		TokenType:    "Bearer",
	})
}

// clientIP extracts the client host for the audit row. RemoteAddr is host:port;
// the audit column is inet, so we strip the port. Audit IP is best-effort: if
// the address is empty or unparseable we return "", which maps to SQL NULL.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		// RemoteAddr may already be a bare host (e.g. in some test setups).
		return r.RemoteAddr
	}
	return host
}
