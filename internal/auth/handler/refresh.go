package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-playground/validator/v10"

	authsvc "github.com/thepubdoc/access-control-multitenant/internal/auth/service"
	"github.com/thepubdoc/access-control-multitenant/internal/platform/logging"
)

// refreshRequest is the POST /api/v1/auth/refresh body. It carries the opaque
// refresh token presented by the client. Only presence is validated — a
// malformed token produces the same generic 401 as an unknown token (no
// enumeration), so there is no min-length or shape constraint here.
type refreshRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"` //nolint:gosec // inbound token field by design, not a hardcoded secret
}

// refreshResponse is the 200 body on a successful rotation: a new access token
// and a new (rotated) refresh token. The old refresh token is now consumed.
type refreshResponse struct {
	AccessToken  string `json:"access_token"`  //nolint:gosec // outbound token field, not a hardcoded secret
	RefreshToken string `json:"refresh_token"` //nolint:gosec // outbound token field, not a hardcoded secret
	TokenType    string `json:"token_type"`
}

// refresher is the narrow service surface the handler depends on (DIP):
// rotate-on-use refresh returning new tokens. *service.RefreshService satisfies
// it. Returning ErrInvalidRefresh for any failure is the generic-error contract
// the handler maps to a 401 (no enumeration, mirrors login).
type refresher interface {
	Refresh(ctx context.Context, presented, ip, requestID string) (access, refresh string, err error)
}

// RefreshHandler serves POST /api/v1/auth/refresh. It owns request decoding,
// boundary validation, delegation to the RefreshService, and the D-19 response
// envelope.
type RefreshHandler struct {
	svc      refresher
	validate *validator.Validate
}

// NewRefreshHandler builds a RefreshHandler around the refresher.
func NewRefreshHandler(svc refresher) *RefreshHandler {
	return &RefreshHandler{
		svc:      svc,
		validate: validator.New(validator.WithRequiredStructEnabled()),
	}
}

// ServeHTTP decodes + validates the body, calls the service, and writes the
// envelope. Any refresh failure (ErrInvalidRefresh) — missing/expired/reused
// token, suspended principal — becomes an identical generic 401. The refresh
// token is never logged.
func (h *RefreshHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	log := logging.FromContext(ctx)

	var req refreshRequest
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
		writeBadRequest(w, r, "refresh_token is required")
		return
	}

	access, refresh, err := h.svc.Refresh(ctx, req.RefreshToken, clientIP(r), logging.RequestIDFromContext(ctx))
	if err != nil {
		if errors.Is(err, authsvc.ErrInvalidRefresh) {
			// Generic 401. Log WITHOUT the token and without a reason that would
			// distinguish reuse from expiry from a suspended principal.
			log.Info().Msg("refresh denied")
			writeUnauthorized(w, r)
			return
		}
		log.Error().Err(err).Msg("refresh internal error")
		writeInternal(w, r)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(refreshResponse{
		AccessToken:  access,
		RefreshToken: refresh,
		TokenType:    "Bearer",
	})
}
