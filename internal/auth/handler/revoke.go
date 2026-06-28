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

// revokeRequest is the POST /api/v1/auth/revoke body. The client presents the
// refresh token it wishes to revoke. Only presence is validated.
type revokeRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"` //nolint:gosec // inbound token field by design, not a hardcoded secret
}

// revoker is the narrow service surface the handler depends on (DIP): revoke a
// presented refresh token (blocklist its jti + mark revoked_at). *service.
// RevokeService satisfies it. Revoke is idempotent and returns ErrInvalidRefresh
// only for a malformed token (mapped to 401).
type revoker interface {
	Revoke(ctx context.Context, presented, ip, requestID string) error
}

// RevokeHandler serves POST /api/v1/auth/revoke. It decodes the body, delegates
// to the RevokeService, and writes the D-19 envelope: 204 on success, 401 for a
// malformed token, 500 for an internal failure.
type RevokeHandler struct {
	svc      revoker
	validate *validator.Validate
}

// NewRevokeHandler builds a RevokeHandler around the revoker.
func NewRevokeHandler(svc revoker) *RevokeHandler {
	return &RevokeHandler{
		svc:      svc,
		validate: validator.New(validator.WithRequiredStructEnabled()),
	}
}

// ServeHTTP decodes + validates the body, calls the service, and answers. A
// successful (idempotent) revoke returns 204 No Content. A malformed token
// returns a generic 401. The token is never logged.
func (h *RevokeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	log := logging.FromContext(ctx)

	var req revokeRequest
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

	if err := h.svc.Revoke(ctx, req.RefreshToken, clientIP(r), logging.RequestIDFromContext(ctx)); err != nil {
		if errors.Is(err, authsvc.ErrInvalidRefresh) {
			log.Info().Msg("revoke denied: malformed token")
			writeUnauthorized(w, r)
			return
		}
		log.Error().Err(err).Msg("revoke internal error")
		writeInternal(w, r)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
