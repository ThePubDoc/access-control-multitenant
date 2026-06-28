// Package logging provides structured zerolog setup plus chi middleware that
// generates and propagates a request id and binds a request-scoped logger to
// the context. Structured fields (request_id, tenant_id, actor_id) are the
// canonical correlation keys that flow from login to token to audit (D-23).
//
// OTel span context is wired with a no-op tracer provider so trace ids are
// available in logs from the first commit without standing up an exporter
// backend (D-23, deferred). Swapping in a real exporter later requires no
// changes to call sites.
package logging

import (
	"context"
	"net/http"
	"os"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// Structured field keys — used everywhere so correlation is consistent.
const (
	FieldRequestID = "request_id"
	FieldTenantID  = "tenant_id"
	FieldActorID   = "actor_id"
	FieldTraceID   = "trace_id"
)

// requestIDHeader is the inbound/outbound header carrying the request id.
const requestIDHeader = "X-Request-ID"

type ctxKey int

const loggerCtxKey ctxKey = iota

// New builds a JSON zerolog logger at the given level. Unknown levels fall
// back to info. The logger writes to stderr.
func New(level string) zerolog.Logger {
	lvl, err := zerolog.ParseLevel(level)
	if err != nil || level == "" {
		lvl = zerolog.InfoLevel
	}
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	return zerolog.New(os.Stderr).Level(lvl).With().Timestamp().Logger()
}

// InitTracing installs a no-op tracer provider as the global default so span
// context propagation compiles and works without an exporter backend (D-23).
// It returns a tracer callers may use to start spans.
func InitTracing() trace.Tracer {
	tp := noop.NewTracerProvider()
	otel.SetTracerProvider(tp)
	return tp.Tracer("auth-service")
}

// FromContext returns the request-scoped logger, or a disabled logger if none
// was bound. It never returns nil.
func FromContext(ctx context.Context) zerolog.Logger {
	if lg, ok := ctx.Value(loggerCtxKey).(zerolog.Logger); ok {
		return lg
	}
	return zerolog.Nop()
}

// RequestID is chi middleware that ensures every request carries a request id.
// It reuses an inbound X-Request-ID when present (so the id survives a gateway
// hop) and otherwise generates a UUIDv4. The id is stored on chi's context and
// echoed back in the response header.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get(requestIDHeader)
		if reqID == "" {
			reqID = uuid.NewString()
		}
		ctx := context.WithValue(r.Context(), middleware.RequestIDKey, reqID)
		w.Header().Set(requestIDHeader, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Inject returns chi middleware that binds a request-scoped logger to the
// context, enriched with the request id and (when present) the trace id from
// the active span. Handlers retrieve it via FromContext.
func Inject(base zerolog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			lc := base.With().Str(FieldRequestID, RequestIDFromContext(ctx))
			if sc := trace.SpanContextFromContext(ctx); sc.HasTraceID() {
				lc = lc.Str(FieldTraceID, sc.TraceID().String())
			}
			lg := lc.Logger()
			ctx = context.WithValue(ctx, loggerCtxKey, lg)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequestIDFromContext returns the request id bound by RequestID, or "".
func RequestIDFromContext(ctx context.Context) string {
	if id, ok := ctx.Value(middleware.RequestIDKey).(string); ok {
		return id
	}
	return ""
}
