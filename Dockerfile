# Single multi-stage image that builds EVERY service binary in ONE compile pass.
# The shared dependency graph (pgx, go-redis, chi, jwt/jwx, goose, viper, ...) is
# compiled exactly once and reused across all binaries, instead of recompiling it
# per service across six separate images — far less memory and time at build time.
# The same image runs any service; docker-compose selects the binary per service
# via `command:` (e.g. command: ["/app/gateway"]).

# ---- build stage ----
FROM golang:1.25-alpine AS build
WORKDIR /src

# Cache deps first (own layer; only re-downloads when go.mod/go.sum change).
COPY go.mod go.sum ./
RUN go mod download

# Build ALL cmd/* binaries in one invocation. With -o a directory, each main
# package lands as /out/<dir-name> — /out/{auth,pdp,gateway,user,expense,seed,
# healthcheck}. One `go build` shares the compiled-package cache across every
# binary, so the dependency tree is built a single time (CGO off -> fully static
# for distroless).
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/...

# ---- runtime stage ----
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app

# All service binaries + the static HTTP health probe (cmd/healthcheck). The
# distroless runtime has no shell/curl/wget, so /app/healthcheck is the container
# HEALTHCHECK tool — it does a GET /healthz and exits 0 only on a 200.
COPY --from=build /out/ /app/

# Dev-only signing keys are baked in for the PoC; production mounts a secret and
# overrides APP_SIGNING_KEY_PATH / APP_SERVICE_SIGNING_KEY_PATH. The host key is
# 0600; 0555 makes it readable AND keeps the directory's execute bit so the
# distroless nonroot user (uid 65532) can traverse + read it.
COPY --chmod=0555 keys/ /app/keys/

EXPOSE 8080 8081 9090 9091 9092
USER nonroot:nonroot

# No ENTRYPOINT on purpose: each compose service supplies the binary to run via
# `command: ["/app/<service>"]`, so one image serves all roles.
