// Command healthcheck is the container HEALTHCHECK probe for every service image.
//
// Why a tiny Go binary instead of curl/wget/shell: the runtime image
// is distroless/static (gcr.io/distroless/static-debian12:nonroot), which ships
// NO shell and NO HTTP client tools — there is no curl, no wget, and no shell. A
// single static, dependency-free Go
// binary baked into the image at /app/healthcheck is the clean, defensible probe:
// it adds nothing to the attack surface, needs no shell, and speaks plain HTTP to
// each service's GET /healthz.
//
// Usage: healthcheck <url>  (e.g. healthcheck http://localhost:9091/healthz)
// Exit 0 iff the response status is 200; exit 1 on any other status, a transport
// error, a timeout, or a missing/invalid argument.
package main

import (
	"net/http"
	"os"
	"time"
)

// probeTimeout bounds the whole probe so a hung service fails the healthcheck
// quickly rather than blocking the container runtime's check interval.
const probeTimeout = 2 * time.Second

func main() {
	if len(os.Args) != 2 || os.Args[1] == "" {
		println("healthcheck: usage: healthcheck <url>")
		os.Exit(1)
	}

	client := &http.Client{Timeout: probeTimeout}
	// The URL is the probe's sole purpose: it comes from the trusted container
	// HEALTHCHECK definition (compose), not from any network/user input, so the
	// gosec SSRF taint warning does not apply here. noctx: short-lived CLI probe
	// bounded by client.Timeout, no parent context to thread through.
	resp, err := client.Get(os.Args[1]) //nolint:gosec,noctx // trusted compose-supplied probe URL; Timeout bounds it
	if err != nil {
		println("healthcheck: request failed:", err.Error())
		os.Exit(1)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		println("healthcheck: unhealthy status:", resp.StatusCode)
		os.Exit(1)
	}
}
