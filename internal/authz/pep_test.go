package authz_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/thepubdoc/access-control-multitenant/internal/authz"
)

// TestPEPFailClosed is the resilience invariant (D-18, threat T-02-FAILOPEN): a
// PEP pointed at an unreachable PDP must fail CLOSED — return a DENY decision,
// never panic, and honor a bounded deadline so a hung/black-holed PDP cannot
// stall the caller. CheckPermission returns a Decision value (not an error), so
// a caller cannot structurally mistake an error for an allow.
func TestPEPFailClosed(t *testing.T) {
	t.Parallel()

	// An address that refuses connections: bind a listener, capture its address,
	// then close it so dials get connection-refused (deterministic, no real PDP).
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve closed port: %v", err)
	}
	closedAddr := lis.Addr().String()
	if cerr := lis.Close(); cerr != nil {
		t.Fatalf("close listener: %v", cerr)
	}

	const deadline = 200 * time.Millisecond

	client, err := authz.NewClient(closedAddr, authz.WithDeadline(deadline))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if cerr := client.Close(); cerr != nil {
			t.Errorf("client close: %v", cerr)
		}
	})

	req := authz.Request{
		TenantID:     "11111111-1111-1111-1111-111111111111",
		SubjectID:    "22222222-2222-2222-2222-222222222222",
		ResourceType: "expense",
		ResourceID:   "33333333-3333-3333-3333-333333333333",
		Action:       "approve",
	}

	start := time.Now()
	var dec authz.Decision
	// Guard against a panic: a fail-closed PEP must degrade, never crash.
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("CheckPermission panicked: %v", r)
			}
		}()
		dec = client.CheckPermission(context.Background(), req)
	}()
	elapsed := time.Since(start)

	if dec.Allowed {
		t.Fatalf("fail-closed violated: Allowed = true for unreachable PDP")
	}
	if dec.Reason != authz.ReasonPDPUnavailable {
		t.Fatalf("Reason = %q, want %q", dec.Reason, authz.ReasonPDPUnavailable)
	}

	// The bounded deadline must fire: allow generous headroom for connect retry
	// and scheduling, but assert it does NOT hang far beyond the configured cap.
	if elapsed > deadline+2*time.Second {
		t.Fatalf("deadline not bounded: elapsed %s exceeds cap %s", elapsed, deadline+2*time.Second)
	}
}
