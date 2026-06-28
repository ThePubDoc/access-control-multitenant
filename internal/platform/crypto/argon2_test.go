package crypto

import (
	"strings"
	"testing"
)

// TestArgon2RoundTrip is a fast unit test (-short) covering the Hash/Verify
// contract: a hash verifies against its own password, rejects a wrong password,
// is salted (two hashes of the same password differ), and carries the expected
// argon2id PHC prefix with the OWASP parameters.
func TestArgon2RoundTrip(t *testing.T) {
	const password = "correct-horse-battery-staple"

	phc, err := Hash(password)
	if err != nil {
		t.Fatalf("Hash: unexpected error: %v", err)
	}

	// PHC identifier + encoded OWASP parameters.
	const wantPrefix = "$argon2id$v=19$m=19456,t=2,p=1$"
	if !strings.HasPrefix(phc, wantPrefix) {
		t.Fatalf("Hash: PHC prefix = %q, want prefix %q", phc, wantPrefix)
	}

	// Correct password verifies.
	ok, err := Verify(phc, password)
	if err != nil {
		t.Fatalf("Verify(correct): unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("Verify(correct): got false, want true")
	}

	// Wrong password is rejected.
	ok, err = Verify(phc, "wrong")
	if err != nil {
		t.Fatalf("Verify(wrong): unexpected error: %v", err)
	}
	if ok {
		t.Fatal("Verify(wrong): got true, want false")
	}

	// Random salt: a second hash of the same password must differ.
	phc2, err := Hash(password)
	if err != nil {
		t.Fatalf("Hash(2): unexpected error: %v", err)
	}
	if phc == phc2 {
		t.Fatal("Hash: two hashes of the same password are identical (salt not random)")
	}
}

// TestVerifyRejectsMalformed asserts Verify surfaces an error (not a panic, not
// a silent false) for non-argon2id or corrupt stored strings.
func TestVerifyRejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		phc  string
	}{
		{"empty", ""},
		{"not-phc", "not-a-hash"},
		{"bcrypt-shaped", "$2a$10$abcdefghijklmnopqrstuv"},
		{"wrong-algo", "$argon2d$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaA"},
		{"bad-params", "$argon2id$v=19$m=x,t=2,p=1$c2FsdA$aGFzaA"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := Verify(tc.phc, "whatever")
			if err == nil {
				t.Fatalf("Verify(%q): expected error, got nil (ok=%v)", tc.phc, ok)
			}
			if ok {
				t.Fatalf("Verify(%q): expected false on error, got true", tc.phc)
			}
		})
	}
}
