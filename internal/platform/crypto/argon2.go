// Package crypto holds the password-hashing primitive for the auth service.
//
// Passwords are hashed with argon2id (D-04, golang.org/x/crypto/argon2) — the
// OWASP-recommended memory-hard KDF — never bcrypt and never a hand-rolled hash.
// Hash produces a self-describing PHC string; Verify re-derives the parameters
// from that string and compares in constant time, so a single stored value
// carries everything needed to validate it and to migrate parameters later.
package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// argon2id parameters (RESEARCH Pattern 4 / OWASP Password Storage Cheat Sheet
// minimum, 2024/2025). These are encoded into every PHC string so a future
// increase is forward-compatible: existing hashes still verify against the
// parameters they were created with.
const (
	argonMemKiB  = 19456 // memory cost in KiB (19 MiB)
	argonTime    = 2     // time cost (iterations)
	argonThreads = 1     // parallelism (lanes)
	argonSaltLen = 16    // salt length in bytes
	argonKeyLen  = 32    // derived key length in bytes
	maxKeyLen    = 1024  // sane upper bound on a stored key length (overflow guard)
)

// phcID is the algorithm identifier in the PHC string and the argon2 version we
// encode (0x13 == 19, the version x/crypto/argon2 implements).
const (
	phcID      = "argon2id"
	argonVer   = argon2.Version // 19
	phcVersion = 19
)

// b64 is the standard PHC encoding: base64 without padding.
var b64 = base64.RawStdEncoding

// errInvalidHash is returned when a stored PHC string cannot be parsed.
var errInvalidHash = errors.New("crypto: invalid argon2 hash format")

// Hash derives an argon2id hash of password with a fresh 16-byte random salt and
// returns it PHC-encoded:
//
//	$argon2id$v=19$m=19456,t=2,p=1$<b64salt>$<b64hash>
//
// Two calls on the same password yield different strings because the salt is
// random. The error path covers only crypto/rand failure.
func Hash(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("crypto: read salt: %w", err)
	}

	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemKiB, argonThreads, argonKeyLen)

	return fmt.Sprintf(
		"$%s$v=%d$m=%d,t=%d,p=%d$%s$%s",
		phcID, argonVer, argonMemKiB, argonTime, argonThreads,
		b64.EncodeToString(salt), b64.EncodeToString(key),
	), nil
}

// Verify parses the parameters and salt from a stored PHC string, re-derives the
// argon2id key from the supplied password, and compares it to the stored key
// with subtle.ConstantTimeCompare (constant-time, side-channel-resistant). It
// returns (true, nil) on a match, (false, nil) on a mismatch, and a non-nil
// error only when the stored string is malformed or uses a different algorithm.
func Verify(phc, password string) (bool, error) {
	mem, time, threads, salt, want, err := parsePHC(phc)
	if err != nil {
		return false, err
	}

	// The stored key length drives the re-derivation. parsePHC has already
	// bounded it (0 < len(want) <= maxKeyLen), so the conversion to uint32 is
	// provably overflow-free.
	keyLen := uint32(len(want)) //nolint:gosec // len(want) bounded to <= maxKeyLen by parsePHC

	got := argon2.IDKey([]byte(password), salt, time, mem, threads, keyLen)

	// ConstantTimeCompare returns 1 only when lengths and bytes both match.
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// parsePHC decodes the argon2id PHC string into its parameters, salt, and key.
func parsePHC(phc string) (mem uint32, time uint32, threads uint8, salt, key []byte, err error) {
	// Format: ""$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>"
	// SplitN on "$" yields: ["", "argon2id", "v=19", "m=...,t=...,p=...", salt, hash]
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[0] != "" {
		return 0, 0, 0, nil, nil, errInvalidHash
	}
	if parts[1] != phcID {
		return 0, 0, 0, nil, nil, fmt.Errorf("crypto: unsupported algorithm %q: %w", parts[1], errInvalidHash)
	}

	var version int
	if _, err = fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return 0, 0, 0, nil, nil, fmt.Errorf("crypto: parse version: %w", errInvalidHash)
	}
	if version != phcVersion {
		return 0, 0, 0, nil, nil, fmt.Errorf("crypto: unsupported argon2 version %d: %w", version, errInvalidHash)
	}

	if _, err = fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &time, &threads); err != nil {
		return 0, 0, 0, nil, nil, fmt.Errorf("crypto: parse params: %w", errInvalidHash)
	}

	salt, err = b64.DecodeString(parts[4])
	if err != nil {
		return 0, 0, 0, nil, nil, fmt.Errorf("crypto: decode salt: %w", errInvalidHash)
	}
	key, err = b64.DecodeString(parts[5])
	if err != nil {
		return 0, 0, 0, nil, nil, fmt.Errorf("crypto: decode hash: %w", errInvalidHash)
	}
	// Bound the lengths: a non-empty salt/key, and a key no larger than a sane
	// ceiling. The ceiling makes the later uint32(len(key)) conversion provably
	// overflow-free and rejects absurd, attacker-crafted lengths.
	if len(salt) == 0 || len(key) == 0 || len(key) > maxKeyLen {
		return 0, 0, 0, nil, nil, errInvalidHash
	}
	return mem, time, threads, salt, key, nil
}
